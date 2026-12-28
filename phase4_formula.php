<?php
declare(strict_types=1);
/**
 * HankoSign Phase 4 helper module: safe formula fields + conditional fields.
 *
 * A 'formula' field is read-only and computed from other fields' values.
 * A conditional field is shown only when a stored JSON rule matches the
 * current values. This module is the engine for both; wiring it into the
 * editor / signer / stamping paths is an integration step described in
 * docs/PHASE4-FORMULA-NOTES.md.
 *
 * Safety: expressions are tokenised and parsed by a hand-written recursive
 * descent parser into an AST, then walked. There is no dynamic code
 * execution of any kind, no string literals, no property/array access, and
 * the only callable names are the fixed function whitelist below. Unknown
 * identifiers, unknown functions and stray characters are parse errors.
 *
 * This file is additive and isolated: it edits no existing file, has no
 * dependencies (PHP 8.1+ core only) and is not wired in yet. Every public
 * function is prefixed p4_ so it cannot collide with lib.php. Include it
 * with require_once.
 *
 * Public API:
 *   p4_formula_validate(string $expr, array $knownLabels): array
 *       ['ok' => bool, 'error' => string, 'refs' => string[]]
 *   p4_formula_evaluate(string $expr, array $valuesByLabel): array
 *       ['ok' => bool, 'value' => ?float, 'formatted' => string,
 *        'display' => string, 'error' => string,
 *        'inputs' => array<string,mixed>]   // label => raw value used
 *   p4_conditional_validate(?string $json, array $knownLabels): array
 *       ['ok' => bool, 'error' => string]
 *   p4_conditional_visible(?string $json, array $valuesByLabel): bool
 *   p4_conditional_describe(?string $json): string
 *   p4_formula_audit_line(string $label, string $expr, array $result): string
 *
 * Grammar (function names and field labels match case-insensitively;
 * canonical label casing from the caller's list/keys is preserved):
 *
 *   expr       := add
 *   add        := mul (('+' | '-') mul)*
 *   mul        := unary (('*' | '/' | '%') unary)*     // % is modulo
 *   unary      := ('-' | '+') unary | primary
 *   primary    := number
 *               | '[' label ']'                          // any label
 *               | identifier                             // known label
 *               | FUNC '(' args ')'
 *               | '(' expr ')'
 *   number     := digits ['.' [digits]] [exponent] | '.' digits [exponent]
 *   FUNC       := SUM | AVG | MIN | MAX        (1+ args)
 *               | ABS                          (1 arg)
 *               | ROUND                        (1-2 args: x [, places])
 *               | IF                           (3 args: cond, then, else)
 *               | IFERROR                      (2 args: expr, fallback)
 *   cond       := expr ('=' | '==' | '!=' | '<>' | '<' | '<=' | '>' | '>=')
 *                      expr
 *               | expr                                 // non-zero is true
 *
 * An optional leading '=' (spreadsheet style) is accepted and ignored.
 * Comparisons are only allowed as the first argument of IF; a comparison
 * anywhere else is a syntax error. IF and IFERROR evaluate lazily: the
 * untaken branch / unneeded fallback is never evaluated, so
 * IF([Qty] > 0, 100 / [Qty], 0) is safe when Qty is 0.
 *
 * Value semantics: a referenced field's raw value is read as a number by
 * stripping currency symbols/codes, thousands commas (and spaces), one
 * trailing '%', and accounting parentheses for negatives, e.g.
 * "$1,234.50" -> 1234.5, "10%" -> 10 (percent is stripped, NOT divided
 * by 100), "(1,234)" -> -1234. An empty or non-numeric referenced value
 * is an error naming the field; it is never silently treated as 0. Wrap
 * the reference in IFERROR(..., fallback) to supply a fallback instead.
 * Division/modulo by zero and non-finite results are errors.
 *
 * Formatting: 'formatted' is a plain number for stamping (no thousands
 * separators), rounded to at most 4 decimal places, trailing zeros
 * trimmed; if ROUND with more places was actually evaluated, that many
 * places are kept. 'display' is the same number with thousands
 * separators, for showing to humans.
 *
 * Limits: expression <= 500 characters, nesting depth <= 20 (parentheses,
 * function calls and unary chains), field references <= 50 occurrences.
 *
 * Conditional rules are JSON strings:
 *   {"field":"Label","op":"equals","value":"..."}
 *   op: equals | not_equals | contains | greater_than | less_than |
 *       is_checked | is_not_checked | is_empty | is_not_empty
 * A null/empty/invalid rule means "always visible" (fail open: bad config
 * must never hide a required field).
 */

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

/** Maximum formula length, in characters. */
const P4_FORMULA_MAX_LENGTH = 500;
/** Maximum nesting depth (parentheses / function calls / unary chains). */
const P4_FORMULA_MAX_DEPTH = 20;
/** Maximum number of field-reference occurrences in one formula. */
const P4_FORMULA_MAX_REFS = 50;
/** Conditional operators accepted in a rule's "op". */
const P4_CONDITIONAL_OPS = [
    'equals', 'not_equals', 'contains', 'greater_than', 'less_than',
    'is_checked', 'is_not_checked', 'is_empty', 'is_not_empty',
];
/** Formula function whitelist: name => [minArgs, maxArgs|null]. */
const P4_FORMULA_FUNCTIONS = [
    'SUM' => [1, null], 'AVG' => [1, null], 'MIN' => [1, null],
    'MAX' => [1, null], 'ABS' => [1, 1], 'ROUND' => [1, 2],
    'IF' => [3, 3], 'IFERROR' => [2, 2],
];

/** Internal error type; never escapes the public API. */
final class P4_Formula_Error extends Exception
{
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

/** Character length (UTF-8 aware when mbstring is present). */
function p4__strlen(string $s): int
{
    return function_exists('mb_strlen') ? mb_strlen($s, 'UTF-8') : strlen($s);
}

/**
 * Normalise a caller-supplied label list to a list of unique strings.
 * Accepts ['Qty', 'Price'] and, defensively, ['Qty' => ..., ...].
 *
 * @return string[]
 */
function p4__normalise_labels(array $knownLabels): array
{
    $out = [];
    foreach ($knownLabels as $key => $value) {
        $label = is_string($value) && $value !== ''
            ? $value
            : (is_string($key) ? $key : null);
        if ($label !== null && $label !== '' && !in_array($label, $out, true)) {
            $out[] = $label;
        }
    }
    return $out;
}

/**
 * Resolve a referenced label against known labels: exact match first,
 * then a unique case-insensitive match. Returns the canonical label,
 * or null when unknown/ambiguous.
 *
 * @param string[] $knownLabels
 */
function p4__resolve_label(string $ref, array $knownLabels): ?string
{
    if (in_array($ref, $knownLabels, true)) {
        return $ref;
    }
    $matches = [];
    foreach ($knownLabels as $label) {
        if (strcasecmp($label, $ref) === 0) {
            $matches[] = $label;
        }
    }
    return count($matches) === 1 ? $matches[0] : null;
}

/**
 * Read a raw field value as a number.
 *
 * @return array{ok:bool,value:?float,reason:string}
 *         reason is '' on success, 'empty' or 'non-numeric' on failure.
 */
function p4__parse_numeric_value(mixed $raw): array
{
    if (is_int($raw) || is_float($raw)) {
        return is_finite((float) $raw)
            ? ['ok' => true, 'value' => (float) $raw, 'reason' => '']
            : ['ok' => false, 'value' => null, 'reason' => 'non-numeric'];
    }
    if (is_bool($raw)) {
        return ['ok' => true, 'value' => $raw ? 1.0 : 0.0, 'reason' => ''];
    }
    if (!is_string($raw)) {
        return ['ok' => false, 'value' => null, 'reason' => 'empty'];
    }
    $s = trim(str_replace("\u{2212}", '-', $raw)); // unicode minus
    if ($s === '') {
        return ['ok' => false, 'value' => null, 'reason' => 'empty'];
    }
    $negative = false;
    if (strlen($s) >= 2 && $s[0] === '(' && str_ends_with($s, ')')) {
        $negative = true; // accounting negative: (1,234)
        $s = trim(substr($s, 1, -1));
    }
    // One trailing percent sign is stripped (10% -> 10, not 0.1).
    if (str_ends_with($s, '%')) {
        $s = trim(substr($s, 0, -1));
    }
    // Currency codes at either end, e.g. "AUD 10" / "10 USD".
    $s = (string) preg_replace('/^(?:AUD|USD|EUR|GBP|NZD|JPY|INR|CAD)\b\s*/i', '', $s);
    $s = (string) preg_replace('/\s*\b(?:AUD|USD|EUR|GBP|NZD|JPY|INR|CAD)$/i', '', $s);
    // Currency symbols, thousands commas and spaces anywhere.
    $s = str_replace(['$', '€', '£', '¥', '₹', ',', ' ', "\t", "\u{00A0}"], '', $s);
    if ($s === '' || !is_numeric($s)) {
        return ['ok' => false, 'value' => null, 'reason' => 'non-numeric'];
    }
    $value = (float) $s;
    if ($negative) {
        $value = -$value;
    }
    return is_finite($value)
        ? ['ok' => true, 'value' => $value, 'reason' => '']
        : ['ok' => false, 'value' => null, 'reason' => 'non-numeric'];
}

/** Plain-language rendering of a raw value for errors / audit lines. */
function p4__raw_to_string(mixed $raw): string
{
    if ($raw === null) {
        return '(no value)';
    }
    if (is_bool($raw)) {
        return $raw ? 'true' : 'false';
    }
    if (is_scalar($raw)) {
        return (string) $raw;
    }
    $json = json_encode($raw);
    return $json === false ? '(value)' : $json;
}

/** Collapse control characters/whitespace so a value cannot forge log lines. */
function p4__one_line(string $s): string
{
    return trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $s));
}

/* ------------------------------------------------------------------ */
/* Tokeniser                                                           */
/* ------------------------------------------------------------------ */

/**
 * @return array<int,array{type:string,value:string,pos:int}>
 * @throws P4_Formula_Error
 */
function p4__tokenise(string $expr): array
{
    $tokens = [];
    $len = strlen($expr);
    $pos = 0;
    while ($pos < $len) {
        $ch = $expr[$pos];
        if ($ch === ' ' || $ch === "\t" || $ch === "\n" || $ch === "\r") {
            $pos++;
            continue;
        }
        $start = $pos;
        // Number: 123, 123.45, 5., .5, with optional exponent.
        if (ctype_digit($ch) || ($ch === '.' && $pos + 1 < $len && ctype_digit($expr[$pos + 1]))) {
            if (preg_match('/\G(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/', $expr, $m, 0, $pos) === 1) {
                $tokens[] = ['type' => 'number', 'value' => $m[0], 'pos' => $start + 1];
                $pos += strlen($m[0]);
                continue;
            }
        }
        // Bracketed field reference: [Label With Spaces]
        if ($ch === '[') {
            $close = strpos($expr, ']', $pos + 1);
            if ($close === false) {
                throw new P4_Formula_Error(
                    'Unclosed field reference starting at position ' . ($start + 1)
                    . '; expected a closing ].'
                );
            }
            $label = trim(substr($expr, $pos + 1, $close - $pos - 1));
            if ($label === '') {
                throw new P4_Formula_Error(
                    'Empty field reference [] at position ' . ($start + 1) . '.'
                );
            }
            if (str_contains($label, '[')) {
                throw new P4_Formula_Error(
                    'Field reference at position ' . ($start + 1)
                    . ' contains a nested [; labels cannot contain brackets.'
                );
            }
            $tokens[] = ['type' => 'ref', 'value' => $label, 'pos' => $start + 1];
            $pos = $close + 1;
            continue;
        }
        // Bare identifier (function name or single-word field label).
        if (preg_match('/\G[\p{L}_][\p{L}\p{N}_]*/u', $expr, $m, 0, $pos) === 1) {
            $tokens[] = ['type' => 'ident', 'value' => $m[0], 'pos' => $start + 1];
            $pos += strlen($m[0]);
            continue;
        }
        // Two-character comparison operators first.
        $two = substr($expr, $pos, 2);
        if (in_array($two, ['!=', '<>', '<=', '>=', '=='], true)) {
            $tokens[] = ['type' => 'compare', 'value' => $two, 'pos' => $start + 1];
            $pos += 2;
            continue;
        }
        if ($ch === '=' || $ch === '<' || $ch === '>') {
            $tokens[] = ['type' => 'compare', 'value' => $ch, 'pos' => $start + 1];
            $pos++;
            continue;
        }
        if (str_contains('+-*/%', $ch)) {
            $tokens[] = ['type' => 'op', 'value' => $ch, 'pos' => $start + 1];
            $pos++;
            continue;
        }
        if ($ch === '(' || $ch === ')' || $ch === ',') {
            $type = $ch === '(' ? 'lparen' : ($ch === ')' ? 'rparen' : 'comma');
            $tokens[] = ['type' => $type, 'value' => $ch, 'pos' => $start + 1];
            $pos++;
            continue;
        }
        if ($ch === '"' || $ch === "'") {
            throw new P4_Formula_Error(
                'Text values are not allowed in a formula (position ' . ($start + 1)
                . '); formulas work with numbers and field references only.'
            );
        }
        throw new P4_Formula_Error(
            'Unexpected character "' . $ch . '" at position ' . ($start + 1) . '.'
        );
    }
    $tokens[] = ['type' => 'eof', 'value' => '', 'pos' => $len + 1];
    return $tokens;
}

/* ------------------------------------------------------------------ */
/* Parser (recursive descent -> AST arrays)                            */
/* ------------------------------------------------------------------ */

/**
 * AST node shapes:
 *   ['kind'=>'number','value'=>float]
 *   ['kind'=>'ref','label'=>string]                  (as written)
 *   ['kind'=>'unary','op'=>'-','child'=>node]
 *   ['kind'=>'binary','op'=>'+|-|*|/|%','left'=>node,'right'=>node]
 *   ['kind'=>'call','name'=>'SUM','args'=>node[]]
 *   ['kind'=>'compare','op'=>'=|!=|<|<=|>|>=','left'=>node,'right'=>node]
 *        (only as IF's first argument)
 *
 * @throws P4_Formula_Error
 */
function p4__parse(string $expr): array
{
    $expr = trim($expr);
    if (str_starts_with($expr, '=')) {
        $expr = trim(substr($expr, 1)); // spreadsheet-style leading =
    }
    if ($expr === '') {
        throw new P4_Formula_Error('Formula is empty.');
    }
    $state = ['tokens' => p4__tokenise($expr), 'i' => 0];
    $node = p4__parse_add($state, 0);
    $tok = $state['tokens'][$state['i']];
    if ($tok['type'] === 'compare') {
        throw new P4_Formula_Error(
            'Comparisons (=, !=, <, <=, >, >=) are only allowed inside IF(...), '
            . 'for example IF([Qty] > 10, 5, 0).'
        );
    }
    if ($tok['type'] !== 'eof') {
        throw new P4_Formula_Error(
            'Unexpected "' . $tok['value'] . '" at position ' . $tok['pos']
            . '; expected an operator or the end of the formula.'
        );
    }
    return $node;
}

/** @throws P4_Formula_Error */
function p4__check_depth(int $depth): void
{
    if ($depth > P4_FORMULA_MAX_DEPTH) {
        throw new P4_Formula_Error(
            'Formula is nested too deeply (limit ' . P4_FORMULA_MAX_DEPTH
            . ' levels of parentheses, functions and minus signs).'
        );
    }
}

function p4__peek(array $state): array
{
    return $state['tokens'][$state['i']];
}

function p4__next(array &$state): array
{
    return $state['tokens'][$state['i']++];
}

/** Human description of a token for error messages. */
function p4__describe_token(array $tok): string
{
    return match ($tok['type']) {
        'eof' => 'the end of the formula',
        'ref' => 'field [' . $tok['value'] . ']',
        default => '"' . $tok['value'] . '"',
    };
}

/** @throws P4_Formula_Error */
function p4__parse_add(array &$state, int $depth): array
{
    $left = p4__parse_mul($state, $depth);
    while (true) {
        $tok = p4__peek($state);
        if ($tok['type'] !== 'op' || ($tok['value'] !== '+' && $tok['value'] !== '-')) {
            return $left;
        }
        p4__next($state);
        $right = p4__parse_mul($state, $depth);
        $left = ['kind' => 'binary', 'op' => $tok['value'], 'left' => $left, 'right' => $right];
    }
}

/** @throws P4_Formula_Error */
function p4__parse_mul(array &$state, int $depth): array
{
    $left = p4__parse_unary($state, $depth);
    while (true) {
        $tok = p4__peek($state);
        if ($tok['type'] !== 'op' || !in_array($tok['value'], ['*', '/', '%'], true)) {
            return $left;
        }
        p4__next($state);
        $right = p4__parse_unary($state, $depth);
        $left = ['kind' => 'binary', 'op' => $tok['value'], 'left' => $left, 'right' => $right];
    }
}

/** @throws P4_Formula_Error */
function p4__parse_unary(array &$state, int $depth): array
{
    $tok = p4__peek($state);
    if ($tok['type'] === 'op' && ($tok['value'] === '-' || $tok['value'] === '+')) {
        p4__next($state);
        p4__check_depth($depth + 1);
        $child = p4__parse_unary($state, $depth + 1);
        return $tok['value'] === '-'
            ? ['kind' => 'unary', 'op' => '-', 'child' => $child]
            : $child; // unary plus is a no-op
    }
    return p4__parse_primary($state, $depth);
}

/** @throws P4_Formula_Error */
function p4__parse_primary(array &$state, int $depth): array
{
    $tok = p4__next($state);
    switch ($tok['type']) {
        case 'number':
            $value = (float) $tok['value'];
            if (!is_finite($value)) {
                throw new P4_Formula_Error(
                    'Number "' . $tok['value'] . '" at position ' . $tok['pos'] . ' is too large.'
                );
            }
            return ['kind' => 'number', 'value' => $value];
        case 'ref':
            return ['kind' => 'ref', 'label' => $tok['value']];
        case 'lparen':
            p4__check_depth($depth + 1);
            $node = p4__parse_add($state, $depth + 1);
            $close = p4__next($state);
            if ($close['type'] !== 'rparen') {
                throw new P4_Formula_Error(
                    'Expected ) to close the ( at position ' . $tok['pos']
                    . ' but found ' . p4__describe_token($close) . '.'
                );
            }
            return $node;
        case 'ident':
            return p4__parse_ident($state, $depth, $tok);
        default:
            throw new P4_Formula_Error(
                'Expected a number, a field reference or a function at position '
                . $tok['pos'] . ' but found ' . p4__describe_token($tok) . '.'
            );
    }
}

/** @throws P4_Formula_Error */
function p4__parse_ident(array &$state, int $depth, array $tok): array
{
    $name = strtoupper($tok['value']);
    $isFunction = isset(P4_FORMULA_FUNCTIONS[$name]);
    if (p4__peek($state)['type'] !== 'lparen') {
        if ($isFunction) {
            throw new P4_Formula_Error(
                $name . ' is a function and needs parentheses, for example '
                . $name . '([Qty], [Price]).'
            );
        }
        return ['kind' => 'ref', 'label' => $tok['value']]; // bare field label
    }
    if (!$isFunction) {
        throw new P4_Formula_Error(
            'Unknown function "' . $tok['value'] . '" at position ' . $tok['pos']
            . '. Allowed functions: ' . implode(', ', array_keys(P4_FORMULA_FUNCTIONS)) . '.'
        );
    }
    p4__next($state); // consume (
    p4__check_depth($depth + 1);
    $args = [];
    if (p4__peek($state)['type'] === 'rparen') {
        p4__next($state);
    } else {
        while (true) {
            // IF's first argument may be a comparison.
            $args[] = ($name === 'IF' && $args === [])
                ? p4__parse_condition($state, $depth + 1)
                : p4__parse_add($state, $depth + 1);
            $sep = p4__next($state);
            if ($sep['type'] === 'rparen') {
                break;
            }
            if ($sep['type'] !== 'comma') {
                throw new P4_Formula_Error(
                    'Expected , or ) inside ' . $name . '(...) but found '
                    . p4__describe_token($sep) . ' at position ' . $sep['pos'] . '.'
                );
            }
        }
    }
    [$min, $max] = P4_FORMULA_FUNCTIONS[$name];
    $count = count($args);
    if ($count < $min || ($max !== null && $count > $max)) {
        $want = $max === null
            ? 'at least ' . $min
            : ($min === $max ? (string) $min : $min . ' to ' . $max);
        throw new P4_Formula_Error(
            $name . '() takes ' . $want . ' argument(s); ' . $count . ' given.'
        );
    }
    return ['kind' => 'call', 'name' => $name, 'args' => $args];
}

/**
 * IF condition: an expression, optionally compared to another expression.
 * A bare expression is true when non-zero.
 *
 * @throws P4_Formula_Error
 */
function p4__parse_condition(array &$state, int $depth): array
{
    $left = p4__parse_add($state, $depth);
    $tok = p4__peek($state);
    if ($tok['type'] !== 'compare') {
        return $left;
    }
    p4__next($state);
    $right = p4__parse_add($state, $depth);
    if (p4__peek($state)['type'] === 'compare') {
        throw new P4_Formula_Error(
            'Chained comparisons are not allowed; use one comparison per IF, '
            . 'for example IF([Qty] > 10, 5, 0).'
        );
    }
    $op = match ($tok['value']) {
        '==', '=' => '=',
        '<>', '!=' => '!=',
        default => $tok['value'],
    };
    return ['kind' => 'compare', 'op' => $op, 'left' => $left, 'right' => $right];
}

/* ------------------------------------------------------------------ */
/* AST inspection                                                      */
/* ------------------------------------------------------------------ */

/**
 * All field-reference labels in the AST, in order of appearance,
 * including repeats.
 *
 * @return string[]
 */
function p4__ast_refs(array $node): array
{
    switch ($node['kind']) {
        case 'ref':
            return [$node['label']];
        case 'unary':
            return p4__ast_refs($node['child']);
        case 'binary':
        case 'compare':
            return array_merge(p4__ast_refs($node['left']), p4__ast_refs($node['right']));
        case 'call':
            $refs = [];
            foreach ($node['args'] as $arg) {
                $refs = array_merge($refs, p4__ast_refs($arg));
            }
            return $refs;
        default:
            return [];
    }
}

/**
 * Static checks that do not need values: literal ROUND places range.
 * Returns an error string, or '' when fine.
 */
function p4__ast_static_error(array $node): string
{
    if ($node['kind'] === 'call') {
        if ($node['name'] === 'ROUND' && isset($node['args'][1])) {
            $places = p4__literal_number($node['args'][1]);
            if ($places !== null && ($places !== floor($places) || $places < -10 || $places > 10)) {
                return 'ROUND places must be a whole number between -10 and 10.';
            }
        }
        foreach ($node['args'] as $arg) {
            $err = p4__ast_static_error($arg);
            if ($err !== '') {
                return $err;
            }
        }
    } elseif ($node['kind'] === 'binary' || $node['kind'] === 'compare') {
        return p4__ast_static_error($node['left']) ?: p4__ast_static_error($node['right']);
    } elseif ($node['kind'] === 'unary') {
        return p4__ast_static_error($node['child']);
    }
    return '';
}

/** Value of a literal-number node (optionally negated), else null. */
function p4__literal_number(array $node): ?float
{
    if ($node['kind'] === 'number') {
        return $node['value'];
    }
    if ($node['kind'] === 'unary' && $node['child']['kind'] === 'number') {
        return -$node['child']['value'];
    }
    return null;
}

/* ------------------------------------------------------------------ */
/* Formula: validate                                                   */
/* ------------------------------------------------------------------ */

/**
 * Validate a formula against the labels that exist on the document.
 *
 * @param string[] $knownLabels
 * @return array{ok:bool,error:string,refs:string[]}
 *         refs are the unique labels used, in first-appearance order,
 *         canonicalised to the known label's casing where matched.
 */
function p4_formula_validate(string $expr, array $knownLabels): array
{
    $known = p4__normalise_labels($knownLabels);
    if (p4__strlen(trim($expr)) > P4_FORMULA_MAX_LENGTH) {
        return ['ok' => false,
            'error' => 'Formula is too long (limit ' . P4_FORMULA_MAX_LENGTH . ' characters).',
            'refs' => []];
    }
    try {
        $ast = p4__parse($expr);
    } catch (P4_Formula_Error $e) {
        return ['ok' => false, 'error' => $e->getMessage(), 'refs' => []];
    }
    $occurrences = p4__ast_refs($ast);
    if (count($occurrences) > P4_FORMULA_MAX_REFS) {
        return ['ok' => false,
            'error' => 'Formula references too many fields (limit '
                . P4_FORMULA_MAX_REFS . ' references).',
            'refs' => []];
    }
    $refs = [];
    foreach ($occurrences as $ref) {
        $canonical = p4__resolve_label($ref, $known);
        if ($canonical === null) {
            return ['ok' => false,
                'error' => 'Unknown field "' . $ref . '". Reference fields by their '
                    . 'exact label, for example [' . $ref . '], and check the field exists.',
                'refs' => $refs];
        }
        if (!in_array($canonical, $refs, true)) {
            $refs[] = $canonical;
        }
    }
    $staticError = p4__ast_static_error($ast);
    if ($staticError !== '') {
        return ['ok' => false, 'error' => $staticError, 'refs' => $refs];
    }
    return ['ok' => true, 'error' => '', 'refs' => $refs];
}

/* ------------------------------------------------------------------ */
/* Formula: evaluate                                                   */
/* ------------------------------------------------------------------ */

/**
 * Evaluate a formula against current field values.
 *
 * Known labels are the keys of $valuesByLabel. A referenced field that
 * is missing, empty or non-numeric is an error naming the field (never
 * silently 0), unless that reference sits inside IFERROR(...) or in the
 * untaken branch of IF(...).
 *
 * @param array<string,mixed> $valuesByLabel label => raw value
 * @return array{ok:bool,value:?float,formatted:string,display:string,
 *               error:string,inputs:array<string,mixed>}
 *         inputs records every field actually read (label => raw value,
 *         null when the field had no value at all), including reads that
 *         IFERROR recovered from.
 */
function p4_formula_evaluate(string $expr, array $valuesByLabel): array
{
    $fail = static fn(string $error, array $inputs = []): array => [
        'ok' => false, 'value' => null, 'formatted' => '', 'display' => '',
        'error' => $error, 'inputs' => $inputs,
    ];
    if (p4__strlen(trim($expr)) > P4_FORMULA_MAX_LENGTH) {
        return $fail('Formula is too long (limit ' . P4_FORMULA_MAX_LENGTH . ' characters).');
    }
    try {
        $ast = p4__parse($expr);
    } catch (P4_Formula_Error $e) {
        return $fail($e->getMessage());
    }
    if (count(p4__ast_refs($ast)) > P4_FORMULA_MAX_REFS) {
        return $fail('Formula references too many fields (limit '
            . P4_FORMULA_MAX_REFS . ' references).');
    }
    $staticError = p4__ast_static_error($ast);
    if ($staticError !== '') {
        return $fail($staticError);
    }
    $ctx = [
        'values' => $valuesByLabel,
        'labels' => p4__normalise_labels(array_keys($valuesByLabel)),
        'inputs' => [],
        'roundPlaces' => null, // max ROUND places actually evaluated
    ];
    try {
        $value = p4__eval_node($ast, $ctx);
    } catch (P4_Formula_Error $e) {
        return $fail($e->getMessage(), $ctx['inputs']);
    }
    if (!is_finite($value)) {
        return $fail('Formula result is not a finite number.', $ctx['inputs']);
    }
    $places = max(4, $ctx['roundPlaces'] ?? 0);
    return [
        'ok' => true,
        'value' => $value,
        'formatted' => p4__format_number($value, $places, ''),
        'display' => p4__format_number($value, $places, ','),
        'error' => '',
        'inputs' => $ctx['inputs'],
    ];
}

/** Format with at most $places decimals, trailing zeros trimmed. */
function p4__format_number(float $value, int $places, string $thousands): string
{
    if ($value == 0.0) {
        $value = 0.0; // avoid "-0"
    }
    $s = number_format($value, $places, '.', $thousands);
    if (str_contains($s, '.')) {
        $s = rtrim(rtrim($s, '0'), '.');
    }
    return $s === '-0' || $s === '' ? '0' : $s;
}

/**
 * @param array{values:array,labels:string[],inputs:array,roundPlaces:?int} $ctx
 * @throws P4_Formula_Error
 */
function p4__eval_node(array $node, array &$ctx): float
{
    switch ($node['kind']) {
        case 'number':
            return $node['value'];
        case 'ref':
            return p4__eval_ref($node['label'], $ctx);
        case 'unary':
            return -p4__eval_node($node['child'], $ctx);
        case 'binary':
            $left = p4__eval_node($node['left'], $ctx);
            $right = p4__eval_node($node['right'], $ctx);
            $result = match ($node['op']) {
                '+' => $left + $right,
                '-' => $left - $right,
                '*' => $left * $right,
                '/' => $right == 0.0
                    ? throw new P4_Formula_Error('Division by zero.')
                    : $left / $right,
                '%' => $right == 0.0
                    ? throw new P4_Formula_Error('Modulo by zero (the number after % is zero).')
                    : fmod($left, $right),
            };
            if (!is_finite($result)) {
                throw new P4_Formula_Error('Formula result is not a finite number.');
            }
            return $result;
        case 'compare':
            // Only reached as IF's condition; handled there. Defensive:
            return p4__eval_condition($node, $ctx) ? 1.0 : 0.0;
        case 'call':
            return p4__eval_call($node, $ctx);
        default:
            throw new P4_Formula_Error('Formula could not be evaluated.');
    }
}

/** @throws P4_Formula_Error */
function p4__eval_ref(string $ref, array &$ctx): float
{
    $canonical = p4__resolve_label($ref, $ctx['labels']);
    if ($canonical === null) {
        $ctx['inputs'][$ref] = null;
        throw new P4_Formula_Error(
            'Field "' . $ref . '" has no value (the field was not found).'
        );
    }
    $raw = $ctx['values'][$canonical] ?? null;
    $ctx['inputs'][$canonical] = $raw;
    $parsed = p4__parse_numeric_value($raw);
    if (!$parsed['ok']) {
        throw new P4_Formula_Error($parsed['reason'] === 'empty'
            ? 'Field "' . $canonical . '" is empty, so the formula cannot be calculated.'
            : 'Field "' . $canonical . '" value "' . p4__one_line(p4__raw_to_string($raw))
                . '" is not a number, so the formula cannot be calculated.');
    }
    return $parsed['value'];
}

/** @throws P4_Formula_Error */
function p4__eval_condition(array $node, array &$ctx): bool
{
    if ($node['kind'] !== 'compare') {
        return p4__eval_node($node, $ctx) != 0.0;
    }
    $left = p4__eval_node($node['left'], $ctx);
    $right = p4__eval_node($node['right'], $ctx);
    return match ($node['op']) {
        '=' => $left == $right,
        '!=' => $left != $right,
        '<' => $left < $right,
        '<=' => $left <= $right,
        '>' => $left > $right,
        '>=' => $left >= $right,
        default => throw new P4_Formula_Error('Unknown comparison "' . $node['op'] . '".'),
    };
}

/** @throws P4_Formula_Error */
function p4__eval_call(array $node, array &$ctx): float
{
    $name = $node['name'];
    $args = $node['args'];
    // Lazy special forms first: untaken branches are never evaluated.
    if ($name === 'IF') {
        $branch = p4__eval_condition($args[0], $ctx) ? $args[1] : $args[2];
        return p4__eval_node($branch, $ctx);
    }
    if ($name === 'IFERROR') {
        try {
            return p4__eval_node($args[0], $ctx);
        } catch (P4_Formula_Error) {
            return p4__eval_node($args[1], $ctx);
        }
    }
    $values = [];
    foreach ($args as $arg) {
        $values[] = p4__eval_node($arg, $ctx);
    }
    $result = match ($name) {
        'SUM' => array_sum($values),
        'AVG' => array_sum($values) / count($values),
        'MIN' => min($values),
        'MAX' => max($values),
        'ABS' => abs($values[0]),
        'ROUND' => p4__eval_round($values, $ctx),
        default => throw new P4_Formula_Error('Unknown function "' . $name . '".'),
    };
    if (!is_finite($result)) {
        throw new P4_Formula_Error('Formula result is not a finite number.');
    }
    return $result;
}

/**
 * ROUND(x[, places]) — half away from zero (PHP round semantics).
 * Places must be a whole number in [-10, 10] when computed, not just
 * when written as a literal.
 *
 * @param float[] $values
 * @throws P4_Formula_Error
 */
function p4__eval_round(array $values, array &$ctx): float
{
    $places = isset($values[1]) ? $values[1] : 0.0;
    if ($places !== floor($places) || $places < -10 || $places > 10) {
        throw new P4_Formula_Error('ROUND places must be a whole number between -10 and 10.');
    }
    $placesInt = (int) $places;
    $ctx['roundPlaces'] = max($ctx['roundPlaces'] ?? PHP_INT_MIN, $placesInt);
    return round($values[0], $placesInt);
}

/* ------------------------------------------------------------------ */
/* Conditional fields                                                  */
/* ------------------------------------------------------------------ */

/**
 * Decode and structurally check a conditional rule.
 *
 * @return array{ok:bool,error:string,rule:?array}
 *         rule is null for a null/empty JSON string (no rule).
 */
function p4__conditional_decode(?string $json): array
{
    if ($json === null || trim($json) === '') {
        return ['ok' => true, 'error' => '', 'rule' => null];
    }
    $decoded = json_decode($json, true);
    if (!is_array($decoded) || array_is_list($decoded)) {
        return ['ok' => false,
            'error' => 'Conditional rule is not valid JSON of the form '
                . '{"field":"Label","op":"equals","value":"..."}.',
            'rule' => null];
    }
    $field = $decoded['field'] ?? null;
    if (!is_string($field) || trim($field) === '') {
        return ['ok' => false,
            'error' => 'Conditional rule needs a non-empty "field" label.',
            'rule' => null];
    }
    $op = $decoded['op'] ?? null;
    if (!is_string($op) || !in_array($op, P4_CONDITIONAL_OPS, true)) {
        return ['ok' => false,
            'error' => 'Conditional rule "op" must be one of: '
                . implode(', ', P4_CONDITIONAL_OPS) . '.',
            'rule' => null];
    }
    $needsValue = in_array($op, ['equals', 'not_equals', 'contains', 'greater_than', 'less_than'], true);
    $value = $decoded['value'] ?? null;
    if ($needsValue && !is_scalar($value)) {
        return ['ok' => false,
            'error' => 'Conditional rule with op "' . $op . '" needs a "value".',
            'rule' => null];
    }
    if ($op === 'contains' && trim((string) $value) === '') {
        return ['ok' => false,
            'error' => 'Conditional rule with op "contains" needs a non-empty "value".',
            'rule' => null];
    }
    // Extra keys are tolerated for forward compatibility.
    return ['ok' => true, 'error' => '', 'rule' => [
        'field' => trim($field),
        'op' => $op,
        'value' => is_scalar($value) ? (string) $value : '',
    ]];
}

/**
 * Validate a conditional rule for saving. A null/empty rule (field is
 * always shown) is valid. The rule's field must be a known label.
 *
 * @param string[] $knownLabels
 * @return array{ok:bool,error:string}
 */
function p4_conditional_validate(?string $json, array $knownLabels): array
{
    $decoded = p4__conditional_decode($json);
    if (!$decoded['ok']) {
        return ['ok' => false, 'error' => $decoded['error']];
    }
    if ($decoded['rule'] === null) {
        return ['ok' => true, 'error' => ''];
    }
    $known = p4__normalise_labels($knownLabels);
    if (p4__resolve_label($decoded['rule']['field'], $known) === null) {
        return ['ok' => false,
            'error' => 'Conditional rule refers to unknown field "'
                . $decoded['rule']['field'] . '".'];
    }
    return ['ok' => true, 'error' => ''];
}

/** Is a raw value "checked" (checkbox semantics)? */
function p4__is_checked(mixed $raw): bool
{
    if (is_bool($raw)) {
        return $raw;
    }
    if (is_int($raw) || is_float($raw)) {
        return $raw != 0;
    }
    if (!is_string($raw)) {
        return false;
    }
    $s = strtolower(trim($raw));
    if (in_array($s, ['', '0', 'false', 'no', 'off', 'unchecked', 'n'], true)) {
        return false;
    }
    // '1', 'true', 'yes', 'on', 'checked', 'y', 'x' and any other
    // non-empty marker a checkbox field might store count as checked.
    return true;
}

/** Is a raw value empty? Note: '0' and 0 are values, not empty. */
function p4__is_empty_value(mixed $raw): bool
{
    if ($raw === null || $raw === false) {
        return true;
    }
    if (is_string($raw)) {
        return trim($raw) === '';
    }
    if (is_array($raw)) {
        return $raw === [];
    }
    return false;
}

/**
 * Should a field with this conditional rule be shown for these values?
 *
 * Fail open: a null, empty or invalid rule means visible, so bad config
 * can never hide a required field. A rule naming a field with no value
 * sees that field as empty.
 *
 * Comparison semantics: greater_than / less_than / equals / not_equals
 * compare numerically when both sides read as numbers (currency symbols,
 * commas and a trailing % are stripped, as in formulas); otherwise they
 * compare as trimmed, case-insensitive strings. contains is a
 * case-insensitive substring test.
 *
 * @param array<string,mixed> $valuesByLabel
 */
function p4_conditional_visible(?string $json, array $valuesByLabel): bool
{
    $decoded = p4__conditional_decode($json);
    if (!$decoded['ok'] || $decoded['rule'] === null) {
        return true; // fail open
    }
    $rule = $decoded['rule'];
    $labels = p4__normalise_labels(array_keys($valuesByLabel));
    $canonical = p4__resolve_label($rule['field'], $labels);
    $raw = $canonical === null ? null : ($valuesByLabel[$canonical] ?? null);

    switch ($rule['op']) {
        case 'is_checked':
            return p4__is_checked($raw);
        case 'is_not_checked':
            return !p4__is_checked($raw);
        case 'is_empty':
            return p4__is_empty_value($raw);
        case 'is_not_empty':
            return !p4__is_empty_value($raw);
        case 'contains':
            return stripos(p4__raw_to_string($raw === null ? '' : $raw), $rule['value']) !== false;
        case 'equals':
        case 'not_equals':
        case 'greater_than':
        case 'less_than':
            $leftNum = p4__parse_numeric_value($raw);
            $rightNum = p4__parse_numeric_value($rule['value']);
            if ($leftNum['ok'] && $rightNum['ok']) {
                $cmp = $leftNum['value'] <=> $rightNum['value'];
            } else {
                $leftStr = strtolower(trim(is_scalar($raw) ? (string) $raw : ''));
                $rightStr = strtolower(trim($rule['value']));
                $cmp = strcmp($leftStr, $rightStr) <=> 0;
            }
            return match ($rule['op']) {
                'equals' => $cmp === 0,
                'not_equals' => $cmp !== 0,
                'greater_than' => $cmp > 0,
                'less_than' => $cmp < 0,
            };
        default:
            return true; // unreachable: op checked in decode; fail open anyway
    }
}

/**
 * Plain-language description of a conditional rule, for editor UI and
 * audit trails. Returns plain text; callers must escape for HTML.
 */
function p4_conditional_describe(?string $json): string
{
    $decoded = p4__conditional_decode($json);
    if ($decoded['rule'] === null && $decoded['ok']) {
        return 'Always shown';
    }
    if (!$decoded['ok']) {
        return 'Always shown (conditional rule could not be read)';
    }
    $rule = $decoded['rule'];
    $field = '"' . $rule['field'] . '"';
    $value = '"' . $rule['value'] . '"';
    return match ($rule['op']) {
        'equals' => 'Shown when ' . $field . ' equals ' . $value,
        'not_equals' => 'Shown when ' . $field . ' does not equal ' . $value,
        'contains' => 'Shown when ' . $field . ' contains ' . $value,
        'greater_than' => 'Shown when ' . $field . ' is greater than ' . $value,
        'less_than' => 'Shown when ' . $field . ' is less than ' . $value,
        'is_checked' => 'Shown when ' . $field . ' is checked',
        'is_not_checked' => 'Shown when ' . $field . ' is not checked',
        'is_empty' => 'Shown when ' . $field . ' is empty',
        'is_not_empty' => 'Shown when ' . $field . ' is not empty',
        default => 'Always shown',
    };
}

/* ------------------------------------------------------------------ */
/* Audit                                                               */
/* ------------------------------------------------------------------ */

/**
 * One-line audit record of a formula calculation: which inputs were
 * read, the formula, and the result (or the error). Control characters
 * are collapsed so field values cannot forge extra log lines.
 *
 * @param array $result a p4_formula_evaluate() result
 */
function p4_formula_audit_line(string $label, string $expr, array $result): string
{
    $inputs = [];
    foreach (($result['inputs'] ?? []) as $inputLabel => $raw) {
        $inputs[] = p4__one_line((string) $inputLabel) . '="'
            . p4__one_line(p4__raw_to_string($raw)) . '"';
    }
    $line = 'Formula "' . p4__one_line($label) . '" = '
        . p4__one_line(trim($expr))
        . ' | inputs: ' . ($inputs === [] ? '(none)' : implode(', ', $inputs));
    if (($result['ok'] ?? false) === true) {
        $line .= ' | result: ' . p4__one_line((string) ($result['formatted'] ?? ''));
    } else {
        $line .= ' | error: ' . p4__one_line((string) ($result['error'] ?? 'unknown error'));
    }
    if (p4__strlen($line) > 1000) {
        $line = substr($line, 0, 997) . '...';
    }
    return $line;
}
