# Phase 4 — Formula + Conditional Fields: Notes

Module: `phase4_formula.php` (new, standalone, PHP 8.1+ core only, no
dependencies, not wired in yet). It edits no existing file. Include with
`require_once __DIR__ . '/phase4_formula.php';`. All public functions are
prefixed `p4_`.

Two features:

- **Formula field** — a read-only field whose value is computed from other
  fields, e.g. `[Qty] * [Unit Price]`.
- **Conditional field** — a field shown only when a stored JSON rule
  matches the current values, e.g. show "Discount reason" only when
  `Total` is greater than 100.

## API

| Function | Returns |
|---|---|
| `p4_formula_validate(string $expr, array $knownLabels)` | `['ok'=>bool, 'error'=>string, 'refs'=>string[]]` — refs are the unique labels used, first-appearance order, canonicalised to the known label's casing |
| `p4_formula_evaluate(string $expr, array $valuesByLabel)` | `['ok'=>bool, 'value'=>?float, 'formatted'=>string, 'display'=>string, 'error'=>string, 'inputs'=>[label=>raw]]` |
| `p4_conditional_validate(?string $json, array $knownLabels)` | `['ok'=>bool, 'error'=>string]` |
| `p4_conditional_visible(?string $json, array $valuesByLabel)` | `bool` |
| `p4_conditional_describe(?string $json)` | plain-language string (plain text — escape before putting in HTML) |
| `p4_formula_audit_line(string $label, string $expr, array $result)` | one-line audit string from an evaluate() result |

Constants: `P4_FORMULA_MAX_LENGTH` (500), `P4_FORMULA_MAX_DEPTH` (20),
`P4_FORMULA_MAX_REFS` (50), `P4_CONDITIONAL_OPS`, `P4_FORMULA_FUNCTIONS`.

## Formula grammar

```
expr    := add
add     := mul (('+' | '-') mul)*
mul     := unary (('*' | '/' | '%') unary)*      % is modulo
unary   := ('-' | '+') unary | primary
primary := number | '[' label ']' | identifier
         | FUNC '(' args ')' | '(' expr ')'
number  := digits ['.' [digits]] [exponent] | '.' digits [exponent]
FUNC    := SUM | AVG | MIN | MAX   (1+ args)
         | ABS                     (1 arg)
         | ROUND                   (1–2 args: x [, places], places −10..10)
         | IF                      (3 args: cond, then, else)
         | IFERROR                 (2 args: expr, fallback)
cond    := expr ('=' | '!=' | '<' | '<=' | '>' | '>=') expr
         | expr                    (non-zero is true)
```

- Field references: `[Label With Spaces]` for any label, or a bare
  identifier (`Qty`) when the label is a single word. Function names and
  labels match case-insensitively; the caller's label casing wins in
  `refs`/`inputs`. Labels must be unique case-insensitively — an ambiguous
  match is treated as unknown. Labels cannot contain `[` or `]`.
- `==` and `<>` are accepted as aliases for `=` and `!=`. An optional
  leading `=` (spreadsheet style) is accepted and ignored.
- Comparisons are only allowed as IF's first argument; a comparison
  anywhere else, or chained (`1<2<3`), is a syntax error. There are no
  string literals — formulas are numbers and field references only.
- `IF` and `IFERROR` are **lazy**: the untaken branch / unneeded fallback
  is never evaluated, so `IF([Qty] > 0, 100 / [Qty], 0)` is safe at
  Qty = 0 and a non-numeric field in the untaken branch is not an error.
- Thousands commas are **not** allowed inside formula numbers (comma is
  the argument separator): write `1000`, not `1,000`.

## Value semantics (the important part)

A referenced field's raw value is read as a number by stripping currency
symbols (`$ € £ ¥ ₹`) and codes (`AUD`, `USD`, …), thousands commas and
spaces, one trailing `%`, and accounting parentheses:

- `"$1,234.50"` → 1234.5, `"AUD 99.5"` → 99.5, `"(1,234)"` → −1234
- `"10%"` → **10** (percent is stripped, *not* divided by 100 — if a rate
  field holds `10` meaning 10%, write `[Total] * [Rate] / 100`)
- int/float raw values pass through; bool → 1/0

An empty, missing or non-numeric referenced value (`""`, `"abc"`,
`"12abc"`) is an **error naming the field** — never silently 0. The
sender fixes it with `IFERROR([Discount], 0)`. Division/modulo by zero
and non-finite results are errors too. `IFERROR` catches any evaluation
error in its first argument (empty/missing/non-numeric field, div-by-zero);
it does not catch syntax errors or, at validate time, unknown labels.

Formatting: `formatted` is a plain number for stamping — no thousands
separators, at most 4 decimal places, trailing zeros trimmed, never `-0`.
If a `ROUND` with more places was actually evaluated, that many places are
kept (`ROUND(1.23456789, 6)` → `1.234568`). `display` is the same number
with thousands separators for humans (`1,234,567.891`). `value` is the
full-precision float. On error: `value` null, `formatted`/`display` empty,
`error` set, and `inputs` still records every field actually read
(label ⇒ raw value, null when the field had no value), including reads
that `IFERROR` recovered from.

Limits (validate and evaluate both enforce): expression ≤ 500 characters,
nesting depth ≤ 20 (parentheses + function calls + unary chains), field
references ≤ 50 occurrences.

## Conditional rules

Stored as a JSON string on the field:

```json
{"field":"Status","op":"equals","value":"Approved"}
```

`op` is one of `equals`, `not_equals`, `contains`, `greater_than`,
`less_than`, `is_checked`, `is_not_checked`, `is_empty`, `is_not_empty`.
`value` is required for the first five (and non-empty for `contains`);
extra keys are tolerated for forward compatibility.

- **Fail open:** a null, empty or invalid rule means the field is
  **visible**. Bad config must never hide a required field.
  `p4_conditional_validate` is the strict check to run when *saving* a rule
  (valid JSON, known field label, known op, value present);
  `p4_conditional_visible` never throws and fails open at render time.
- A rule naming a field with no value sees that field as empty.
- `greater_than` / `less_than` / `equals` / `not_equals` compare
  **numerically when both sides read as numbers** (same stripping as
  formulas, so `"$150.00" > "100"` and `"10.0" = "10"`), otherwise as
  trimmed, case-insensitive strings. `contains` is a case-insensitive
  substring test.
- `is_checked`: true for `true`, non-zero numbers, and any non-empty
  string except `0/false/no/off/unchecked/n` (so `Yes`, `on`, `x` count).
  `is_empty`: null, `false`, blank string or empty array — note `"0"` and
  `0` are values, not empty.
- `p4_conditional_describe` gives editor/audit copy, e.g.
  `Shown when "Status" equals "Approved"`, `Shown when "Agree" is
  checked`, `Always shown`, and for unreadable rules
  `Always shown (conditional rule could not be read)`.

## Audit line

`p4_formula_audit_line('Total', '[Qty] * [Price]', $result)` produces e.g.

```
Formula "Total" = [Qty] * [Price] | inputs: Qty="2", Price="$10.00" | result: 20
Formula "Total" = [Qty] + 1 | inputs: Qty="x" | error: Field "Qty" value "x" is not a number, ...
```

Control characters in labels/expressions/values are collapsed to spaces so
a field value cannot forge extra log lines; the line is capped at 1000
characters. Log one line per formula field at signing/completion time.

## Security

Hand-written tokeniser + recursive-descent parser → AST → tree walk. No
dynamic code execution of any kind, no string literals, no property/array
access, function whitelist only (`SUM AVG MIN MAX ABS ROUND IF IFERROR`).
Unknown identifiers/functions/characters are parse errors with positions.
Length/depth/reference caps bound the work per formula. This was verified
by grep: no `eval(`, no `create_function`, no `/e` regex modifier in the
module.

## Integration steps (not done here)

1. Add `formula` to the field-type list; store the expression on the field
   (e.g. `formula` key) and the conditional rule JSON on any field (e.g.
   `condition` key). Formula fields are read-only for signers.
2. On save in the editor: `p4_formula_validate($expr, $allLabels)` and
   `p4_conditional_validate($json, $allLabels)`; surface `error` verbatim
   (messages are written for senders, with examples).
3. **Prevent cycles:** the engine does not know a formula field's own
   label. Validate each formula against labels *excluding itself*, and if
   formula fields may reference each other, order evaluation by `refs`
   (topological order) and reject cycles at save time.
4. At signing time, recompute **server-side** from submitted values —
   never trust a client-sent formula result. Stamp `formatted`; show
   `display` in the UI. On `ok=false`, block completion with `error`
   (it names the field the signer must fix), or stamp nothing and flag it
   — decide per product policy, but do not stamp `0`.
5. Conditional fields: evaluate `p4_conditional_visible` server-side for
   required-field checks (a hidden field must not block signing) and
   client-side for show/hide. Decide whether a hidden field's value is
   cleared or kept-but-not-stamped; keeping it is safer for audit.
6. Write `p4_formula_audit_line(...)` to the envelope audit trail for each
   formula field when the envelope completes.

## Test evidence

Self-test harness at `/tmp/p4_formula_test.php` (not committed), run with
PHP 8.3.6 CLI against this module. `php -l` clean on both files.

```
96 passed, 0 failed
```

Coverage: precedence/parentheses/unary/modulo/decimals/leading `=`;
SUM/AVG/MIN/MAX/ABS/ROUND (incl. negative and 6 places, format kept);
bare identifiers and spaced labels; all six IF comparisons; IF laziness
(untaken div-by-zero and non-numeric); IFERROR on empty/missing/div-by-zero;
currency/comma/percent/accounting-negative/code value parsing;
`formatted` vs `display`, trailing-zero trim, no `-0`, raw `inputs`;
errors for div/modulo-by-zero, missing/empty/non-numeric fields (named),
bad syntax, unknown function, string literals, top-level and chained
comparisons, wrong arity, ROUND places range; validate refs/unknown
labels; length/depth/reference limits (depth 20 allowed, 21 rejected);
conditional validate (null/ok/unknown field/bad op/bad JSON/missing
value); every conditional op incl. numeric-vs-string comparison and
case-insensitivity; fail-open on null/empty/invalid rules; describe copy;
audit line success/error and single-line guarantee.
