<?php
declare(strict_types=1);
/**
 * HankoSign Phase 3 helpers: CSV bulk send + Direct Links (+ QR).
 *
 * Isolated helper module (IMPROVEMENT-PLAN.md Phase 3 items 2-3). It adds
 * no routes and edits no existing behaviour: index.php (or any caller)
 * includes this file, renders its own screens with csrf_field() /
 * csrf_check() + the form-token guard, and calls the p3_* functions.
 * See docs/PHASE3-BULK-LINKS-NOTES.md for integration instructions.
 *
 * Security posture (plan section 7 item 5):
 *  - Direct-link tokens are 256-bit random; only sha256(token) is stored.
 *  - Link access codes are stored with password_hash(), never in plain
 *    text, and never returned by list/lookup helpers.
 *  - Link expiry is mandatory: creation refuses a missing, past, or
 *    absurdly distant expiry. Disable is one update and takes effect on
 *    the next lookup/redeem (no caching of link state anywhere here).
 *  - Public redeem is rate limited per IP and per link (attempts table),
 *    and a visitor only ever receives their own signing link.
 *  - CSV access codes ride inside the parsed rows so bulk execution can
 *    use them; renderers in this file mask them, and callers must too.
 */
require_once __DIR__ . '/lib.php';

if (!defined('P3_CSV_MAX_ROWS')) define('P3_CSV_MAX_ROWS', 100);       // matches existing send-to-many cap
if (!defined('P3_CSV_HARD_MAX_ROWS')) define('P3_CSV_HARD_MAX_ROWS', 500);
if (!defined('P3_CSV_MAX_BYTES')) define('P3_CSV_MAX_BYTES', 1048576); // 1 MiB of CSV text
if (!defined('P3_LINK_MAX_EXPIRY_DAYS')) define('P3_LINK_MAX_EXPIRY_DAYS', 366);

/* ------------------------------------------------------------------ */
/* Schema (additive only; safe to call on every request)               */
/* ------------------------------------------------------------------ */

/**
 * Create the Phase 3 tables if missing. Additive: touches no existing
 * table. direct_links holds one row per shareable template-role link;
 * direct_link_attempts backs rate limiting (system_audit has no index
 * suitable for per-IP/per-link window counts, and its detail text is
 * not a safe counting key). Bulk send needs no table: results are
 * returned to the caller as arrays and each envelope carries its own
 * audit trail.
 */
function p3_ensure_schema(): void
{
    static $done = false;
    if ($done) return;
    $pdo = db();
    $mysql = cfg()['db_driver'] === 'mysql';
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    $pdo->exec("CREATE TABLE IF NOT EXISTS direct_links (
        id $id,
        token_hash VARCHAR(64) NOT NULL UNIQUE,
        template_id INT NOT NULL,
        role_index INT NOT NULL DEFAULT 0,
        label VARCHAR(255) NULL,
        envelope_title VARCHAR(255) NULL,
        access_code_hash VARCHAR(255) NULL,
        fallback_json TEXT NULL,
        options_json TEXT NULL,
        expires_at VARCHAR(32) NOT NULL,
        enabled INT NOT NULL DEFAULT 1,
        max_uses INT NULL,
        use_count INT NOT NULL DEFAULT 0,
        last_used_at VARCHAR(32) NULL,
        created_by INT NOT NULL,
        created_at VARCHAR(32) NOT NULL" .
        ($mysql ? ', KEY idx_direct_links_template (template_id), KEY idx_direct_links_creator (created_by)' : '') .
        ")$eng");
    $pdo->exec("CREATE TABLE IF NOT EXISTS direct_link_attempts (
        id $id,
        direct_link_id INT NULL,
        ip VARCHAR(64) NOT NULL,
        outcome VARCHAR(32) NOT NULL,
        created_at VARCHAR(32) NOT NULL" .
        ($mysql ? ', KEY idx_dl_attempts_ip (ip, created_at), KEY idx_dl_attempts_link (direct_link_id, created_at)' : '') .
        ")$eng");
    if (!$mysql) {
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_direct_links_template ON direct_links (template_id)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_direct_links_creator ON direct_links (created_by)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_dl_attempts_ip ON direct_link_attempts (ip, created_at)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_dl_attempts_link ON direct_link_attempts (direct_link_id, created_at)');
    }
    $done = true;
}

/** Alias kept for readability at call sites that prefer the longer name. */
function p3_links_ensure_schema(): void { p3_ensure_schema(); }

/* ------------------------------------------------------------------ */
/* Template helpers                                                    */
/* ------------------------------------------------------------------ */

/** Roles of a template row: list of ['name','group','kind'], in order. */
function p3_template_roles(array $tpl): array
{
    $roles = json_decode((string)($tpl['roles_json'] ?? ''), true);
    if (!is_array($roles)) return [];
    $out = [];
    foreach (array_values($roles) as $i => $r) {
        if (!is_array($r)) continue;
        $out[] = [
            'name'  => trim((string)($r['name'] ?? '')) ?: ('Signer ' . ($i + 1)),
            'group' => max(1, min(100, (int)($r['group'] ?? ($i + 1)))),
            'kind'  => (($r['kind'] ?? 'signer') === 'approver') ? 'approver' : 'signer',
        ];
    }
    return $out;
}

/** Fields of a template row (signer = 1-based role index). */
function p3_template_fields(array $tpl): array
{
    $fields = json_decode((string)($tpl['fields_json'] ?? ''), true);
    return is_array($fields) ? array_values(array_filter($fields, 'is_array')) : [];
}

/** Load a template row by id, or null. Caller enforces ownership. */
function p3_get_template(int $templateId): ?array
{
    $st = db()->prepare('SELECT * FROM templates WHERE id=?');
    $st->execute([$templateId]);
    $r = $st->fetch();
    return $r ?: null;
}

/**
 * Build the signers array create_envelope_record() expects from
 * per-role people. $people is keyed by 0-based role index with
 * ['name','email','access_code'?,'phone'?]. Missing roles are left
 * out; callers validate completeness before creating anything.
 */
function p3_build_signers(array $roles, array $people): array
{
    $signers = [];
    foreach ($roles as $i => $role) {
        $p = $people[$i] ?? null;
        if (!is_array($p)) continue;
        $signers[] = [
            'name'        => trim((string)($p['name'] ?? '')),
            'email'       => trim((string)($p['email'] ?? '')),
            'group'       => (int)$role['group'],
            'role'        => (string)$role['name'],
            'kind'        => (string)$role['kind'],
            'access_code' => isset($p['access_code']) && trim((string)$p['access_code']) !== ''
                ? (string)$p['access_code'] : null,
            'phone'       => isset($p['phone']) && trim((string)$p['phone']) !== ''
                ? trim((string)$p['phone']) : null,
        ];
    }
    return $signers;
}

/** Remove copied template documents (failure cleanup). */
function p3_unlink_documents(array $docs): void
{
    foreach ($docs as $d) {
        if (!empty($d['stored_name'])) @unlink(storage_dir() . '/' . basename((string)$d['stored_name']));
    }
}

/* ------------------------------------------------------------------ */
/* CSV bulk: parsing + header mapping + validation preview             */
/* ------------------------------------------------------------------ */

/** Normalise a CSV header for matching: "Signer 2 E-mail" -> signer_2_e_mail. */
function p3_csv_norm_header(string $h): string
{
    $h = preg_replace('/^\xEF\xBB\xBF/', '', $h); // UTF-8 BOM from Excel exports
    $h = strtolower(trim((string)$h));
    $h = preg_replace('/[^a-z0-9]+/', '_', $h);
    return trim((string)$h, '_');
}

/** Slug of a template role name for header matching ("HR Manager" -> hr_manager). */
function p3_csv_role_slug(string $name): string
{
    return p3_csv_norm_header($name);
}

/**
 * Headers a sender can use for this template, for help text / sample CSV.
 * Role 1 uses bare name/email; later roles use roleN_name/roleN_email
 * (or "<role name> name" / "<role name> email").
 */
function p3_csv_expected_headers(array $tpl): array
{
    $headers = ['title', 'name', 'email', 'access_code'];
    foreach (p3_template_roles($tpl) as $i => $role) {
        if ($i === 0) continue;
        $n = $i + 1;
        $headers[] = "role{$n}_name";
        $headers[] = "role{$n}_email";
        $headers[] = "role{$n}_access_code";
    }
    return $headers;
}

/** Downloadable sample CSV (header row + one example row) for a template. */
function p3_csv_sample(array $tpl): string
{
    $roles = p3_template_roles($tpl);
    $headers = ['title', 'name', 'email'];
    $row = [($tpl['name'] ?? 'Agreement') . ' for Jane Smith', 'Jane Smith', 'jane@example.com'];
    foreach ($roles as $i => $role) {
        if ($i === 0) continue;
        $n = $i + 1;
        $headers[] = "role{$n}_name";
        $headers[] = "role{$n}_email";
        $row[] = $role['name'];
        $row[] = 'person' . $n . '@example.com';
    }
    $esc = static fn(string $v): string => '"' . str_replace('"', '""', $v) . '"';
    return implode(',', array_map($esc, $headers)) . "\r\n"
         . implode(',', array_map($esc, $row)) . "\r\n";
}

/**
 * Split CSV text into logical records, honouring quoted fields that
 * contain delimiters or newlines ("" is an escaped quote). Each record
 * is then parsed with str_getcsv(). Returns [recordText, startLine][]
 * so preview errors can cite the real line in the uploaded file.
 */
function p3_csv_records(string $text): array
{
    $records = [];
    $buf = '';
    $inQuotes = false;
    $line = 1;
    $startLine = 1;
    $len = strlen($text);
    for ($i = 0; $i < $len; $i++) {
        $c = $text[$i];
        if ($c === '"') {
            if ($inQuotes && $i + 1 < $len && $text[$i + 1] === '"') {
                $buf .= '""';
                $i++;
                continue;
            }
            $inQuotes = !$inQuotes;
            $buf .= $c;
            continue;
        }
        if (!$inQuotes && ($c === "\n" || $c === "\r")) {
            if ($c === "\r" && $i + 1 < $len && $text[$i + 1] === "\n") $i++;
            if (trim($buf) !== '') $records[] = [$buf, $startLine];
            $buf = '';
            $line++;
            $startLine = $line;
            continue;
        }
        if ($c === "\n") $line++; // newline inside a quoted field
        $buf .= $c;
    }
    if (trim($buf) !== '') $records[] = [$buf, $startLine];
    return $records;
}

/** Guess the delimiter from the header record (comma / semicolon / tab). */
function p3_csv_detect_delimiter(string $headerRecord): string
{
    $counts = [',' => 0, ';' => 0, "\t" => 0];
    $inQuotes = false;
    $len = strlen($headerRecord);
    for ($i = 0; $i < $len; $i++) {
        $c = $headerRecord[$i];
        if ($c === '"') $inQuotes = !$inQuotes;
        elseif (!$inQuotes && isset($counts[$c])) $counts[$c]++;
    }
    arsort($counts);
    $best = array_key_first($counts);
    return $counts[$best] > 0 ? $best : ',';
}

/**
 * Map normalised headers to envelope fields for this template.
 * Returns ['map' => [fieldKey => columnIndex], 'unmapped' => [headers],
 *          'duplicates' => [headers mapped twice]].
 * Field keys: title; r{roleIndex}_name|_email|_access_code|_phone.
 * $override (header-mapping UI) wins: ['title' => headerOrIndex,
 * 'roles' => [roleIndex => ['name'=>..., 'email'=>...]]].
 */
function p3_csv_map_headers(array $headers, array $roles, array $override = []): array
{
    $norm = array_map('p3_csv_norm_header', $headers);
    $aliases = []; // normalised header => field key
    foreach (['title', 'envelope_title', 'document_title', 'subject', 'envelope'] as $a) $aliases[$a] = 'title';
    foreach ($roles as $i => $role) {
        $n = $i + 1;
        $slug = p3_csv_role_slug((string)$role['name']);
        $prefixes = ["role{$n}", "role_{$n}", "signer{$n}", "signer_{$n}", "recipient{$n}", "recipient_{$n}"];
        if ($slug !== '') $prefixes[] = $slug;
        if ($i === 0) $prefixes[] = ''; // bare name/email belong to role 1
        foreach ($prefixes as $p) {
            $join = $p === '' ? '' : $p . '_';
            foreach (['name', 'full_name', 'signer_name', 'recipient_name'] as $f) {
                if ($p === '' || $f === 'name' || $f === 'full_name') $aliases[$join . $f] = "r{$i}_name";
            }
            foreach (['email', 'e_mail', 'email_address', 'signer_email', 'recipient_email'] as $f) {
                if ($p === '' || in_array($f, ['email', 'e_mail', 'email_address'], true)) $aliases[$join . $f] = "r{$i}_email";
            }
            $aliases[$join . 'access_code'] = "r{$i}_access_code";
            $aliases[$join . 'code'] = "r{$i}_access_code";
            $aliases[$join . 'phone'] = "r{$i}_phone";
        }
    }
    // Bare "access_code"/"phone" were added for role 1 by the '' prefix.

    $map = [];
    $unmapped = [];
    $duplicates = [];
    foreach ($norm as $idx => $h) {
        if ($h === '') { $unmapped[] = $headers[$idx]; continue; }
        $key = $aliases[$h] ?? null;
        if ($key === null) { $unmapped[] = $headers[$idx]; continue; }
        if (isset($map[$key])) { $duplicates[] = $headers[$idx]; continue; }
        $map[$key] = $idx;
    }
    // Explicit mapping from a header-mapping screen overrides auto-mapping.
    $resolve = static function ($v) use ($norm, $headers): ?int {
        if (is_int($v)) return ($v >= 0 && $v < count($headers)) ? $v : null;
        $want = p3_csv_norm_header((string)$v);
        $pos = array_search($want, $norm, true);
        return $pos === false ? null : (int)$pos;
    };
    if (isset($override['title'])) {
        $pos = $resolve($override['title']);
        if ($pos !== null) $map['title'] = $pos;
    }
    foreach (($override['roles'] ?? []) as $i => $cols) {
        if (!is_array($cols)) continue;
        foreach (['name', 'email', 'access_code', 'phone'] as $f) {
            if (!isset($cols[$f])) continue;
            $pos = $resolve($cols[$f]);
            if ($pos !== null) $map["r{$i}_{$f}"] = $pos;
        }
    }
    return ['map' => $map, 'unmapped' => $unmapped, 'duplicates' => $duplicates];
}

/**
 * Parse + validate CSV text (uploaded file contents or pasted text)
 * against a template. Pure preview: creates nothing, sends nothing.
 *
 * $opts: max_rows (default P3_CSV_MAX_ROWS), mapping (see
 * p3_csv_map_headers), fallback_signers ([roleIndex => person] used
 * for roles the CSV has no columns for), default_title.
 *
 * Returns:
 * ['ok'=>bool (no file-level errors), 'delimiter'=>',', 'headers'=>[...],
 *  'mapping'=>[fieldKey=>header], 'unmapped'=>[...], 'file_errors'=>[...],
 *  'file_warnings'=>[...],
 *  'rows'=>[['line'=>int,'title'=>string,'signers'=>[...people by role...],
 *            'errors'=>[...],'warnings'=>[...],'valid'=>bool], ...],
 *  'summary'=>['total'=>n,'valid'=>n,'invalid'=>n]]
 * Legacy "Title | Name | Email" pipe rows (existing send-to-many
 * format, no header) are still accepted when no header row matches.
 */
function p3_csv_parse(string $csv, array $tpl, array $opts = []): array
{
    $roles = p3_template_roles($tpl);
    $fields = p3_template_fields($tpl);
    $maxRows = max(1, min(P3_CSV_HARD_MAX_ROWS, (int)($opts['max_rows'] ?? P3_CSV_MAX_ROWS)));
    $fallback = is_array($opts['fallback_signers'] ?? null) ? $opts['fallback_signers'] : [];
    $result = [
        'ok' => false, 'delimiter' => ',', 'headers' => [], 'mapping' => [],
        'unmapped' => [], 'file_errors' => [], 'file_warnings' => [],
        'rows' => [], 'summary' => ['total' => 0, 'valid' => 0, 'invalid' => 0],
    ];
    if (!$roles) { $result['file_errors'][] = 'This template has no roles.'; return $result; }
    if (strlen($csv) > P3_CSV_MAX_BYTES) {
        $result['file_errors'][] = 'CSV is too large (max ' . round(P3_CSV_MAX_BYTES / 1048576, 1) . ' MB).';
        return $result;
    }
    $csv = preg_replace('/^\xEF\xBB\xBF/', '', $csv);
    if (trim((string)$csv) === '') { $result['file_errors'][] = 'No CSV content provided.'; return $result; }

    $records = p3_csv_records((string)$csv);
    if (!$records) { $result['file_errors'][] = 'No rows found.'; return $result; }

    // Legacy pipe format: first line has pipes and is not a header row.
    $firstLine = $records[0][0];
    $legacy = strpos($firstLine, '|') !== false
        && !preg_match('/\b(title|name|email)\b/i', $firstLine);

    $dataRecords = $records;
    $map = [];
    if ($legacy) {
        $result['delimiter'] = '|';
        $result['headers'] = ['title', 'name', 'email'];
        $map = ['title' => 0, 'r0_name' => 1, 'r0_email' => 2];
        $result['file_warnings'][] = 'Legacy pipe rows detected (Title | Name | Email). '
            . 'A headed CSV also supports the other template roles.';
    } else {
        $delim = p3_csv_detect_delimiter($firstLine);
        $result['delimiter'] = $delim;
        $headers = array_map(static fn($v) => trim((string)$v), str_getcsv($firstLine, $delim, '"', '\\'));
        $result['headers'] = $headers;
        $mapped = p3_csv_map_headers($headers, $roles, is_array($opts['mapping'] ?? null) ? $opts['mapping'] : []);
        $map = $mapped['map'];
        $result['unmapped'] = $mapped['unmapped'];
        foreach ($map as $key => $idx) $result['mapping'][$key] = $headers[$idx] ?? (string)$idx;
        if ($mapped['duplicates']) {
            $result['file_warnings'][] = 'Duplicate columns ignored (first one wins): '
                . implode(', ', $mapped['duplicates']) . '.';
        }
        if ($mapped['unmapped']) {
            $result['file_warnings'][] = 'Columns not recognised and ignored: '
                . implode(', ', array_map(static fn($h) => '"' . $h . '"', $mapped['unmapped'])) . '.';
        }
        if (!isset($map['r0_name']) && !isset($map['r0_email'])) {
            $result['file_errors'][] = 'Header row not recognised. Expected headers like: '
                . implode(', ', p3_csv_expected_headers($tpl)) . '.';
            return $result;
        }
        $dataRecords = array_slice($records, 1);
    }

    if (count($dataRecords) > $maxRows) {
        $result['file_errors'][] = 'Too many rows: ' . count($dataRecords)
            . " given, {$maxRows} allowed per batch. Split the file and send in batches.";
        return $result;
    }
    if (!$dataRecords) { $result['file_errors'][] = 'CSV has a header row but no data rows.'; return $result; }

    $docCount = count(template_documents($tpl));
    $seenRole1 = [];
    foreach ($dataRecords as [$recordText, $lineNo]) {
        $cells = $legacy
            ? array_map('trim', explode('|', $recordText))
            : array_map(static fn($v) => trim((string)$v), str_getcsv($recordText, $result['delimiter'], '"', '\\'));
        $get = static function (string $key) use ($map, $cells): string {
            return isset($map[$key]) ? trim((string)($cells[$map[$key]] ?? '')) : '';
        };
        $errors = [];
        $warnings = [];
        $title = $get('title');
        if ($title === '') {
            $title = trim((string)($opts['default_title'] ?? '')) ?: (string)($tpl['name'] ?? 'Agreement');
            $warnings[] = 'No title; using "' . $title . '".';
        }
        if (mb_strlen($title) > 255) $errors[] = 'Title is longer than 255 characters.';

        $people = [];
        foreach ($roles as $i => $role) {
            $name = $get("r{$i}_name");
            $email = $get("r{$i}_email");
            $code = $get("r{$i}_access_code");
            $phone = $get("r{$i}_phone");
            if ($name === '' && $email === '' && isset($fallback[$i]) && is_array($fallback[$i])) {
                $fb = $fallback[$i];
                $name = trim((string)($fb['name'] ?? ''));
                $email = trim((string)($fb['email'] ?? ''));
                if ($code === '') $code = trim((string)($fb['access_code'] ?? ''));
                if ($phone === '') $phone = trim((string)($fb['phone'] ?? ''));
            }
            $label = 'Role ' . ($i + 1) . ' (' . $role['name'] . ')';
            if ($name === '') $errors[] = $label . ': name is missing.';
            elseif (mb_strlen($name) > 255) $errors[] = $label . ': name is longer than 255 characters.';
            if ($email === '') $errors[] = $label . ': email is missing.';
            elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = $label . ': "' . $email . '" is not a valid email address.';
            elseif (mb_strlen($email) > 255) $errors[] = $label . ': email is longer than 255 characters.';
            if ($code !== '' && mb_strlen($code) < 4) $warnings[] = $label . ': access code is very short.';
            $people[$i] = [
                'name' => $name, 'email' => $email,
                'access_code' => $code !== '' ? $code : null,
                'has_access_code' => $code !== '',
                'phone' => $phone !== '' ? $phone : null,
            ];
        }
        // Same person in two roles is allowed by the envelope flow, but
        // worth surfacing before 100 envelopes go out that way.
        $emailsInRow = [];
        foreach ($people as $i => $p) {
            $e = strtolower($p['email']);
            if ($e === '') continue;
            if (isset($emailsInRow[$e])) $warnings[] = 'Same email used for role ' . ($emailsInRow[$e] + 1) . ' and role ' . ($i + 1) . '.';
            else $emailsInRow[$e] = $i;
        }
        $firstEmail = strtolower($people[0]['email'] ?? '');
        if ($firstEmail !== '') {
            if (isset($seenRole1[$firstEmail])) $warnings[] = 'Role 1 email already appears on line ' . $seenRole1[$firstEmail] . ' (separate envelope will still be created).';
            else $seenRole1[$firstEmail] = $lineNo;
        }
        // Template-level send guardrails (e.g. a signer role with no
        // signature field) fail every row identically; report per row
        // so the preview is honest, execution re-checks anyway.
        if (!$errors) {
            $problems = envelope_send_problems(p3_build_signers($roles, $people), $fields, $docCount);
            foreach ($problems['errors'] as $err) $errors[] = $err;
            foreach ($problems['warnings'] as $warn) $warnings[] = $warn;
        }
        $row = [
            'line' => $lineNo, 'title' => $title, 'signers' => $people,
            'errors' => $errors, 'warnings' => $warnings, 'valid' => $errors === [],
        ];
        $result['rows'][] = $row;
        $result['summary']['total']++;
        $result['summary'][$row['valid'] ? 'valid' : 'invalid']++;
    }
    $result['ok'] = $result['file_errors'] === [];
    return $result;
}

/**
 * Read CSV text from a $_FILES entry. Returns [text, error].
 * Extension/MIME from the browser are not trusted; size and upload
 * provenance are checked, content is validated by p3_csv_parse().
 */
function p3_csv_read_upload(array $file, int $maxBytes = P3_CSV_MAX_BYTES): array
{
    $err = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);
    if ($err === UPLOAD_ERR_NO_FILE) return ['', 'No file was uploaded.'];
    if ($err !== UPLOAD_ERR_OK) return ['', 'Upload failed (error ' . $err . '). Paste the CSV instead.'];
    $tmp = (string)($file['tmp_name'] ?? '');
    if ($tmp === '' || !is_uploaded_file($tmp)) return ['', 'Upload could not be verified.'];
    $size = (int)($file['size'] ?? 0);
    if ($size <= 0 || $size > $maxBytes) return ['', 'CSV file must be between 1 byte and ' . round($maxBytes / 1048576, 1) . ' MB.'];
    $text = file_get_contents($tmp);
    if ($text === false || trim($text) === '') return ['', 'CSV file is empty.'];
    if (strpos($text, "\0") !== false) return ['', 'That file does not look like a CSV text file.'];
    return [$text, ''];
}

/* ------------------------------------------------------------------ */
/* CSV bulk: execution                                                 */
/* ------------------------------------------------------------------ */

/**
 * Send one envelope per valid preview row. Invalid rows are skipped
 * and reported, never silently dropped (plan acceptance: 20 rows with
 * 2 bad -> preview flags them, 18 send, results link each envelope).
 *
 * $parsed is the return of p3_csv_parse(). $opts: deadline_days,
 * reminder_days, require_otp, email_subject, email_message,
 * copy_recipients, allow_delegate, token_days (same meaning as
 * template_use; token_days absent = max(config, deadline)).
 * Caller must hold the form-token / idempotency guard: calling this
 * twice sends twice.
 *
 * Returns ['results'=>[['line','title','ok','envelope_id','links'
 *   (email=>signing link, first group only),'errors','warnings'],...],
 *  'summary'=>['total','sent','failed','skipped']]
 */
function p3_bulk_send(array $tpl, array $parsed, int $ownerId, array $opts = []): array
{
    $roles = p3_template_roles($tpl);
    $fields = p3_template_fields($tpl);
    $docCount = count(template_documents($tpl));
    $results = [];
    $summary = ['total' => 0, 'sent' => 0, 'failed' => 0, 'skipped' => 0];
    if (!empty($parsed['file_errors'])) {
        return ['results' => [], 'summary' => $summary,
                'file_errors' => $parsed['file_errors']];
    }
    foreach (($parsed['rows'] ?? []) as $row) {
        $summary['total']++;
        $res = [
            'line' => (int)($row['line'] ?? 0), 'title' => (string)($row['title'] ?? ''),
            'ok' => false, 'envelope_id' => null, 'links' => [],
            'errors' => [], 'warnings' => array_values($row['warnings'] ?? []),
        ];
        if (empty($row['valid'])) {
            $res['errors'] = array_values($row['errors'] ?? ['Row is invalid.']);
            $summary['skipped']++;
            $results[] = $res;
            continue;
        }
        $signers = p3_build_signers($roles, is_array($row['signers'] ?? null) ? $row['signers'] : []);
        $problems = envelope_send_problems($signers, $fields, $docCount);
        if ($problems['errors']) {
            $res['errors'] = $problems['errors'];
            $summary['failed']++;
            $results[] = $res;
            continue;
        }
        $docs = copy_template_documents($tpl);
        if (!$docs) {
            $res['errors'][] = 'Template document file is missing.';
            $summary['failed']++;
            $results[] = $res;
            continue;
        }
        $envId = null;
        try {
            $envId = create_envelope_record(
                $ownerId,
                trunc((string)$row['title'], 255),
                $docs[0]['stored_name'],
                (string)($tpl['original_name'] ?? $docs[0]['original_name']),
                $signers,
                $fields,
                [
                    'documents' => $docs,
                    'deadline_days' => (int)($opts['deadline_days'] ?? 30),
                    'reminder_days' => max(0, min(30, (int)($opts['reminder_days'] ?? 0))),
                    'require_otp' => !empty($opts['require_otp']),
                    'template_id' => (int)($tpl['id'] ?? 0) ?: null,
                    'email_subject' => trim((string)($opts['email_subject'] ?? '')),
                    'email_message' => trim((string)($opts['email_message'] ?? '')),
                    'copy_recipients' => is_array($opts['copy_recipients'] ?? null) ? $opts['copy_recipients'] : [],
                    'allow_delegate' => !array_key_exists('allow_delegate', $opts) || !empty($opts['allow_delegate']),
                    'token_days' => $opts['token_days'] ?? null,
                ]
            );
            audit($envId, 'bulk_created', 'CSV bulk row line ' . $res['line']
                . ' from template ' . (int)($tpl['id'] ?? 0) . ' (' . (string)($tpl['name'] ?? '') . ')');
            $res['envelope_id'] = $envId;
            $res['links'] = activate_group($envId);
            $res['ok'] = true;
            $summary['sent']++;
        } catch (Throwable $ex) {
            if ($envId === null) {
                // Nothing persisted: do not leave orphan document copies.
                p3_unlink_documents($docs);
                $res['errors'][] = $ex->getMessage();
                $summary['failed']++;
            } else {
                // Envelope exists; a later step (audit/activation) failed.
                // Report it as created-with-warning so the sender can
                // open it and re-send links instead of duplicating it.
                $res['envelope_id'] = $envId;
                $res['ok'] = true;
                $res['warnings'][] = 'Envelope created but activation reported: ' . $ex->getMessage();
                $summary['sent']++;
            }
        }
        $results[] = $res;
    }
    system_audit('bulk_send', 'Template ' . (int)($tpl['id'] ?? 0) . ' (' . (string)($tpl['name'] ?? '') . '): '
        . $summary['sent'] . ' sent, ' . $summary['skipped'] . ' skipped, ' . $summary['failed'] . ' failed',
        null);
    return ['results' => $results, 'summary' => $summary, 'file_errors' => []];
}

/* ------------------------------------------------------------------ */
/* CSV bulk: HTML fragments (access codes are never rendered)          */
/* ------------------------------------------------------------------ */

/** Validation-preview table for p3_csv_parse() output. */
function p3_csv_preview_html(array $parsed, array $tpl): string
{
    $roles = p3_template_roles($tpl);
    $html = '';
    foreach (($parsed['file_errors'] ?? []) as $err) $html .= '<div class="err">' . e($err) . '</div>';
    foreach (($parsed['file_warnings'] ?? []) as $warn) $html .= '<div class="flash">' . e($warn) . '</div>';
    $s = $parsed['summary'] ?? ['total' => 0, 'valid' => 0, 'invalid' => 0];
    $html .= '<p>' . (int)$s['valid'] . ' of ' . (int)$s['total'] . ' row(s) ready to send'
        . ((int)$s['invalid'] > 0 ? '; ' . (int)$s['invalid'] . ' row(s) will be skipped' : '') . '.</p>';
    if (empty($parsed['rows'])) return $html;
    $html .= '<div class="sd-table-wrap"><table><tr><th scope="col">Line</th><th scope="col">Title</th>';
    foreach ($roles as $role) $html .= '<th scope="col">' . e($role['name']) . '</th>';
    $html .= '<th scope="col">Status</th></tr>';
    foreach ($parsed['rows'] as $row) {
        $html .= '<tr><td>' . (int)$row['line'] . '</td><td>' . e($row['title']) . '</td>';
        foreach ($roles as $i => $role) {
            $p = $row['signers'][$i] ?? ['name' => '', 'email' => ''];
            $html .= '<td>' . e($p['name']) . ($p['email'] !== '' ? ' &lt;' . e($p['email']) . '&gt;' : '')
                . (!empty($p['has_access_code']) ? ' (access code set)' : '') . '</td>';
        }
        $html .= '<td>' . (!empty($row['valid']) ? 'Ready' : 'Skipped');
        foreach (($row['errors'] ?? []) as $err) $html .= '<div class="err">' . e($err) . '</div>';
        foreach (($row['warnings'] ?? []) as $warn) $html .= '<div class="muted">' . e($warn) . '</div>';
        $html .= '</td></tr>';
    }
    return $html . '</table></div>';
}

/** Per-row results table for p3_bulk_send() output. */
function p3_bulk_results_html(array $outcome): string
{
    $s = $outcome['summary'] ?? ['sent' => 0, 'skipped' => 0, 'failed' => 0];
    $html = '<p>Sent ' . (int)$s['sent'] . ', skipped ' . (int)$s['skipped']
        . ', failed ' . (int)$s['failed'] . '.</p>';
    if (empty($outcome['results'])) return $html;
    $html .= '<div class="sd-table-wrap"><table><tr><th scope="col">Line</th>'
        . '<th scope="col">Title</th><th scope="col">Result</th></tr>';
    foreach ($outcome['results'] as $r) {
        $html .= '<tr><td>' . (int)$r['line'] . '</td><td>' . e($r['title']) . '</td><td>';
        if (!empty($r['ok']) && !empty($r['envelope_id'])) {
            $html .= '<a href="index.php?page=envelope&id=' . (int)$r['envelope_id'] . '">Envelope #'
                . (int)$r['envelope_id'] . '</a>';
            foreach (($r['links'] ?? []) as $email => $link) {
                $html .= '<div>' . masked_link_html('Signing link for ' . $email, $link) . '</div>';
            }
        } else {
            $html .= 'Not sent';
        }
        foreach (($r['errors'] ?? []) as $err) $html .= '<div class="err">' . e($err) . '</div>';
        foreach (($r['warnings'] ?? []) as $warn) $html .= '<div class="muted">' . e($warn) . '</div>';
        $html .= '</td></tr>';
    }
    return $html . '</table></div>';
}

/* ------------------------------------------------------------------ */
/* Direct Links: create / list / disable / lookup                      */
/* ------------------------------------------------------------------ */

/** Public URL for a direct-link token (shown once; token is not stored). */
function p3_direct_link_url(string $token, string $page = 'direct'): string
{
    $page = preg_replace('/[^a-z0-9_]/', '', strtolower($page)) ?: 'direct';
    return app_url() . '/index.php?page=' . $page . '&token=' . urlencode($token);
}

/** Derived status of a direct_links row: active|disabled|expired|exhausted. */
function p3_direct_link_status(array $link): string
{
    return sm_direct_link_state($link, now());
}

/** Strip secret material before a link row leaves this module. */
function p3_direct_link_public_row(array $link): array
{
    $link['access_code_required'] = !empty($link['access_code_hash'] ?? null)
        || !empty($link['_has_access_code']);
    unset($link['token_hash'], $link['access_code_hash'], $link['fallback_json']);
    unset($link['_has_access_code']);
    $link['status'] = p3_direct_link_status($link);
    foreach (['id', 'template_id', 'role_index', 'enabled', 'use_count', 'created_by'] as $k) {
        if (isset($link[$k])) $link[$k] = (int)$link[$k];
    }
    $link['max_uses'] = isset($link['max_uses']) && $link['max_uses'] !== null ? (int)$link['max_uses'] : null;
    return $link;
}

/**
 * Validate + normalise fallback people for every role except
 * $exceptIndex. Returns [peopleByRoleIndex, error]. Access codes are
 * kept only as sha256 hashes (the signers table format) so fallback
 * codes are never stored in plain text in fallback_json.
 */
function p3_direct_fallback_people(array $roles, int $exceptIndex, array $fallback): array
{
    $people = [];
    foreach ($roles as $i => $role) {
        if ($i === $exceptIndex) continue;
        $p = $fallback[$i] ?? null;
        if (!is_array($p) || trim((string)($p['name'] ?? '')) === ''
            || !filter_var(trim((string)($p['email'] ?? '')), FILTER_VALIDATE_EMAIL)) {
            return [[], 'Role ' . ($i + 1) . ' (' . $role['name'] . ') needs a fixed name and valid email '
                . 'for a direct link (only the linked role is filled in by the visitor).'];
        }
        $people[$i] = [
            'name' => trunc(trim((string)$p['name']), 255),
            'email' => trunc(trim((string)$p['email']), 255),
            'access_code_hash' => !empty($p['access_code'])
                ? hash('sha256', (string)$p['access_code'])
                : (!empty($p['access_code_hash']) ? (string)$p['access_code_hash'] : null),
            'phone' => !empty($p['phone']) ? trunc(trim((string)$p['phone']), 32) : null,
        ];
    }
    return [$people, ''];
}

/**
 * Create a direct link for one template role.
 *
 * Expiry is mandatory: pass 'expires_at' (UTC 'Y-m-d H:i:s') or
 * 'expires_days' (1..366). Other $opts: access_code (recommended,
 * min 4 chars; hashed with password_hash), label, envelope_title
 * (supports {name}, {role}, {template}), fallback_signers
 * ([roleIndex=>person] for every other role), max_uses,
 * deadline_days, reminder_days, require_otp, email_subject,
 * email_message, allow_delegate, token_days, page (URL page name,
 * default direct).
 *
 * Returns ['id','token','url','expires_at','access_code_required',
 * 'warnings']. The plain token exists only in this return value.
 * Throws InvalidArgumentException on any validation failure.
 */
function p3_direct_link_create(int $ownerId, array $tpl, int $roleIndex, array $opts = []): array
{
    p3_ensure_schema();
    $roles = p3_template_roles($tpl);
    if (!isset($roles[$roleIndex])) {
        throw new InvalidArgumentException('Template has no role ' . ($roleIndex + 1) . '.');
    }
    // Mandatory expiry: a public signing link must never live forever.
    if (!empty($opts['expires_at'])) {
        $ts = strtotime(trim((string)$opts['expires_at']) . ' UTC');
        if ($ts === false) throw new InvalidArgumentException('Expiry date could not be understood.');
        $expiresAt = gmdate('Y-m-d H:i:s', $ts);
    } elseif (isset($opts['expires_days']) && (int)$opts['expires_days'] > 0) {
        $days = (int)$opts['expires_days'];
        if ($days > P3_LINK_MAX_EXPIRY_DAYS) {
            throw new InvalidArgumentException('Link expiry is capped at ' . P3_LINK_MAX_EXPIRY_DAYS . ' days.');
        }
        $expiresAt = gmdate('Y-m-d H:i:s', time() + $days * 86400);
    } else {
        throw new InvalidArgumentException('Link expiry is required (expires_at or expires_days).');
    }
    if ($expiresAt <= now()) throw new InvalidArgumentException('Link expiry must be in the future.');
    if ($expiresAt > gmdate('Y-m-d H:i:s', time() + P3_LINK_MAX_EXPIRY_DAYS * 86400)) {
        throw new InvalidArgumentException('Link expiry is capped at ' . P3_LINK_MAX_EXPIRY_DAYS . ' days from now.');
    }

    $warnings = [];
    $accessCode = trim((string)($opts['access_code'] ?? ''));
    if ($accessCode === '') {
        $warnings[] = 'No access code set: anyone with the link can start an envelope. '
            . 'An access code is recommended for public links.';
        $accessHash = null;
    } else {
        if (mb_strlen($accessCode) < 4) throw new InvalidArgumentException('Access code must be at least 4 characters.');
        if (mb_strlen($accessCode) < 6) $warnings[] = 'Access code is short; 6+ characters is safer.';
        $accessHash = password_hash($accessCode, PASSWORD_DEFAULT);
        if ($accessHash === false) throw new InvalidArgumentException('Access code could not be stored securely.');
    }

    [$fallback, $fbError] = p3_direct_fallback_people(
        $roles, $roleIndex, is_array($opts['fallback_signers'] ?? null) ? $opts['fallback_signers'] : []);
    if ($fbError !== '') throw new InvalidArgumentException($fbError);

    // Refuse to publish a link for a template that cannot be sent
    // (e.g. a signer role with no signature field) instead of letting
    // every visitor discover it.
    $probePeople = $fallback;
    $probePeople[$roleIndex] = ['name' => 'Direct link visitor', 'email' => 'visitor@example.com'];
    foreach ($probePeople as $i => $p) {
        $probePeople[$i] = ['name' => $p['name'], 'email' => $p['email']];
    }
    $problems = envelope_send_problems(
        p3_build_signers($roles, $probePeople), p3_template_fields($tpl), count(template_documents($tpl)));
    if ($problems['errors']) {
        throw new InvalidArgumentException('Template cannot be sent yet: ' . implode(' ', $problems['errors']));
    }
    foreach (template_documents($tpl) as $d) {
        if (!is_file(storage_dir() . '/' . $d['stored_name'])) {
            throw new InvalidArgumentException('Template document file is missing.');
        }
    }

    $maxUses = isset($opts['max_uses']) && (int)$opts['max_uses'] > 0 ? (int)$opts['max_uses'] : null;
    $storedOpts = [
        'deadline_days' => max(3, min(90, (int)($opts['deadline_days'] ?? 30))),
        'reminder_days' => max(0, min(30, (int)($opts['reminder_days'] ?? 0))),
        'require_otp' => !empty($opts['require_otp']),
        'email_subject' => trunc(trim((string)($opts['email_subject'] ?? '')), 255),
        'email_message' => trunc(trim((string)($opts['email_message'] ?? '')), 5000),
        'allow_delegate' => !array_key_exists('allow_delegate', $opts) || !empty($opts['allow_delegate']),
    ];
    if (isset($opts['token_days']) && is_numeric($opts['token_days']))
        $storedOpts['token_days'] = max(1, min(90, (int)$opts['token_days']));
    $token = bin2hex(random_bytes(32));
    db()->prepare('INSERT INTO direct_links
        (token_hash,template_id,role_index,label,envelope_title,access_code_hash,fallback_json,options_json,
         expires_at,enabled,max_uses,use_count,last_used_at,created_by,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,1,?,0,NULL,?,?)')
        ->execute([
            hash('sha256', $token), (int)($tpl['id'] ?? 0), $roleIndex,
            trunc(trim((string)($opts['label'] ?? '')), 255) ?: null,
            trunc(trim((string)($opts['envelope_title'] ?? '')), 255) ?: null,
            $accessHash,
            $fallback ? json_encode($fallback) : null,
            json_encode($storedOpts),
            $expiresAt, $maxUses, $ownerId, now(),
        ]);
    $id = (int)db()->lastInsertId();
    system_audit('direct_link_created', 'Link #' . $id . ' template ' . (int)($tpl['id'] ?? 0)
        . ' role ' . ($roleIndex + 1) . ' (' . $roles[$roleIndex]['name'] . ') expires ' . $expiresAt
        . ($accessHash ? ' with access code' : ' without access code'), null);
    return [
        'id' => $id, 'token' => $token,
        'url' => p3_direct_link_url($token, (string)($opts['page'] ?? 'direct')),
        'expires_at' => $expiresAt,
        'access_code_required' => $accessHash !== null,
        'warnings' => $warnings,
    ];
}

/**
 * Links owned by a user (admins: pass $ownerId=null for all), newest
 * first. Secret hashes and fallback people are never included.
 */
function p3_direct_link_list(?int $ownerId, ?int $templateId = null, int $limit = 200): array
{
    p3_ensure_schema();
    $where = [];
    $args = [];
    if ($ownerId !== null) { $where[] = 'dl.created_by=?'; $args[] = $ownerId; }
    if ($templateId !== null) { $where[] = 'dl.template_id=?'; $args[] = $templateId; }
    $sql = 'SELECT dl.*, (dl.access_code_hash IS NOT NULL) AS _has_access_code, t.name AS template_name, t.roles_json
            FROM direct_links dl LEFT JOIN templates t ON t.id=dl.template_id'
        . ($where ? ' WHERE ' . implode(' AND ', $where) : '')
        . ' ORDER BY dl.id DESC LIMIT ' . max(1, min(1000, $limit));
    $st = db()->prepare($sql);
    $st->execute($args);
    $out = [];
    foreach ($st->fetchAll() as $row) {
        $roles = p3_template_roles(['roles_json' => $row['roles_json'] ?? '[]']);
        $row['role_name'] = $roles[(int)$row['role_index']]['name'] ?? ('Role ' . ((int)$row['role_index'] + 1));
        unset($row['roles_json'], $row['options_json']);
        $out[] = p3_direct_link_public_row($row);
    }
    return $out;
}

/** One link by id, owner-scoped unless $isAdmin. Null if not visible. */
function p3_direct_link_get(int $id, ?int $ownerId, bool $isAdmin = false): ?array
{
    p3_ensure_schema();
    $st = db()->prepare('SELECT dl.*, (dl.access_code_hash IS NOT NULL) AS _has_access_code,
                                t.name AS template_name, t.roles_json
                         FROM direct_links dl LEFT JOIN templates t ON t.id=dl.template_id
                         WHERE dl.id=?');
    $st->execute([$id]);
    $row = $st->fetch();
    if (!$row) return null;
    if (!$isAdmin && $ownerId !== null && (int)$row['created_by'] !== $ownerId) return null;
    $roles = p3_template_roles(['roles_json' => $row['roles_json'] ?? '[]']);
    $row['role_name'] = $roles[(int)$row['role_index']]['name'] ?? ('Role ' . ((int)$row['role_index'] + 1));
    unset($row['roles_json'], $row['options_json']);
    return p3_direct_link_public_row($row);
}

/**
 * Enable/disable a link (owner-scoped unless $isAdmin). Disabling is
 * immediate: lookup/redeem re-read the row every time.
 */
function p3_direct_link_set_enabled(int $id, ?int $ownerId, bool $enabled, bool $isAdmin = false): bool
{
    p3_ensure_schema();
    if (p3_direct_link_get($id, $ownerId, $isAdmin) === null) return false;
    $r = sm_direct_link_set_enabled(db(), $id, $enabled, '');
    return $r['ok'];
}

/** Internal row by plain token (includes hashes). Never render this. */
function p3_direct_link_row_by_token(string $token): ?array
{
    p3_ensure_schema();
    $token = trim($token);
    if ($token === '' || strlen($token) > 256) return null;
    $st = db()->prepare('SELECT * FROM direct_links WHERE token_hash=?');
    $st->execute([hash('sha256', $token)]);
    $row = $st->fetch();
    return $row ?: null;
}

/**
 * Public-safe lookup for the landing page: what the visitor may see
 * before identifying themselves. Null for an unknown token (caller
 * shows one generic "link not available" message). Does not count
 * as a use and does not verify any access code.
 */
function p3_direct_link_lookup(string $token): ?array
{
    $link = p3_direct_link_row_by_token($token);
    if (!$link) return null;
    $tpl = p3_get_template((int)$link['template_id']);
    $roles = $tpl ? p3_template_roles($tpl) : [];
    $role = $roles[(int)$link['role_index']] ?? null;
    return [
        'id' => (int)$link['id'],
        'status' => $tpl && $role ? p3_direct_link_status($link) : 'disabled',
        'template_name' => $tpl ? (string)$tpl['name'] : '',
        'role_name' => $role['name'] ?? '',
        'role_index' => (int)$link['role_index'],
        'label' => (string)($link['label'] ?? ''),
        'access_code_required' => !empty($link['access_code_hash']),
        'expires_at' => (string)$link['expires_at'],
    ];
}

/** Verify an access code against a link row (password_hash or legacy sha256). */
function p3_direct_link_verify_access(array $link, string $code): bool
{
    $hash = (string)($link['access_code_hash'] ?? '');
    if ($hash === '') return true;
    $code = trim($code);
    if ($code === '') return false;
    if (str_starts_with($hash, '$')) return password_verify($code, $hash);
    return hash_equals($hash, hash('sha256', $code));
}

/* ------------------------------------------------------------------ */
/* Direct Links: rate limiting                                         */
/* ------------------------------------------------------------------ */

/** Record one public attempt. Outcomes: lookup_fail|access_fail|create. */
function p3_direct_rate_record(?int $linkId, string $outcome, ?string $ipAddr = null): void
{
    p3_ensure_schema();
    try {
        db()->prepare('INSERT INTO direct_link_attempts (direct_link_id,ip,outcome,created_at) VALUES (?,?,?,?)')
            ->execute([$linkId, trunc($ipAddr ?? ip(), 64), trunc($outcome, 32), now()]);
        // Opportunistic cleanup keeps the table small on shared hosting.
        db()->prepare('DELETE FROM direct_link_attempts WHERE created_at<?')
            ->execute([gmdate('Y-m-d H:i:s', time() - 7 * 86400)]);
    } catch (Throwable $ex) {
        error_log('HankoSign direct_link_attempts: ' . $ex->getMessage());
    }
}

/**
 * Is this IP / link within its public-use budget?
 * Defaults per hour: 20 failed lookups+access attempts per IP,
 * 10 envelope creations per IP, 30 creations per link.
 * $opts can override ip_fail_limit, ip_create_limit, link_create_limit,
 * window_seconds. Returns ['allowed','reason','retry_after_seconds',
 * 'counts'=>[...]].
 */
function p3_direct_rate_limit_check(?int $linkId, ?string $ipAddr = null, array $opts = []): array
{
    p3_ensure_schema();
    $ipAddr = trunc($ipAddr ?? ip(), 64);
    $window = max(60, (int)($opts['window_seconds'] ?? 3600));
    $since = gmdate('Y-m-d H:i:s', time() - $window);
    $count = static function (string $sql, array $args): int {
        $st = db()->prepare($sql);
        $st->execute($args);
        return (int)($st->fetch()['c'] ?? 0);
    };
    $counts = [
        'ip_failures' => $count("SELECT COUNT(*) c FROM direct_link_attempts
            WHERE ip=? AND outcome IN ('lookup_fail','access_fail') AND created_at>=?", [$ipAddr, $since]),
        'ip_creates' => $count("SELECT COUNT(*) c FROM direct_link_attempts
            WHERE ip=? AND outcome='create' AND created_at>=?", [$ipAddr, $since]),
        'link_creates' => $linkId === null ? 0 : $count("SELECT COUNT(*) c FROM direct_link_attempts
            WHERE direct_link_id=? AND outcome='create' AND created_at>=?", [$linkId, $since]),
    ];
    $limits = [
        'ip_failures' => max(1, (int)($opts['ip_fail_limit'] ?? 20)),
        'ip_creates' => max(1, (int)($opts['ip_create_limit'] ?? 10)),
        'link_creates' => max(1, (int)($opts['link_create_limit'] ?? 30)),
    ];
    foreach ($limits as $key => $limit) {
        if ($counts[$key] >= $limit) {
            return ['allowed' => false, 'reason' => $key,
                    'retry_after_seconds' => $window, 'counts' => $counts, 'limits' => $limits];
        }
    }
    return ['allowed' => true, 'reason' => '', 'retry_after_seconds' => 0,
            'counts' => $counts, 'limits' => $limits];
}

/* ------------------------------------------------------------------ */
/* Direct Links: public redeem (visitor starts an envelope)            */
/* ------------------------------------------------------------------ */

/**
 * A visitor who opened a direct link identifies themselves and starts
 * an envelope: their role is filled with the name/email they gave,
 * every other role with the link's fixed fallback people. The audit
 * trail distinguishes these envelopes ('direct_link' event) from
 * sender-created ones.
 *
 * Returns ['ok','error_code','error','envelope_id','sign_link',
 * 'waiting_for_others']. sign_link is only the visitor's own link,
 * and only when their group is active immediately; otherwise they
 * are emailed when their turn comes (existing group flow) and
 * sign_link is null. Other signers' links are never returned here.
 * $opts: rate-limit overrides (see p3_direct_rate_limit_check), ip.
 */
function p3_direct_link_start(string $token, string $name, string $email, string $accessCode = '', array $opts = []): array
{
    p3_ensure_schema();
    $fail = static fn(string $code, string $msg): array => [
        'ok' => false, 'error_code' => $code, 'error' => $msg,
        'envelope_id' => null, 'sign_link' => null, 'waiting_for_others' => false,
    ];
    $ipAddr = isset($opts['ip']) ? (string)$opts['ip'] : ip();

    $link = p3_direct_link_row_by_token($token);
    $limit = p3_direct_rate_limit_check($link ? (int)$link['id'] : null, $ipAddr, $opts);
    if (!$limit['allowed']) {
        return $fail('rate_limited', 'Too many attempts. Please wait a while and try again.');
    }
    if (!$link) {
        p3_direct_rate_record(null, 'lookup_fail', $ipAddr);
        return $fail('not_found', 'This signing link is not available.');
    }
    $guard = sm_direct_link_guard($link, 'use');
    $status = $guard['state'];
    if (!$guard['ok']) {
        p3_direct_rate_record((int)$link['id'], 'lookup_fail', $ipAddr);
        $msg = $status === 'expired' ? 'This signing link has expired.'
            : ($status === 'exhausted' ? 'This signing link has reached its limit.'
            : 'This signing link is not available.');
        return $fail($status, $msg);
    }
    if (!p3_direct_link_verify_access($link, $accessCode)) {
        p3_direct_rate_record((int)$link['id'], 'access_fail', $ipAddr);
        return $fail('access_code', 'That access code is not correct.');
    }
    $name = trunc(trim($name), 255);
    $email = trunc(trim($email), 255);
    if ($name === '') return $fail('name', 'Please enter your full name.');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) return $fail('email', 'Please enter a valid email address.');

    $tpl = p3_get_template((int)$link['template_id']);
    if (!$tpl) return $fail('not_found', 'This signing link is not available.');
    $roles = p3_template_roles($tpl);
    $roleIndex = (int)$link['role_index'];
    if (!isset($roles[$roleIndex])) return $fail('not_found', 'This signing link is not available.');

    $fallback = json_decode((string)($link['fallback_json'] ?? ''), true);
    $fallback = is_array($fallback) ? $fallback : [];
    $people = [];
    foreach ($roles as $i => $role) {
        if ($i === $roleIndex) {
            $people[$i] = ['name' => $name, 'email' => $email];
        } elseif (isset($fallback[$i]) && is_array($fallback[$i])) {
            // Access code stays hashed; applied to the signer row below.
            $people[$i] = ['name' => (string)$fallback[$i]['name'], 'email' => (string)$fallback[$i]['email'],
                           'phone' => $fallback[$i]['phone'] ?? null];
        } else {
            return $fail('template', 'This signing link is not fully set up. Please contact the sender.');
        }
    }
    $signers = p3_build_signers($roles, $people);
    $fields = p3_template_fields($tpl);
    $problems = envelope_send_problems($signers, $fields, count(template_documents($tpl)));
    if ($problems['errors']) {
        return $fail('template', 'This document cannot be started right now. Please contact the sender.');
    }

    // Claim one use atomically before creating anything, so concurrent
    // visitors cannot overshoot max_uses or race a disable/expiry.
    $claim = sm_direct_link_claim_use(db(), (int)$link['id']);
    if (!$claim['ok']) {
        return $fail('not_available', 'This signing link is not available.');
    }
    $releaseClaim = static function () use ($link): void {
        try {
            sm_direct_link_release_use(db(), (int)$link['id']);
        } catch (Throwable $ignored) { /* counter drift is preferable to masking the real error */ }
    };

    $docs = copy_template_documents($tpl);
    if (!$docs) {
        $releaseClaim();
        return $fail('template', 'This document cannot be started right now. Please contact the sender.');
    }
    $storedOpts = json_decode((string)($link['options_json'] ?? ''), true);
    $storedOpts = is_array($storedOpts) ? $storedOpts : [];
    $title = trim((string)($link['envelope_title'] ?? ''));
    $title = $title !== ''
        ? str_replace(['{name}', '{role}', '{template}'], [$name, $roles[$roleIndex]['name'], (string)$tpl['name']], $title)
        : (string)$tpl['name'] . ' - ' . $name;

    $envId = null;
    try {
        $envId = create_envelope_record(
            (int)$link['created_by'],
            trunc($title, 255),
            $docs[0]['stored_name'],
            (string)($tpl['original_name'] ?? $docs[0]['original_name']),
            $signers,
            $fields,
            [
                'documents' => $docs,
                'deadline_days' => (int)($storedOpts['deadline_days'] ?? 30),
                'reminder_days' => (int)($storedOpts['reminder_days'] ?? 0),
                'require_otp' => !empty($storedOpts['require_otp']),
                'template_id' => (int)$tpl['id'],
                'email_subject' => (string)($storedOpts['email_subject'] ?? ''),
                'email_message' => (string)($storedOpts['email_message'] ?? ''),
                'allow_delegate' => !array_key_exists('allow_delegate', $storedOpts) || !empty($storedOpts['allow_delegate']),
                'token_days' => $storedOpts['token_days'] ?? null,
            ]
        );
        // Signer rows in insertion (= role) order, for fallback access
        // codes and for issuing the visitor their own token directly.
        $st = db()->prepare('SELECT * FROM signers WHERE envelope_id=? ORDER BY id');
        $st->execute([$envId]);
        $signerRows = $st->fetchAll();
        foreach ($signerRows as $i => $sRow) {
            $hash = $fallback[$i]['access_code_hash'] ?? null;
            if ($i !== $roleIndex && !empty($hash)) {
                db()->prepare('UPDATE signers SET access_code_hash=? WHERE id=?')
                    ->execute([(string)$hash, (int)$sRow['id']]);
            }
        }
        audit($envId, 'direct_link', 'Started via direct link #' . (int)$link['id']
            . ' as role ' . ($roleIndex + 1) . ' (' . $roles[$roleIndex]['name'] . ') by '
            . $name . ' <' . $email . '>');
        system_audit('direct_link_use', 'Link #' . (int)$link['id'] . ' created envelope ' . $envId, null);
        p3_direct_rate_record((int)$link['id'], 'create', $ipAddr);

        // Visitor's own link first (activate_group keys links by email,
        // which collides when roles share an address; issuing directly
        // also lets activate_group skip the visitor and email the rest
        // of the active group).
        $signLink = null;
        $visitorRow = $signerRows[$roleIndex] ?? null;
        $active = active_group($envId);
        if ($visitorRow && $active !== null && (int)$visitorRow['ord'] === $active) {
            $visitorToken = issue_token((int)$visitorRow['id']);
            $env = get_envelope($envId);
            if ($env) notify_signer($env, $visitorRow, $visitorToken);
            $signLink = sign_link($visitorToken);
        }
        activate_group($envId);
        return [
            'ok' => true, 'error_code' => '', 'error' => '',
            'envelope_id' => $envId, 'sign_link' => $signLink,
            'waiting_for_others' => $signLink === null,
        ];
    } catch (Throwable $ex) {
        if ($envId === null) {
            p3_unlink_documents($docs);
            $releaseClaim();
            error_log('HankoSign direct link start: ' . $ex->getMessage());
            return $fail('create_failed', 'This document could not be started. Please try again or contact the sender.');
        }
        // Envelope exists; do not release the use or pretend it failed.
        error_log('HankoSign direct link activation: ' . $ex->getMessage());
        return [
            'ok' => true, 'error_code' => '', 'error' => '',
            'envelope_id' => $envId, 'sign_link' => null, 'waiting_for_others' => true,
        ];
    }
}

/* ------------------------------------------------------------------ */
/* QR code: pure-PHP encoder (byte mode, ECC level M, versions 1-10)   */
/* No dependency, no CDN, no external service: the direct-link URL     */
/* never leaves the server. Capacity 213 bytes at version 10-M, far    */
/* above a HankoSign direct-link URL. Longer input throws; callers     */
/* fall back to showing the copyable link text.                        */
/* ------------------------------------------------------------------ */

/** Maximum payload bytes p3_qr_matrix() can encode. */
function p3_qr_max_bytes(): int { return 213; }

/** Galois-field multiply in GF(256) with primitive polynomial 0x11D. */
function p3_qr_gf_mul(int $x, int $y): int
{
    $z = 0;
    for ($i = 7; $i >= 0; $i--) {
        $z = ($z << 1) ^ (($z >> 7) * 0x11D);
        if ((($y >> $i) & 1) !== 0) $z ^= $x;
    }
    return $z & 0xFF;
}

/** Reed-Solomon divisor polynomial coefficients for $degree ECC bytes. */
function p3_qr_rs_divisor(int $degree): array
{
    $result = array_fill(0, $degree, 0);
    $result[$degree - 1] = 1;
    $root = 1;
    for ($i = 0; $i < $degree; $i++) {
        for ($j = 0; $j < $degree; $j++) {
            $result[$j] = p3_qr_gf_mul($result[$j], $root);
            if ($j + 1 < $degree) $result[$j] ^= $result[$j + 1];
        }
        $root = p3_qr_gf_mul($root, 0x02);
    }
    return $result;
}

/** Reed-Solomon remainder (ECC bytes) for $data. */
function p3_qr_rs_remainder(array $data, array $divisor): array
{
    $result = array_fill(0, count($divisor), 0);
    foreach ($data as $b) {
        $factor = $b ^ array_shift($result);
        $result[] = 0;
        foreach ($divisor as $i => $coef) {
            $result[$i] ^= p3_qr_gf_mul($coef, $factor);
        }
    }
    return $result;
}

/**
 * Encode $data as a QR module matrix: rows of booleans (true = dark),
 * without quiet zone. Byte mode, ECC level M, smallest fitting
 * version 1-10, mask chosen by standard penalty evaluation.
 * Throws InvalidArgumentException above 213 bytes.
 */
function p3_qr_matrix(string $data): array
{
    // Per-version tables for ECC level M, versions 1..10.
    $totalCw   = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346];
    $eccPerBlk = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
    $numBlocks = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
    $remainderBits = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0];
    $alignCenters = [
        [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
        [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
    ];
    $len = strlen($data);
    if ($len === 0) throw new InvalidArgumentException('Nothing to encode as a QR code.');
    if ($len > p3_qr_max_bytes()) {
        throw new InvalidArgumentException('Too long for a QR code (' . $len . ' bytes, max '
            . p3_qr_max_bytes() . '). Show the link as text instead.');
    }
    $version = 0;
    $dataCw = 0;
    for ($v = 1; $v <= 10; $v++) {
        $dcw = $totalCw[$v - 1] - $eccPerBlk[$v - 1] * $numBlocks[$v - 1];
        $headerBits = 4 + ($v <= 9 ? 8 : 16);
        if ($headerBits + $len * 8 <= $dcw * 8) { $version = $v; $dataCw = $dcw; break; }
    }
    // Bit stream: mode 0100, length, bytes, terminator, byte align, pads.
    $bits = '';
    $append = static function (int $value, int $count) use (&$bits): void {
        for ($i = $count - 1; $i >= 0; $i--) $bits .= (string)(($value >> $i) & 1);
    };
    $append(0x4, 4);
    $append($len, $version <= 9 ? 8 : 16);
    for ($i = 0; $i < $len; $i++) $append(ord($data[$i]), 8);
    $capacityBits = $dataCw * 8;
    $bits .= str_repeat('0', min(4, $capacityBits - strlen($bits)));
    while (strlen($bits) % 8 !== 0) $bits .= '0';
    for ($pad = 0xEC; strlen($bits) < $capacityBits; $pad ^= 0xEC ^ 0x11) $append($pad, 8);
    $dataBytes = [];
    for ($i = 0; $i < $capacityBits; $i += 8) $dataBytes[] = bindec(substr($bits, $i, 8));

    // Split into blocks, compute ECC, interleave data then ECC.
    $ecc = $eccPerBlk[$version - 1];
    $blocks = $numBlocks[$version - 1];
    $shortBlockLen = intdiv($totalCw[$version - 1], $blocks);
    $longBlocks = $totalCw[$version - 1] % $blocks;
    $divisor = p3_qr_rs_divisor($ecc);
    $blockData = [];
    $blockEcc = [];
    $offset = 0;
    for ($b = 0; $b < $blocks; $b++) {
        $datLen = $shortBlockLen - $ecc + ($b >= $blocks - $longBlocks ? 1 : 0);
        $chunk = array_slice($dataBytes, $offset, $datLen);
        $offset += $datLen;
        $blockData[] = $chunk;
        $blockEcc[] = p3_qr_rs_remainder($chunk, $divisor);
    }
    $codewords = [];
    $maxDat = max(array_map('count', $blockData));
    for ($i = 0; $i < $maxDat; $i++) {
        foreach ($blockData as $chunk) if ($i < count($chunk)) $codewords[] = $chunk[$i];
    }
    for ($i = 0; $i < $ecc; $i++) {
        foreach ($blockEcc as $chunk) $codewords[] = $chunk[$i];
    }
    $allBits = '';
    foreach ($codewords as $cw) {
        for ($i = 7; $i >= 0; $i--) $allBits .= (string)(($cw >> $i) & 1);
    }
    $allBits .= str_repeat('0', $remainderBits[$version - 1]);

    $size = $version * 4 + 17;
    $best = null;
    $bestPenalty = PHP_INT_MAX;
    for ($mask = 0; $mask < 8; $mask++) {
        $modules = p3_qr_draw($size, $version, $alignCenters[$version - 1], $allBits, $mask);
        $penalty = p3_qr_penalty($modules);
        if ($penalty < $bestPenalty) { $bestPenalty = $penalty; $best = $modules; }
    }
    return $best;
}

/** Draw function patterns + masked data for one mask candidate. */
function p3_qr_draw(int $size, int $version, array $align, string $bits, int $mask): array
{
    $mod = array_fill(0, $size, array_fill(0, $size, false));
    $func = array_fill(0, $size, array_fill(0, $size, false));
    $set = static function (int $x, int $y, bool $dark) use (&$mod, &$func, $size): void {
        if ($x >= 0 && $x < $size && $y >= 0 && $y < $size) {
            $mod[$y][$x] = $dark;
            $func[$y][$x] = true;
        }
    };
    // Timing patterns.
    for ($i = 0; $i < $size; $i++) {
        $set(6, $i, $i % 2 === 0);
        $set($i, 6, $i % 2 === 0);
    }
    // Finder patterns with separators.
    $finder = static function (int $cx, int $cy) use ($set): void {
        for ($dy = -4; $dy <= 4; $dy++) {
            for ($dx = -4; $dx <= 4; $dx++) {
                $dist = max(abs($dx), abs($dy));
                $set($cx + $dx, $cy + $dy, $dist !== 2 && $dist !== 4);
            }
        }
    };
    $finder(3, 3);
    $finder($size - 4, 3);
    $finder(3, $size - 4);
    // Alignment patterns (skipping the three finder corners).
    foreach ($align as $cy) {
        foreach ($align as $cx) {
            $corner = ($cx === $align[0] && $cy === $align[0])
                || ($cx === $align[0] && $cy === $align[count($align) - 1])
                || ($cx === $align[count($align) - 1] && $cy === $align[0]);
            if ($corner) continue;
            for ($dy = -2; $dy <= 2; $dy++) {
                for ($dx = -2; $dx <= 2; $dx++) {
                    $set($cx + $dx, $cy + $dy, max(abs($dx), abs($dy)) !== 1);
                }
            }
        }
    }
    // Version information (versions 7+).
    if ($version >= 7) {
        $rem = $version;
        for ($i = 0; $i < 12; $i++) $rem = ($rem << 1) ^ ((($rem >> 11) & 1) * 0x1F25);
        $vbits = ($version << 12) | $rem;
        for ($i = 0; $i < 18; $i++) {
            $dark = (($vbits >> $i) & 1) !== 0;
            $set($size - 11 + $i % 3, intdiv($i, 3), $dark);
            $set(intdiv($i, 3), $size - 11 + $i % 3, $dark);
        }
    }
    // Format information placeholder (also reserves those modules),
    // then data, then the real format bits for this mask.
    p3_qr_format_bits($set, $size, 0);
    $bitIdx = 0;
    $bitLen = strlen($bits);
    for ($right = $size - 1; $right >= 1; $right -= 2) {
        if ($right === 6) $right = 5;
        for ($vert = 0; $vert < $size; $vert++) {
            for ($j = 0; $j < 2; $j++) {
                $x = $right - $j;
                $upward = (($right + 1) & 2) === 0;
                $y = $upward ? $size - 1 - $vert : $vert;
                if ($func[$y][$x]) continue;
                $dark = $bitIdx < $bitLen && $bits[$bitIdx] === '1';
                $bitIdx++;
                if (p3_qr_mask_bit($mask, $x, $y)) $dark = !$dark;
                $mod[$y][$x] = $dark;
            }
        }
    }
    p3_qr_format_bits($set, $size, $mask);
    return $mod;
}

/** Place the 15 format bits (ECC level M) for a mask, both copies. */
function p3_qr_format_bits(callable $set, int $size, int $mask): void
{
    $data = $mask; // ECC level M indicator bits are 00, so data = 00mmm.
    $rem = $data;
    for ($i = 0; $i < 10; $i++) $rem = ($rem << 1) ^ ((($rem >> 9) & 1) * 0x537);
    $bits = (($data << 10) | $rem) ^ 0x5412;
    $get = static fn(int $i): bool => (($bits >> $i) & 1) !== 0;
    for ($i = 0; $i <= 5; $i++) $set(8, $i, $get($i));
    $set(8, 7, $get(6));
    $set(8, 8, $get(7));
    $set(7, 8, $get(8));
    for ($i = 9; $i < 15; $i++) $set(14 - $i, 8, $get($i));
    for ($i = 0; $i < 8; $i++) $set($size - 1 - $i, 8, $get($i));
    for ($i = 8; $i < 15; $i++) $set(8, $size - 15 + $i, $get($i));
    $set(8, $size - 8, true); // dark module
}

/** Mask condition for module (x, y). */
function p3_qr_mask_bit(int $mask, int $x, int $y): bool
{
    switch ($mask) {
        case 0: return ($x + $y) % 2 === 0;
        case 1: return $y % 2 === 0;
        case 2: return $x % 3 === 0;
        case 3: return ($x + $y) % 3 === 0;
        case 4: return (intdiv($y, 2) + intdiv($x, 3)) % 2 === 0;
        case 5: $p = $x * $y; return $p % 2 + $p % 3 === 0;
        case 6: $p = $x * $y; return ($p % 2 + $p % 3) % 2 === 0;
        default: return (($x + $y) % 2 + ($x * $y) % 3) % 2 === 0;
    }
}

/** Standard four-rule mask penalty score (lower is better). */
function p3_qr_penalty(array $mod): int
{
    $size = count($mod);
    $penalty = 0;
    $lines = [];
    for ($y = 0; $y < $size; $y++) $lines[] = $mod[$y];
    for ($x = 0; $x < $size; $x++) {
        $col = [];
        for ($y = 0; $y < $size; $y++) $col[] = $mod[$y][$x];
        $lines[] = $col;
    }
    foreach ($lines as $line) {
        // Rule 1: runs of 5+ same-colour modules.
        $runColor = $line[0];
        $runLen = 1;
        for ($i = 1; $i < $size; $i++) {
            if ($line[$i] === $runColor) { $runLen++; continue; }
            if ($runLen >= 5) $penalty += 3 + ($runLen - 5);
            $runColor = $line[$i];
            $runLen = 1;
        }
        if ($runLen >= 5) $penalty += 3 + ($runLen - 5);
        // Rule 3: finder-like pattern with a 4-module light surround.
        $s = implode('', array_map(static fn($b) => $b ? '1' : '0', $line));
        $penalty += 40 * (substr_count($s, '10111010000') + substr_count($s, '00001011101'));
    }
    // Rule 2: 2x2 same-colour blocks.
    for ($y = 0; $y < $size - 1; $y++) {
        for ($x = 0; $x < $size - 1; $x++) {
            if ($mod[$y][$x] === $mod[$y][$x + 1]
                && $mod[$y][$x] === $mod[$y + 1][$x]
                && $mod[$y][$x] === $mod[$y + 1][$x + 1]) $penalty += 3;
        }
    }
    // Rule 4: deviation of dark-module proportion from 50%.
    $dark = 0;
    foreach ($mod as $row) foreach ($row as $b) if ($b) $dark++;
    $total = $size * $size;
    $diff = abs($dark * 20 - $total * 10);
    $k = intdiv($diff + $total - 1, $total) - 1;
    if ($k > 0) $penalty += $k * 10;
    return $penalty;
}

/**
 * Inline SVG QR code (quiet zone included). $opts: size (px, default
 * 240), margin (modules, default 4), dark/light (#rrggbb), label
 * (accessible name). Throws if the payload exceeds QR capacity.
 */
function p3_qr_svg(string $data, array $opts = []): string
{
    $mod = p3_qr_matrix($data);
    $size = count($mod);
    $margin = max(0, min(16, (int)($opts['margin'] ?? 4)));
    $px = max(40, min(1200, (int)($opts['size'] ?? 240)));
    $dark = preg_match('/^#[0-9a-fA-F]{6}$/', (string)($opts['dark'] ?? '')) ? (string)$opts['dark'] : '#111111';
    $light = preg_match('/^#[0-9a-fA-F]{6}$/', (string)($opts['light'] ?? '')) ? (string)$opts['light'] : '#ffffff';
    $label = trim((string)($opts['label'] ?? 'QR code'));
    $dim = $size + $margin * 2;
    $path = '';
    for ($y = 0; $y < $size; $y++) {
        $x = 0;
        while ($x < $size) {
            if (!$mod[$y][$x]) { $x++; continue; }
            $start = $x;
            while ($x < $size && $mod[$y][$x]) $x++;
            $w = $x - $start;
            $path .= 'M' . ($start + $margin) . ' ' . ($y + $margin) . 'h' . $w . 'v1h-' . $w . 'z';
        }
    }
    return '<svg xmlns="http://www.w3.org/2000/svg" width="' . $px . '" height="' . $px
        . '" viewBox="0 0 ' . $dim . ' ' . $dim . '" role="img" aria-label="' . e($label)
        . '" shape-rendering="crispEdges"><rect width="' . $dim . '" height="' . $dim
        . '" fill="' . $light . '"/><path d="' . $path . '" fill="' . $dark . '"/></svg>';
}

/** QR SVG for a direct-link URL, with a sensible accessible label. */
function p3_direct_link_qr_svg(string $url, array $opts = []): string
{
    $opts['label'] = $opts['label'] ?? 'QR code for the signing link';
    return p3_qr_svg($url, $opts);
}
