<?php
declare(strict_types=1);
/**
 * HankoSign Phase 3 helper module: attachment-request field storage,
 * signature-image fixes, and email attachment polish.
 *
 * Scope (docs/IMPROVEMENT-PLAN.md Phase 3 items 4 and 6, plus the
 * deferred server-side items in docs/MOBILE-SIGNATURE-CHECKLIST.md):
 *   4. Attachment-request field: signer uploads (ID / proof) stored with
 *      the envelope, listed for the sender, named on the certificate.
 *   6. Email polish: opt-in PDF attachment under a size cap (branded
 *      HTML + plain-text multipart already exist in email_templates.php
 *      and mail_mime_body(); this module adds the missing attachment
 *      transport), reminder cadence copy.
 *   Deferred signature fixes: ink-coverage blank/dot rejection, trim,
 *      white-to-transparent for uploaded signature photos.
 *
 * This file is additive and isolated: it edits no existing file and is
 * not wired in yet. Integration steps and exact signatures are in
 * docs/PHASE3-ATTACH-EMAIL-NOTES.md. Every public function is prefixed
 * p3_ so it cannot collide with lib.php / email_templates.php.
 *
 * Verified against the current code (13 Dec 2026):
 *   - send_mail() opts are html / reply_to / from_name only; there is
 *     no attachment support, and mail_mime_body() builds at most
 *     multipart/alternative. Unknown opts are silently ignored, so
 *     passing 'attachments' to send_mail() today would drop the files
 *     without error. p3_send_mail_with_attachments() therefore builds
 *     multipart/mixed itself for both the mail() and SMTP paths,
 *     mirroring send_mail()/smtp_send() (header safety, DKIM hook,
 *     mail_log_file test sink, dot-stuffing). With no attachments it
 *     delegates to send_mail() unchanged.
 *   - sig_image_normalise() validates size/type/dimensions and
 *     re-encodes via GD, but accepts blank/dot images and never trims
 *     or removes a white photo background.
 *   - FIELD_TYPES has 9 types and no 'attachment'; adding the type is
 *     an integration step (see notes), this module only stores files.
 */

if (!function_exists('cfg')) {
    require_once __DIR__ . '/lib.php';
}

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

/** Hard cap per signer attachment: 10 MB. */
const P3_ATTACH_MAX_BYTES = 10485760;
/** Hard cap for the total raw bytes attached to one email: 10 MB.
 *  Base64 inflates this by ~33% on the wire; many receivers reject
 *  messages over 20-25 MB, so 10 MB raw stays deliverable. */
const P3_EMAIL_ATTACH_MAX_BYTES = 10485760;
/** Accepted signer-attachment types, keyed by detected kind. */
const P3_ATTACH_TYPES = [
    'pdf'  => ['mime' => 'application/pdf', 'ext' => 'pdf', 'extensions' => ['pdf']],
    'png'  => ['mime' => 'image/png',       'ext' => 'png', 'extensions' => ['png']],
    'jpeg' => ['mime' => 'image/jpeg',      'ext' => 'jpg', 'extensions' => ['jpg', 'jpeg']],
];
/**
 * Honest virus-scan statement. There is no scanner in this codebase
 * and shared hosting rarely offers one; never claim otherwise in UI.
 * Files are type-checked by magic bytes and stored outside the web
 * root under random names, which limits (not eliminates) risk.
 */
const P3_VIRUS_SCAN_NOTE = 'Files are checked for type and size only. They are not virus-scanned. Only open attachments you were expecting, and scan them with your own antivirus before opening.';

function p3_attachment_virus_scan_note(): string
{
    return P3_VIRUS_SCAN_NOTE;
}

/** Definition an editor integration can consume for the new field type. */
function p3_attachment_field_definition(): array
{
    return [
        'type' => 'attachment',
        'label' => 'Attachment',
        'default_size' => [24.0, 3.2], // w/h % of page, FIELD_DEFAULT_SIZE shape
        'accept' => '.pdf,.png,.jpg,.jpeg',
        'max_bytes' => P3_ATTACH_MAX_BYTES,
        'virus_scan_note' => P3_VIRUS_SCAN_NOTE,
    ];
}

function p3_is_attachment_field(array $field): bool
{
    return ($field['type'] ?? '') === 'attachment';
}

function p3_format_bytes(int $bytes): string
{
    if ($bytes < 1024) return $bytes . ' B';
    if ($bytes < 1048576) return number_format($bytes / 1024, 1) . ' KB';
    return number_format($bytes / 1048576, 2) . ' MB';
}

/* ------------------------------------------------------------------ */
/* Schema                                                              */
/* ------------------------------------------------------------------ */

function p3_pdo(?PDO $pdo): PDO
{
    return $pdo ?? db();
}

/**
 * Create signer_attachments if missing (SQLite + MySQL, idempotent).
 * Safe to call on every request that touches attachments; DDL runs at
 * most once per PDO connection per process unless $force is set.
 * Long term this belongs in init_schema() in lib.php (see notes).
 */
function p3_attach_ensure_schema(?PDO $pdo = null, bool $force = false): void
{
    static $done = [];
    $pdo = p3_pdo($pdo);
    $key = spl_object_id($pdo);
    if (!$force && isset($done[$key])) return;
    $mysql = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS signer_attachments ("
        . "id $id, envelope_id INT NOT NULL, signer_id INT NOT NULL, field_id INT NULL, "
        . "label VARCHAR(255) NOT NULL DEFAULT '', original_name VARCHAR(255) NOT NULL, "
        . "stored_name VARCHAR(255) NOT NULL UNIQUE, mime VARCHAR(64) NOT NULL, "
        . "size_bytes INT NOT NULL, sha256 VARCHAR(64) NOT NULL, "
        . "scan_status VARCHAR(32) NOT NULL DEFAULT 'not_scanned', "
        . "created_at VARCHAR(32) NOT NULL)$eng"
    );
    foreach ([
        'idx_signer_attach_envelope' => 'signer_attachments (envelope_id, id)',
        'idx_signer_attach_signer' => 'signer_attachments (signer_id, id)',
        'idx_signer_attach_field' => 'signer_attachments (field_id)',
    ] as $name => $on) {
        // Index is an optimisation; MySQL has no CREATE INDEX IF NOT EXISTS.
        try { $pdo->exec("CREATE INDEX $name ON $on"); } catch (Throwable $ex) { /* exists */ }
    }
    $done[$key] = true;
}

/* ------------------------------------------------------------------ */
/* Attachment validation + storage                                     */
/* ------------------------------------------------------------------ */

/** Display-safe original filename: basename, no controls, capped. */
function p3_attachment_sanitize_name(string $name): string
{
    $name = basename(str_replace('\\', '/', $name));
    $name = (string) preg_replace('/[\x00-\x1F\x7F]/', ' ', $name);
    $name = trim((string) preg_replace('/\s+/', ' ', $name));
    if ($name === '' || $name === '.' || $name === '..') $name = 'attachment';
    return function_exists('trunc') ? trunc($name, 255) : substr($name, 0, 255);
}

/**
 * Detect type from magic bytes only (never the client MIME or name).
 * Returns ['kind'=>..., 'mime'=>..., 'ext'=>...] or null.
 */
function p3_attachment_detect_type(string $bytes): ?array
{
    $kind = null;
    if (str_starts_with($bytes, '%PDF-')) $kind = 'pdf';
    elseif (str_starts_with($bytes, "\x89PNG\r\n\x1a\n")) $kind = 'png';
    elseif (str_starts_with($bytes, "\xFF\xD8\xFF")) $kind = 'jpeg';
    if ($kind === null) return null;
    $t = P3_ATTACH_TYPES[$kind];
    return ['kind' => $kind, 'mime' => $t['mime'], 'ext' => $t['ext']];
}

/**
 * Validate attachment bytes. Returns
 * ['ok'=>bool,'error'=>string,'meta'=>?array] where meta carries
 * kind/mime/ext/size_bytes/sha256/original_name.
 * $opts: 'max_bytes' (clamped to the 10 MB hard cap).
 */
function p3_attachment_validate_bytes(string $bytes, string $originalName, array $opts = []): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'meta' => null];
    $size = strlen($bytes);
    $max = isset($opts['max_bytes']) ? max(1, min(P3_ATTACH_MAX_BYTES, (int) $opts['max_bytes'])) : P3_ATTACH_MAX_BYTES;
    if ($size === 0) return $fail('That file is empty. Choose a PDF, PNG or JPEG file.');
    if ($size > $max) return $fail('That file is too large (' . p3_format_bytes($size) . '). The limit is ' . p3_format_bytes($max) . '.');

    $detected = p3_attachment_detect_type($bytes);
    if ($detected === null) {
        return $fail('Only PDF, PNG or JPEG files can be attached. That file is none of those, whatever its name says.');
    }
    // The name must agree with the content: a renamed executable or a
    // PDF called .png is refused rather than stored under a lie.
    $name = p3_attachment_sanitize_name($originalName);
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if (!in_array($ext, P3_ATTACH_TYPES[$detected['kind']]['extensions'], true)) {
        return $fail('That file\'s name does not match its contents. Rename it with the correct extension (.' . $detected['ext'] . ') and try again.');
    }

    if ($detected['kind'] === 'pdf') {
        if ($size < 100 || !str_contains(substr($bytes, -2048), '%%EOF')) {
            return $fail('That PDF appears corrupt or truncated. Try exporting it again.');
        }
        if (preg_match('#/Encrypt\b#', $bytes)) {
            return $fail('That PDF is password-protected. Remove the password and upload it again.');
        }
        // Full structural check (page tree, xref, page cap) lives in
        // pdf_structure_error() and needs a path; integration should run
        // it on the stored file too (see notes). The checks above are
        // the byte-level subset that needs no temp file.
    } else {
        $info = @getimagesizefromstring($bytes);
        $want = $detected['kind'] === 'png' ? IMAGETYPE_PNG : IMAGETYPE_JPEG;
        if ($info === false || (int) $info[2] !== $want) {
            return $fail('That image could not be read. Try a different PNG or JPEG.');
        }
        [$w, $h] = [(int) $info[0], (int) $info[1]];
        if ($w < 1 || $h < 1 || $w > 12000 || $h > 12000 || $w * $h > 50000000) {
            return $fail('That image has unusual dimensions. Use an image up to 12000 x 12000 pixels.');
        }
        // Trailing payload after the image end marker is a classic
        // polyglot trick; refuse rather than store it.
        if ($detected['kind'] === 'png' && !str_contains(substr($bytes, -64), 'IEND')) {
            return $fail('That PNG appears corrupt or truncated. Try exporting it again.');
        }
        if ($detected['kind'] === 'jpeg' && !str_ends_with(rtrim($bytes, "\x00\r\n\t "), "\xFF\xD9")) {
            return $fail('That JPEG appears corrupt or truncated. Try exporting it again.');
        }
    }

    return ['ok' => true, 'error' => '', 'meta' => [
        'kind' => $detected['kind'], 'mime' => $detected['mime'], 'ext' => $detected['ext'],
        'size_bytes' => $size, 'sha256' => hash('sha256', $bytes), 'original_name' => $name,
    ]];
}

function p3_attachment_row(array $r): array
{
    foreach (['id', 'envelope_id', 'signer_id', 'size_bytes'] as $k) $r[$k] = (int) $r[$k];
    $r['field_id'] = isset($r['field_id']) && $r['field_id'] !== null ? (int) $r['field_id'] : null;
    $r['size_human'] = p3_format_bytes($r['size_bytes']);
    $r['virus_scan_note'] = P3_VIRUS_SCAN_NOTE;
    return $r;
}

/**
 * Store validated bytes as a signer attachment and record the row.
 * Returns ['ok'=>bool,'error'=>string,'attachment'=>?array].
 *
 * $opts: 'pdo' (PDO), 'storage_dir' (string, tests/imports),
 * 'max_bytes', 'verify_signer' (default true: signer must belong to
 * the envelope, and a given field must be that signer's attachment
 * field), 'audit' (default true when using the app DB; skipped with
 * an injected PDO so the audit row cannot land in the wrong database).
 *
 * Authorisation (is this signer allowed to upload right now?) is the
 * caller's job: this helper only enforces envelope/signer/field
 * consistency. Files land in storage_dir() under a random name,
 * mode 0600, never under the original name.
 */
function p3_attachment_store_bytes(string $bytes, string $originalName, int $envelopeId, int $signerId, ?int $fieldId = null, string $label = '', array $opts = []): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'attachment' => null];
    if ($envelopeId < 1 || $signerId < 1) return $fail('That attachment does not belong to a signer on this envelope.');
    $v = p3_attachment_validate_bytes($bytes, $originalName, $opts);
    if (!$v['ok']) return $fail($v['error']);
    $meta = $v['meta'];

    $pdo = p3_pdo($opts['pdo'] ?? null);
    p3_attach_ensure_schema($pdo);

    if ($opts['verify_signer'] ?? true) {
        try {
            $st = $pdo->prepare('SELECT id FROM signers WHERE id=? AND envelope_id=?');
            $st->execute([$signerId, $envelopeId]);
            if (!$st->fetch()) return $fail('That attachment does not belong to a signer on this envelope.');
            if ($fieldId !== null) {
                $st = $pdo->prepare('SELECT type FROM fields WHERE id=? AND envelope_id=? AND signer_id=?');
                $st->execute([$fieldId, $envelopeId, $signerId]);
                $f = $st->fetch();
                if (!$f) return $fail('That attachment field does not belong to this signer.');
                if (($f['type'] ?? '') !== 'attachment') return $fail('That field does not accept attachments.');
            }
        } catch (Throwable $ex) {
            return $fail('That attachment could not be saved. Try again.');
        }
    }

    $dir = isset($opts['storage_dir']) ? rtrim((string) $opts['storage_dir'], '/') : storage_dir();
    if (!is_dir($dir)) @mkdir($dir, 0770, true);
    if (!is_dir($dir) || !is_writable($dir)) return $fail('That attachment could not be saved. Try again.');

    $stored = null; $path = null;
    for ($try = 0; $try < 5; $try++) {
        $candidate = 'attach-' . $envelopeId . '-' . bin2hex(random_bytes(16)) . '.' . $meta['ext'];
        $fh = @fopen($dir . '/' . $candidate, 'xb'); // exclusive: never overwrite
        if ($fh === false) continue;
        $written = fwrite($fh, $bytes);
        fclose($fh);
        if ($written !== strlen($bytes)) { @unlink($dir . '/' . $candidate); return $fail('That attachment could not be saved. Try again.'); }
        @chmod($dir . '/' . $candidate, 0600);
        $stored = $candidate; $path = $dir . '/' . $candidate;
        break;
    }
    if ($stored === null) return $fail('That attachment could not be saved. Try again.');

    $label = function_exists('trunc') ? trunc(trim(str_replace(["\r", "\n"], ' ', $label)), 255) : substr(trim($label), 0, 255);
    try {
        $pdo->prepare('INSERT INTO signer_attachments (envelope_id,signer_id,field_id,label,original_name,stored_name,mime,size_bytes,sha256,scan_status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$envelopeId, $signerId, $fieldId, $label, $meta['original_name'], $stored,
                       $meta['mime'], $meta['size_bytes'], $meta['sha256'], 'not_scanned',
                       function_exists('now') ? now() : gmdate('Y-m-d H:i:s')]);
        $id = (int) $pdo->lastInsertId();
    } catch (Throwable $ex) {
        @unlink((string) $path);
        return $fail('That attachment could not be saved. Try again.');
    }

    $row = p3_attachment_get($id, $pdo);
    if (($opts['audit'] ?? true) && !isset($opts['pdo']) && function_exists('audit')) {
        // Hash in the chain binds the exact bytes the signer uploaded.
        audit($envelopeId, 'attachment_uploaded',
            ($label !== '' ? $label . ': ' : '') . $meta['original_name']
            . ' (' . $meta['mime'] . ', ' . $meta['size_bytes'] . ' bytes, sha256 ' . $meta['sha256'] . ', not virus-scanned)');
    }
    return ['ok' => true, 'error' => '', 'attachment' => $row];
}

/**
 * Accept one $_FILES entry. Same return shape as store_bytes.
 * $opts as store_bytes, plus 'allow_local_path' (bool, default false):
 * permits a non-uploaded tmp_name for CLI imports/tests. Never set it
 * from request data.
 */
function p3_attachment_accept_upload(array $file, int $envelopeId, int $signerId, ?int $fieldId = null, string $label = '', array $opts = []): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'attachment' => null];
    $err = (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE);
    if ($err !== UPLOAD_ERR_OK) {
        return $fail(match ($err) {
            UPLOAD_ERR_NO_FILE => 'Choose a file to attach first.',
            UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => 'That file is too large. The limit is ' . p3_format_bytes(P3_ATTACH_MAX_BYTES) . '.',
            UPLOAD_ERR_PARTIAL => 'That upload did not finish. Try again.',
            default => 'That upload failed. Try again.',
        });
    }
    $tmp = (string) ($file['tmp_name'] ?? '');
    if ($tmp === '' || (!is_uploaded_file($tmp) && empty($opts['allow_local_path']))) {
        return $fail('That upload failed. Try again.');
    }
    $size = @filesize($tmp); // never trust $file['size']
    if ($size === false || $size === 0) return $fail('That file is empty. Choose a PDF, PNG or JPEG file.');
    if ($size > P3_ATTACH_MAX_BYTES) return $fail('That file is too large (' . p3_format_bytes((int) $size) . '). The limit is ' . p3_format_bytes(P3_ATTACH_MAX_BYTES) . '.');
    $bytes = @file_get_contents($tmp);
    if ($bytes === false) return $fail('That upload could not be read. Try again.');
    return p3_attachment_store_bytes($bytes, (string) ($file['name'] ?? 'attachment'), $envelopeId, $signerId, $fieldId, $label, $opts);
}

function p3_attachment_get(int $id, ?PDO $pdo = null): ?array
{
    $pdo = p3_pdo($pdo);
    p3_attach_ensure_schema($pdo);
    $st = $pdo->prepare('SELECT * FROM signer_attachments WHERE id=?');
    $st->execute([$id]);
    $r = $st->fetch();
    return $r ? p3_attachment_row($r) : null;
}

/** All attachments on an envelope, oldest first, with signer name/email. */
function p3_attachments_for_envelope(int $envelopeId, ?PDO $pdo = null): array
{
    $pdo = p3_pdo($pdo);
    p3_attach_ensure_schema($pdo);
    try {
        $st = $pdo->prepare('SELECT a.*, s.name AS signer_name, s.email AS signer_email '
            . 'FROM signer_attachments a LEFT JOIN signers s ON s.id=a.signer_id '
            . 'WHERE a.envelope_id=? ORDER BY a.id ASC');
        $st->execute([$envelopeId]);
        return array_map('p3_attachment_row', $st->fetchAll());
    } catch (Throwable $ex) {
        $st = $pdo->prepare('SELECT * FROM signer_attachments WHERE envelope_id=? ORDER BY id ASC');
        $st->execute([$envelopeId]);
        return array_map('p3_attachment_row', $st->fetchAll());
    }
}

function p3_attachments_for_signer(int $signerId, ?PDO $pdo = null): array
{
    $pdo = p3_pdo($pdo);
    p3_attach_ensure_schema($pdo);
    $st = $pdo->prepare('SELECT * FROM signer_attachments WHERE signer_id=? ORDER BY id ASC');
    $st->execute([$signerId]);
    return array_map('p3_attachment_row', $st->fetchAll());
}

/**
 * Required attachment fields for a signer that still have no upload.
 * $fields is the envelope's field rows. Returns the missing field rows;
 * the sign-submit gate should refuse while this is non-empty.
 */
function p3_required_attachments_missing(array $fields, int $signerId, ?PDO $pdo = null): array
{
    $required = array_values(array_filter($fields, static fn($f) =>
        p3_is_attachment_field($f) && (int) ($f['signer_id'] ?? 0) === $signerId && !empty($f['required'])));
    if (!$required) return [];
    $pdo = p3_pdo($pdo);
    p3_attach_ensure_schema($pdo);
    $st = $pdo->prepare('SELECT field_id, COUNT(*) c FROM signer_attachments WHERE signer_id=? AND field_id IS NOT NULL GROUP BY field_id');
    $st->execute([$signerId]);
    $have = [];
    foreach ($st->fetchAll() as $r) $have[(int) $r['field_id']] = (int) $r['c'];
    return array_values(array_filter($required, static fn($f) => empty($have[(int) $f['id']])));
}

/**
 * Data a download endpoint needs, after the caller has authorised the
 * requester (envelope owner / team / admin; never the public token).
 * Returns ['ok'=>bool,'error'=>string,'data'=>?array] with path,
 * filename, mime, size_bytes, sha256 and ready-to-send headers.
 * Always Content-Disposition: attachment (ID documents are never
 * rendered inline from this app's origin), nosniff + sandboxed CSP,
 * mirroring send_pdf_file() in index.php. Hash is re-verified by
 * default so a swapped/corrupt stored file is refused, not served.
 * $opts: 'pdo', 'storage_dir', 'verify_hash' (default true).
 */
function p3_attachment_download_data(int $id, array $opts = []): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'data' => null];
    $row = p3_attachment_get($id, $opts['pdo'] ?? null);
    if (!$row) return $fail('That attachment was not found.');
    $dir = isset($opts['storage_dir']) ? rtrim((string) $opts['storage_dir'], '/') : storage_dir();
    $path = $dir . '/' . basename((string) $row['stored_name']);
    if (!is_file($path)) return $fail('That attachment file is missing from storage.');
    if (($opts['verify_hash'] ?? true) && hash_file('sha256', $path) !== $row['sha256']) {
        return $fail('That attachment file does not match its recorded hash and was not served.');
    }
    $filename = p3_attachment_sanitize_name((string) $row['original_name']);
    $ascii = trim((string) preg_replace('/[^A-Za-z0-9._-]+/', '_', $filename), '._') ?: 'attachment';
    return ['ok' => true, 'error' => '', 'data' => [
        'path' => $path, 'filename' => $filename, 'mime' => $row['mime'],
        'size_bytes' => (int) filesize($path), 'sha256' => $row['sha256'],
        'attachment' => $row,
        'headers' => [
            'Content-Type: ' . $row['mime'],
            'Content-Disposition: attachment; filename="' . $ascii . '"; filename*=UTF-8\'\'' . rawurlencode($filename),
            'Content-Length: ' . (int) filesize($path),
            'X-Content-Type-Options: nosniff',
            "Content-Security-Policy: default-src 'none'; sandbox",
            'Cache-Control: no-store, private',
        ],
    ]];
}

/**
 * Delete one attachment row + file. Caller must authorise and must
 * only offer this before the signer has signed (after signing, the
 * attachment is evidence; retention/deletion flows own removal).
 * $opts: 'pdo', 'storage_dir', 'audit' (as store_bytes).
 */
function p3_attachment_delete(int $id, array $opts = []): array
{
    $row = p3_attachment_get($id, $opts['pdo'] ?? null);
    if (!$row) return ['ok' => false, 'error' => 'That attachment was not found.'];
    $dir = isset($opts['storage_dir']) ? rtrim((string) $opts['storage_dir'], '/') : storage_dir();
    @unlink($dir . '/' . basename((string) $row['stored_name']));
    p3_pdo($opts['pdo'] ?? null)->prepare('DELETE FROM signer_attachments WHERE id=?')->execute([$id]);
    if (($opts['audit'] ?? true) && !isset($opts['pdo']) && function_exists('audit')) {
        audit((int) $row['envelope_id'], 'attachment_removed',
            $row['original_name'] . ' (sha256 ' . $row['sha256'] . ')');
    }
    return ['ok' => true, 'error' => ''];
}

/**
 * Certificate / audit-appendix lines naming every attachment, for
 * audit_lines() integration: the certificate lists what was uploaded,
 * by whom, and the hash that binds the stored bytes.
 */
function p3_attachment_audit_lines(int $envelopeId, ?PDO $pdo = null): array
{
    $rows = p3_attachments_for_envelope($envelopeId, $pdo);
    if (!$rows) return [];
    $lines = ['', 'Signer attachments (' . count($rows) . '):'];
    foreach ($rows as $r) {
        $who = trim((string) ($r['signer_name'] ?? '')) !== ''
            ? $r['signer_name'] . ' <' . ($r['signer_email'] ?? '') . '>'
            : 'signer #' . $r['signer_id'];
        $lines[] = '  ' . ($r['label'] !== '' ? $r['label'] . ': ' : '') . $r['original_name']
            . ' (' . $r['mime'] . ', ' . $r['size_human'] . ') uploaded by ' . $who
            . ' at ' . $r['created_at'] . ' UTC';
        $lines[] = '    SHA-256 ' . $r['sha256'] . '  Virus scan: not scanned (type/size checks only)';
    }
    return $lines;
}

/* ------------------------------------------------------------------ */
/* Signature image fixes: ink check, trim, white-to-transparent        */
/* ------------------------------------------------------------------ */

/**
 * Scan a truecolor GD image for ink. A pixel is "ink" when it is
 * mostly opaque and dark (luminance <= 210); a "mark" pixel is mostly
 * opaque and not near-white (luminance < 238), which catches the
 * anti-aliased fringe for trimming. Returns counts + mark bbox.
 */
function p3_sig_scan_image($im): array
{
    $w = imagesx($im); $h = imagesy($im);
    $ink = 0; $mark = 0; $transparent = 0;
    $minX = $w; $minY = $h; $maxX = -1; $maxY = -1;
    for ($y = 0; $y < $h; $y++) {
        for ($x = 0; $x < $w; $x++) {
            $rgba = imagecolorat($im, $x, $y);
            $alpha = ($rgba >> 24) & 0x7F; // 0 opaque .. 127 transparent
            if ($alpha >= 120) { $transparent++; continue; }
            $lum = (299 * (($rgba >> 16) & 0xFF) + 587 * (($rgba >> 8) & 0xFF) + 114 * ($rgba & 0xFF)) / 1000;
            if ($alpha <= 110 && $lum <= 210) $ink++;
            if ($lum < 238) {
                $mark++;
                if ($x < $minX) $minX = $x;
                if ($x > $maxX) $maxX = $x;
                if ($y < $minY) $minY = $y;
                if ($y > $maxY) $maxY = $y;
            }
        }
    }
    $bbox = $maxX < 0 ? null : ['x' => $minX, 'y' => $minY, 'w' => $maxX - $minX + 1, 'h' => $maxY - $minY + 1];
    return ['width' => $w, 'height' => $h, 'ink_pixels' => $ink, 'mark_pixels' => $mark,
            'transparent_pixels' => $transparent, 'bbox' => $bbox];
}

/**
 * Ink statistics for raw signature bytes, or null when unreadable /
 * GD unavailable. For UI preview warnings and tests; the normalise
 * wrapper below is the enforcement point.
 */
function p3_sig_ink_stats(string $raw): ?array
{
    if (!function_exists('imagecreatefromstring')) return null;
    [$png, $err] = sig_image_normalise($raw);
    if ($png === null) return null;
    $im = @imagecreatefromstring($png);
    if ($im === false) return null;
    if (!imageistruecolor($im)) imagepalettetotruecolor($im);
    $stats = p3_sig_scan_image($im);
    imagedestroy($im);
    $total = max(1, $stats['width'] * $stats['height']);
    $stats['ink_ratio'] = $stats['ink_pixels'] / $total;
    $stats['transparent_ratio'] = $stats['transparent_pixels'] / $total;
    return $stats;
}

/**
 * Improved signature normalisation. Drop-in superset of
 * sig_image_normalise(): same input limits (PNG/JPEG, <2 MB,
 * 10-4000px, <=8 MP, GD downscale to 1400px wide, PNG out), plus:
 *   - blank / dot / solid-block rejection by ink coverage,
 *   - whitespace trimming to the ink bounding box (+ padding),
 *   - white-to-transparent for uploaded photos, so a white rectangle
 *     no longer stamps over document text,
 *   - drawn transparent signatures keep their alpha untouched.
 *
 * Returns [?string $pngBytes, string $error, array $meta] — the first
 * two elements match sig_image_normalise() so call sites can switch
 * with list() and ignore meta. Meta: mode ('drawn'|'photo'), source,
 * ink_pixels, ink_ratio, bbox, input/output dimensions, trimmed,
 * white_to_transparent, ink_checked, warnings[].
 *
 * $opts: 'source' => 'auto'|'drawn'|'uploaded'|'saved' (default auto:
 * an image with a transparent background is treated as drawn, an
 * opaque one as a photo; 'drawn' never removes white, 'uploaded'
 * always does), 'pad' (trim padding px, default 8),
 * 'min_ink_pixels' (default 60; lower it for initials, e.g. 30).
 *
 * Without GD the ink check and transforms are impossible; this falls
 * back to sig_image_normalise() exactly and says so in meta
 * (ink_checked=false) rather than pretending.
 */
function p3_sig_image_normalise_v2(string $raw, array $opts = []): array
{
    $source = in_array($opts['source'] ?? 'auto', ['auto', 'drawn', 'uploaded', 'saved'], true)
        ? (string) ($opts['source'] ?? 'auto') : 'auto';
    $meta = ['mode' => null, 'source' => $source, 'ink_pixels' => null, 'ink_ratio' => null,
             'bbox' => null, 'input_width' => null, 'input_height' => null,
             'output_width' => null, 'output_height' => null, 'trimmed' => false,
             'white_to_transparent' => false, 'ink_checked' => false, 'warnings' => []];

    // Existing validation/downscale/re-encode is the gate; do not fork it.
    [$png, $err] = sig_image_normalise($raw);
    if ($png === null) return [null, $err, $meta];

    if (!function_exists('imagecreatefromstring')) {
        $meta['warnings'][] = 'GD is not available, so the signature could not be checked for ink, trimmed, or made transparent.';
        return [$png, '', $meta];
    }
    $im = @imagecreatefromstring($png);
    if ($im === false) return [null, 'That signature image could not be read. Try a different PNG or JPEG.', $meta];
    if (!imageistruecolor($im)) imagepalettetotruecolor($im);
    imagealphablending($im, false);
    imagesavealpha($im, true);

    $stats = p3_sig_scan_image($im);
    $w = $stats['width']; $h = $stats['height'];
    $total = max(1, $w * $h);
    $meta['input_width'] = $w; $meta['input_height'] = $h;
    $meta['ink_pixels'] = $stats['ink_pixels'];
    $meta['ink_ratio'] = $stats['ink_pixels'] / $total;
    $meta['bbox'] = $stats['bbox'];
    $meta['ink_checked'] = true;

    $hasTransparency = $stats['transparent_pixels'] / $total > 0.02;
    $mode = match ($source) {
        'drawn' => 'drawn',
        'uploaded' => 'photo',
        default => $hasTransparency ? 'drawn' : 'photo', // auto / saved
    };
    $meta['mode'] = $mode;

    $minInk = max(1, (int) ($opts['min_ink_pixels'] ?? 60));
    $bbox = $stats['bbox'];
    if ($bbox === null || $stats['ink_pixels'] < $minInk) {
        imagedestroy($im);
        return [null, 'That signature looks blank. Draw or upload your signature and try again.', $meta];
    }
    $bboxArea = max(1, $bbox['w'] * $bbox['h']);
    $fill = $stats['ink_pixels'] / $bboxArea;
    // Solid rectangle (e.g. the black-block export bug): ink fills
    // essentially the whole image. No real signature does this.
    if ($fill > 0.90 && $bboxArea > 0.85 * $total) {
        imagedestroy($im);
        return [null, 'That signature image is a solid block, not a signature. Draw or upload it again.', $meta];
    }
    // A tap dot / round blob: roughly round, densely filled, small.
    // Aspect guard keeps a lone vertical initial ("I") acceptable.
    $isDot = ($bbox['w'] < 14 && $bbox['h'] < 14)
        || ($bboxArea < 400 && $fill >= 0.45 && $bbox['w'] >= 0.6 * $bbox['h'])
        || ($bbox['w'] <= 90 && $bbox['h'] >= 0.8 * $bbox['w'] && $bbox['w'] >= 0.6 * $bbox['h'] && $fill >= 0.5);
    if ($isDot || $bbox['h'] < 4) {
        imagedestroy($im);
        return [null, 'That signature is only a dot or a line. Draw your full signature and try again.', $meta];
    }
    if ($mode === 'photo' && $stats['mark_pixels'] / $total > 0.6) {
        $meta['warnings'][] = 'Most of that photo is not white paper; the background may stamp visibly. A signature on plain white paper works best.';
    }

    // Trim to ink bbox + padding, clamped to the image.
    $pad = max(0, min(64, (int) ($opts['pad'] ?? 8)));
    $x0 = max(0, $bbox['x'] - $pad); $y0 = max(0, $bbox['y'] - $pad);
    $x1 = min($w - 1, $bbox['x'] + $bbox['w'] - 1 + $pad);
    $y1 = min($h - 1, $bbox['y'] + $bbox['h'] - 1 + $pad);
    $cropW = $x1 - $x0 + 1; $cropH = $y1 - $y0 + 1;
    $meta['trimmed'] = $cropW !== $w || $cropH !== $h;
    // Keep the stampable minimum dimension even for a flat signature.
    $outW = max(10, $cropW); $outH = max(10, $cropH);
    $offX = intdiv($outW - $cropW, 2); $offY = intdiv($outH - $cropH, 2);

    $out = imagecreatetruecolor($outW, $outH);
    imagealphablending($out, false);
    imagesavealpha($out, true);
    $clear = imagecolorallocatealpha($out, 0, 0, 0, 127);
    imagefilledrectangle($out, 0, 0, $outW, $outH, $clear);

    if ($mode === 'drawn') {
        // Preserve drawn alpha exactly; only the crop changes.
        imagecopy($out, $im, $offX, $offY, $x0, $y0, $cropW, $cropH);
    } else {
        // White-to-transparent: luminance >=248 fully transparent,
        // <=200 fully opaque (ink colour kept), linear ramp between
        // so anti-aliased/photo edges fade instead of haloing.
        $meta['white_to_transparent'] = true;
        for ($y = 0; $y < $cropH; $y++) {
            for ($x = 0; $x < $cropW; $x++) {
                $rgba = imagecolorat($im, $x0 + $x, $y0 + $y);
                $alpha = ($rgba >> 24) & 0x7F;
                if ($alpha >= 127) continue;
                $r = ($rgba >> 16) & 0xFF; $g = ($rgba >> 8) & 0xFF; $b = $rgba & 0xFF;
                $lum = (299 * $r + 587 * $g + 114 * $b) / 1000;
                if ($lum >= 248) continue;
                $fade = $lum <= 200 ? 0 : (int) round(127 * ($lum - 200) / 48);
                $a = max($alpha, $fade);
                if ($a >= 127) continue;
                imagesetpixel($out, $offX + $x, $offY + $y, imagecolorallocatealpha($out, $r, $g, $b, $a));
            }
        }
    }
    imagedestroy($im);
    ob_start(); $ok = imagepng($out); $result = (string) ob_get_clean(); imagedestroy($out);
    if (!$ok || strlen($result) < 50) {
        return [null, 'That signature image could not be processed.', $meta];
    }
    $meta['output_width'] = $outW; $meta['output_height'] = $outH;
    return [$result, '', $meta];
}

/* ------------------------------------------------------------------ */
/* Email attachment option + multipart/mixed transport                 */
/* ------------------------------------------------------------------ */

/**
 * One email attachment from a stored file. Type is sniffed from magic
 * bytes (PDF/PNG/JPEG only — the completion PDF and certificate are
 * the intended payloads). Returns ['ok','error','attachment'] where
 * attachment is ['filename','mime','path','size_bytes','sha256'].
 */
function p3_email_attachment_from_file(string $path, ?string $filename = null): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'attachment' => null];
    if (!is_file($path)) return $fail('That file to attach was not found.');
    $size = (int) filesize($path);
    if ($size === 0) return $fail('That file to attach is empty.');
    $head = (string) file_get_contents($path, false, null, 0, 16);
    $detected = p3_attachment_detect_type($head);
    if ($detected === null) return $fail('Only PDF, PNG or JPEG files can be attached to email.');
    $name = p3_attachment_sanitize_name($filename ?? basename($path));
    if (strtolower(pathinfo($name, PATHINFO_EXTENSION)) === '') $name .= '.' . $detected['ext'];
    return ['ok' => true, 'error' => '', 'attachment' => [
        'filename' => $name, 'mime' => $detected['mime'], 'path' => $path,
        'size_bytes' => $size, 'sha256' => (string) hash_file('sha256', $path),
    ]];
}

/**
 * Decide whether an email carries attachments. Per-envelope opt-in,
 * link-only by default (IMPROVEMENT-PLAN Phase 3 item 6 / decision 6:
 * links stay the default for deliverability and revocation).
 *
 * $files: list of paths or p3_email_attachment_from_file() results.
 * $opts: 'enabled' (bool, default false), 'max_total_bytes' (clamped
 * to P3_EMAIL_ATTACH_MAX_BYTES).
 * Returns ['attach'=>bool,'attachments'=>array,'total_bytes'=>int,
 * 'reason'=>string,'send_mail_opts'=>array]. All-or-nothing: if the
 * set does not fit, nothing attaches and the email stays link-only,
 * so template copy ("attached" vs "ready to download") never lies.
 * send_mail_opts is the forward-compatible shape for a future
 * send_mail() that understands 'attachments'; today send_mail()
 * ignores it, so send via p3_send_mail_with_attachments().
 */
function p3_email_attachment_option(array $files, array $opts = []): array
{
    $max = isset($opts['max_total_bytes'])
        ? max(1, min(P3_EMAIL_ATTACH_MAX_BYTES, (int) $opts['max_total_bytes']))
        : P3_EMAIL_ATTACH_MAX_BYTES;
    $no = static fn(string $reason, int $total = 0): array => [
        'attach' => false, 'attachments' => [], 'total_bytes' => $total,
        'reason' => $reason, 'send_mail_opts' => ['attachments' => []],
    ];
    if (empty($opts['enabled'])) return $no('not_enabled');
    if (!$files) return $no('no_files');
    $attachments = []; $total = 0;
    foreach ($files as $f) {
        if (is_string($f)) {
            $r = p3_email_attachment_from_file($f);
            if (!$r['ok']) return $no('invalid_file');
            $f = $r['attachment'];
        }
        if (!is_array($f) || empty($f['path']) || !is_file((string) $f['path'])) return $no('invalid_file');
        $total += (int) ($f['size_bytes'] ?? filesize((string) $f['path']));
        $attachments[] = $f;
    }
    if ($total > $max) return $no('too_large_link_only', $total);
    return ['attach' => true, 'attachments' => $attachments, 'total_bytes' => $total,
            'reason' => 'attached', 'send_mail_opts' => ['attachments' => $attachments]];
}

/**
 * Completion-email decision for an envelope: attach signed PDF +
 * certificate when the sender opted in and both fit the cap.
 * $opts: 'attach_pdf' (bool; falls back to $env['email_attach_pdf']
 * if that column is added), 'max_total_bytes', 'storage_dir'.
 * Decide BEFORE rendering email_tpl_completion_signer() and pass
 * 'attached' => $decision['attach'] so the copy matches reality.
 */
function p3_completion_attachment_decision(array $env, array $opts = []): array
{
    $enabled = $opts['attach_pdf'] ?? ($env['email_attach_pdf'] ?? false);
    $dir = isset($opts['storage_dir']) ? rtrim((string) $opts['storage_dir'], '/') : storage_dir();
    $title = trim((string) preg_replace('/[^A-Za-z0-9._-]+/', '-', (string) ($env['title'] ?? 'document')), '-._') ?: 'document';
    $files = [];
    foreach ([['signed_name', $title . '-signed.pdf'], ['cert_name', $title . '-certificate.pdf']] as [$key, $name]) {
        if (empty($env[$key])) continue;
        $r = p3_email_attachment_from_file($dir . '/' . basename((string) $env[$key]), $name);
        if ($r['ok']) $files[] = $r['attachment'];
    }
    // Both files or link-only: a missing certificate must not produce
    // an email claiming both are attached.
    if (count($files) < 2) {
        return ['attach' => false, 'attachments' => [], 'total_bytes' => 0,
                'reason' => 'files_missing_link_only', 'send_mail_opts' => ['attachments' => []]];
    }
    return p3_email_attachment_option($files, ['enabled' => (bool) $enabled,
        'max_total_bytes' => $opts['max_total_bytes'] ?? P3_EMAIL_ATTACH_MAX_BYTES]);
}

/** Normalise attachment inputs to filename/mime/bytes. Internal. */
function p3_email_normalise_attachments(array $attachments): array
{
    $out = [];
    foreach ($attachments as $a) {
        if (!is_array($a)) return ['ok' => false, 'error' => 'Invalid attachment.', 'attachments' => []];
        $bytes = $a['bytes'] ?? null;
        if ($bytes === null && !empty($a['path'])) $bytes = @file_get_contents((string) $a['path']);
        if (!is_string($bytes) || $bytes === '') return ['ok' => false, 'error' => 'Invalid attachment.', 'attachments' => []];
        $detected = p3_attachment_detect_type(substr($bytes, 0, 16));
        if ($detected === null) return ['ok' => false, 'error' => 'Only PDF, PNG or JPEG files can be attached to email.', 'attachments' => []];
        $name = p3_attachment_sanitize_name((string) ($a['filename'] ?? ('attachment.' . $detected['ext'])));
        // MIME comes from the bytes, never the caller, so a part can
        // never claim to be a PDF while carrying something else.
        $out[] = ['filename' => $name, 'mime' => $detected['mime'], 'bytes' => $bytes,
                  'size_bytes' => strlen($bytes), 'sha256' => hash('sha256', $bytes)];
    }
    return ['ok' => true, 'error' => '', 'attachments' => $out];
}

/**
 * Build a multipart/mixed MIME body: the existing plain/HTML
 * alternative part (mail_mime_body) first, then base64 attachments.
 * Returns ['content_type'=>string,'payload'=>string,'error'=>string]
 * with LF line endings, like mail_mime_body(). No attachments
 * delegates to mail_mime_body() unchanged.
 */
function p3_mail_mime_body_with_attachments(string $body, ?string $html, array $attachments): array
{
    if (!$attachments) {
        [$ct, $payload] = mail_mime_body($body, $html);
        return ['content_type' => $ct, 'payload' => $payload, 'error' => ''];
    }
    $norm = p3_email_normalise_attachments($attachments);
    if (!$norm['ok']) return ['content_type' => '', 'payload' => '', 'error' => $norm['error']];
    [$innerCt, $innerPayload] = mail_mime_body($body, $html);
    $boundary = '=_hankosign_mixed_' . bin2hex(random_bytes(12));
    $payload = "This is a multi-part message in MIME format.\n\n"
        . "--$boundary\nContent-Type: $innerCt\n\n"
        . rtrim($innerPayload, "\n") . "\n";
    foreach ($norm['attachments'] as $a) {
        $ascii = trim((string) preg_replace('/[^A-Za-z0-9._-]+/', '_', $a['filename']), '._') ?: 'attachment';
        $payload .= "\n--$boundary\n"
            . 'Content-Type: ' . $a['mime'] . '; name="' . $ascii . "\"\n"
            . "Content-Transfer-Encoding: base64\n"
            . 'Content-Disposition: attachment; filename="' . $ascii . '"; filename*=UTF-8\'\''
            . rawurlencode($a['filename']) . "\n\n"
            . chunk_split(base64_encode($a['bytes']), 76, "\n");
    }
    $payload .= "\n--$boundary--\n";
    return ['content_type' => 'multipart/mixed; boundary="' . $boundary . '"',
            'payload' => $payload, 'error' => ''];
}

/**
 * send_mail() plus attachments. $opts: 'html', 'reply_to',
 * 'from_name' (as send_mail) and 'attachments' (list from
 * p3_email_attachment_option / p3_email_attachment_from_file, or
 * ['filename'=>..., 'bytes'=>...] arrays), 'max_total_bytes'.
 * No attachments delegates to send_mail() so existing behaviour
 * (DKIM, SMTP, log sink) is byte-identical. With attachments this
 * mirrors send_mail()/smtp_send() for mail() and SMTP, including
 * header-injection safety, the DKIM hook and the mail_log_file
 * test sink (which logs attachment name/size/hash, never bytes).
 * Over-cap or invalid attachments send nothing and return false:
 * silently dropping a promised attachment is worse than failing.
 */
function p3_send_mail_with_attachments(string $to, string $subject, string $body, array $opts = []): bool
{
    $attachments = is_array($opts['attachments'] ?? null) ? $opts['attachments'] : [];
    if (!$attachments) return send_mail($to, $subject, $body, $opts);

    $max = isset($opts['max_total_bytes'])
        ? max(1, min(P3_EMAIL_ATTACH_MAX_BYTES, (int) $opts['max_total_bytes']))
        : P3_EMAIL_ATTACH_MAX_BYTES;
    $norm = p3_email_normalise_attachments($attachments);
    if (!$norm['ok']) return false;
    $total = array_sum(array_column($norm['attachments'], 'size_bytes'));
    if ($total > $max) return false;

    $c = cfg();
    $to = mail_header_safe($to); $subject = mail_header_safe($subject);
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) return false;
    $html = isset($opts['html']) && is_string($opts['html']) && trim($opts['html']) !== '' ? $opts['html'] : null;
    $replyTo = isset($opts['reply_to']) && filter_var(mail_header_safe((string) $opts['reply_to']), FILTER_VALIDATE_EMAIL)
        ? mail_header_safe((string) $opts['reply_to']) : null;

    if (!empty($c['mail_log_file'])) {
        $log = "TO: $to\nSUBJECT: $subject\n$body\n" . ($html !== null ? "HTML-BODY:\n$html\n" : '');
        foreach ($norm['attachments'] as $a) {
            $log .= 'ATTACHMENT: ' . $a['filename'] . ' ' . $a['mime'] . ' '
                . $a['size_bytes'] . ' bytes sha256 ' . $a['sha256'] . "\n";
        }
        @file_put_contents($c['mail_log_file'], $log . "---\n", FILE_APPEND | LOCK_EX);
        return true;
    }
    if (empty($c['mail_from']) || !filter_var(mail_header_safe((string) $c['mail_from']), FILTER_VALIDATE_EMAIL)) return false;
    if (!empty($c['brevo_api_key']) && function_exists('brevo_send')) {
        $brevoOpts = $opts;
        $brevoOpts['attachments'] = array_map(static fn($a) => ['filename' => $a['filename'], 'bytes' => $a['bytes']], $norm['attachments']);
        return brevo_send($to, $subject, $body, $brevoOpts);
    }
    $from = mail_header_safe((string) $c['mail_from']);
    $fromHeader = mail_from_header($from, $opts);
    $encSubject = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($subject, 'UTF-8') : $subject;
    $date = gmdate('D, d M Y H:i:s') . ' +0000';
    $mime = p3_mail_mime_body_with_attachments($body, $html, $norm['attachments']);
    if ($mime['error'] !== '') return false;
    $payload = $mime['payload']; $contentType = $mime['content_type'];

    $hdrs = ['From' => $fromHeader, 'To' => $to, 'Subject' => $encSubject, 'Date' => $date,
             'MIME-Version' => '1.0', 'Content-Type' => $contentType];
    if ($replyTo !== null) $hdrs['Reply-To'] = $replyTo;
    $dkim = null;
    if (function_exists('v6_dkim_sign_outgoing')) {
        try { $dkim = v6_dkim_sign_outgoing(db(), $hdrs, str_replace("\n", "\r\n", $payload)); }
        catch (Throwable $ex) { $dkim = null; }
    }

    if (!empty($c['smtp_host'])) {
        return p3_smtp_send_mime($to, $from, $hdrs, $payload, $dkim, $c);
    }
    $headers = ($dkim !== null ? 'DKIM-Signature: ' . $dkim . "\r\n" : '')
        . 'From: ' . $fromHeader . "\r\n"
        . ($replyTo !== null ? 'Reply-To: ' . $replyTo . "\r\n" : '')
        . "Date: $date\r\nMIME-Version: 1.0\r\nContent-Type: $contentType\r\n";
    return @mail($to, $encSubject, str_replace("\n", "\r\n", $payload), $headers, '-f' . $from);
}

/**
 * SMTP delivery of a pre-built MIME payload. Mirrors smtp_send()
 * (ssl/tls, AUTH LOGIN, dot-stuffing) — duplicated because
 * smtp_send() builds its own body via mail_mime_body() and cannot
 * accept one. Long term both should merge into send_mail() (notes).
 */
function p3_smtp_send_mime(string $to, string $from, array $hdrs, string $payload, ?string $dkim, array $c): bool
{
    $host = (string) $c['smtp_host']; $port = (int) $c['smtp_port'];
    $remote = (($c['smtp_secure'] === 'ssl') ? 'ssl://' : 'tcp://') . $host . ':' . $port;
    $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true,
        'SNI_enabled' => true, 'peer_name' => $host]]);
    $fp = @stream_socket_client($remote, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) return false;
    stream_set_timeout($fp, 15);
    $read = function () use ($fp) { $s = ''; while (($l = fgets($fp, 515)) !== false) { $s .= $l; if (isset($l[3]) && $l[3] === ' ') break; } return $s; };
    $cmd = function (string $s) use ($fp, $read) { fwrite($fp, $s . "\r\n"); return $read(); };
    $read();
    $ehloHost = parse_url(app_url(), PHP_URL_HOST) ?: 'localhost';
    $cmd('EHLO ' . $ehloHost);
    if ($c['smtp_secure'] === 'tls') {
        if (strpos($cmd('STARTTLS'), '220') !== 0) { fclose($fp); return false; }
        if (!stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) { fclose($fp); return false; }
        $cmd('EHLO ' . $ehloHost);
    }
    if (!empty($c['smtp_user'])) {
        if (strpos($cmd('AUTH LOGIN'), '334') !== 0) { fclose($fp); return false; }
        if (strpos($cmd(base64_encode((string) $c['smtp_user'])), '334') !== 0) { fclose($fp); return false; }
        if (strpos($cmd(base64_encode((string) $c['smtp_pass'])), '235') !== 0) { fclose($fp); return false; }
    }
    if (strpos($cmd('MAIL FROM: <' . $from . '>'), '250') !== 0) { fclose($fp); return false; }
    if (strpos($cmd('RCPT TO: <' . $to . '>'), '250') !== 0) { fclose($fp); return false; }
    if (strpos($cmd('DATA'), '354') !== 0) { fclose($fp); return false; }
    $stuffed = preg_replace('/^\./m', '..', $payload);
    $msg = ($dkim !== null ? 'DKIM-Signature: ' . $dkim . "\r\n" : '')
        . 'From: ' . $hdrs['From'] . "\r\nTo: $to\r\n"
        . (isset($hdrs['Reply-To']) ? 'Reply-To: ' . $hdrs['Reply-To'] . "\r\n" : '')
        . 'Subject: ' . $hdrs['Subject'] . "\r\nDate: " . $hdrs['Date']
        . "\r\nMIME-Version: 1.0\r\nContent-Type: " . $hdrs['Content-Type'] . "\r\n\r\n"
        . str_replace("\n", "\r\n", (string) $stuffed) . "\r\n.\r\n";
    fwrite($fp, $msg);
    $ok = strpos($read(), '250') === 0;
    $cmd('QUIT'); fclose($fp);
    return $ok;
}

/* ------------------------------------------------------------------ */
/* Reminder cadence copy                                               */
/* ------------------------------------------------------------------ */

function p3_ordinal(int $n): string
{
    $n = max(1, $n);
    $suffix = match (true) {
        $n % 100 >= 11 && $n % 100 <= 13 => 'th',
        $n % 10 === 1 => 'st',
        $n % 10 === 2 => 'nd',
        $n % 10 === 3 => 'rd',
        default => 'th',
    };
    return $n . $suffix;
}

/**
 * Human copy for the reminder cadence (envelopes.reminder_days,
 * 0 = never, 1-30 = every N days; cron.php sends them). For the
 * sender settings UI, the invite ("we will remind you...") and
 * reminder subjects, so cadence wording lives in one place.
 * $sentCount: reminders already sent to this signer (0 = none yet).
 * Returns ['label','sender_line','signer_line','subject_prefix'].
 */
function p3_reminder_cadence_copy(int $reminderDays, ?string $expiresOn = null, int $sentCount = 0): array
{
    $days = max(0, min(30, $reminderDays));
    if ($days === 0) {
        return ['label' => 'No automatic reminders',
                'sender_line' => 'Signers will not be reminded automatically. You can send a reminder manually at any time.',
                'signer_line' => '',
                'subject_prefix' => 'Reminder:'];
    }
    $every = $days === 1 ? 'every day' : 'every ' . $days . ' days';
    $until = $expiresOn !== null && trim($expiresOn) !== ''
        ? ' until it expires on ' . trim(str_replace(["\r", "\n"], ' ', $expiresOn))
        : ' until everyone has signed';
    $prefix = $sentCount <= 0 ? 'Reminder:' : ucfirst(p3_ordinal($sentCount + 1)) . ' reminder:';
    return [
        'label' => 'Remind ' . $every,
        'sender_line' => 'Waiting signers are reminded automatically ' . $every . $until . '.',
        'signer_line' => 'If you have not signed yet, we will remind you ' . $every . $until . '.',
        'subject_prefix' => $prefix,
    ];
}
