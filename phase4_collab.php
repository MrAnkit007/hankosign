<?php
declare(strict_types=1);
/**
 * HankoSign Phase 4 helper module: signer/sender comments, phone-pad
 * signature capture, signature evidence cards, interim certificate
 * lines, and written help topics.
 *
 * This file is additive and isolated: it edits no existing file and is
 * not wired in yet. Integration steps and exact signatures are in
 * docs/PHASE4-COLLAB-NOTES.md. Every function is prefixed p4_ so it
 * cannot collide with lib.php / index.php.
 *
 * It does NOT hard-require lib.php. In production lib.php is assumed
 * loaded first (db(), now(), audit(), app_url(), storage_dir()); each
 * helper is used only when it exists, with a small local fallback, so
 * the module can be unit-tested with stubs.
 *
 * Verified against the current code (13 Dec 2026):
 *   - db(): PDO (ERRMODE_EXCEPTION, FETCH_ASSOC). now(): UTC
 *     'Y-m-d H:i:s'. audit(int $envId, string $event, string $detail).
 *     app_url(): no trailing slash. storage_dir(): writable, denied
 *     to the web. trunc(string,int), e($v).
 *   - The audit table is named `audit`, not `audit_log`:
 *     audit(id, envelope_id, event, detail, ip, ua, created_at,
 *     prev_hash, hash). Signer events carry "Name <email>" in detail
 *     (viewed / consent / signed / delegated in index.php).
 *   - envelopes(id, title, status, created_by, created_at,
 *     expires_at, completed_at, ...); statuses include draft, sent,
 *     completed, declined, expired, voided.
 *   - signers(id, envelope_id, name, email, ord, status, signed_at,
 *     sig_type, sig_file, viewed_at, consent_at, consent_version,
 *     meaning, delegated_from, ip, ua, ...). sig_file is a basename
 *     inside storage_dir(), e.g. sig-<signerId>-<rand>.png.
 *
 * Privacy model for comments (PandaDoc pattern): each signer has a
 * private thread with the sender. A signer comment carries that
 * signer's id; a sender reply carries the recipient signer's id.
 * p4_comments_for_signer() therefore only ever returns rows for that
 * one signer_id, so signers cannot see each other's questions. A
 * sender comment with signer_id NULL is an internal note: visible to
 * the sender only, never to any signer. Comment bodies are never
 * written into the audit detail (the audit trail is printed on the
 * certificate), only the fact that a comment was posted.
 */

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

/** Comment body limits, in characters. */
const P4_COMMENT_MIN_CHARS = 1;
const P4_COMMENT_MAX_CHARS = 2000;
/** Phone-pad link lifetime: 15 minutes. */
const P4_PHONE_PAD_TTL_SEC = 900;
/** Phone-pad PNG size cap: 2 MB. */
const P4_PHONE_PAD_MAX_BYTES = 2097152;

/* ------------------------------------------------------------------ */
/* Internal helpers                                                    */
/* ------------------------------------------------------------------ */

function p4__now(): string
{
    return function_exists('now') ? now() : gmdate('Y-m-d H:i:s');
}

function p4__trunc(string $v, int $max): string
{
    if (function_exists('trunc')) return trunc($v, $max);
    return function_exists('mb_substr') ? mb_substr($v, 0, $max, 'UTF-8') : substr($v, 0, $max);
}

function p4__len(string $v): int
{
    return function_exists('mb_strlen') ? mb_strlen($v, 'UTF-8') : strlen($v);
}

/** Audit if lib.php is loaded; never let an audit failure lose the action. */
function p4__audit(int $envId, string $event, string $detail): void
{
    if (!function_exists('audit')) return;
    try {
        audit($envId, $event, $detail);
    } catch (Throwable $ex) {
        error_log('HankoSign p4 audit ' . $event . ': ' . $ex->getMessage());
    }
}

function p4__is_mysql(): bool
{
    return db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
}

/** Run the DDL once per request, lazily, so callers may forget to. */
function p4__ensure(): void
{
    static $done = false;
    if ($done) return;
    p4_collab_ensure_schema();
    $done = true;
}

/** Normalise a comment row: ints as ints, nulls kept. */
function p4__comment_row(array $r): array
{
    return [
        'id' => (int)$r['id'],
        'envelope_id' => (int)$r['envelope_id'],
        'signer_id' => $r['signer_id'] === null ? null : (int)$r['signer_id'],
        'author_kind' => (string)$r['author_kind'],
        'author_name' => (string)$r['author_name'],
        'body' => (string)$r['body'],
        'created_at' => (string)$r['created_at'],
        'read_by_sender_at' => $r['read_by_sender_at'] === null ? null : (string)$r['read_by_sender_at'],
        'read_by_signer_at' => $r['read_by_signer_at'] === null ? null : (string)$r['read_by_signer_at'],
        'signer_name' => isset($r['signer_name']) && $r['signer_name'] !== null ? (string)$r['signer_name'] : null,
        'signer_email' => isset($r['signer_email']) && $r['signer_email'] !== null ? (string)$r['signer_email'] : null,
    ];
}

/* ------------------------------------------------------------------ */
/* 1. Schema                                                           */
/* ------------------------------------------------------------------ */

/**
 * Idempotent DDL for signer_comments, phone_pad_sessions and
 * p4_rate_limits. Safe on SQLite and MySQL, safe to call on every
 * request (CREATE TABLE IF NOT EXISTS; index creation tolerates
 * "already exists" because MySQL has no CREATE INDEX IF NOT EXISTS).
 */
function p4_collab_ensure_schema(): void
{
    $pdo = db();
    $mysql = p4__is_mysql();
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';

    $pdo->exec("CREATE TABLE IF NOT EXISTS signer_comments (
        id $id,
        envelope_id INT NOT NULL,
        signer_id INT NULL,
        author_kind VARCHAR(16) NOT NULL,
        author_name VARCHAR(255) NOT NULL,
        body TEXT NOT NULL,
        created_at VARCHAR(32) NOT NULL,
        read_by_sender_at VARCHAR(32) NULL,
        read_by_signer_at VARCHAR(32) NULL
    )$eng");

    $pdo->exec("CREATE TABLE IF NOT EXISTS phone_pad_sessions (
        id $id,
        token_hash CHAR(64) NOT NULL UNIQUE,
        signer_id INT NOT NULL,
        envelope_id INT NOT NULL,
        kind VARCHAR(16) NOT NULL DEFAULT 'signature',
        status VARCHAR(16) NOT NULL DEFAULT 'pending',
        sig_file VARCHAR(255) NULL,
        created_at VARCHAR(32) NOT NULL,
        expires_at VARCHAR(32) NOT NULL,
        completed_at VARCHAR(32) NULL
    )$eng");

    $pdo->exec("CREATE TABLE IF NOT EXISTS p4_rate_limits (
        id $id,
        bucket VARCHAR(191) NOT NULL,
        hit_at INT NOT NULL
    )$eng");

    $indexes = [
        'idx_p4_comments_env' => 'signer_comments (envelope_id, id)',
        'idx_p4_comments_thread' => 'signer_comments (envelope_id, signer_id, id)',
        'idx_p4_phonepad_signer' => 'phone_pad_sessions (envelope_id, signer_id, kind, id)',
        'idx_p4_rate_bucket' => 'p4_rate_limits (bucket, hit_at)',
    ];
    foreach ($indexes as $name => $on) {
        try {
            $pdo->exec($mysql ? "CREATE INDEX $name ON $on" : "CREATE INDEX IF NOT EXISTS $name ON $on");
        } catch (Throwable $ex) {
            // Duplicate index on MySQL re-runs is expected; an index is
            // an optimisation, never a reason to fail the request.
            if (!preg_match('/duplicate|already exists/i', $ex->getMessage())) {
                error_log('HankoSign p4 index ' . $name . ': ' . $ex->getMessage());
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* Rate limiting                                                       */
/* ------------------------------------------------------------------ */

/**
 * Fixed-window-ish sliding rate limit backed by p4_rate_limits.
 *
 * Returns true (and records the hit) when fewer than $max hits for
 * $bucket fall inside the last $windowSec seconds; returns false and
 * records nothing when the bucket is full, so the window slides open
 * again on its own. Use one consistent window per bucket: old rows
 * for the bucket are pruned using this call's window. The count and
 * insert are not atomic, so under heavy concurrency the limit is
 * approximate (a few extra hits may pass); it is a brake on abuse,
 * not an exact quota.
 *
 * Suggested buckets: 'phone_pad_create:signer:<id>',
 * 'phone_pad_complete:ip:<ip>', 'comment:signer:<id>'.
 */
function p4_rate_ok(string $bucket, int $max, int $windowSec): bool
{
    if ($max < 1 || $windowSec < 1) return false;
    p4__ensure();
    $bucket = p4__trunc(trim($bucket), 191);
    if ($bucket === '') return false;
    $nowTs = time();
    $since = $nowTs - $windowSec;
    $pdo = db();
    $pdo->prepare('DELETE FROM p4_rate_limits WHERE bucket=? AND hit_at<=?')
        ->execute([$bucket, $since]);
    $st = $pdo->prepare('SELECT COUNT(*) FROM p4_rate_limits WHERE bucket=? AND hit_at>?');
    $st->execute([$bucket, $since]);
    if ((int)$st->fetchColumn() >= $max) return false;
    $pdo->prepare('INSERT INTO p4_rate_limits (bucket, hit_at) VALUES (?,?)')
        ->execute([$bucket, $nowTs]);
    return true;
}

/* ------------------------------------------------------------------ */
/* 2. Comments                                                         */
/* ------------------------------------------------------------------ */

/**
 * Add a comment to an envelope.
 *
 * $authorKind 'signer': $signerId is the commenting signer (required).
 * $authorKind 'sender': $signerId is the recipient signer the reply
 * is addressed to; null means an internal sender-only note that no
 * signer can see.
 *
 * The signer, when given, must belong to the envelope; this stops a
 * comment being planted in another envelope's thread. Body must be
 * 1..2000 characters after trimming. The author's own read flag is
 * stamped immediately, the other side's is left unread.
 *
 * @return array{ok:bool,error:?string,id:?int}
 */
function p4_comment_add(int $envId, ?int $signerId, string $authorKind, string $authorName, string $body): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'id' => null];
    if ($envId < 1) return $fail('Invalid envelope.');
    if (!in_array($authorKind, ['signer', 'sender'], true)) return $fail('Invalid author kind.');
    if ($authorKind === 'signer' && ($signerId === null || $signerId < 1)) {
        return $fail('A signer comment needs a signer.');
    }
    if ($signerId !== null && $signerId < 1) return $fail('Invalid signer.');
    $authorName = p4__trunc(trim($authorName), 255);
    if ($authorName === '') return $fail('Author name is required.');
    $body = trim($body);
    $len = p4__len($body);
    if ($len < P4_COMMENT_MIN_CHARS) return $fail('Comment is empty.');
    if ($len > P4_COMMENT_MAX_CHARS) return $fail('Comment is too long (max ' . P4_COMMENT_MAX_CHARS . ' characters).');

    p4__ensure();
    $pdo = db();
    $st = $pdo->prepare('SELECT id FROM envelopes WHERE id=?');
    $st->execute([$envId]);
    if (!$st->fetch()) return $fail('Envelope not found.');
    $signer = null;
    if ($signerId !== null) {
        $st = $pdo->prepare('SELECT id, name, email FROM signers WHERE id=? AND envelope_id=?');
        $st->execute([$signerId, $envId]);
        $signer = $st->fetch() ?: null;
        if ($signer === null) return $fail('Signer does not belong to this envelope.');
    }

    $ts = p4__now();
    $pdo->prepare('INSERT INTO signer_comments
        (envelope_id, signer_id, author_kind, author_name, body, created_at, read_by_sender_at, read_by_signer_at)
        VALUES (?,?,?,?,?,?,?,?)')
        ->execute([
            $envId, $signerId, $authorKind, $authorName, $body, $ts,
            $authorKind === 'sender' ? $ts : null,
            $authorKind === 'signer' ? $ts : null,
        ]);
    $id = (int)$pdo->lastInsertId();

    // Audit the fact, never the body: audit detail is printed on the
    // certificate, and a private question must stay private.
    if ($authorKind === 'signer') {
        $detail = $authorName . ' <' . (string)$signer['email'] . '> commented';
    } elseif ($signer !== null) {
        $detail = $authorName . ' (sender) replied to ' . (string)$signer['name'] . ' <' . (string)$signer['email'] . '>';
    } else {
        $detail = $authorName . ' (sender) added an internal note';
    }
    p4__audit($envId, 'comment', $detail);

    return ['ok' => true, 'error' => null, 'id' => $id];
}

/** All comments on the envelope, oldest first. Sender view only. */
function p4_comments_for_sender(int $envId): array
{
    p4__ensure();
    $st = db()->prepare('SELECT c.*, s.name AS signer_name, s.email AS signer_email
        FROM signer_comments c LEFT JOIN signers s ON s.id = c.signer_id
        WHERE c.envelope_id=? ORDER BY c.id ASC');
    $st->execute([$envId]);
    return array_map('p4__comment_row', $st->fetchAll());
}

/**
 * One signer's private thread: their own comments plus sender
 * replies addressed to them. Other signers' comments and internal
 * sender notes (signer_id NULL) are never returned.
 */
function p4_comments_for_signer(int $envId, int $signerId): array
{
    p4__ensure();
    $st = db()->prepare('SELECT c.*, s.name AS signer_name, s.email AS signer_email
        FROM signer_comments c LEFT JOIN signers s ON s.id = c.signer_id
        WHERE c.envelope_id=? AND c.signer_id=? ORDER BY c.id ASC');
    $st->execute([$envId, $signerId]);
    return array_map('p4__comment_row', $st->fetchAll());
}

/** Mark signer comments read by the sender. Returns rows updated. */
function p4_comments_mark_read_sender(int $envId): int
{
    p4__ensure();
    $st = db()->prepare("UPDATE signer_comments SET read_by_sender_at=?
        WHERE envelope_id=? AND author_kind='signer' AND read_by_sender_at IS NULL");
    $st->execute([p4__now(), $envId]);
    return $st->rowCount();
}

/** Unread signer comments waiting for the sender. */
function p4_comments_unread_count_sender(int $envId): int
{
    p4__ensure();
    $st = db()->prepare("SELECT COUNT(*) FROM signer_comments
        WHERE envelope_id=? AND author_kind='signer' AND read_by_sender_at IS NULL");
    $st->execute([$envId]);
    return (int)$st->fetchColumn();
}

/** Mark sender replies to this signer as read. Returns rows updated. */
function p4_comments_mark_read_signer(int $envId, int $signerId): int
{
    p4__ensure();
    $st = db()->prepare("UPDATE signer_comments SET read_by_signer_at=?
        WHERE envelope_id=? AND signer_id=? AND author_kind='sender' AND read_by_signer_at IS NULL");
    $st->execute([p4__now(), $envId, $signerId]);
    return $st->rowCount();
}

/** Unread sender replies waiting for this signer. */
function p4_comments_unread_count_signer(int $envId, int $signerId): int
{
    p4__ensure();
    $st = db()->prepare("SELECT COUNT(*) FROM signer_comments
        WHERE envelope_id=? AND signer_id=? AND author_kind='sender' AND read_by_signer_at IS NULL");
    $st->execute([$envId, $signerId]);
    return (int)$st->fetchColumn();
}

/* ------------------------------------------------------------------ */
/* 3. Phone-pad capture (QR / link, no SMS)                            */
/* ------------------------------------------------------------------ */

/**
 * Start a phone-pad session: the signer opens the returned URL on
 * their phone (show it as a QR code on desktop), draws, and the
 * desktop polls p4_phone_pad_poll().
 *
 * The plaintext token (64 hex chars) is returned once; only its
 * SHA-256 hash is stored. Links live 15 minutes. Any earlier pending
 * session for the same signer + kind is expired, so only the newest
 * link works.
 *
 * @return array{ok:bool,error:?string,token:?string,url:?string,expires_at:?string}
 */
function p4_phone_pad_create(int $envId, int $signerId, string $kind = 'signature'): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'token' => null, 'url' => null, 'expires_at' => null];
    if ($envId < 1 || $signerId < 1) return $fail('Invalid envelope or signer.');
    if (!in_array($kind, ['signature', 'initials'], true)) return $fail('Invalid kind.');

    p4__ensure();
    $pdo = db();
    $st = $pdo->prepare('SELECT id FROM signers WHERE id=? AND envelope_id=?');
    $st->execute([$signerId, $envId]);
    if (!$st->fetch()) return $fail('Signer does not belong to this envelope.');

    $pdo->prepare("UPDATE phone_pad_sessions SET status='expired'
        WHERE envelope_id=? AND signer_id=? AND kind=? AND status='pending'")
        ->execute([$envId, $signerId, $kind]);

    $token = bin2hex(random_bytes(32));
    $ts = p4__now();
    $expires = gmdate('Y-m-d H:i:s', time() + P4_PHONE_PAD_TTL_SEC);
    $pdo->prepare('INSERT INTO phone_pad_sessions
        (token_hash, signer_id, envelope_id, kind, status, sig_file, created_at, expires_at, completed_at)
        VALUES (?,?,?,?,?,?,?,?,?)')
        ->execute([hash('sha256', $token), $signerId, $envId, $kind, 'pending', null, $ts, $expires, null]);

    $base = function_exists('app_url') ? rtrim(app_url(), '/') : '';
    return [
        'ok' => true,
        'error' => null,
        'token' => $token,
        'url' => $base . '/index.php?page=phone_pad&token=' . urlencode($token),
        'expires_at' => $expires,
    ];
}

/**
 * Resolve a phone-pad token to its live session, or null when the
 * token is malformed, unknown, already used, or expired (an expired
 * pending session is marked expired here). Lookup is by SHA-256
 * hash, so the stored value cannot be replayed as a token.
 */
function p4_phone_pad_lookup(string $token): ?array
{
    $token = trim($token);
    if (!preg_match('/^[0-9a-f]{32,128}$/', $token)) return null;
    p4__ensure();
    $st = db()->prepare('SELECT p.*, s.name AS signer_name, s.email AS signer_email,
            e.title AS envelope_title, e.status AS envelope_status
        FROM phone_pad_sessions p
        JOIN signers s ON s.id = p.signer_id
        JOIN envelopes e ON e.id = p.envelope_id
        WHERE p.token_hash=?');
    $st->execute([hash('sha256', $token)]);
    $row = $st->fetch();
    if (!$row) return null;
    if ($row['status'] !== 'pending') return null;
    if ((string)$row['expires_at'] <= p4__now()) {
        db()->prepare("UPDATE phone_pad_sessions SET status='expired' WHERE id=? AND status='pending'")
            ->execute([(int)$row['id']]);
        return null;
    }
    return [
        'id' => (int)$row['id'],
        'signer_id' => (int)$row['signer_id'],
        'envelope_id' => (int)$row['envelope_id'],
        'kind' => (string)$row['kind'],
        'status' => (string)$row['status'],
        'created_at' => (string)$row['created_at'],
        'expires_at' => (string)$row['expires_at'],
        'signer_name' => (string)$row['signer_name'],
        'signer_email' => (string)$row['signer_email'],
        'envelope_title' => (string)$row['envelope_title'],
        'envelope_status' => (string)$row['envelope_status'],
    ];
}

/**
 * Complete a phone-pad session with the drawn PNG.
 *
 * Validates PNG magic bytes + IHDR chunk and the 2 MB cap, writes
 * sig-phone-<signerId>-<rand>.png into storage_dir() (basename only
 * is stored, matching signers.sig_file), then claims the session
 * with a compare-and-swap update so a token can complete once only.
 * The file is removed again if the claim loses a race or the link
 * expired in the meantime. Callers should still run the image
 * through the normal signature normalisation (blank/dot rejection,
 * trim) before adopting it, exactly as for a desktop-drawn pad.
 *
 * @return array{ok:bool,error:?string,sig_file:?string}
 */
function p4_phone_pad_complete(string $token, string $pngBinary): array
{
    $fail = static fn(string $e): array => ['ok' => false, 'error' => $e, 'sig_file' => null];
    $session = p4_phone_pad_lookup($token);
    if ($session === null) return $fail('This link is invalid, already used, or expired. Ask for a new code.');
    $size = strlen($pngBinary);
    if ($size > P4_PHONE_PAD_MAX_BYTES) return $fail('Signature image is too large (max 2 MB).');
    if ($size < 33
        || substr($pngBinary, 0, 8) !== "\x89PNG\r\n\x1a\n"
        || substr($pngBinary, 12, 4) !== 'IHDR') {
        return $fail('Signature image is not a valid PNG.');
    }

    $dir = function_exists('storage_dir') ? storage_dir() : __DIR__ . '/storage';
    if (!is_dir($dir)) @mkdir($dir, 0770, true);
    $name = 'sig-phone-' . $session['signer_id'] . '-' . bin2hex(random_bytes(8)) . '.png';
    $path = rtrim($dir, '/') . '/' . $name;
    if (@file_put_contents($path, $pngBinary, LOCK_EX) !== $size) {
        @unlink($path);
        return $fail('Could not save the signature. Please try again.');
    }
    @chmod($path, 0600);

    $ts = p4__now();
    $st = db()->prepare("UPDATE phone_pad_sessions
        SET status='done', sig_file=?, completed_at=?
        WHERE id=? AND status='pending' AND expires_at>?");
    $st->execute([$name, $ts, $session['id'], $ts]);
    if ($st->rowCount() < 1) {
        @unlink($path);
        return $fail('This link is invalid, already used, or expired. Ask for a new code.');
    }

    p4__audit($session['envelope_id'], 'phone_pad_signature',
        $session['signer_name'] . ' <' . $session['signer_email'] . '> captured ' . $session['kind'] . ' on a phone pad');
    return ['ok' => true, 'error' => null, 'sig_file' => $name];
}

/**
 * Desktop polling: latest session state for this signer + kind.
 * status is 'none' when no session was ever created. A pending
 * session past its expiry is reported (and marked) 'expired'.
 *
 * @return array{status:string,sig_file:?string,expires_at:?string,completed_at:?string}
 */
function p4_phone_pad_poll(int $envId, int $signerId, string $kind): array
{
    p4__ensure();
    $st = db()->prepare('SELECT * FROM phone_pad_sessions
        WHERE envelope_id=? AND signer_id=? AND kind=? ORDER BY id DESC LIMIT 1');
    $st->execute([$envId, $signerId, $kind]);
    $row = $st->fetch();
    if (!$row) return ['status' => 'none', 'sig_file' => null, 'expires_at' => null, 'completed_at' => null];
    $status = (string)$row['status'];
    if ($status === 'pending' && (string)$row['expires_at'] <= p4__now()) {
        db()->prepare("UPDATE phone_pad_sessions SET status='expired' WHERE id=? AND status='pending'")
            ->execute([(int)$row['id']]);
        $status = 'expired';
    }
    return [
        'status' => $status,
        'sig_file' => $status === 'done' && $row['sig_file'] !== null ? (string)$row['sig_file'] : null,
        'expires_at' => (string)$row['expires_at'],
        'completed_at' => $row['completed_at'] === null ? null : (string)$row['completed_at'],
    ];
}

/**
 * Take the captured sig_file exactly once: returns the basename and
 * clears it from the session, so a second call returns null. The
 * file itself is kept; the caller adopts it (e.g. as the signer's
 * sig_file / initials_file) or deletes it if the signer redraws.
 */
function p4_phone_pad_consume(int $envId, int $signerId, string $kind): ?string
{
    p4__ensure();
    $st = db()->prepare("SELECT id, sig_file FROM phone_pad_sessions
        WHERE envelope_id=? AND signer_id=? AND kind=? AND status='done' AND sig_file IS NOT NULL
        ORDER BY id DESC LIMIT 1");
    $st->execute([$envId, $signerId, $kind]);
    $row = $st->fetch();
    if (!$row) return null;
    $upd = db()->prepare('UPDATE phone_pad_sessions SET sig_file=NULL WHERE id=? AND sig_file=?');
    $upd->execute([(int)$row['id'], (string)$row['sig_file']]);
    return $upd->rowCount() >= 1 ? (string)$row['sig_file'] : null;
}

/* ------------------------------------------------------------------ */
/* 4. Evidence                                                         */
/* ------------------------------------------------------------------ */

/**
 * Audit rows for an envelope, oldest first. The real table is
 * `audit`; `audit_log` is tried as a fallback for other installs.
 * Returns [] when neither exists. Optional columns (detail,
 * created_at) are read defensively.
 */
function p4__audit_rows(int $envId): array
{
    foreach (['audit', 'audit_log'] as $table) {
        try {
            $st = db()->prepare("SELECT * FROM $table WHERE envelope_id=? ORDER BY id ASC");
            $st->execute([$envId]);
            return $st->fetchAll();
        } catch (Throwable $ex) {
            continue;
        }
    }
    return [];
}

/**
 * One evidence card per signer who has signed: identity, timing,
 * signature type, consent version (when the column exists), and
 * that signer's viewed / consent / signed / delegated audit events.
 * Audit details carry "Name <email>", so events are matched on the
 * signer's email in PHP (no LIKE escaping differences between
 * SQLite and MySQL). A delegation event names both parties, so it
 * appears on both cards, which is correct.
 */
function p4_signature_id_cards(int $envId): array
{
    $st = db()->prepare('SELECT * FROM signers WHERE envelope_id=?');
    $st->execute([$envId]);
    $signers = $st->fetchAll();
    usort($signers, static function (array $a, array $b): int {
        $oa = isset($a['ord']) ? (int)$a['ord'] : 0;
        $ob = isset($b['ord']) ? (int)$b['ord'] : 0;
        return $oa !== $ob ? $oa <=> $ob : (int)$a['id'] <=> (int)$b['id'];
    });

    $wanted = ['viewed' => true, 'consent' => true, 'signed' => true, 'delegated' => true];
    $events = [];
    foreach (p4__audit_rows($envId) as $r) {
        $event = (string)($r['event'] ?? '');
        if (!isset($wanted[$event])) continue;
        $events[] = [
            'event' => $event,
            'detail' => (string)($r['detail'] ?? ''),
            'created_at' => isset($r['created_at']) && $r['created_at'] !== null ? (string)$r['created_at'] : null,
        ];
    }

    $cards = [];
    foreach ($signers as $s) {
        $signedAt = isset($s['signed_at']) && $s['signed_at'] !== null && $s['signed_at'] !== ''
            ? (string)$s['signed_at'] : null;
        if ((string)($s['status'] ?? '') !== 'signed' && $signedAt === null) continue;
        $email = (string)($s['email'] ?? '');
        $mine = [];
        foreach ($events as $ev) {
            if ($email !== '' && stripos($ev['detail'], $email) !== false) $mine[] = $ev;
        }
        $opt = static fn(string $k): ?string =>
            isset($s[$k]) && $s[$k] !== null && $s[$k] !== '' ? (string)$s[$k] : null;
        $cards[] = [
            'signer_id' => (int)$s['id'],
            'name' => (string)($s['name'] ?? ''),
            'email' => $email,
            'status' => (string)($s['status'] ?? ''),
            'signed_at' => $signedAt,
            'sig_type' => $opt('sig_type'),
            'consent_version' => $opt('consent_version'),
            'consent_at' => $opt('consent_at'),
            'meaning' => $opt('meaning'),
            'viewed_at' => $opt('viewed_at'),
            'delegated_from' => $opt('delegated_from'),
            'ip' => $opt('ip'),
            'events' => $mine,
        ];
    }
    return $cards;
}

/**
 * Plain-text lines for an in-flight (not yet completed) envelope
 * certificate: what exists so far, who has and has not signed, and
 * how many hash-chained audit events back it. Wording is honest
 * that this is interim evidence, not the final certificate.
 */
function p4_interim_certificate_lines(int $envId): array
{
    $st = db()->prepare('SELECT * FROM envelopes WHERE id=?');
    $st->execute([$envId]);
    $env = $st->fetch();
    if (!$env) return ['Interim certificate', '', 'Envelope #' . $envId . ' was not found.'];

    $org = function_exists('org_name') ? org_name() : 'Document signing';
    $lines = [
        'Interim certificate - ' . $org,
        'This is an interim record for an envelope that is still in flight.',
        'It is not the final certificate and does not prove the document is fully signed.',
        '',
        'Envelope #' . (int)$env['id'] . ': ' . (string)($env['title'] ?? ''),
        'Status: ' . (string)($env['status'] ?? ''),
        'Created: ' . (string)($env['created_at'] ?? '-') . ' UTC',
    ];
    if (!empty($env['expires_at'])) $lines[] = 'Expires: ' . (string)$env['expires_at'] . ' UTC';
    if (!empty($env['sha256'])) $lines[] = 'Original document SHA-256: ' . (string)$env['sha256'];
    $lines[] = '';
    $lines[] = 'Signers so far:';

    $st = db()->prepare('SELECT * FROM signers WHERE envelope_id=?');
    $st->execute([$envId]);
    $signers = $st->fetchAll();
    usort($signers, static function (array $a, array $b): int {
        $oa = isset($a['ord']) ? (int)$a['ord'] : 0;
        $ob = isset($b['ord']) ? (int)$b['ord'] : 0;
        return $oa !== $ob ? $oa <=> $ob : (int)$a['id'] <=> (int)$b['id'];
    });
    if (!$signers) $lines[] = '  (no signers recorded)';
    foreach ($signers as $s) {
        $line = '  - ' . (string)($s['name'] ?? '') . ' <' . (string)($s['email'] ?? '') . '>: '
            . (string)($s['status'] ?? '');
        if (!empty($s['signed_at'])) $line .= ', signed ' . (string)$s['signed_at'] . ' UTC';
        if (!empty($s['sig_type'])) $line .= ' (' . (string)$s['sig_type'] . ')';
        $lines[] = $line;
    }

    $auditRows = p4__audit_rows($envId);
    $lines[] = '';
    $lines[] = 'Audit trail: ' . count($auditRows) . ' hash-chained event(s) recorded so far.';
    if ($auditRows) {
        $first = $auditRows[0];
        $last = $auditRows[count($auditRows) - 1];
        if (!empty($first['created_at'])) $lines[] = '  First event: ' . (string)$first['created_at'] . ' UTC (' . (string)($first['event'] ?? '') . ')';
        if (!empty($last['created_at'])) $lines[] = '  Latest event: ' . (string)$last['created_at'] . ' UTC (' . (string)($last['event'] ?? '') . ')';
    }
    if (function_exists('audit_chain_ok')) {
        try {
            $lines[] = '  Hash chain check: ' . (audit_chain_ok($envId) ? 'passed' : 'FAILED - investigate before relying on this record');
        } catch (Throwable $ex) {
            $lines[] = '  Hash chain check: could not be run';
        }
    }
    $lines[] = '';
    $lines[] = 'Generated: ' . p4__now() . ' UTC';
    $lines[] = 'Interim only - the final certificate is issued when the envelope completes.';
    $lines[] = 'This records a simple electronic signature process. It is not a qualified/PAdES trusted seal and is not legal advice.';
    return $lines;
}

/* ------------------------------------------------------------------ */
/* 5. Help content                                                     */
/* ------------------------------------------------------------------ */

/**
 * Written help guides, grouped by area (Send, Prepare, Sign,
 * Templates, Evidence). Each topic: slug, title, group, role
 * ('sender' or 'signer' - who the guide is for), minutes (rough
 * reading/doing time), steps (plain language, one action each),
 * tip (one short pointer). No emojis.
 */
function p4_help_topics(): array
{
    return [
        /* ---- Send ---- */
        [
            'slug' => 'send-first-envelope', 'group' => 'Send', 'role' => 'sender', 'minutes' => 3,
            'title' => 'Send your first document for signing',
            'steps' => [
                'Choose New envelope and upload the PDF you want signed.',
                'Add each signer with their name and email address.',
                'Place a signature field for every signer on the document.',
                'Check the title and message, then choose Send.',
                'Each signer gets an email with their own private signing link.',
            ],
            'tip' => 'Send a test envelope to your own email first, so you see exactly what signers see.',
        ],
        [
            'slug' => 'signing-order', 'group' => 'Send', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Set the signing order',
            'steps' => [
                'When adding signers, put people who must sign first in an earlier group.',
                'Signers in the same group are invited at the same time.',
                'The next group is only invited after everyone before them has signed.',
                'Use one group for everyone when order does not matter; it is faster.',
            ],
            'tip' => 'A common pattern: the other party signs first, then your own approver signs last.',
        ],
        [
            'slug' => 'reminders-and-expiry', 'group' => 'Send', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Reminders, deadlines and expiry',
            'steps' => [
                'Open the envelope and check its status: sent, viewed, signed or completed.',
                'Use Remind to email a signer who has not signed yet.',
                'Set a deadline when the document must be signed by a certain date.',
                'If a link expires, send a fresh link from the envelope page; the old one stops working.',
            ],
            'tip' => 'Remind once, then ask the signer directly. Repeated reminders land in spam folders.',
        ],
        [
            'slug' => 'answer-signer-questions', 'group' => 'Send', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Answer a signer question',
            'steps' => [
                'Open the envelope. A badge shows how many signer comments are unread.',
                'Read the question in that signer thread. Only you and that signer can see it.',
                'Reply in the same thread so the answer stays with the document.',
                'If the document itself is wrong, void the envelope and send a corrected one instead of editing it mid-flight.',
            ],
            'tip' => 'Other signers never see each other\'s questions or your replies to them.',
        ],
        /* ---- Prepare ---- */
        [
            'slug' => 'place-fields', 'group' => 'Prepare', 'role' => 'sender', 'minutes' => 4,
            'title' => 'Place fields on the document',
            'steps' => [
                'Pick the signer, then pick a field type: signature, initials, date, text or checkbox.',
                'Click or drag on the page to place the field where it belongs.',
                'Repeat for every signer. Each signer only fills their own fields.',
                'Mark a field optional only when it is truly safe to leave blank.',
                'Preview the document as each signer before you send.',
            ],
            'tip' => 'Leave a little space around signature fields; a cramped box makes a cramped signature.',
        ],
        [
            'slug' => 'prepare-checklist', 'group' => 'Prepare', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Pre-send checklist',
            'steps' => [
                'Names and email addresses are spelled correctly.',
                'Every signer has at least one signature field.',
                'Dates, amounts and names inside the PDF are final.',
                'The signing order matches how the deal should flow.',
                'You know who gets a copy when it completes.',
            ],
            'tip' => 'Fixing a typo after sending means voiding and resending, so one slow check beats two sends.',
        ],
        /* ---- Sign ---- */
        [
            'slug' => 'sign-a-document', 'group' => 'Sign', 'role' => 'signer', 'minutes' => 2,
            'title' => 'Sign a document you were sent',
            'steps' => [
                'Open the signing link in your email. Do not forward it; it is personal to you.',
                'Read the document and agree to sign electronically.',
                'Adopt your signature: draw it, type it, or upload an image of it.',
                'Fill every field marked for you, then choose Finish.',
                'You will get a copy of the completed document by email.',
            ],
            'tip' => 'If something in the document looks wrong, ask the sender a question instead of signing anyway.',
        ],
        [
            'slug' => 'sign-on-your-phone', 'group' => 'Sign', 'role' => 'signer', 'minutes' => 2,
            'title' => 'Draw your signature on your phone',
            'steps' => [
                'On the signing page, choose the option to sign on your phone.',
                'Scan the QR code with your phone camera, or open the link shown.',
                'Draw your signature with your finger on the phone screen.',
                'Tap Done on the phone. The signature appears on your computer automatically.',
                'The phone link works once and expires after 15 minutes. Ask for a new code if it runs out.',
            ],
            'tip' => 'A fingertip on glass works better than a fingernail. Slow, large strokes read best.',
        ],
        [
            'slug' => 'ask-a-question', 'group' => 'Sign', 'role' => 'signer', 'minutes' => 1,
            'title' => 'Ask the sender a question before signing',
            'steps' => [
                'On the signing page, open the comments or questions area.',
                'Write your question and send it. Only the sender can see it.',
                'Wait for the reply in the same thread before you sign.',
                'If the document changes, the sender will void it and send a new one.',
            ],
            'tip' => 'Asking first is always better than signing something you are unsure about.',
        ],
        [
            'slug' => 'delegate-or-decline', 'group' => 'Sign', 'role' => 'signer', 'minutes' => 2,
            'title' => 'Pass it to someone else, or decline',
            'steps' => [
                'If you are not the right person, use the assign or delegate option if it is offered.',
                'Enter the correct person name and email. They get their own link.',
                'If you will not sign at all, choose Decline and give a short reason.',
                'Declining stops the envelope, so the sender knows to fix and resend.',
            ],
            'tip' => 'Never sign on behalf of someone else with your own link; delegate it instead.',
        ],
        /* ---- Templates ---- */
        [
            'slug' => 'create-template', 'group' => 'Templates', 'role' => 'sender', 'minutes' => 4,
            'title' => 'Create a reusable template',
            'steps' => [
                'Upload a document you send often, such as a standard agreement.',
                'Add roles instead of people, for example Client and Manager.',
                'Place fields for each role once, in the right spots.',
                'Save the template with a clear name.',
                'Next time, start from the template and only fill in names and emails.',
            ],
            'tip' => 'Templates pay off from the second use. Start with the document you send most.',
        ],
        [
            'slug' => 'send-from-template', 'group' => 'Templates', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Send from a template',
            'steps' => [
                'Choose the template and start a new envelope from it.',
                'Assign a real person to every role.',
                'Adjust the title and message for this recipient.',
                'Send. The fields are already placed, so there is nothing to drag.',
            ],
            'tip' => 'Check the document version in the template after any policy change.',
        ],
        /* ---- API ---- */
        [
            'slug' => 'api-guide', 'group' => 'API', 'role' => 'sender', 'minutes' => 3,
            'title' => 'Use the API',
            'steps' => [
                'An administrator creates an API key on the API keys page and copies it once; keys are stored hashed and cannot be shown again.',
                'Send the key as Authorization: Bearer <key> or X-Api-Key: <key> to api.php. Read keys can only read; write keys can create and send; admin keys also cover destructive operations.',
                'Create an envelope with a multipart POST to api.php (pdf, title, signers_json, fields_json), or from a template with action=template_envelope.',
                'Check status with GET api.php?id=<envelope id>, list envelopes with action=list, and download files with action=files.',
                'Templates, direct links, bulk send, comments, attachments, field detection, saved fills and verify-by-hash are all available as api.php actions.',
                'The machine-readable description is at api.php?action=openapi. The full written guide is docs/API.md in the project files.',
                'Webhooks POST JSON events such as envelope.sent and envelope.completed to your endpoint, signed with X-Signature: sha256=HMAC when a secret is set.',
                'Rotate a key from the API keys page if it may have leaked; rotation revokes the old key immediately and shows the new one once.',
            ],
            'tip' => 'Use an Idempotency-Key header on create and send calls so a retried request cannot create duplicates.',
        ],
        /* ---- Evidence ---- */
        [
            'slug' => 'completion-certificate', 'group' => 'Evidence', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Read the completion certificate',
            'steps' => [
                'Open a completed envelope and download the certificate.',
                'It lists every signer, when they signed, and how they signed.',
                'It shows the document hash, so you can prove the file was not changed.',
                'Keep the signed PDF and certificate together in your records.',
            ],
            'tip' => 'The certificate is the evidence. The signed PDF alone does not show who signed or when.',
        ],
        [
            'slug' => 'audit-trail', 'group' => 'Evidence', 'role' => 'sender', 'minutes' => 3,
            'title' => 'Understand the audit trail',
            'steps' => [
                'Every step is recorded: sent, viewed, consent given, signed, completed.',
                'Each record is linked to the one before it with a hash, like a chain.',
                'If an old record were edited, the chain would no longer check out.',
                'Use the trail to answer who did what, and when, in UTC.',
            ],
            'tip' => 'Times are stored in UTC. Convert before comparing with local email timestamps.',
        ],
        [
            'slug' => 'interim-certificate', 'group' => 'Evidence', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Check progress with an interim certificate',
            'steps' => [
                'Open an envelope that is still waiting on signers.',
                'The interim certificate shows who has signed so far and who has not.',
                'It also counts the audit events recorded up to now.',
                'It is a progress snapshot only. The final certificate comes at completion.',
            ],
            'tip' => 'Share an interim certificate to show progress, never as proof of a finished agreement.',
        ],
        /* ---- Fill ---- */
        [
            'slug' => 'fill-a-form-yourself', 'group' => 'Fill', 'role' => 'sender', 'minutes' => 2,
            'title' => 'Fill a form yourself',
            'steps' => [
                'Choose Fill a form and open a PDF form or a photo of a paper form.',
                'Tap each box or line to type, tick, add the date, sign or add a photo.',
                'Choose Finish when you are done.',
                'Download filled form saves it to your device only. Nothing is uploaded.',
                'Share filled form sends it using another app on your device.',
                'Save a copy here stores it in your account with an audit record, so you can find it later.',
            ],
            'tip' => 'People you send a document to for signing never see these choices. They just fill their fields, sign and finish.',
        ],
    ];
}

/** One help topic by slug, or null when the slug is unknown. */
function p4_help_topic(string $slug): ?array
{
    foreach (p4_help_topics() as $topic) {
        if ($topic['slug'] === $slug) return $topic;
    }
    return null;
}
