<?php
declare(strict_types=1);

/*
 * HankoSign v6: session listing/revocation + webhook-secret encryption.
 *
 * Standalone module: no dependency on lib.php at include time. It uses
 * cfg() / setting() / csrf_field() only when they exist (the app defines
 * them), so it can be unit-tested with plain PDO + stubs.
 *
 * SESSIONS
 * --------
 * PHP's native session remains the credential; this table is a registry
 * keyed by SHA-256(session_id) so a database leak does not leak usable
 * session ids, and so a session can be revoked server-side (the next
 * current_user() check rejects it immediately).
 *
 *  - Register AFTER session_regenerate_id(true) at every login path,
 *    with the FINAL session_id(). Registering before regeneration would
 *    register an id that is immediately destroyed.
 *  - expires_at is an ABSOLUTE cap from login (default 30 days, see
 *    v6_session_default_ttl()). Idle timeout stays where it already is:
 *    $_SESSION['last_activity'] + setting('session_timeout_minutes')
 *    in current_user(). Touch does not extend expires_at.
 *  - Unknown session ids (never registered: pre-v6 logins, a missed
 *    login path, a forged uid) are rejected when enforcement is on.
 *    Enforcement resolution: explicit argument >
 *    setting('session_registry_enforce') ('1'/'0', emergency rollback
 *    switch) > cfg()['session_registry_enforce'] > default ON.
 *    Revoked/expired rows are rejected regardless of enforcement.
 *  - IP is truncated before storage (IPv4 last octet zeroed, IPv6 to
 *    /64) and the user agent to 160 chars: enough to recognise a
 *    device, not a tracking record.
 *
 * WEBHOOK SECRETS
 * ---------------
 * AES-256-GCM, same shape as the v5 TOTP pattern
 * (v5_guards_totp.php) but a distinct AAD so ciphertexts cannot be
 * swapped between the TOTP and webhook columns.
 * Format: enc:v1:base64(iv[12] || tag[16] || ciphertext)
 * (decrypt also accepts the base64url spelling).
 *
 * Key resolution (first non-empty wins; a configured-but-invalid key
 * fails closed instead of silently falling through to a weaker one):
 *   current:  env HANKOSIGN_WEBHOOK_ENCRYPTION_KEY
 *             cfg webhook_encryption_key
 *             env HANKOSIGN_TOTP_ENCRYPTION_KEY
 *             cfg totp_encryption_key
 *   previous: same with _PREVIOUS / *_previous (rotation window only)
 * Keys are base64/base64url/hex of 32 random bytes (or raw 32 bytes).
 *
 *  - v6_secret_encrypt() throws when no valid key is configured; it
 *    never returns plaintext. It is idempotent: an already-encrypted
 *    value passes through unchanged, so copy paths (api_keys ->
 *    envelopes -> webhook_deliveries) can wrap blindly without
 *    double-encrypting. Corollary: a user-chosen secret that literally
 *    starts with "enc:v1:" is treated as ciphertext, not plaintext.
 *  - v6_secret_store_value() is the write-path helper: null/empty ->
 *    null, encrypted -> unchanged, plaintext -> encrypted. The one
 *    exception mirrors v5_totp_store_value(): when NO key is configured
 *    anywhere it returns the plaintext (legacy install), so deploying
 *    the code before setting a key does not break envelope creation.
 *    Encryption at rest therefore starts when the key is set; run
 *    v6_webhook_secrets_migrate() then to encrypt existing rows.
 *  - v6_webhook_secret_for_signing() is the read-path helper:
 *    plaintext passes through (pre-migration rows), ciphertext is
 *    decrypted, and an undecryptable ciphertext returns null so the
 *    caller fails the delivery instead of signing with ciphertext or
 *    sending unsigned.
 *  - Stored columns are VARCHAR(255) today; an encrypted 255-char
 *    secret is ~385 chars and MySQL would truncate/destroy it.
 *    v6_webhook_secrets_migrate() widens the columns to VARCHAR(1024)
 *    first (MySQL only; SQLite needs nothing), and plaintext secrets
 *    are capped at 700 bytes here.
 */

const V6_SECRET_ENC_PREFIX = 'enc:v1:';
const V6_SECRET_ENC_AAD = 'hankosign:webhook_secret:v1';
const V6_SECRET_MAX_PLAIN_BYTES = 700;
const V6_SESSION_TOUCH_THROTTLE_SECONDS = 60;
const V6_SESSION_DEFAULT_TTL_SECONDS = 2592000; // 30 days, absolute cap
const V6_SESSION_REVOKED_KEEP_SECONDS = 2592000; // revoked rows kept 30d for the list/audit, then pruned

/* ===================================================================== */
/* Small shared helpers                                                  */
/* ===================================================================== */

function v6_sessions_e($v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function v6_sessions_csrf_field(): string
{
    if (function_exists('csrf_field')) {
        return csrf_field();
    }
    // Standalone fallback (tests / non-app embedding). The app always
    // defines csrf_field(); never rely on this in production wiring.
    $t = '';
    if (session_status() === PHP_SESSION_ACTIVE) {
        if (empty($_SESSION['csrf']) || !is_string($_SESSION['csrf'])) {
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
        }
        $t = $_SESSION['csrf'];
    }
    return '<input type="hidden" name="csrf" value="' . v6_sessions_e($t) . '">';
}

function v6_sessions_driver(PDO $pdo): string
{
    try {
        return strtolower((string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME));
    } catch (Throwable $ex) {
        return '';
    }
}

function v6_sessions_table_exists(PDO $pdo, string $table): bool
{
    try {
        if (v6_sessions_driver($pdo) === 'mysql') {
            $st = $pdo->prepare('SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?');
            $st->execute([$table]);
            return (bool)$st->fetch();
        }
        $st = $pdo->prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?");
        $st->execute([$table]);
        return (bool)$st->fetch();
    } catch (Throwable $ex) {
        return false;
    }
}

/** @return string[] lower-cased column names, [] when unknown/missing */
function v6_sessions_columns(PDO $pdo, string $table): array
{
    try {
        if (v6_sessions_driver($pdo) === 'mysql') {
            $st = $pdo->prepare('SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?');
            $st->execute([$table]);
            return array_map(static fn($r) => strtolower((string)$r['COLUMN_NAME']), $st->fetchAll(PDO::FETCH_ASSOC));
        }
        // $table only ever comes from the fixed target list below.
        $rows = $pdo->query('PRAGMA table_info(' . $table . ')')->fetchAll(PDO::FETCH_ASSOC);
        return array_map(static fn($r) => strtolower((string)$r['name']), $rows);
    } catch (Throwable $ex) {
        return [];
    }
}

/* ===================================================================== */
/* Sessions: schema                                                      */
/* ===================================================================== */

function v6_sessions_ensure_schema(PDO $pdo): void
{
    $mysql = v6_sessions_driver($pdo) === 'mysql';
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS user_sessions ("
        . "id $id, "
        . "session_hash VARCHAR(64) NOT NULL UNIQUE, "
        . "user_id INT NOT NULL, "
        . "created_at VARCHAR(32) NOT NULL, "
        . "last_seen_at VARCHAR(32) NOT NULL, "
        . "expires_at VARCHAR(32) NOT NULL, "
        . "ip_trunc VARCHAR(45) NULL, "
        . "ua_trunc VARCHAR(160) NULL, "
        . "revoked_at VARCHAR(32) NULL"
        . ")$eng"
    );
    foreach ([
        'idx_user_sessions_user' => 'user_sessions (user_id, last_seen_at)',
        'idx_user_sessions_expires' => 'user_sessions (expires_at)',
    ] as $name => $on) {
        try {
            // MySQL has no CREATE INDEX IF NOT EXISTS.
            $pdo->exec($mysql ? "CREATE INDEX $name ON $on" : "CREATE INDEX IF NOT EXISTS $name ON $on");
        } catch (Throwable $ex) {
            // Duplicate index is expected on re-run (MySQL); anything else
            // is an optimisation loss, never a reason to 500 a login.
            if (!preg_match('/duplicate|already exists/i', $ex->getMessage())) {
                error_log('HankoSign v6 session index ' . $name . ': ' . $ex->getMessage());
            }
        }
    }
}

/** Ensure once per PDO handle so per-request touch does not run DDL checks. */
function v6_sessions_ensure_once(PDO $pdo): void
{
    static $done = [];
    $key = spl_object_id($pdo);
    if (isset($done[$key])) {
        return;
    }
    v6_sessions_ensure_schema($pdo);
    $done[$key] = true;
}

/* ===================================================================== */
/* Sessions: truncation + hashing                                        */
/* ===================================================================== */

function v6_session_hash(string $sessionId): string
{
    return hash('sha256', $sessionId);
}

/**
 * Truncate an IP for storage/display: IPv4 last octet zeroed
 * (203.0.113.87 -> 203.0.113.0), IPv6 to its /64 prefix
 * (2001:db8:85a3:8d3:1319:8a2e:370:7348 -> 2001:db8:85a3:8d3::).
 * IPv4-mapped IPv6 is truncated as IPv4. Anything unparseable
 * (including lib.php ip()'s 'cli') becomes null.
 */
function v6_session_truncate_ip(string $ip): ?string
{
    $ip = trim($ip);
    if ($ip === '') {
        return null;
    }
    $ip = explode('%', $ip, 2)[0]; // strip IPv6 zone id
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $parts = explode('.', $ip);
        $parts[3] = '0';
        return implode('.', $parts);
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $bin = inet_pton($ip); // PHP: inet_pton(address) only, no family arg
        if ($bin === false || strlen($bin) !== 16) {
            return null;
        }
        // ::ffff:a.b.c.d — the /64 would collapse every mapped address
        // to ::, so truncate the embedded IPv4 instead.
        if (substr($bin, 0, 10) === str_repeat("\0", 10) && substr($bin, 10, 2) === "\xff\xff") {
            return ord($bin[12]) . '.' . ord($bin[13]) . '.' . ord($bin[14]) . '.0';
        }
        $trunc = substr($bin, 0, 8) . str_repeat("\0", 8);
        $out = inet_ntop($trunc); // PHP: inet_ntop(address) only
        return $out === false ? null : substr($out, 0, 45);
    }
    return null;
}

function v6_session_truncate_ua(string $ua): ?string
{
    $ua = trim((string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', $ua));
    if ($ua === '') {
        return null;
    }
    return function_exists('mb_substr') ? mb_substr($ua, 0, 160, 'UTF-8') : substr($ua, 0, 160);
}

/** Absolute session lifetime for register calls: cfg override, else 30 days. */
function v6_session_default_ttl(): int
{
    if (function_exists('cfg')) {
        try {
            $c = cfg();
            if (isset($c['session_registry_ttl_seconds']) && (int)$c['session_registry_ttl_seconds'] > 0) {
                return min(366 * 86400, (int)$c['session_registry_ttl_seconds']);
            }
        } catch (Throwable $ex) {
            // fall through to default
        }
    }
    return V6_SESSION_DEFAULT_TTL_SECONDS;
}

/**
 * Whether unknown (unregistered) session ids are rejected.
 * setting('session_registry_enforce') is the emergency rollback switch:
 * '0' lets pre-v6 / missed-path sessions live until they log in again
 * (revoked and expired rows are still rejected). Default ON.
 */
function v6_session_enforcement_enabled(): bool
{
    if (function_exists('setting')) {
        try {
            $v = setting('session_registry_enforce', '');
            if ($v === '0') {
                return false;
            }
            if ($v === '1') {
                return true;
            }
        } catch (Throwable $ex) {
            // fall through
        }
    }
    if (function_exists('cfg')) {
        try {
            $c = cfg();
            if (array_key_exists('session_registry_enforce', $c)) {
                return !empty($c['session_registry_enforce']);
            }
        } catch (Throwable $ex) {
            // fall through
        }
    }
    return true;
}

/* ===================================================================== */
/* Sessions: register / touch / list / revoke / prune                    */
/* ===================================================================== */

/**
 * Register (or refresh) a session after login. Call AFTER
 * session_regenerate_id(true) with the final session_id().
 * Re-registering the same id (e.g. re-login) resets revocation and
 * expiry and rebinds it to $userId. $ttlSeconds <= 0 creates an
 * already-expired row (integration should pass v6_session_default_ttl()).
 * Only the SHA-256 of the session id is stored, never the raw id.
 */
function v6_session_register(PDO $pdo, int $userId, string $sessionId, string $ip, string $ua, int $ttlSeconds): void
{
    if ($userId <= 0 || $sessionId === '') {
        throw new InvalidArgumentException('v6_session_register needs a user id and a session id.');
    }
    v6_sessions_ensure_once($pdo);
    $nowTs = time();
    $now = gmdate('Y-m-d H:i:s', $nowTs);
    $expires = gmdate('Y-m-d H:i:s', $nowTs + $ttlSeconds);
    $hash = v6_session_hash($sessionId);
    $ipTrunc = v6_session_truncate_ip($ip);
    $uaTrunc = v6_session_truncate_ua($ua);
    if (v6_sessions_driver($pdo) === 'mysql') {
        $pdo->prepare(
            'INSERT INTO user_sessions (session_hash,user_id,created_at,last_seen_at,expires_at,ip_trunc,ua_trunc,revoked_at)'
            . ' VALUES (?,?,?,?,?,?,?,NULL)'
            . ' ON DUPLICATE KEY UPDATE user_id=VALUES(user_id), created_at=VALUES(created_at),'
            . ' last_seen_at=VALUES(last_seen_at), expires_at=VALUES(expires_at),'
            . ' ip_trunc=VALUES(ip_trunc), ua_trunc=VALUES(ua_trunc), revoked_at=NULL'
        )->execute([$hash, $userId, $now, $now, $expires, $ipTrunc, $uaTrunc]);
    } else {
        $pdo->prepare(
            'INSERT INTO user_sessions (session_hash,user_id,created_at,last_seen_at,expires_at,ip_trunc,ua_trunc,revoked_at)'
            . ' VALUES (?,?,?,?,?,?,?,NULL)'
            . ' ON CONFLICT(session_hash) DO UPDATE SET user_id=excluded.user_id, created_at=excluded.created_at,'
            . ' last_seen_at=excluded.last_seen_at, expires_at=excluded.expires_at,'
            . ' ip_trunc=excluded.ip_trunc, ua_trunc=excluded.ua_trunc, revoked_at=NULL'
        )->execute([$hash, $userId, $now, $now, $expires, $ipTrunc, $uaTrunc]);
    }
}

/**
 * Enforcement point for current_user(). Returns false when the session
 * is revoked, expired, bound to a different user than
 * $expectedUserId (when given), or unknown while enforcement is on.
 * Updates last_seen_at at most once per
 * V6_SESSION_TOUCH_THROTTLE_SECONDS so current_user() (called several
 * times per page) does not write on every request.
 */
function v6_session_touch_and_check(PDO $pdo, string $sessionId, ?int $expectedUserId = null, ?bool $enforceUnknown = null): bool
{
    if ($sessionId === '') {
        return false;
    }
    v6_sessions_ensure_once($pdo);
    $st = $pdo->prepare('SELECT * FROM user_sessions WHERE session_hash=?');
    $st->execute([v6_session_hash($sessionId)]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        $enforce = $enforceUnknown ?? v6_session_enforcement_enabled();
        return !$enforce;
    }
    if ($expectedUserId !== null && (int)$row['user_id'] !== $expectedUserId) {
        return false;
    }
    $nowTs = time();
    $now = gmdate('Y-m-d H:i:s', $nowTs);
    if (!empty($row['revoked_at'])) {
        return false;
    }
    if ((string)$row['expires_at'] <= $now) {
        return false;
    }
    $lastSeenTs = strtotime((string)$row['last_seen_at'] . ' UTC');
    if ($lastSeenTs === false || $lastSeenTs <= $nowTs - V6_SESSION_TOUCH_THROTTLE_SECONDS) {
        // CAS on revoked_at so a revoke racing this touch still wins
        // on the next request (and this write cannot resurrect it).
        $pdo->prepare('UPDATE user_sessions SET last_seen_at=? WHERE id=? AND revoked_at IS NULL')
            ->execute([$now, (int)$row['id']]);
    }
    return true;
}

/**
 * Own sessions only, newest activity first (max 100). The session hash
 * is never returned; the current session is marked is_current by
 * comparing hashes internally. Each row: id, user_id, created_at,
 * last_seen_at, expires_at, ip_trunc, ua_trunc, revoked_at,
 * is_current (bool), status ('active'|'revoked'|'expired').
 */
function v6_session_list(PDO $pdo, int $userId, ?string $currentSessionId = null): array
{
    v6_sessions_ensure_once($pdo);
    $st = $pdo->prepare('SELECT * FROM user_sessions WHERE user_id=? ORDER BY last_seen_at DESC, id DESC LIMIT 100');
    $st->execute([$userId]);
    $currentHash = ($currentSessionId !== null && $currentSessionId !== '') ? v6_session_hash($currentSessionId) : null;
    $now = gmdate('Y-m-d H:i:s');
    $out = [];
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $status = !empty($r['revoked_at']) ? 'revoked' : ((string)$r['expires_at'] <= $now ? 'expired' : 'active');
        $out[] = [
            'id' => (int)$r['id'],
            'user_id' => (int)$r['user_id'],
            'created_at' => (string)$r['created_at'],
            'last_seen_at' => (string)$r['last_seen_at'],
            'expires_at' => (string)$r['expires_at'],
            'ip_trunc' => $r['ip_trunc'] !== null ? (string)$r['ip_trunc'] : null,
            'ua_trunc' => $r['ua_trunc'] !== null ? (string)$r['ua_trunc'] : null,
            'revoked_at' => $r['revoked_at'] !== null ? (string)$r['revoked_at'] : null,
            'is_current' => $currentHash !== null && hash_equals((string)$r['session_hash'], $currentHash),
            'status' => $status,
        ];
    }
    return $out;
}

/**
 * Revoke one of the user's OWN sessions (IDOR-safe: the user_id is in
 * the WHERE clause, so another user's row id simply matches nothing).
 * Returns true only when a live row was newly revoked.
 */
function v6_session_revoke(PDO $pdo, int $userId, int $rowId): bool
{
    v6_sessions_ensure_once($pdo);
    $st = $pdo->prepare('UPDATE user_sessions SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL');
    $st->execute([gmdate('Y-m-d H:i:s'), $rowId, $userId]);
    return $st->rowCount() > 0;
}

/**
 * Revoke every other session of the user, keeping $currentSessionId.
 * If the current session was never registered this revokes all rows
 * (there is nothing to keep) — register the current session first.
 * Returns the number newly revoked.
 */
function v6_session_revoke_others(PDO $pdo, int $userId, string $currentSessionId): int
{
    v6_sessions_ensure_once($pdo);
    $st = $pdo->prepare('UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND session_hash<>? AND revoked_at IS NULL');
    $st->execute([gmdate('Y-m-d H:i:s'), $userId, v6_session_hash($currentSessionId)]);
    return $st->rowCount();
}

/** Admin: revoke all of a user's sessions. Returns number newly revoked. */
function v6_session_revoke_all_for_user(PDO $pdo, int $userId): int
{
    v6_sessions_ensure_once($pdo);
    $st = $pdo->prepare('UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL');
    $st->execute([gmdate('Y-m-d H:i:s'), $userId]);
    return $st->rowCount();
}

/** Logout hook: revoke the row for this PHP session id, whoever owns it. */
function v6_session_revoke_by_session_id(PDO $pdo, string $sessionId): bool
{
    if ($sessionId === '') {
        return false;
    }
    v6_sessions_ensure_once($pdo);
    $st = $pdo->prepare('UPDATE user_sessions SET revoked_at=? WHERE session_hash=? AND revoked_at IS NULL');
    $st->execute([gmdate('Y-m-d H:i:s'), v6_session_hash($sessionId)]);
    return $st->rowCount() > 0;
}

/**
 * Cron cleanup: delete expired rows, plus revoked rows older than
 * V6_SESSION_REVOKED_KEEP_SECONDS (kept briefly so the profile list
 * and any incident review can still see them). Returns rows deleted.
 */
function v6_session_prune(PDO $pdo): int
{
    v6_sessions_ensure_once($pdo);
    $nowTs = time();
    $st = $pdo->prepare('DELETE FROM user_sessions WHERE expires_at<? OR (revoked_at IS NOT NULL AND revoked_at<?)');
    $st->execute([
        gmdate('Y-m-d H:i:s', $nowTs),
        gmdate('Y-m-d H:i:s', $nowTs - V6_SESSION_REVOKED_KEEP_SECONDS),
    ]);
    return $st->rowCount();
}

/* ===================================================================== */
/* Sessions: HTML fragments                                              */
/* ===================================================================== */

/**
 * Profile-page fragment: own sessions with per-session revoke forms
 * and a revoke-others form. Forms POST back to the same page with
 * v6_action=revoke_session|revoke_other_sessions (+ session_row_id);
 * the coordinator's POST handler must csrf_check() first (see
 * swarm-v6/sessions-secrets.md). The current session gets no revoke
 * button — logging out is the way to end it.
 */
function v6_sessions_profile_html(PDO $pdo, array $user, string $currentSessionId): string
{
    $rows = v6_session_list($pdo, (int)($user['id'] ?? 0), $currentSessionId);
    $h = '<h2>Signed-in sessions</h2>'
        . '<p class="muted">Devices currently signed in to your account. IP addresses are truncated for privacy. '
        . 'Revoking a session signs that device out immediately. Times are UTC.</p>';
    if (!$rows) {
        return $h . '<p class="muted">No sessions recorded yet. Your current session is recorded when you next sign in.</p>';
    }
    $h .= '<div class="sd-table-wrap"><table><tr><th scope="col">Device / browser</th><th scope="col">IP (truncated)</th>'
        . '<th scope="col">Signed in</th><th scope="col">Last active</th><th scope="col">Expires</th>'
        . '<th scope="col">Status</th><th scope="col"><span class="sd-sr-only">Action</span></th></tr>';
    $otherActive = 0;
    foreach ($rows as $r) {
        if ($r['status'] === 'active' && !$r['is_current']) {
            $otherActive++;
        }
        $status = $r['is_current'] && $r['status'] === 'active'
            ? '<span class="badge">This device</span>'
            : '<span class="badge">' . v6_sessions_e(ucfirst($r['status'])) . '</span>';
        $action = '';
        if ($r['status'] === 'active' && !$r['is_current']) {
            $action = '<form method="post" style="display:inline">' . v6_sessions_csrf_field()
                . '<input type="hidden" name="v6_action" value="revoke_session">'
                . '<input type="hidden" name="session_row_id" value="' . (int)$r['id'] . '">'
                . '<button class="danger">Revoke</button></form>';
        }
        $h .= '<tr><td>' . v6_sessions_e($r['ua_trunc'] ?? 'Unknown device') . '</td>'
            . '<td>' . v6_sessions_e($r['ip_trunc'] ?? '-') . '</td>'
            . '<td>' . v6_sessions_e($r['created_at']) . '</td>'
            . '<td>' . v6_sessions_e($r['last_seen_at']) . '</td>'
            . '<td>' . v6_sessions_e($r['expires_at']) . '</td>'
            . '<td>' . $status . '</td><td>' . $action . '</td></tr>';
    }
    $h .= '</table></div>';
    if ($otherActive > 0) {
        $h .= '<form method="post">' . v6_sessions_csrf_field()
            . '<input type="hidden" name="v6_action" value="revoke_other_sessions">'
            . '<button class="danger">Sign out all other sessions (' . $otherActive . ')</button></form>';
    }
    return $h;
}

/**
 * Admin fragment: one row per user with active/total session counts,
 * last activity, and a revoke-all form (v6_action=revoke_all_sessions,
 * user_id). Caller must already require_admin() and csrf_check() the
 * POST. Users with no sessions are included when the users table
 * exists. Max 200 users, most active sessions first.
 */
function v6_sessions_admin_html(PDO $pdo): string
{
    v6_sessions_ensure_once($pdo);
    $now = gmdate('Y-m-d H:i:s');
    $rows = null;
    if (v6_sessions_table_exists($pdo, 'users')) {
        try {
            $st = $pdo->prepare(
                'SELECT u.id AS user_id, u.email AS email, u.name AS name,'
                . ' COUNT(s.id) AS total,'
                . ' SUM(CASE WHEN s.revoked_at IS NULL AND s.expires_at>? THEN 1 ELSE 0 END) AS active,'
                . ' MAX(s.last_seen_at) AS last_seen'
                . ' FROM users u LEFT JOIN user_sessions s ON s.user_id=u.id'
                . ' GROUP BY u.id, u.email, u.name'
                . ' ORDER BY active DESC, u.email ASC LIMIT 200'
            );
            $st->execute([$now]);
            $rows = $st->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $ex) {
            $rows = null; // fall through to sessions-only summary
        }
    }
    if ($rows === null) {
        $st = $pdo->prepare(
            'SELECT user_id, NULL AS email, NULL AS name, COUNT(*) AS total,'
            . ' SUM(CASE WHEN revoked_at IS NULL AND expires_at>? THEN 1 ELSE 0 END) AS active,'
            . ' MAX(last_seen_at) AS last_seen'
            . ' FROM user_sessions GROUP BY user_id ORDER BY active DESC, user_id ASC LIMIT 200'
        );
        $st->execute([$now]);
        $rows = $st->fetchAll(PDO::FETCH_ASSOC);
    }
    $h = '<h2>Signed-in sessions by user</h2>'
        . '<p class="muted">Revoking all sessions signs the user out everywhere immediately; they can sign in again '
        . 'unless the account is also disabled. Times are UTC.</p>';
    if (!$rows) {
        return $h . '<p class="muted">No users or sessions yet.</p>';
    }
    $h .= '<div class="sd-table-wrap"><table><tr><th scope="col">User</th><th scope="col">Active sessions</th>'
        . '<th scope="col">Recorded sessions</th><th scope="col">Last active</th>'
        . '<th scope="col"><span class="sd-sr-only">Action</span></th></tr>';
    foreach ($rows as $r) {
        $active = (int)($r['active'] ?? 0);
        $label = trim((string)($r['name'] ?? '')) !== ''
            ? (string)$r['name'] . ' <' . (string)($r['email'] ?? '') . '>'
            : (string)($r['email'] ?? ('User #' . (int)$r['user_id']));
        $action = $active > 0
            ? '<form method="post" style="display:inline">' . v6_sessions_csrf_field()
                . '<input type="hidden" name="v6_action" value="revoke_all_sessions">'
                . '<input type="hidden" name="user_id" value="' . (int)$r['user_id'] . '">'
                . '<button class="danger">Revoke all</button></form>'
            : '<span class="muted">-</span>';
        $h .= '<tr><td>' . v6_sessions_e($label) . '</td><td>' . $active . '</td>'
            . '<td>' . (int)($r['total'] ?? 0) . '</td>'
            . '<td>' . v6_sessions_e($r['last_seen'] ?? '-') . '</td><td>' . $action . '</td></tr>';
    }
    return $h . '</table></div>';
}

/* ===================================================================== */
/* Webhook secrets: key handling                                         */
/* ===================================================================== */

/** Parse a configured key: base64/base64url/hex of 32 bytes, or raw 32 bytes. */
function v6_secret_parse_key(?string $key): ?string
{
    if ($key === null) {
        return null;
    }
    $key = trim($key);
    if ($key === '' || stripos($key, 'CHANGE_ME') !== false) {
        return null;
    }
    if (strlen($key) === 32) {
        return $key;
    }
    if (preg_match('/^[0-9a-fA-F]{64}$/', $key)) {
        $raw = hex2bin($key);
        return $raw !== false && strlen($raw) === 32 ? $raw : null;
    }
    $decoded = base64_decode(strtr($key, '-_', '+/'), true);
    return $decoded !== false && strlen($decoded) === 32 ? $decoded : null;
}

/**
 * First non-empty configured key string for current/previous, in
 * webhook-then-TOTP fallback order. Null when nothing is configured.
 * A non-empty but invalid value is returned as-is so callers fail
 * closed rather than falling through to a different key.
 */
function v6_secret_configured_value(bool $previous = false): ?string
{
    $envNames = $previous
        ? ['HANKOSIGN_WEBHOOK_ENCRYPTION_KEY_PREVIOUS', 'HANKOSIGN_TOTP_ENCRYPTION_KEY_PREVIOUS']
        : ['HANKOSIGN_WEBHOOK_ENCRYPTION_KEY', 'HANKOSIGN_TOTP_ENCRYPTION_KEY'];
    $cfgKeys = $previous
        ? ['webhook_encryption_key_previous', 'totp_encryption_key_previous']
        : ['webhook_encryption_key', 'totp_encryption_key'];
    // Interleave by source priority: webhook env, webhook cfg, totp env, totp cfg.
    $cfg = [];
    if (function_exists('cfg')) {
        try {
            $cfg = cfg();
        } catch (Throwable $ex) {
            $cfg = [];
        }
    }
    $candidates = [
        getenv($envNames[0]),
        $cfg[$cfgKeys[0]] ?? null,
        getenv($envNames[1]),
        $cfg[$cfgKeys[1]] ?? null,
    ];
    foreach ($candidates as $v) {
        if (is_string($v) && trim($v) !== '') {
            return trim($v);
        }
    }
    return null;
}

/** Raw 32-byte key for current/previous, or null when unset/invalid. */
function v6_secret_resolve_key(bool $previous = false): ?string
{
    $configured = v6_secret_configured_value($previous);
    return $configured === null ? null : v6_secret_parse_key($configured);
}

function v6_secret_is_encrypted(?string $stored): bool
{
    return $stored !== null && str_starts_with($stored, V6_SECRET_ENC_PREFIX);
}

/** Display-safe mask. Reveals nothing, not even length or prefix. */
function v6_secret_mask(?string $stored): string
{
    return ($stored === null || $stored === '') ? '(not set)' : '********';
}

/* ===================================================================== */
/* Webhook secrets: encrypt / decrypt / signing                          */
/* ===================================================================== */

/**
 * Encrypt a plaintext webhook secret for storage.
 * Throws on empty/oversized plaintext, missing/invalid key, or missing
 * OpenSSL — never returns plaintext as a fallback. An already-encrypted
 * value is returned unchanged (idempotent for copy paths).
 * $key overrides config (rotation/tests); it is the only key tried.
 */
function v6_secret_encrypt(string $plain, ?string $key = null): string
{
    if (v6_secret_is_encrypted($plain)) {
        return $plain;
    }
    if ($plain === '') {
        throw new InvalidArgumentException('Refusing to encrypt an empty webhook secret.');
    }
    if (strlen($plain) > V6_SECRET_MAX_PLAIN_BYTES) {
        throw new InvalidArgumentException('Webhook secret is too long (max ' . V6_SECRET_MAX_PLAIN_BYTES . ' bytes).');
    }
    $rawKey = $key !== null ? v6_secret_parse_key($key) : v6_secret_resolve_key(false);
    if ($rawKey === null) {
        throw new RuntimeException(
            'No valid webhook_encryption_key (or totp_encryption_key fallback) configured'
            . ' (need base64/hex of 32 random bytes); refusing to store a plaintext webhook secret.'
        );
    }
    if (!function_exists('openssl_encrypt')) {
        throw new RuntimeException('OpenSSL extension is unavailable; cannot encrypt webhook secret.');
    }
    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($plain, 'aes-256-gcm', $rawKey, OPENSSL_RAW_DATA, $iv, $tag, V6_SECRET_ENC_AAD, 16);
    if ($ciphertext === false || strlen($tag) !== 16) {
        throw new RuntimeException('AES-256-GCM encryption of webhook secret failed.');
    }
    return V6_SECRET_ENC_PREFIX . base64_encode($iv . $tag . $ciphertext);
}

/**
 * Decrypt a stored value. Returns null for plaintext, malformed
 * ciphertext, missing key, or wrong key (fail closed; the caller must
 * not fall back to using the stored string). Tries current then
 * previous key; an explicit $key is the only one tried.
 */
function v6_secret_decrypt(string $stored, ?string $key = null): ?string
{
    if (!v6_secret_is_encrypted($stored)) {
        return null;
    }
    if (!function_exists('openssl_decrypt')) {
        return null;
    }
    $payload = substr($stored, strlen(V6_SECRET_ENC_PREFIX));
    $raw = base64_decode(strtr($payload, '-_', '+/'), true);
    if ($raw === false || strlen($raw) < 12 + 16 + 1) {
        return null;
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    $candidates = [];
    if ($key !== null) {
        $parsed = v6_secret_parse_key($key);
        if ($parsed !== null) {
            $candidates[] = $parsed;
        }
    } else {
        $current = v6_secret_resolve_key(false);
        if ($current !== null) {
            $candidates[] = $current;
        }
        $previous = v6_secret_resolve_key(true);
        if ($previous !== null && $previous !== $current) {
            $candidates[] = $previous;
        }
    }
    foreach ($candidates as $rawKey) {
        $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $rawKey, OPENSSL_RAW_DATA, $iv, $tag, V6_SECRET_ENC_AAD);
        if ($plain !== false && $plain !== '') {
            return $plain;
        }
    }
    return null;
}

/**
 * Value to write to a webhook-secret column. Null/empty -> null,
 * already-encrypted -> unchanged, plaintext -> encrypted. Legacy
 * exception (mirrors v5_totp_store_value): when no key is configured
 * anywhere the plaintext is returned so pre-key installs keep working;
 * a configured-but-invalid key throws via v6_secret_encrypt().
 */
function v6_secret_store_value(?string $plainOrStored): ?string
{
    if ($plainOrStored === null || $plainOrStored === '') {
        return null;
    }
    if (v6_secret_is_encrypted($plainOrStored)) {
        return $plainOrStored;
    }
    if (v6_secret_configured_value(false) === null) {
        return $plainOrStored; // legacy: no key configured anywhere yet
    }
    return v6_secret_encrypt($plainOrStored);
}

/**
 * Secret to sign with, from a stored value: null/empty -> null,
 * plaintext (pre-migration) -> itself, ciphertext -> decrypted or
 * null when undecryptable. Null from a non-empty stored value means
 * "fail the delivery", never "send unsigned".
 */
function v6_webhook_secret_for_signing(?string $stored): ?string
{
    if ($stored === null || $stored === '') {
        return null;
    }
    if (!v6_secret_is_encrypted($stored)) {
        return $stored;
    }
    return v6_secret_decrypt($stored);
}

/**
 * Re-encrypt one stored value under $newKey (default: configured
 * current key). Plaintext values are encrypted too. Returns null when
 * the value cannot be decrypted with the configured current/previous
 * keys — the caller must leave the row untouched in that case.
 */
function v6_secret_rotate_value(string $stored, ?string $newKey = null): ?string
{
    if ($stored === '') {
        return null;
    }
    $plain = v6_secret_is_encrypted($stored) ? v6_secret_decrypt($stored) : $stored;
    if ($plain === null) {
        return null;
    }
    return v6_secret_encrypt($plain, $newKey);
}

/* ===================================================================== */
/* Webhook secrets: migration + rotation across tables                   */
/* ===================================================================== */

/**
 * Every column that can hold a webhook secret, including the settings
 * row and the api_gaps endpoints table (both plaintext today — leaving
 * them out would leave the global secret readable in settings).
 * Each target: [table, column, id-column|null for settings k/v].
 */
function v6_webhook_secret_targets(): array
{
    return [
        ['envelopes', 'webhook_secret', 'id'],
        ['api_keys', 'webhook_secret', 'id'],
        ['webhook_deliveries', 'secret', 'id'],
        ['settings', 'v', null], // WHERE k='webhook_secret'
        ['gap_webhook_endpoints', 'secret', 'id'],
        ['gap_webhook_endpoints', 'prev_secret', 'id'],
    ];
}

/**
 * MySQL only: widen secret columns from VARCHAR(255) to VARCHAR(1024)
 * so ciphertext is not truncated. SQLite type affinity needs nothing.
 * Safe to call repeatedly; called by migrate/rotate before writing.
 */
function v6_webhook_secrets_ensure_schema(PDO $pdo): void
{
    if (v6_sessions_driver($pdo) !== 'mysql') {
        return;
    }
    foreach (v6_webhook_secret_targets() as [$table, $column, $idCol]) {
        if ($idCol === null) {
            continue; // settings.v is TEXT already
        }
        try {
            $st = $pdo->prepare(
                'SELECT CHARACTER_MAXIMUM_LENGTH AS len, IS_NULLABLE AS nullable'
                . ' FROM information_schema.COLUMNS'
                . ' WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?'
            );
            $st->execute([$table, $column]);
            $row = $st->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                continue; // table/column not present on this install
            }
            if ($row['len'] !== null && (int)$row['len'] < 1024) {
                $nullSql = strtoupper((string)$row['nullable']) === 'YES' ? 'NULL' : 'NOT NULL';
                // Table/column names come only from the fixed target list.
                $pdo->exec("ALTER TABLE $table MODIFY $column VARCHAR(1024) $nullSql");
            }
        } catch (Throwable $ex) {
            // A failed widen must surface: encrypting into a 255-char
            // column would silently destroy secrets on truncation.
            throw new RuntimeException(
                'Could not widen ' . $table . '.' . $column . ' for encrypted webhook secrets: ' . $ex->getMessage(),
                0,
                $ex
            );
        }
    }
}

/**
 * Shared walker for migrate/rotate. $transform maps a stored value to
 * its replacement, or null to leave the row untouched (counted as
 * failed when the value was non-empty). Updates are CAS on the old
 * value so a concurrent secret rotation is never clobbered.
 * Missing tables/columns are skipped (count 0).
 *
 * @return array<string,int> per-table counts + total/already_encrypted/empty/failed
 */
function v6_webhook_secrets_walk(PDO $pdo, callable $transform, bool $countEncryptedAsAlready): array
{
    $counts = [
        'envelopes' => 0,
        'api_keys' => 0,
        'webhook_deliveries' => 0,
        'settings' => 0,
        'gap_webhook_endpoints' => 0,
        'total' => 0,
        'already_encrypted' => 0,
        'empty' => 0,
        'failed' => 0,
    ];
    $ownTx = !$pdo->inTransaction();
    if ($ownTx) {
        $pdo->beginTransaction();
    }
    try {
        foreach (v6_webhook_secret_targets() as [$table, $column, $idCol]) {
            if (!v6_sessions_table_exists($pdo, $table)) {
                continue;
            }
            $cols = v6_sessions_columns($pdo, $table);
            if ($cols !== [] && !in_array($column, $cols, true)) {
                continue;
            }
            if ($idCol === null) {
                $st = $pdo->prepare("SELECT k AS id, v AS secret FROM settings WHERE k='webhook_secret'");
                $st->execute();
            } else {
                // Table/column names come only from the fixed target list.
                $st = $pdo->query("SELECT $idCol AS id, $column AS secret FROM $table WHERE $column IS NOT NULL AND $column<>''");
            }
            $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as $row) {
                $stored = $row['secret'] !== null ? (string)$row['secret'] : '';
                if ($stored === '') {
                    $counts['empty']++;
                    continue;
                }
                if ($countEncryptedAsAlready && v6_secret_is_encrypted($stored)) {
                    $counts['already_encrypted']++;
                    continue;
                }
                $replacement = $transform($stored);
                if ($replacement === null) {
                    $counts['failed']++;
                    continue;
                }
                if ($replacement === $stored) {
                    $counts['already_encrypted']++;
                    continue;
                }
                if ($idCol === null) {
                    $up = $pdo->prepare("UPDATE settings SET v=? WHERE k='webhook_secret' AND v=?");
                    $up->execute([$replacement, $stored]);
                } else {
                    $up = $pdo->prepare("UPDATE $table SET $column=? WHERE $idCol=? AND $column=?");
                    $up->execute([$replacement, $row['id'], $stored]);
                }
                if ($up->rowCount() > 0) {
                    $counts[$table]++;
                    $counts['total']++;
                } else {
                    $counts['failed']++; // changed under us; next run picks it up
                }
            }
        }
        if ($ownTx) {
            $pdo->commit();
        }
    } catch (Throwable $ex) {
        if ($ownTx && $pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $ex;
    }
    return $counts;
}

/**
 * Encrypt every plaintext webhook secret in envelopes, api_keys,
 * webhook_deliveries, the settings webhook_secret row, and
 * gap_webhook_endpoints (secret + prev_secret). Idempotent: a second
 * run encrypts 0. Refuses (throws, touches nothing) when no valid key
 * is configured. Returns per-table counts; see walker for the shape.
 */
function v6_webhook_secrets_migrate(PDO $pdo): array
{
    if (v6_secret_resolve_key(false) === null) {
        throw new RuntimeException(
            'No valid webhook_encryption_key (or totp_encryption_key fallback) configured;'
            . ' webhook-secret migration refused (secrets left untouched).'
        );
    }
    v6_webhook_secrets_ensure_schema($pdo);
    return v6_webhook_secrets_walk(
        $pdo,
        static fn(string $stored): ?string => v6_secret_encrypt($stored),
        true
    );
}

/**
 * Re-encrypt every stored webhook secret under $newKey (default: the
 * configured current key), decrypting with the configured
 * current/previous keys. Rotation procedure: set *_previous to the old
 * key and the current key to the new one, run this, verify
 * failed=0, then remove the previous key. Undecryptable rows are left
 * untouched and counted in 'failed'. Plaintext rows are encrypted.
 */
function v6_webhook_secrets_rotate(PDO $pdo, ?string $newKey = null): array
{
    if ($newKey !== null && v6_secret_parse_key($newKey) === null) {
        throw new InvalidArgumentException('New webhook encryption key is invalid (need base64/hex of 32 random bytes).');
    }
    if ($newKey === null && v6_secret_resolve_key(false) === null) {
        throw new RuntimeException('No valid current webhook encryption key configured; rotation refused.');
    }
    v6_webhook_secrets_ensure_schema($pdo);
    return v6_webhook_secrets_walk(
        $pdo,
        static fn(string $stored): ?string => v6_secret_rotate_value($stored, $newKey),
        false
    );
}
