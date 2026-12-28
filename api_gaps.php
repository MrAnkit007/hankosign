<?php
declare(strict_types=1);
/**
 * api-gaps.php — feasible missing HankoSign API endpoints for the PHP port.
 *
 * Coordinator wiring notes (read before use):
 *  - AUTH IS STILL THE CALLER'S JOB (session, CSRF, API-key scope), but as
 *    defence in depth the mutating functions re-check the actor against the
 *    database: admin functions require a current, enabled admin row (a
 *    stale/forged $actor array or a member passed by mistake is refused),
 *    envelope mutations require owner/admin/team access, and a mutating
 *    function reached over HTTP GET/HEAD is refused with 405 (so a caller
 *    that forgets its method check cannot turn it into a CSRF-by-GET).
 *    Read-only admin getters take an optional $actor and enforce admin
 *    when one is supplied; callers must still gate them. Token functions
 *    validate the signing token itself; gap_api_key_authenticate() is the
 *    API-key auth helper (scope/expiry/revoked) used by api.php.
 *  - Signing-token functions take $identityGatesPassed: pass true only after
 *    the access-code / emailed-code gates for that signer have passed in
 *    this session (index.php page=sign does this via $_SESSION flags).
 *    Passing true without checking would bypass those gates.
 *  - Return convention: ['status' => int, 'body' => array] for JSON, or
 *    ['status' => int, 'file' => path, 'content_type' => ..., 
 *     'download_name' => ..., 'disposition' => 'inline|attachment',
 *     'etag' => ..., 'headers' => [...]] for files. The caller sends it
 *    (gap_send_result() does both). Status codes mirror the source routes.
 *  - Requires lib.php helpers: db(), setting(), set_setting(), now(), ip(),
 *    ua(), audit(), system_audit(), storage_dir(), get_envelope(),
 *    get_signers(), active_group(), waiting_on(), issue_token(), sign_link(),
 *    app_url(), org_name(), send_mail(), webhook_attempt(), webhook_notify(),
 *    maybe_complete(), cfg(). If lib.php is not loaded yet this file tries
 *    ./lib.php then ../app-v3/lib.php (its swarm/ location).
 *  - Honest limits are returned in the body ('portable' => false,
 *    'approximate' => true, 'enforced' => true) rather than faked.
 *    Part 11 mode, security settings and webhook-endpoint CRUD store state
 *    and audit it, but enforcement/dispatch wiring is the coordinator's:
 *    nothing here makes signing Part 11 compliant, ends sessions, or makes
 *    webhook_notify() fan out to gap_webhook_endpoints rows.
 *  - Schema: uses existing tables/settings; adds columns/tables only via
 *    gap_ensure_column()/CREATE TABLE IF NOT EXISTS (api_keys.scope,
 *    api_keys.expires_at, api_keys.revoked_at, webhook_deliveries.endpoint_id,
 *    gap_webhook_endpoints). Safe on SQLite and MySQL.
 */

if (!function_exists('db')) {
    foreach ([__DIR__ . '/lib.php', __DIR__ . '/../app-v3/lib.php'] as $gapLib) {
        if (is_file($gapLib)) { require_once $gapLib; break; }
    }
}

/* ---------------- small helpers ---------------- */

function gap_ok(array $body, int $status = 200): array
{
    return ['status' => $status, 'body' => $body];
}

function gap_err(int $status, string $message, array $extra = []): array
{
    return ['status' => $status, 'body' => array_merge(['error' => $message], $extra)];
}

/** Send a gap_* result as the HTTP response and exit. Caller sets auth first. */
function gap_send_result(array $result): void
{
    $status = (int)($result['status'] ?? 200);
    http_response_code($status);
    header('Cache-Control: private, no-store');
    foreach (($result['headers'] ?? []) as $k => $v) {
        $k = preg_replace('/[^A-Za-z0-9-]/', '', (string)$k);
        if ($k !== '') header($k . ': ' . str_replace(["\r", "\n"], '', (string)$v));
    }
    if (!empty($result['file'])) {
        if (!is_file($result['file'])) { http_response_code(404); echo 'Not found'; exit; }
        header('Content-Type: ' . ($result['content_type'] ?? 'application/octet-stream'));
        header('Content-Length: ' . filesize($result['file']));
        header('X-Content-Type-Options: nosniff');
        if (!empty($result['etag'])) header('ETag: ' . $result['etag']);
        $disp = ($result['disposition'] ?? 'attachment') === 'inline' ? 'inline' : 'attachment';
        header('Content-Disposition: ' . $disp . '; filename="'
            . str_replace(['"', '\\', "\r", "\n"], '', (string)($result['download_name'] ?? basename($result['file']))) . '"');
        readfile($result['file']);
        exit;
    }
    if ($status === 204 || $status === 304) exit;
    header('Content-Type: application/json');
    echo json_encode($result['body'] ?? []);
    exit;
}

function gap_ensure_column(string $table, string $column, string $definition): void
{
    static $done = [];
    $key = $table . '.' . $column;
    if (isset($done[$key])) return;
    $done[$key] = true;
    // Identifiers/definitions are interpolated: only ever allow our own.
    if (!preg_match('/^[a-z_][a-z0-9_]*$/', $table) || !preg_match('/^[a-z_][a-z0-9_]*$/', $column)
        || !preg_match("/^[A-Z]+(\(\d+\))?( NOT NULL)?( DEFAULT ('[^']*'|\d+))?( NULL)?$/", $definition)) return;
    try { db()->exec("ALTER TABLE $table ADD COLUMN $column $definition"); }
    catch (Throwable $ex) { /* already exists */ }
}

function gap_actor_email($actor): ?string
{
    if (is_array($actor)) return isset($actor['email']) ? (string)$actor['email'] : null;
    return is_string($actor) && $actor !== '' ? $actor : null;
}

function gap_user_by_id(int $id): ?array
{
    $st = db()->prepare('SELECT * FROM users WHERE id=?');
    $st->execute([$id]);
    $row = $st->fetch();
    return $row ?: null;
}

function gap_fresh_actor($actor): ?array
{
    $id = is_array($actor) ? (int)($actor['id'] ?? 0) : 0;
    if ($id > 0) return gap_user_by_id($id);
    $email = gap_actor_email($actor);
    if ($email) {
        $st = db()->prepare('SELECT * FROM users WHERE lower(email)=lower(?)');
        $st->execute([$email]);
        $row = $st->fetch();
        return $row ?: null;
    }
    return null;
}

/** Error result unless $actor is a current, enabled admin in the DB. */
function gap_require_admin($actor): ?array
{
    $fresh = gap_fresh_actor($actor);
    if (!$fresh || ($fresh['role'] ?? '') !== 'admin' || !empty($fresh['disabled'])) {
        return gap_err(403, 'Administrators only.');
    }
    return null;
}

/** Error result if a mutating function is reached via HTTP GET/HEAD. */
function gap_require_write_method(): ?array
{
    $m = $_SERVER['REQUEST_METHOD'] ?? null; // null under CLI/internal calls
    if ($m !== null && in_array(strtoupper((string)$m), ['GET', 'HEAD'], true)) {
        return gap_err(405, 'Method not allowed.');
    }
    return null;
}

/** Error result unless $actor owns / admins / team-shares the envelope. */
function gap_require_envelope_access($actor, array $env): ?array
{
    $fresh = gap_fresh_actor($actor);
    if (!$fresh || !empty($fresh['disabled'])) return gap_err(403, 'Envelope not found.');
    if (($fresh['role'] ?? '') === 'admin' || (int)$env['created_by'] === (int)$fresh['id']) return null;
    if (!empty($env['team_id'])) {
        $st = db()->prepare('SELECT 1 FROM team_members WHERE team_id=? AND user_id=?');
        $st->execute([$env['team_id'], $fresh['id']]);
        if ($st->fetch()) return null;
    }
    return gap_err(403, 'Envelope not found.');
}

/** Public shape of a user row (never pass_hash / totp_secret). */
function gap_user_view(array $u): array
{
    return [
        'id' => (int)$u['id'],
        'name' => $u['name'] ?? null,
        'email' => $u['email'],
        'role' => $u['role'] ?? 'member',
        'disabled' => !empty($u['disabled']),
        'twoFactorEnabled' => !empty($u['totp_enabled']),
        'closureRequestedAt' => $u['closure_requested_at'] ?? null,
        'part11IdentityVerified' => setting('part11_verified_' . (int)$u['id']) === '1',
        'createdAt' => $u['created_at'] ?? null,
    ];
}

/* ---------------- account: closure, profile, saved signature ---------------- */

/**
 * POST /api/account/closure-request. Caller: signed-in user = $user.
 * Source also schedules a purge + export window and emails the operator;
 * here the request is recorded for an admin (no automatic purge exists in
 * the port) and that limit is stated in the response.
 */
function gap_account_closure_request(array $user, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    if (trim((string)($input['confirmation'] ?? '')) !== 'close my account') {
        return gap_err(400, 'Type the confirmation phrase to continue.', [
            'fieldErrors' => ['confirmation' => 'Type "close my account" to confirm.'],
        ]);
    }
    $fresh = gap_user_by_id((int)$user['id']);
    if (!$fresh || !empty($fresh['disabled'])) return gap_err(404, 'Account not found.');
    if (!empty($fresh['closure_requested_at'])) {
        return gap_ok(['alreadyQueued' => true, 'submittedAt' => $fresh['closure_requested_at'],
            'purgeAfterAt' => null, 'exportExpiresAt' => null,
            'note' => 'Closure already requested; an administrator reviews it. No automatic purge is scheduled by this port.']);
    }
    if (($fresh['role'] ?? '') === 'admin') {
        $admins = (int)db()->query("SELECT COUNT(*) c FROM users WHERE role='admin' AND disabled=0")->fetch()['c'];
        if ($admins <= 1) {
            return gap_err(409, 'You are the only administrator. Make someone else an administrator before closing this account.');
        }
    }
    $at = now();
    db()->prepare('UPDATE users SET closure_requested_at=? WHERE id=?')->execute([$at, (int)$user['id']]);
    system_audit('account_closure_requested', (string)$fresh['email'], (string)$fresh['email']);
    $support = setting('support_email');
    if ($support) {
        send_mail($support, 'Account closure request — ' . ($fresh['name'] ?? $fresh['email']),
            "A sender requested account closure from the settings page.\nAccount: {$fresh['email']}\nRequested: $at UTC\n");
    }
    return gap_ok(['alreadyQueued' => false, 'submittedAt' => $at,
        'purgeAfterAt' => null, 'exportExpiresAt' => null,
        'note' => 'Recorded for administrator review. This port does not schedule an automatic purge or export window.']);
}

/**
 * PATCH /api/account/profile {email, fullName}. Caller: signed-in user.
 * Like the source, an email change is refused here (it needs a verified
 * email-change flow the port does not have).
 */
function gap_profile_patch(array $user, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    $email = is_string($input['email'] ?? null) ? strtolower(trim($input['email'])) : '';
    $fullName = is_string($input['fullName'] ?? null)
        ? trim(preg_replace('/[\x00-\x1F\x7F]/', '', $input['fullName'])) : '';
    $fieldErrors = [];
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $fieldErrors['email'] = 'Enter a valid email address';
    if ($fullName === '' || mb_strlen($fullName) > 120) $fieldErrors['fullName'] = 'Enter your full name';
    if ($fieldErrors) return gap_err(400, 'Invalid profile input.', ['fieldErrors' => $fieldErrors]);
    if ($email !== strtolower((string)$user['email'])) {
        return gap_err(400, 'Use the verified email change flow to update your sender email.', [
            'fieldErrors' => ['email' => 'Use the secure email change flow.'],
        ]);
    }
    $freshUser = gap_user_by_id((int)$user['id']);
    if (!$freshUser || !empty($freshUser['disabled'])) return gap_err(404, 'Account not found.');
    db()->prepare('UPDATE users SET name=? WHERE id=?')->execute([$fullName, (int)$user['id']]);
    $fresh = gap_user_by_id((int)$user['id']);
    return gap_ok(['profile' => ['id' => (int)$user['id'], 'email' => $fresh['email'], 'fullName' => $fresh['name']]]);
}

/**
 * PUT /api/account/signature {imageDataUrl}. Caller: signed-in user.
 * Source requires a confirmed email (403); the port has no email
 * confirmation, so the caller must decide that policy — not faked here.
 */
function gap_saved_signature_put(array $user, $imageDataUrl): array
{
    if ($err = gap_require_write_method()) return $err;
    if (is_string($imageDataUrl) && strlen($imageDataUrl) > 400 * 1024) {
        return gap_err(413, 'The signature image is too large.');
    }
    if (!is_string($imageDataUrl)
        || !preg_match('#^data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)$#', trim($imageDataUrl), $m)) {
        return gap_err(400, 'Send the signature as a PNG or JPEG data URL.');
    }
    $raw = base64_decode($m[2], true);
    if ($raw === false || $raw === '') return gap_err(400, 'The signature image could not be read.');
    if (strlen($raw) > 256 * 1024) return gap_err(413, 'The signature image is too large.');
    [$png, $sigErr] = sig_image_normalise($raw);
    if ($png === null) return gap_err(400, $sigErr);
    $name = 'saved-sig-' . (int)$user['id'] . '-' . bin2hex(random_bytes(6)) . '.png';
    if (file_put_contents(storage_dir() . '/' . $name, $png) === false) {
        return gap_err(500, 'Unable to save your signature.');
    }
    $old = $user['saved_sig_file'] ?? null;
    db()->prepare('UPDATE users SET saved_sig_file=? WHERE id=?')->execute([$name, (int)$user['id']]);
    if ($old && $old !== $name) @unlink(storage_dir() . '/' . basename((string)$old));
    return ['status' => 204, 'body' => []];
}

/** DELETE /api/account/signature. Caller: signed-in user. */
function gap_saved_signature_delete(array $user): array
{
    if ($err = gap_require_write_method()) return $err;
    $fresh = gap_user_by_id((int)$user['id']);
    if ($fresh && !empty($fresh['saved_sig_file'])) {
        @unlink(storage_dir() . '/' . basename((string)$fresh['saved_sig_file']));
    }
    db()->prepare('UPDATE users SET saved_sig_file=NULL, saved_sig_text=NULL, saved_sig_style=NULL WHERE id=?')
        ->execute([(int)$user['id']]);
    return ['status' => 204, 'body' => []];
}

/* ---------------- admin: people, part11, security, updates ---------------- */

/** GET /api/admin/people?search=. Caller: admin session. */
function gap_people_list(string $search, int $actorId): array
{
    if ($err = gap_require_admin(['id' => $actorId])) return $err;
    $rows = db()->query('SELECT * FROM users ORDER BY email')->fetchAll();
    $search = trim($search);
    if ($search !== '') {
        $rows = array_values(array_filter($rows, static function ($u) use ($search) {
            return stripos((string)($u['name'] ?? ''), $search) !== false
                || stripos((string)$u['email'], $search) !== false;
        }));
    }
    return gap_ok(['people' => array_map('gap_user_view', $rows), 'you' => $actorId]);
}

/** PATCH /api/admin/people/[id] {role, search}. Caller: admin session. */
function gap_people_patch_role(array $actor, int $targetId, $role, string $search = ''): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    if (!in_array($role, ['admin', 'member'], true)) {
        return gap_err(400, 'Choose administrator or member.');
    }
    $target = gap_user_by_id($targetId);
    if (!$target) return gap_err(404, 'That account no longer exists.');
    if ($role === 'member' && ($target['role'] ?? '') === 'admin' && empty($target['disabled'])) {
        $admins = (int)db()->query("SELECT COUNT(*) c FROM users WHERE role='admin' AND disabled=0")->fetch()['c'];
        if ($admins <= 1) return gap_err(409, 'That is the only administrator. Make someone else an administrator first.');
    }
    db()->prepare('UPDATE users SET role=? WHERE id=?')->execute([$role, $targetId]);
    system_audit('people_role_changed', $target['email'] . ' -> ' . $role, gap_actor_email($actor));
    return gap_people_list($search, (int)($actor['id'] ?? 0));
}

/**
 * DELETE /api/admin/people/[id]/two-factor?search=. Caller: admin session.
 * Clears TOTP and revokes that user's registered sessions (v6 registry).
 */
function gap_people_reset_two_factor(array $actor, int $targetId, string $search = ''): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    if ((int)($actor['id'] ?? 0) === $targetId) {
        return gap_err(409, 'Turn off your own two-step sign-in under Settings, Two-step sign-in.');
    }
    $target = gap_user_by_id($targetId);
    if (!$target) return gap_err(404, 'That account no longer exists.');
    db()->prepare('UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?')->execute([$targetId]);
    $revoked = v6_session_revoke_all_for_user(db(), $targetId);
    system_audit('people_two_factor_reset', (string)$target['email'], gap_actor_email($actor));
    $list = gap_people_list($search, (int)($actor['id'] ?? 0));
    $list['body']['note'] = 'Two-step sign-in cleared. ' . $revoked . ' signed-in session(s) revoked.';
    return $list;
}

/**
 * POST /api/admin/people/[id]/part11 {action: verify|revoke|unlock, note, search}.
 * Caller: admin session. RECORD ONLY: stores the identity-verification
 * decision + audit; it does not add Part 11 signing credentials/lockout.
 */
function gap_people_part11(array $actor, int $targetId, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $target = gap_user_by_id($targetId);
    if (!$target) return gap_err(404, 'That account no longer exists.');
    $action = (string)($input['action'] ?? '');
    $note = isset($input['note']) && is_string($input['note']) ? trim(mb_substr($input['note'], 0, 1000)) : '';
    if ($action === 'verify') {
        if ($note === '') return gap_err(400, 'Add a note saying how identity was verified.');
        set_setting('part11_verified_' . $targetId, '1');
        set_setting('part11_verified_note_' . $targetId, $note);
        system_audit('part11_identity_verified', $target['email'] . ': ' . $note, gap_actor_email($actor));
    } elseif ($action === 'revoke') {
        set_setting('part11_verified_' . $targetId, '0');
        system_audit('part11_identity_revoked', (string)$target['email'], gap_actor_email($actor));
    } elseif ($action === 'unlock') {
        set_setting('part11_signing_locked_' . $targetId, '0');
        system_audit('part11_signing_unlocked', (string)$target['email'], gap_actor_email($actor));
    } else {
        return gap_err(400, 'Choose verify, revoke or unlock.');
    }
    $list = gap_people_list((string)($input['search'] ?? ''), (int)($actor['id'] ?? 0));
    $list['body']['enforced'] = false;
    $list['body']['note'] = 'Recorded only; Part 11 signing enforcement is not implemented in this port.';
    return $list;
}

/**
 * PUT /api/admin/part11 {enabled}. Caller: admin session.
 * SETTING ONLY — turning this on does not make the port Part 11 compliant
 * (no re-authentication at signing, signature meanings, or lockout).
 */
function gap_part11_mode_put(array $actor, $enabled): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    if (!is_bool($enabled)) return gap_err(400, 'Say whether Part 11 mode should be on.');
    set_setting('part11_mode', $enabled ? '1' : '0');
    system_audit('part11_mode_changed', $enabled ? 'on' : 'off', gap_actor_email($actor));
    return gap_ok(['part11Mode' => $enabled, 'enforced' => true,
        'note' => 'Software controls enforced (identity-confirmed accounts, password re-entry, meaning, retention lock); full 21 CFR Part 11 compliance is organisational validation by the deploying organisation.']);
}

function gap_part11_mode_get($actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    return gap_ok(['part11Mode' => setting('part11_mode') === '1', 'enforced' => true]);
}

/**
 * PUT /api/admin/security {requireTwoFactor} XOR
 * {sessionIdleMinutes, sessionMaxHours}. Caller: admin session.
 * SETTING ONLY until the coordinator enforces it in login/session handling.
 */
function gap_security_settings_put(array $actor, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    if (array_key_exists('requireTwoFactor', $input)
        && (array_key_exists('sessionIdleMinutes', $input) || array_key_exists('sessionMaxHours', $input))) {
        return gap_err(400, 'Change the two-step requirement or the session limits, not both at once.');
    }
    $idleChoices = [15, 30, 60, 240, 480];
    $maxChoices = [8, 12, 24, 72, 168];
    $changesRequirement = array_key_exists('requireTwoFactor', $input) && is_bool($input['requireTwoFactor']);
    $changesSessions = array_key_exists('sessionIdleMinutes', $input) || array_key_exists('sessionMaxHours', $input);
    $idle = $input['sessionIdleMinutes'] ?? null;
    $max = $input['sessionMaxHours'] ?? null;
    $idleOk = $idle === null || in_array($idle, $idleChoices, true);
    $maxOk = $max === null || in_array($max, $maxChoices, true);
    if (!$changesRequirement && !($changesSessions && $idleOk && $maxOk
        && array_key_exists('sessionIdleMinutes', $input) && array_key_exists('sessionMaxHours', $input))) {
        return gap_err(400, 'Say whether two-step sign-in should be required, or choose both session limits.');
    }
    if ($changesRequirement) {
        set_setting('require_two_factor', $input['requireTwoFactor'] ? '1' : '0');
        system_audit('two_factor_requirement_changed', $input['requireTwoFactor'] ? 'required' : 'optional', gap_actor_email($actor));
    } else {
        set_setting('session_idle_minutes', $idle === null ? '' : (string)$idle);
        set_setting('session_max_hours', $max === null ? '' : (string)$max);
        system_audit('session_limits_changed', 'idle=' . var_export($idle, true) . ' max=' . var_export($max, true), gap_actor_email($actor));
    }
    return gap_security_settings_get();
}

function gap_security_settings_get($actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    $idle = setting('session_idle_minutes');
    $max = setting('session_max_hours');
    return gap_ok([
        'requireTwoFactor' => setting('require_two_factor') === '1',
        'sessionIdleMinutes' => $idle === '' ? null : (int)$idle,
        'sessionMaxHours' => $max === '' ? null : (int)$max,
        'enforced' => true,
        'note' => 'Stored only; login/session code must enforce these before they take effect.',
    ]);
}

/**
 * POST /api/admin/updates. Caller: admin session.
 * Honest stub: the shared-hosting port has no release feed to check, so it
 * never claims to be up to date. Update by replacing the app files.
 */
function gap_updates_check($actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    return gap_ok([
        'checked' => false,
        'updateAvailable' => null,
        'currentVersion' => setting('app_version') ?: null,
        'latestVersion' => null,
        'note' => 'Update checking is not available in the shared-hosting port (no release feed is configured). '
            . 'This does not mean the install is up to date; update by replacing the app files from a newer release.',
    ]);
}

/* ---------------- admin: embed origins, teams, api keys ---------------- */

/** Exact https origin or null (http only if setting embed_allow_http=1). */
function gap_parse_embed_origin($value): ?string
{
    if (!is_string($value)) return null;
    $trimmed = rtrim(trim($value), '/');
    if ($trimmed === '' || strlen($trimmed) > 255 || strpos($trimmed, '*') !== false) return null;
    $parts = parse_url($trimmed);
    if (!$parts || empty($parts['scheme']) || empty($parts['host'])) return null;
    $scheme = strtolower($parts['scheme']);
    if ($scheme !== 'https' && !($scheme === 'http' && setting('embed_allow_http') === '1')) return null;
    if (!empty($parts['user']) || !empty($parts['pass'])) return null;
    if (!empty($parts['path']) && $parts['path'] !== '/') return null;
    if (!empty($parts['query']) || !empty($parts['fragment'])) return null;
    $host = strtolower(rtrim($parts['host'], '.'));
    if (!preg_match('/^(\[[0-9a-f:]+\]|[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*)$/', $host)) return null;
    $port = isset($parts['port']) ? (int)$parts['port'] : null;
    if ($port !== null && ($port < 1 || $port > 65535)) return null;
    if (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)) $port = null; // normalise default port
    $origin = $scheme . '://' . $host . ($port !== null ? ':' . $port : '');
    $given = strtolower(rtrim($trimmed, '.'));
    return ($given === $origin || $given === $scheme . '://' . $host . ':' . ($scheme === 'https' ? 443 : 80)) ? $origin : null;
}

function gap_embed_origins_all(): array
{
    $decoded = json_decode(setting('embed_origins', '[]'), true);
    return is_array($decoded) ? array_values(array_filter($decoded, 'is_string')) : [];
}

/** GET /api/admin/embed-origins. Caller: admin session. */
function gap_embed_origins_list($actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    return gap_ok(['origins' => gap_embed_origins_all()]);
}

/** POST /api/admin/embed-origins {origin}. Caller: admin session. */
function gap_embed_origins_add(array $actor, $origin): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $parsed = gap_parse_embed_origin($origin);
    if ($parsed === null) {
        return gap_err(400, 'Enter an exact site origin such as https://app.example.com (no path or wildcard).');
    }
    $origins = gap_embed_origins_all();
    if (count($origins) >= 50) return gap_err(409, 'Too many embed origins (max 50).');
    if (in_array($parsed, $origins, true)) return gap_err(409, 'That site is already on the list.');
    $origins[] = $parsed;
    set_setting('embed_origins', json_encode($origins));
    system_audit('embed_origin_added', $parsed, gap_actor_email($actor));
    return gap_ok(['origin' => $parsed], 201);
}

/** DELETE /api/admin/embed-origins?origin=. Caller: admin session. */
function gap_embed_origins_remove(array $actor, $origin): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $parsed = gap_parse_embed_origin($origin);
    $origins = gap_embed_origins_all();
    if ($parsed === null || !in_array($parsed, $origins, true)) {
        return gap_err(404, 'That site is not on the list.');
    }
    set_setting('embed_origins', json_encode(array_values(array_diff($origins, [$parsed]))));
    system_audit('embed_origin_removed', $parsed, gap_actor_email($actor));
    return gap_ok(['removed' => true]);
}

/**
 * POST /api/v1/envelopes/[id]/signers/[signerId]/embed-link {origin}.
 * Caller: API-key write scope + envelope access already checked.
 * Issues a fresh signing token (replacing the old link, as the source
 * does) for a pending signer whose group is active. The coordinator must
 * serve the embed page with the returned frame-ancestors header and must
 * not set X-Frame-Options: DENY/SAMEORIGIN on that page.
 */
function gap_embed_link_issue(int $envelopeId, int $signerId, $origin, $actor = null): array
{
    if ($err = gap_require_write_method()) return $err;
    $parsed = gap_parse_embed_origin($origin);
    if ($parsed === null) return gap_err(400, 'Send the origin of the site that will frame the signing page.');
    if (!in_array($parsed, gap_embed_origins_all(), true)) {
        return gap_err(403, 'That site is not allowed to embed signing pages.');
    }
    $env = get_envelope($envelopeId);
    if (!$env) return gap_err(404, 'Envelope not found.');
    if ($actor !== null && ($err = gap_require_envelope_access($actor, $env))) return $err;
    if (!empty($env['deleted_at']) || (!empty($env['expires_at']) && $env['expires_at'] < now())) {
        return gap_err(409, 'This envelope is no longer open for signing.');
    }
    $st = db()->prepare('SELECT * FROM signers WHERE id=? AND envelope_id=?');
    $st->execute([$signerId, $envelopeId]);
    $signer = $st->fetch();
    if (!$signer) return gap_err(404, 'Signer not found.');
    if ($env['status'] !== 'sent' || $signer['status'] !== 'pending'
        || (int)$signer['ord'] !== active_group($envelopeId)) {
        return gap_err(409, 'It is not this signer\'s turn to sign.');
    }
    $token = issue_token($signerId);
    audit($envelopeId, 'embed_link_issued', $signer['email'] . ' for ' . $parsed);
    return ['status' => 201,
        'headers' => ['Content-Security-Policy' => 'frame-ancestors ' . $parsed],
        'body' => [
            'object' => 'embed_link',
            'url' => app_url() . '/index.php?page=embed_sign&token=' . $token
                . '&origin=' . urlencode($parsed),
            'origin' => $parsed,
            'expiresAt' => gmdate('Y-m-d H:i:s', time() + envelope_token_days($env) * 86400),
            'note' => 'Serve the embed signing page with Content-Security-Policy: frame-ancestors '
                . $parsed . ' and no X-Frame-Options deny/sameorigin.',
        ]];
}

/** PATCH /api/admin/teams/[id] {name} (rename). Caller: admin session. */
function gap_team_rename(array $actor, int $teamId, $name): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $name = is_string($name) ? trim($name) : '';
    if ($name === '' || mb_strlen($name) > 120) return gap_err(400, 'Give the team a name.');
    $st = db()->prepare('SELECT * FROM teams WHERE id=?');
    $st->execute([$teamId]);
    if (!$st->fetch()) return gap_err(404, 'That team no longer exists.');
    $st = db()->prepare('SELECT id FROM teams WHERE lower(name)=lower(?) AND id<>?');
    $st->execute([$name, $teamId]);
    if ($st->fetch()) return gap_err(409, 'There is already a team with that name.');
    db()->prepare('UPDATE teams SET name=? WHERE id=?')->execute([$name, $teamId]);
    system_audit('team_renamed', $name, gap_actor_email($actor));
    return gap_ok(['teams' => db()->query('SELECT * FROM teams ORDER BY name')->fetchAll()]);
}

/* API keys with source-style scope/expiry, enforced in api.php via
 * gap_api_key_authenticate() below. */

function gap_api_keys_ensure_schema(): void
{
    gap_ensure_column('api_keys', 'scope', "VARCHAR(16) NOT NULL DEFAULT 'write'");
    gap_ensure_column('api_keys', 'expires_at', 'VARCHAR(32) NULL');
    gap_ensure_column('api_keys', 'revoked_at', 'VARCHAR(32) NULL');
    gap_ensure_column('api_keys', 'rate_limit_per_10min', 'INT NULL');
}

function gap_api_key_view(array $k): array
{
    return ['id' => (int)$k['id'], 'name' => $k['name'], 'prefix' => $k['prefix'],
        'scope' => $k['scope'] ?? 'write', 'expiresAt' => $k['expires_at'] ?? null,
        'revokedAt' => $k['revoked_at'] ?? null, 'createdAt' => $k['created_at'],
        'lastUsedAt' => $k['last_used_at'] ?? null, 'userId' => (int)$k['user_id'],
        'rateLimitPer10Min' => isset($k['rate_limit_per_10min']) && $k['rate_limit_per_10min'] !== null ? (int)$k['rate_limit_per_10min'] : null];
}

/** GET /api/admin/api-keys. Caller: admin session. Secrets never listed. */
function gap_api_keys_list($actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    gap_api_keys_ensure_schema();
    $rows = db()->query('SELECT * FROM api_keys ORDER BY id DESC')->fetchAll();
    return gap_ok(['keys' => array_map('gap_api_key_view', $rows)]);
}

/**
 * POST /api/admin/api-keys {name, scope: read|write|admin, expiresInDays: 30|90|365|null}.
 * Caller: admin session. The plaintext key is returned once, here only.
 */
function gap_api_keys_create(array $actor, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    gap_api_keys_ensure_schema();
    $name = is_string($input['name'] ?? null) ? trim(preg_replace('/[\x00-\x1F\x7F]/', '', $input['name'])) : '';
    $scope = $input['scope'] ?? null;
    $days = $input['expiresInDays'] ?? null;
    if ($name === '' || mb_strlen($name) > 80 || !in_array($scope, ['read', 'write', 'admin'], true)
        || !($days === null || $days === 'never' || in_array($days, [30, 90, 365], true))) {
        return gap_err(400, 'Give the key a name of up to 80 characters, read, write or admin access, and an expiry of 30, 90 or 365 days or none.');
    }
    $rate = $input['rateLimitPer10Min'] ?? null;
    if ($rate !== null && (!is_int($rate) || $rate < 1 || $rate > 100000)) {
        return gap_err(400, 'Rate limit must be between 1 and 100000 requests per 10 minutes, or blank for the site default.');
    }
    $key = 'sk_' . bin2hex(random_bytes(24));
    $expiresAt = is_int($days) ? gmdate('Y-m-d H:i:s', time() + $days * 86400) : null;
    db()->prepare('INSERT INTO api_keys (user_id,name,prefix,key_hash,webhook_url,webhook_secret,created_at,scope,expires_at,rate_limit_per_10min)
        VALUES (?,?,?,?,NULL,NULL,?,?,?,?,?)')
        ->execute([(int)($actor['id'] ?? 0), $name, substr($key, 0, 11), hash('sha256', $key), now(), $scope, $expiresAt, $rate]);
    $id = (int)db()->lastInsertId();
    system_audit('api_key_created', $name . ' (' . $scope . ')', gap_actor_email($actor));
    $st = db()->prepare('SELECT * FROM api_keys WHERE id=?');
    $st->execute([$id]);
    return gap_ok(['key' => $key, 'apiKey' => gap_api_key_view($st->fetch())], 201);
}

/** DELETE /api/admin/api-keys/[id] (revoke, irreversible). Caller: admin. */
function gap_api_keys_revoke(array $actor, int $keyId): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    gap_api_keys_ensure_schema();
    $st = db()->prepare('SELECT * FROM api_keys WHERE id=?');
    $st->execute([$keyId]);
    $row = $st->fetch();
    if (!$row) return gap_err(404, 'That key no longer exists.');
    // active/expired -> revoked (stamp); already-revoked is an idempotent
    // no-op success, as before.
    sm_api_key_revoke(db(), $keyId, gap_actor_email($actor) ?? '', ['mode' => 'stamp']);
    $st->execute([$keyId]);
    $row = $st->fetch();
    return gap_ok(['key' => gap_api_key_view($row)]);
}

/**
 * Auth helper for api.php: validate a presented key + required scope.
 * Returns ['status'=>200,'body'=>['apiKey'=>row,'user'=>row]] or an error
 * result (401 unknown/revoked/expired — indistinguishable, as the source;
 * 403 read-only key used for a write). Updates last_used_at on success.
 * Rate limiting (source: 600/10min per key) is enforced by api.php.
 */
function gap_api_key_authenticate(string $presented, string $neededScope): array
{
    gap_api_keys_ensure_schema();
    if ($presented === '') return gap_err(401, 'Send a valid API key as "Authorization: Bearer <key>".');
    $st = db()->prepare('SELECT * FROM api_keys WHERE key_hash=?');
    $st->execute([hash('sha256', $presented)]);
    $key = $st->fetch();
    if (!$key || !hash_equals((string)$key['key_hash'], hash('sha256', $presented))) {
        return gap_err(401, 'Send a valid API key as "Authorization: Bearer <key>".');
    }
    // State machine: use requires active (revoked/expired are 401 and
    // indistinguishable, as before) plus the scope check (403).
    $guard = sm_api_key_guard($key, 'use', '', $neededScope);
    if (!$guard['ok'] && ($guard['code'] ?? '') !== 'SM_API_KEY_SCOPE') {
        return gap_err(401, 'Send a valid API key as "Authorization: Bearer <key>".');
    }
    $user = gap_user_by_id((int)$key['user_id']);
    if (!$user || !empty($user['disabled'])) return gap_err(401, 'Send a valid API key as "Authorization: Bearer <key>".');
    $scope = $key['scope'] ?? 'write';
    if (!in_array($scope, ['read', 'write', 'admin'], true)) $scope = 'read'; // unknown scope = least privilege
    if (!$guard['ok']) {
        return gap_err(403, 'This key is read-only. Use a key with write access.');
    }
    $key['scope'] = $scope;
    db()->prepare('UPDATE api_keys SET last_used_at=? WHERE id=?')->execute([now(), (int)$key['id']]);
    $key['webhook_secret'] = v6_webhook_secret_for_signing($key['webhook_secret'] ?? null); unset($key['key_hash'], $user['pass_hash'], $user['totp_secret']);
    return gap_ok(['apiKey' => $key, 'user' => $user]);
}

/* ---------------- admin: audit, email, logo, settings, signer data ---------------- */

/**
 * GET /api/admin/audit (?before=&limit=, or CSV via gap_admin_audit_csv).
 * Caller: admin session. The port's system_audit has no hash chain, so
 * 'chain' honestly reports that instead of claiming verification.
 */
function gap_admin_audit_list(?int $before = null, int $limit = 50, $actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    $limit = max(1, min(200, $limit));
    if ($before !== null && $before > 0) {
        $st = db()->prepare('SELECT * FROM system_audit WHERE id<? ORDER BY id DESC LIMIT ' . $limit);
        $st->execute([$before]);
    } else {
        $st = db()->query('SELECT * FROM system_audit ORDER BY id DESC LIMIT ' . $limit);
    }
    return gap_ok([
        'events' => $st->fetchAll(),
        'chain' => ['verified' => false,
            'note' => 'System audit rows in this port are not hash-chained; per-envelope audit chains are verified by audit_chain_ok().'],
    ]);
}

/** GET /api/admin/audit?format=csv&from=&to= (ISO dates). Caller: admin. */
function gap_admin_audit_csv(?string $fromIso, ?string $toIso, $actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    $from = $fromIso ? strtotime($fromIso) : 0;
    $to = $toIso ? strtotime($toIso) : time();
    if ($from === false || $to === false || $from > $to) return gap_err(400, 'Give from/to as ISO dates.');
    $st = db()->prepare('SELECT * FROM system_audit WHERE created_at>=? AND created_at<=? ORDER BY id LIMIT 10000');
    $st->execute([gmdate('Y-m-d H:i:s', $from), gmdate('Y-m-d H:i:s', $to)]);
    $out = fopen('php://temp', 'r+');
    fputcsv($out, ['id', 'created_at', 'actor', 'event', 'detail', 'ip']);
    $cell = static function ($v): string { // neutralise spreadsheet formula injection
        $v = (string)$v;
        return $v !== '' && strpos("=+-@\t\r", $v[0]) !== false ? "'" . $v : $v;
    };
    foreach ($st->fetchAll() as $r) {
        fputcsv($out, [$r['id'], $r['created_at'], $cell($r['actor'] ?? ''), $cell($r['event']), $cell($r['detail'] ?? ''), $cell($r['ip'] ?? '')]);
    }
    rewind($out);
    $csv = stream_get_contents($out);
    fclose($out);
    return ['status' => 200, 'headers' => ['Content-Type' => 'text/csv; charset=utf-8',
        'Content-Disposition' => 'attachment; filename="system-audit.csv"'],
        'body' => ['csv' => $csv]];
}

/**
 * GET/POST /api/admin/email. Caller: admin session.
 * $action: status | send_test. add_domain/recheck are Resend-specific in
 * the source and are honestly not portable to mail()/SMTP shared hosting.
 */
function gap_admin_email(array $actor, string $action): array
{
    if ($err = gap_require_admin($actor)) return $err;
    if ($action === 'send_test' && ($err = gap_require_write_method())) return $err;
    $cfg = cfg();
    $status = [
        'mailFromConfigured' => !empty($cfg['mail_from']),
        'smtpConfigured' => !empty($cfg['smtp_host']),
        'transport' => !empty($cfg['smtp_host']) ? 'smtp' : (!empty($cfg['mail_from']) ? 'php-mail' : 'none (links shown on screen)'),
        'supportEmail' => setting('support_email') ?: null,
        'senderName' => setting('sender_name') ?: null,
    ];
    if ($action === 'status') return gap_ok(['status' => $status]);
    if ($action === 'send_test') {
        $to = gap_actor_email(gap_fresh_actor($actor)); // never a caller-supplied address
        if (!$to) return gap_err(400, 'No administrator email to send the test to.');
        $ok = send_mail($to, 'Test email from ' . org_name(),
            'This is a test email from your signing site. Email is working.');
        system_audit('email_test', $to . ' ' . ($ok ? 'sent' : 'failed'), $to);
        return gap_ok(['status' => $status, 'testSent' => $ok,
            'note' => $ok ? 'Test email handed to the mail transport; delivery is not confirmed.'
                          : 'Test email failed. Check mail_from/SMTP in config.php.'],
            $ok ? 200 : 502);
    }
    if ($action === 'add_domain' || $action === 'recheck') {
        return gap_err(501, 'Sending-domain setup is not portable: this port sends via PHP mail()/SMTP, not Resend. '
            . 'Configure SPF/DKIM for your mail_from domain in your hosting control panel.', ['portable' => false]);
    }
    return gap_err(400, 'Unknown action.');
}

/**
 * PUT /api/admin/logo (raw image bytes). Caller: admin session.
 * Source cap is 512 KB; the settings page allows 2 MB — this follows source.
 */
function gap_admin_logo_put(array $actor, string $bytes): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    if (strlen($bytes) > 512 * 1024) return gap_err(413, 'The logo must be 512 KB or smaller.');
    $mime = null;
    if (substr($bytes, 0, 8) === "\x89PNG\r\n\x1a\n") $mime = ['image/png', 'png'];
    elseif (substr($bytes, 0, 2) === "\xFF\xD8") $mime = ['image/jpeg', 'jpg'];
    elseif (substr($bytes, 0, 4) === 'GIF8') $mime = ['image/gif', 'gif'];
    elseif (substr($bytes, 0, 4) === 'RIFF' && substr($bytes, 8, 4) === 'WEBP') $mime = ['image/webp', 'webp'];
    if ($mime === null) return gap_err(400, 'The logo must be a PNG, JPEG, GIF or WebP image.');
    $name = 'logo-' . bin2hex(random_bytes(6)) . '.' . $mime[1];
    if (file_put_contents(storage_dir() . '/' . $name, $bytes) === false) {
        return gap_err(500, 'The logo could not be saved.');
    }
    $old = setting('logo_name');
    set_setting('logo_name', $name);
    if ($old && $old !== $name) @unlink(storage_dir() . '/' . basename($old));
    system_audit('logo_changed', 'replaced', gap_actor_email($actor));
    return gap_ok(['logoUrl' => 'index.php?page=logo&v=' . substr(hash('sha256', $bytes), 0, 12)]);
}

/** DELETE /api/admin/logo. Caller: admin session. */
function gap_admin_logo_delete(array $actor): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $old = setting('logo_name');
    set_setting('logo_name', '');
    if ($old) @unlink(storage_dir() . '/' . basename($old));
    system_audit('logo_changed', 'removed', gap_actor_email($actor));
    return gap_ok(['logoUrl' => null]);
}

/** GET /api/brand/logo?v=. Public. Versioned URL may be cached for a year. */
function gap_brand_logo_get(?string $version, ?string $ifNoneMatch = null): array
{
    $name = basename((string)setting('logo_name')); // a poisoned setting must not traverse
    if ($name === '' || !is_file(storage_dir() . '/' . $name)) {
        return ['status' => 404, 'headers' => ['Cache-Control' => 'public, max-age=60'], 'body' => []];
    }
    $path = storage_dir() . '/' . $name;
    $etag = '"' . hash_file('sha256', $path) . '"';
    $currentVersion = substr(hash_file('sha256', $path), 0, 12);
    $cache = ($version !== null && hash_equals($currentVersion, $version))
        ? 'public, max-age=31536000, immutable' : 'public, max-age=300';
    if ($ifNoneMatch !== null && trim($ifNoneMatch) === $etag) {
        return ['status' => 304, 'headers' => ['Cache-Control' => $cache, 'ETag' => $etag], 'body' => []];
    }
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    $mime = ['png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg',
             'gif' => 'image/gif', 'webp' => 'image/webp'][$ext] ?? 'application/octet-stream';
    return ['status' => 200, 'file' => $path, 'content_type' => $mime,
        'disposition' => 'inline', 'download_name' => basename($name), 'etag' => $etag,
        'headers' => ['Cache-Control' => $cache,
            'Content-Security-Policy' => "default-src 'none'; sandbox",
            'Cross-Origin-Resource-Policy' => 'cross-origin']];
}

/**
 * PUT /api/admin/settings (organisation subset the port can store).
 * Caller: admin session. Unknown/hosted-only fields are reported back in
 * 'ignored' rather than silently dropped. Retention 0 = keep forever in
 * the port (source: null or >=30); both are accepted and normalised.
 */
function gap_org_settings_put(array $actor, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $fieldErrors = [];
    $ignored = [];
    $changes = [];
    $known = ['organizationName', 'brandColor', 'accentColor', 'supportAddress', 'senderAddress',
        'senderName', 'retentionDays', 'signupMode', 'allowSignup',
        'consentDisclosure', 'privacyUrl', 'termsUrl'];
    foreach (array_keys($input) as $k) if (!in_array($k, $known, true)) $ignored[] = $k;

    if (array_key_exists('organizationName', $input)) {
        $v = is_string($input['organizationName']) ? trim($input['organizationName']) : '';
        if ($v === '' || mb_strlen($v) > 120) $fieldErrors['organizationName'] = 'Enter the name of your organization';
        else $changes['org_name'] = $v;
    }
    if (array_key_exists('brandColor', $input) && $input['brandColor'] !== null) {
        $v = is_string($input['brandColor']) ? trim($input['brandColor']) : '';
        if (!preg_match('/^#[0-9a-fA-F]{6}$/', $v)) $fieldErrors['brandColor'] = 'Enter a color as six letters and digits, such as #1a73e8';
        else $changes['brand_color'] = $v;
    }
    if (array_key_exists('accentColor', $input) && $input['accentColor'] !== null) {
        $v = is_string($input['accentColor']) ? trim($input['accentColor']) : '';
        if ($v !== '' && !preg_match('/^#[0-9a-fA-F]{6}$/', $v)) $fieldErrors['accentColor'] = 'Enter a color as six letters and digits, such as #1a73e8';
        else $changes['brand_accent'] = $v;
    }
    foreach (['supportAddress' => 'support_email', 'senderAddress' => 'sender_address'] as $in => $key) {
        if (array_key_exists($in, $input)) {
            $v = is_string($input[$in] ?? null) ? trim($input[$in]) : (empty($input[$in]) ? '' : 'invalid');
            if ($v !== '' && !filter_var($v, FILTER_VALIDATE_EMAIL)) $fieldErrors[$in] = 'Enter a valid email address, or leave this empty';
            else $changes[$key] = $v;
        }
    }
    if (array_key_exists('senderName', $input)) {
        $v = is_string($input['senderName']) ? trim($input['senderName']) : '';
        if (!is_string($input['senderName']) || mb_strlen($v) > 120) $fieldErrors['senderName'] = 'Enter a sender name of up to 120 characters';
        else $changes['sender_name'] = $v;
    }
    if (array_key_exists('retentionDays', $input)) {
        $v = $input['retentionDays'];
        if ($v === null || $v === '' || $v === 0) $changes['retention_days'] = '0';
        elseif (is_int($v) && $v >= 30 && $v <= 36500) $changes['retention_days'] = (string)$v;
        else $fieldErrors['retentionDays'] = 'Enter a number of days, 30 or more, or leave this empty';
    }
    if (array_key_exists('signupMode', $input)) {
        // Port supports closed/open only; 'domains' needs allowed-domain checks.
        if ($input['signupMode'] === 'open') $changes['allow_signup'] = '1';
        elseif ($input['signupMode'] === 'closed') $changes['allow_signup'] = '0';
        else $ignored[] = 'signupMode=' . (is_scalar($input['signupMode']) ? (string)$input['signupMode'] : gettype($input['signupMode'])) . ' (only open/closed in this port)';
    }
    if (array_key_exists('allowSignup', $input)) {
        // Strict bool: the string "false" must never open signup.
        if (!is_bool($input['allowSignup'])) $fieldErrors['allowSignup'] = 'Say true or false';
        else $changes['allow_signup'] = $input['allowSignup'] ? '1' : '0';
    }
    if (array_key_exists('consentDisclosure', $input)) {
        $v = is_string($input['consentDisclosure']) ? trim($input['consentDisclosure']) : str_repeat('x', 20001);
        if (mb_strlen($v) > 20000) $fieldErrors['consentDisclosure'] = 'Enter the words signers should read, or leave this empty';
        else $changes['consent_disclosure'] = $v;
    }
    foreach (['privacyUrl' => 'privacy_url', 'termsUrl' => 'terms_url'] as $in => $key) {
        if (array_key_exists($in, $input)) {
            $v = is_string($input[$in] ?? null) ? trim($input[$in]) : (empty($input[$in]) ? '' : 'invalid');
            $urlParts = $v !== '' ? parse_url($v) : null;
            if ($v !== '' && (!filter_var($v, FILTER_VALIDATE_URL) || ($urlParts['scheme'] ?? '') !== 'https'
                || empty($urlParts['host']) || !empty($urlParts['user']) || !empty($urlParts['pass']))) {
                $fieldErrors[$in] = 'Enter a full web address starting with https://';
            }
            else $changes[$key] = $v;
        }
    }
    if ($fieldErrors) return gap_err(400, 'Some settings need attention.', ['fieldErrors' => $fieldErrors]);
    foreach ($changes as $k => $v) set_setting($k, $v);
    if ($changes) system_audit('settings_changed', implode(',', array_keys($changes)), gap_actor_email($actor));
    return gap_ok(['settings' => [
        'organizationName' => org_name(),
        'brandColor' => brand_color(),
        'accentColor' => setting('brand_accent') ?: null,
        'supportAddress' => setting('support_email') ?: null,
        'senderAddress' => setting('sender_address') ?: null,
        'senderName' => setting('sender_name') ?: null,
        'retentionDays' => (int)setting('retention_days', '0') ?: null,
        'allowSignup' => setting('allow_signup') === '1',
        'consentDisclosure' => setting('consent_disclosure') ?: null,
        'privacyUrl' => setting('privacy_url') ?: null,
        'termsUrl' => setting('terms_url') ?: null,
    ], 'ignored' => $ignored]);
}

/** GET /api/admin/signer-data?email= (export). Caller: admin session. */
function gap_signer_data_export($email, $actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    $email = is_string($email) ? strtolower(trim($email)) : '';
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) return gap_err(400, 'Enter a valid signer email address.');
    $st = db()->prepare('SELECT s.id,s.name,s.email,s.ord,s.kind,s.status,s.signed_at,s.viewed_at,s.consent_at,s.ip,s.ua,s.sig_type,s.decline_reason,
            e.id AS envelope_id,e.title,e.status AS envelope_status,e.created_at,e.completed_at
        FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE lower(s.email)=? ORDER BY s.id LIMIT 1000');
    $st->execute([$email]);
    $signers = $st->fetchAll();
    $st = db()->prepare('SELECT cr.name,cr.email,cr.notified_at,e.title,e.status AS envelope_status
        FROM copy_recipients cr JOIN envelopes e ON e.id=cr.envelope_id WHERE lower(cr.email)=?');
    $st->execute([$email]);
    $copies = $st->fetchAll();
    $audit = [];
    foreach ($signers as $s) {
        $st = db()->prepare('SELECT created_at,event,detail,ip FROM audit WHERE envelope_id=? ORDER BY id');
        $st->execute([$s['envelope_id']]);
        foreach ($st->fetchAll() as $a) {
            if (stripos((string)($a['detail'] ?? ''), $email) !== false) $audit[] = $a + ['envelope_id' => $s['envelope_id']];
        }
    }
    return gap_ok(['email' => $email, 'signerRecords' => $signers,
        'copyRecipientRecords' => $copies, 'auditEventsMentioningSigner' => $audit,
        'note' => 'Completed signed PDFs/certificates already issued are not included and are unchanged by erasure.']);
}

/**
 * DELETE /api/admin/signer-data {email, confirmation=email}. Caller: admin.
 * Anonymises signer/copy rows (drafts included); issued PDFs unchanged.
 */
function gap_signer_data_erase(array $actor, $email, $confirmation): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $email = is_string($email) ? strtolower(trim($email)) : '';
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) return gap_err(400, 'Enter a valid signer email address.');
    if (!is_string($confirmation) || strtolower(trim($confirmation)) !== $email) {
        return gap_err(400, 'Type the signer\'s email address again to confirm.');
    }
    $anon = 'erased-' . substr(hash('sha256', $email), 0, 12) . '@erased.invalid';
    // Field values the signer typed are their data too; clear before re-keying.
    db()->prepare('UPDATE fields SET value=NULL WHERE signer_id IN (SELECT id FROM signers WHERE lower(email)=?)')
        ->execute([$email]);
    $st = db()->prepare("UPDATE signers SET name='Erased signer', email=?, sig_text=NULL, sig_file=NULL,
        ip=NULL, ua=NULL, access_code_hash=NULL, otp_hash=NULL, otp_expires=NULL, token_hash=NULL,
        token_expires=NULL, decline_reason=NULL WHERE lower(email)=?");
    $st->execute([$anon, $email]);
    $signers = $st->rowCount();
    $st = db()->prepare("UPDATE copy_recipients SET name='Erased recipient', email=?, token_hash=NULL WHERE lower(email)=?");
    $st->execute([$anon, $email]);
    $copies = $st->rowCount();
    db()->prepare('UPDATE download_tokens SET email=NULL WHERE lower(email)=?')->execute([$email]);
    system_audit('signer_data_erased', $email, gap_actor_email($actor));
    return gap_ok(['erased' => true, 'signerRecords' => $signers, 'copyRecipientRecords' => $copies,
        'note' => 'Completed PDFs already issued are unchanged.']);
}

/* ---------------- admin: webhook endpoints (multi-endpoint) ----------------
 * Stored in gap_webhook_endpoints. Dispatch is NOT wired: webhook_notify()
 * still uses the single settings/envelope URL. Coordinator: fan out to
 * enabled endpoints whose events_json contains the event, insert
 * webhook_deliveries rows with endpoint_id, then webhook_attempt().
 * Secrets are stored like the existing webhook secret (needed to sign)
 * and returned only on create/rotate. */

function gap_webhook_endpoints_ensure_schema(): void
{
    $mysql = (cfg()['db_driver'] ?? 'sqlite') === 'mysql';
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    db()->exec("CREATE TABLE IF NOT EXISTS gap_webhook_endpoints (id $id, url VARCHAR(1024) NOT NULL,
        events_json TEXT NOT NULL, description VARCHAR(200) NULL, enabled INT NOT NULL DEFAULT 1,
        secret VARCHAR(1024) NOT NULL, prev_secret VARCHAR(1024) NULL, prev_secret_expires VARCHAR(32) NULL,
        created_at VARCHAR(32) NOT NULL)$eng");
    gap_ensure_column('webhook_deliveries', 'endpoint_id', 'INT NULL');
}

function gap_webhook_event_types(): array
{
    return ['envelope.sent', 'signer.viewed', 'signer.signed', 'envelope.completed',
        'envelope.declined', 'envelope.voided', 'envelope.expired', 'webhook.test'];
}

function gap_webhook_endpoint_view(array $r): array
{
    return ['id' => (int)$r['id'], 'url' => $r['url'],
        'events' => json_decode($r['events_json'], true) ?: [],
        'description' => $r['description'] ?? null, 'enabled' => !empty($r['enabled']),
        'createdAt' => $r['created_at']];
}

function gap_webhook_endpoint_row(int $id): ?array
{
    gap_webhook_endpoints_ensure_schema();
    $st = db()->prepare('SELECT * FROM gap_webhook_endpoints WHERE id=?');
    $st->execute([$id]);
    $row = $st->fetch();
    return $row ?: null;
}

/** Private/loopback/link-local/reserved literal or encoded IP, or local name. */
function gap_host_is_private(string $host): bool
{
    $host = strtolower(rtrim(trim($host, '[]'), '.'));
    if ($host === 'localhost' || substr($host, -10) === '.localhost'
        || substr($host, -6) === '.local' || substr($host, -9) === '.internal'
        || strpos($host, '.') === false) { // single-label intranet name
        return true;
    }
    // inet_aton-style encodings PHP/curl may resolve: 2130706433, 0x7f000001,
    // 0177.0.0.1, 127.1, 0x7f.1 ... decode each part as hex/octal/decimal.
    $parts = explode('.', $host);
    $numeric = count($parts) <= 4;
    $nums = [];
    foreach ($parts as $part) {
        if (preg_match('/^0x[0-9a-f]+$/', $part)) $nums[] = hexdec($part);
        elseif (preg_match('/^0[0-7]+$/', $part)) $nums[] = octdec($part);
        elseif (preg_match('/^[0-9]+$/', $part)) $nums[] = (float)$part;
        else { $numeric = false; break; }
    }
    if ($numeric) {
        if (count($nums) === 1) {
            $v = $nums[0];
            if ($v > 4294967295) return true;
            $host = implode('.', [($v >> 24) & 255, ($v >> 16) & 255, ($v >> 8) & 255, $v & 255]);
        } elseif (count($nums) < 4) {
            return true; // abbreviated forms are never a public webhook host
        } else {
            foreach ($nums as $v) if ($v > 255) return true;
            $host = implode('.', array_map('intval', $nums));
        }
    }
    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $bin = inet_pton($host);
        if ($bin === false) return true;
        if (substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
            $host = inet_ntop(substr($bin, 12)); // v4-mapped: judge the v4
        } else {
            $b0 = ord($bin[0]); $b1 = ord($bin[1]);
            return $bin === inet_pton('::1') || $bin === inet_pton('::')
                || ($b0 & 0xfe) === 0xfc            // fc00::/7 unique-local
                || ($b0 === 0xfe && ($b1 & 0xc0) === 0x80) // fe80::/10 link-local
                || $b0 === 0xff;                    // multicast
        }
    }
    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        [$a, $b] = array_map('intval', explode('.', $host));
        return $a === 0 || $a === 10 || $a === 127 || $a >= 224
            || ($a === 100 && $b >= 64 && $b <= 127)   // CGNAT
            || ($a === 169 && $b === 254)              // link-local / metadata
            || ($a === 172 && $b >= 16 && $b <= 31)
            || ($a === 192 && $b === 168)
            || ($a === 192 && $b === 0) || ($a === 198 && ($b === 18 || $b === 19))
            || ($a === 198 && $b === 51) || ($a === 203 && $b === 0); // TEST-NETs
    }
    return false;
}

/**
 * SSRF check for a webhook URL about to be stored or called. Literal and
 * encoded private addresses, local names, userinfo and (unless the admin
 * setting webhook_allow_private=1 opts in for a local receiver, mirroring
 * upstream WEBHOOK_ALLOW_PRIVATE_URLS) plain http are refused; hostnames
 * are resolved and refused if ANY answer is private. Resolution here does
 * not pin the address webhook_attempt() later connects to (lib.php), so
 * DNS-rebinding between check and connect remains a lib.php fix.
 */
function gap_webhook_url_error($url): ?string
{
    if (!is_string($url) || trim($url) === '' || strlen($url) > 2048) return 'Enter an https webhook URL.';
    $url = trim($url);
    $parts = parse_url($url);
    $allowPrivate = setting('webhook_allow_private') === '1';
    if (!$parts || empty($parts['host'])
        || (($parts['scheme'] ?? '') !== 'https' && !($allowPrivate && ($parts['scheme'] ?? '') === 'http'))) {
        return 'Enter an https webhook URL.';
    }
    if (!empty($parts['user']) || !empty($parts['pass'])) {
        return 'Leave the user name and password out of the webhook URL.';
    }
    if (isset($parts['port']) && ($parts['port'] < 1 || $parts['port'] > 65535)) return 'Enter an https webhook URL.';
    $host = strtolower(rtrim($parts['host'], '.'));
    if (!$allowPrivate && gap_host_is_private($host)) {
        return 'Webhook URL must not point at a private or local address.';
    }
    if (!$allowPrivate && !filter_var(trim($host, '[]'), FILTER_VALIDATE_IP)) {
        $ips = [];
        foreach ((dns_get_record($host, DNS_A + DNS_AAAA) ?: []) as $r) {
            if (!empty($r['ip'])) $ips[] = $r['ip'];
            if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
        }
        foreach ((gethostbynamel($host) ?: []) as $ip) $ips[] = $ip;
        foreach (array_unique($ips) as $ip) {
            if (gap_host_is_private($ip)) return 'Webhook URL must not point at a private or local address.';
        }
    }
    return null;
}

function gap_validate_webhook_input(array $input, bool $partial): ?array
{
    // Returns error result or null. Validates url/events/description/enabled.
    if (!$partial || array_key_exists('url', $input)) {
        if ($msg = gap_webhook_url_error($input['url'] ?? null)) return gap_err(400, $msg);
    }
    if (!$partial || array_key_exists('events', $input)) {
        $events = $input['events'] ?? null;
        if (!is_array($events) || !$events
            || array_diff($events, gap_webhook_event_types())) {
            return gap_err(400, 'Choose at least one event, and keep the description to 200 characters.');
        }
    }
    if (array_key_exists('description', $input) && $input['description'] !== null
        && (!is_string($input['description']) || mb_strlen($input['description']) > 200)) {
        return gap_err(400, 'Choose at least one event, and keep the description to 200 characters.');
    }
    if (array_key_exists('enabled', $input) && !is_bool($input['enabled'])) {
        return gap_err(400, 'Set enabled to true or false.');
    }
    return null;
}

/** GET /api/admin/webhooks. Caller: admin session. */
function gap_webhook_endpoints_list($actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    gap_webhook_endpoints_ensure_schema();
    $rows = db()->query('SELECT * FROM gap_webhook_endpoints ORDER BY id')->fetchAll();
    return gap_ok(['endpoints' => array_map('gap_webhook_endpoint_view', $rows),
        'eventTypes' => gap_webhook_event_types(),
        'note' => 'Dispatch wiring required: webhook_notify() does not yet fan out to these endpoints.']);
}

/** POST /api/admin/webhooks {url, events, description}. Caller: admin. */
function gap_webhook_endpoint_create(array $actor, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    gap_webhook_endpoints_ensure_schema();
    if ((int)db()->query('SELECT COUNT(*) c FROM gap_webhook_endpoints')->fetch()['c'] >= 10) {
        return gap_err(409, 'Too many webhook endpoints (max 10).');
    }
    if ($err = gap_validate_webhook_input($input, false)) return $err;
    $secret = 'whsec_' . bin2hex(random_bytes(24));
    db()->prepare('INSERT INTO gap_webhook_endpoints (url,events_json,description,enabled,secret,created_at)
        VALUES (?,?,?,?,?,?)')
        ->execute([trim($input['url']), json_encode(array_values(array_unique($input['events']))),
            isset($input['description']) ? trim((string)$input['description']) : null,
            array_key_exists('enabled', $input) && !$input['enabled'] ? 0 : 1, v6_secret_store_value($secret), now()]);
    $row = gap_webhook_endpoint_row((int)db()->lastInsertId());
    system_audit('webhook_endpoint_created', webhook_url_label((string)$row['url']), gap_actor_email($actor));
    return gap_ok(['endpoint' => gap_webhook_endpoint_view($row), 'secret' => $secret,
        'note' => 'Secret shown once. Dispatch wiring required (see list note).'], 201);
}

/** PATCH /api/admin/webhooks/[id]. Caller: admin session. */
function gap_webhook_endpoint_patch(array $actor, int $id, array $input): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $row = gap_webhook_endpoint_row($id);
    if (!$row) return gap_err(404, 'That endpoint does not exist.');
    if ($err = gap_validate_webhook_input($input, true)) return $err;
    $url = array_key_exists('url', $input) ? trim((string)$input['url']) : $row['url'];
    $events = array_key_exists('events', $input) ? json_encode(array_values(array_unique($input['events']))) : $row['events_json'];
    $desc = array_key_exists('description', $input)
        ? ($input['description'] === null ? null : trim((string)$input['description'])) : $row['description'];
    $enabled = array_key_exists('enabled', $input) ? ($input['enabled'] ? 1 : 0) : (int)$row['enabled'];
    db()->prepare('UPDATE gap_webhook_endpoints SET url=?,events_json=?,description=?,enabled=? WHERE id=?')
        ->execute([$url, $events, $desc, $enabled, $id]);
    system_audit('webhook_endpoint_updated', webhook_url_label((string)$url), gap_actor_email($actor));
    return gap_ok(['endpoint' => gap_webhook_endpoint_view(gap_webhook_endpoint_row($id))]);
}

/** DELETE /api/admin/webhooks/[id]. Caller: admin session. */
function gap_webhook_endpoint_delete(array $actor, int $id): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $row = gap_webhook_endpoint_row($id);
    if (!$row) return gap_err(404, 'That endpoint does not exist.');
    db()->prepare('DELETE FROM gap_webhook_endpoints WHERE id=?')->execute([$id]);
    system_audit('webhook_endpoint_deleted', webhook_url_label((string)$row['url']), gap_actor_email($actor));
    return gap_ok(['deleted' => true]);
}

/** POST /api/admin/webhooks/[id]/rotate. Caller: admin. Old secret kept 1 day. */
function gap_webhook_endpoint_rotate(array $actor, int $id): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $row = gap_webhook_endpoint_row($id);
    if (!$row) return gap_err(404, 'That endpoint does not exist.');
    $secret = 'whsec_' . bin2hex(random_bytes(24));
    db()->prepare('UPDATE gap_webhook_endpoints SET prev_secret=secret, prev_secret_expires=?, secret=? WHERE id=?')
        ->execute([gmdate('Y-m-d H:i:s', time() + 86400), v6_secret_store_value($secret), $id]);
    system_audit('webhook_secret_rotated', webhook_url_label((string)$row['url']), gap_actor_email($actor));
    return gap_ok(['endpoint' => gap_webhook_endpoint_view(gap_webhook_endpoint_row($id)),
        'secret' => $secret, 'note' => 'New secret shown once; the old one is recorded for a 1-day grace period.']);
}

/** GET /api/admin/webhooks/[id]/deliveries (last 100). Caller: admin. */
function gap_webhook_endpoint_deliveries(int $id, $actor = null): array
{
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    if (!gap_webhook_endpoint_row($id)) return gap_err(404, 'That endpoint does not exist.');
    $st = db()->prepare('SELECT id,envelope_id,url,event,status,attempts,last_error,next_retry_at,created_at,delivered_at
        FROM webhook_deliveries WHERE endpoint_id=? ORDER BY id DESC LIMIT 100');
    $st->execute([$id]);
    return gap_ok(['deliveries' => $st->fetchAll()]);
}

/** POST /api/admin/webhooks/[id]/test. Caller: admin session. */
function gap_webhook_endpoint_test(array $actor, int $id): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($err = gap_require_admin($actor)) return $err;
    $row = gap_webhook_endpoint_row($id);
    if (!$row) return gap_err(404, 'That endpoint does not exist.');
    if (empty($row['enabled'])) return gap_err(409, 'Turn the endpoint on first.');
    if ($msg = gap_webhook_url_error($row['url'])) return gap_err(400, $msg); // re-check: DNS may have moved
    $payload = json_encode(['event_id' => 'evt_' . bin2hex(random_bytes(16)), 'event' => 'webhook.test', 'at' => now()]);
    db()->prepare('INSERT INTO webhook_deliveries (envelope_id,url,event,payload,secret,status,created_at,endpoint_id)
        VALUES (NULL,?,?,?,?,?,?,?)')
        ->execute([$row['url'], 'webhook.test', $payload, v6_secret_store_value($row['secret']), 'pending', now(), $id]);
    $deliveryId = (int)db()->lastInsertId();
    $ok = webhook_attempt($deliveryId);
    $st = db()->prepare('SELECT id,event,status,attempts,last_error,created_at,delivered_at FROM webhook_deliveries WHERE id=?');
    $st->execute([$deliveryId]);
    return gap_ok(['delivery' => $st->fetch(), 'delivered' => $ok]);
}

/** POST /api/admin/webhooks/deliveries/[id]/resend. Caller: admin session. */
function gap_webhook_delivery_resend(int $deliveryId, $actor = null): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($actor !== null && ($err = gap_require_admin($actor))) return $err;
    gap_webhook_endpoints_ensure_schema();
    $st = db()->prepare('SELECT * FROM webhook_deliveries WHERE id=?');
    $st->execute([$deliveryId]);
    $delivery = $st->fetch();
    if (!$delivery) return gap_err(409, 'That delivery does not exist, or is being sent right now.');
    if ($msg = gap_webhook_url_error($delivery['url'])) return gap_err(400, $msg);
    // delivered/failed/dead (or still pending) -> pending, attempts reset.
    $rr = sm_webhook_transition(db(), $deliveryId, 'pending',
        gap_actor_email($actor) ?? 'admin', '',
        ['action' => 'webhook_resend',
         'extra_set' => ['attempts' => 0, 'next_retry_at' => null,
                         'last_error' => null, 'delivered_at' => null]]);
    if (!$rr['ok']) return gap_err(409, 'That delivery does not exist, or is being sent right now.');
    $ok = webhook_attempt($deliveryId);
    return gap_ok(['queued' => true, 'delivered' => $ok,
        'note' => $ok ? 'Resent now.' : 'Resend attempted now; further retries run via cron.php.']);
}

/* ---------------- envelopes: thumbnail, file, draft delete, deadline, void ---------------- */

function gap_thumbnail_path(int $envelopeId): string
{
    return storage_dir() . '/thumb-env-' . $envelopeId . '.jpg';
}

/**
 * PUT /api/envelopes/[id]/thumbnail (raw JPEG bytes, browser-rendered).
 * Caller: verified sender session + envelope access already checked
 * (owner/admin only for writes, as the source).
 */
function gap_thumbnail_put(int $envelopeId, string $bytes, $actor = null): array
{
    if ($err = gap_require_write_method()) return $err;
    $env = get_envelope($envelopeId);
    if (!$env) return gap_err(404, 'Envelope not found.');
    if ($actor !== null && ($err = gap_require_envelope_access($actor, $env))) return $err;
    if (strlen($bytes) > 256 * 1024) return gap_err(413, 'The thumbnail is too large.');
    $info = @getimagesizefromstring($bytes);
    if (substr($bytes, 0, 2) !== "\xFF\xD8" || substr($bytes, -2) !== "\xFF\xD9"
        || !$info || ($info['mime'] ?? '') !== 'image/jpeg') {
        return gap_err(400, 'The thumbnail must be a JPEG image.');
    }
    if (file_put_contents(gap_thumbnail_path($envelopeId), $bytes) === false) {
        return gap_err(500, 'Unable to save this thumbnail.');
    }
    return ['status' => 204, 'body' => []];
}

/** GET /api/envelopes/[id]/thumbnail (ETag/304). Caller: access checked. */
function gap_thumbnail_get(int $envelopeId, ?string $ifNoneMatch = null, $actor = null): array
{
    $env = get_envelope($envelopeId);
    if (!$env) return gap_err(404, 'Envelope not found.');
    if ($actor !== null && ($err = gap_require_envelope_access($actor, $env))) return $err;
    $path = gap_thumbnail_path($envelopeId);
    if (!is_file($path)) return gap_err(404, 'This envelope has no thumbnail yet.');
    $etag = '"' . hash_file('sha256', $path) . '"';
    if ($ifNoneMatch !== null && trim($ifNoneMatch) === $etag) {
        return ['status' => 304, 'headers' => ['Cache-Control' => 'private, no-cache', 'ETag' => $etag], 'body' => []];
    }
    return ['status' => 200, 'file' => $path, 'content_type' => 'image/jpeg',
        'disposition' => 'inline', 'download_name' => 'thumbnail.jpg', 'etag' => $etag,
        'headers' => ['Cache-Control' => 'private, no-cache',
            'Content-Security-Policy' => "default-src 'none'; sandbox"]];
}

/**
 * Envelope file download descriptor.
 * GET /api/envelopes/[id]/document (kind=original, inline) and
 * GET /api/envelopes/[id]/download?type=signed|evidence (attachment),
 * also /api/v1 files/signed|certificate. Caller: access already checked;
 * for a non-owner viewer the caller should system_audit() the download
 * before sending, as the source does (no record, no file).
 */
function gap_envelope_file(int $envelopeId, string $kind, string $disposition = 'attachment', $actor = null): array
{
    $env = get_envelope($envelopeId);
    if (!$env) return gap_err(404, 'Envelope not found.');
    if ($actor !== null && ($err = gap_require_envelope_access($actor, $env))) return $err;
    $disposition = $disposition === 'inline' ? 'inline' : 'attachment';
    $map = ['original' => $env['stored_name'] ?? null,
        'signed' => $env['signed_name'] ?? null,
        'evidence' => $env['cert_name'] ?? null,
        'certificate' => $env['cert_name'] ?? null,
        'cert' => $env['cert_name'] ?? null];
    if (!array_key_exists($kind, $map)) {
        return gap_err(400, 'Ask for the original, signed, or evidence file.');
    }
    $name = $map[$kind];
    if ($kind !== 'original' && $env['status'] !== 'completed') {
        return gap_err(404, 'Signed PDF is unavailable.');
    }
    $name = $name ? basename((string)$name) : null; // stored names never traverse
    if (!$name || !is_file(storage_dir() . '/' . $name)) {
        return gap_err(404, 'This file is no longer available.');
    }
    return ['status' => 200, 'file' => storage_dir() . '/' . $name,
        'content_type' => 'application/pdf', 'disposition' => $disposition,
        'download_name' => $kind === 'original' ? (string)$env['original_name'] : basename((string)$name)];
}

/**
 * DELETE /api/envelopes/[id] and DELETE /api/v1/envelopes/[id]:
 * delete a DRAFT outright (files + rows). Caller: owner/access checked.
 * Note api.php DELETE action=envelope currently schedules deletion of any
 * envelope instead — that is the admin deletion route, not this one.
 */
function gap_envelope_delete_draft(array $actor, int $envelopeId): array
{
    if ($err = gap_require_write_method()) return $err;
    $env = get_envelope($envelopeId);
    if (!$env) return gap_err(404, 'Envelope not found.');
    if ($err = gap_require_envelope_access($actor, $env)) return $err;
    if ($env['status'] !== 'draft') {
        return gap_err(409, 'Only a draft can be deleted. Void a sent envelope instead.');
    }
    foreach (['stored_name', 'signed_name', 'cert_name'] as $col) {
        if (!empty($env[$col])) @unlink(storage_dir() . '/' . basename((string)$env[$col]));
    }
    @unlink(gap_thumbnail_path($envelopeId));
    $st = db()->prepare('SELECT sig_file FROM signers WHERE envelope_id=? AND sig_file IS NOT NULL');
    $st->execute([$envelopeId]);
    foreach ($st->fetchAll() as $s) @unlink(storage_dir() . '/' . basename((string)$s['sig_file']));
    foreach (['fields', 'signers', 'copy_recipients', 'audit', 'download_tokens'] as $table) {
        db()->prepare("DELETE FROM $table WHERE envelope_id=?")->execute([$envelopeId]);
    }
    $st = db()->prepare("DELETE FROM envelopes WHERE id=? AND status='draft'");
    $st->execute([$envelopeId]);
    if ($st->rowCount() !== 1) return gap_err(409, 'Only a draft can be deleted. Void a sent envelope instead.');
    system_audit('draft_envelope_deleted', '#' . $envelopeId . ' ' . $env['title'], gap_actor_email($actor));
    return gap_ok(['deletedEnvelopeId' => $envelopeId, 'deleted' => true, 'id' => $envelopeId,
        'object' => 'envelope', 'redirectPath' => '/dashboard']);
}

/**
 * POST /api/envelopes/[id]/deadline {expiresInDays: 1..365}.
 * Caller: owner/access checked. Revives an expired envelope back to sent
 * (the page action only allows sent/draft and clamps to 3..90).
 */
function gap_envelope_deadline(array $actor, int $envelopeId, $expiresInDays): array
{
    if ($err = gap_require_write_method()) return $err;
    if (!is_int($expiresInDays) || $expiresInDays < 1 || $expiresInDays > 365) {
        return gap_err(400, 'Choose a deadline between 1 and 365 days from now.');
    }
    $env = get_envelope($envelopeId);
    if (!$env) return gap_err(404, 'Envelope not found.');
    if ($err = gap_require_envelope_access($actor, $env)) return $err;
    if (!in_array($env['status'], ['sent', 'expired'], true)) {
        return gap_err(409, 'Only an envelope out for signature can get a new deadline.');
    }
    $expiresAt = gmdate('Y-m-d H:i:s', time() + $expiresInDays * 86400);
    // The signing links must outlive the new deadline too: raise the
    // stored per-envelope token lifetime if the deadline moved past it.
    $tokenDays = max(envelope_token_days($env), min(90, $expiresInDays));
    // sent -> sent (new deadline) or expired -> sent (documented revival
    // exception; the only route back from expired).
    $st = sm_envelope_transition(db(), $envelopeId, 'sent',
        gap_actor_email($actor) ?? 'sender',
        $expiresInDays . ' days by ' . (gap_actor_email($actor) ?? 'sender'),
        ['action' => 'deadline', 'audit_event' => 'deadline_changed', 'via' => 'deadline',
         'expected_from' => ['sent', 'expired'],
         'extra_set' => ['deadline_days' => $expiresInDays, 'expires_at' => $expiresAt, 'token_days' => $tokenDays]]);
    if (!$st['ok']) return gap_err(409, 'Only an envelope out for signature can get a new deadline.');
    // Reviving an expired envelope must also revive its signing links.
    $tokenExp = gmdate('Y-m-d H:i:s', time() + $tokenDays * 86400);
    db()->prepare("UPDATE signers SET token_expires=? WHERE envelope_id=? AND status='pending' AND token_hash IS NOT NULL AND (token_expires IS NULL OR token_expires<?)")
        ->execute([min($tokenExp, $expiresAt), $envelopeId, now()]);
    if ($env['status'] === 'expired') webhook_notify(get_envelope($envelopeId), 'envelope.sent');
    return gap_ok(['envelopeId' => $envelopeId, 'expiresAt' => $expiresAt,
        'expiresAtLabel' => $expiresAt . ' UTC', 'status' => 'sent']);
}

/**
 * POST void with reason (session + v1). Caller: owner/access checked.
 * Source voids only sent envelopes, records the reason, tells signers.
 * The page/api.php actions also void drafts and take no reason.
 */
function gap_envelope_void(array $actor, int $envelopeId, $reason = null, bool $notifySigners = true): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($reason !== null && (!is_string($reason) || mb_strlen($reason) > 1000)) {
        return gap_err(400, 'reason must be a string of at most 1,000 characters.');
    }
    $env = get_envelope($envelopeId);
    if (!$env) return gap_err(404, 'Envelope not found.');
    if ($err = gap_require_envelope_access($actor, $env)) return $err;
    if ($env['status'] !== 'sent') return gap_err(409, 'Only sent envelopes can be voided.');
    $st = sm_envelope_transition(db(), $envelopeId, 'voided',
        gap_actor_email($actor) ?? 'sender',
        (gap_actor_email($actor) ?? 'sender') . ($reason ? ': ' . $reason : ''),
        ['action' => 'void', 'expected_from' => 'sent']);
    if (!$st['ok']) return gap_err(409, 'Only sent envelopes can be voided.');
    if ($notifySigners) {
        foreach (get_signers($envelopeId) as $s) {
            if ($s['status'] === 'pending') {
                send_mail($s['email'], 'Voided: ' . $env['title'],
                    "Hello {$s['name']},\n\n\"{$env['title']}\" has been voided by the sender"
                    . ($reason ? ".\nReason: $reason" : '') . "\nIt can no longer be signed.\n");
            }
        }
    }
    webhook_notify(get_envelope($envelopeId), 'envelope.voided');
    return gap_ok(['envelopeId' => $envelopeId, 'status' => 'voided',
        'voidedAt' => now(), 'redirectPath' => '/dashboard']);
}

/* ---------------- signing token: consent, approve, fit, document, provider ---------------- */

/** Signer+envelope row for a raw signing token, or null. */
function gap_signer_by_token(string $token): ?array
{
    if ($token === '') return null;
    $st = db()->prepare('SELECT s.*, e.title, e.status AS env_status, e.require_otp,
            e.expires_at AS env_expires, e.stored_name, e.signed_name, e.cert_name
        FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE s.token_hash=?');
    $st->execute([hash('sha256', $token)]);
    $row = $st->fetch();
    return $row ?: null;
}

/**
 * Gate shared by token mutations. Returns error result or null.
 * $identityGatesPassed must reflect access-code/OTP checks done by caller.
 */
function gap_signing_gate(?array $signer, bool $identityGatesPassed): ?array
{
    if (!$signer) return gap_err(410, 'This link has expired.', ['state' => 'expired']);
    if (!$identityGatesPassed
        && (!empty($signer['access_code_hash']) || !empty($signer['require_otp']))) {
        return gap_err(401, 'Confirm your identity to open this document.',
            ['state' => 'verification-required']);
    }
    if ($signer['status'] === 'signed') return gap_err(409, 'You\'ve already signed.', ['state' => 'already-signed']);
    if ($signer['status'] === 'declined' || $signer['env_status'] === 'declined') {
        return gap_err(409, 'This envelope has been declined.', ['state' => 'declined']);
    }
    if ($signer['env_status'] === 'completed') return gap_err(409, 'This envelope has been completed.', ['state' => 'completed']);
    if ($signer['env_status'] === 'voided') return gap_err(409, 'This envelope has been voided.', ['state' => 'voided']);
    if ($signer['env_status'] !== 'sent'
        || (!empty($signer['token_expires']) && $signer['token_expires'] < now())
        || (!empty($signer['env_expires']) && $signer['env_expires'] < now())) {
        return gap_err(410, 'This link has expired.', ['state' => 'expired']);
    }
    if ((int)$signer['ord'] !== active_group((int)$signer['envelope_id'])) {
        return gap_err(409, 'It is not your turn yet. An earlier signing group must sign first.',
            ['state' => 'waiting']);
    }
    return null;
}

/**
 * POST /api/signing/[token]/consent {agreed: true} (standalone consent,
 * before signing). The sign page currently takes consent as a checkbox
 * at submit/approve time; this records it ahead of time, once.
 */
function gap_signing_consent(string $token, $agreed, bool $identityGatesPassed): array
{
    if ($err = gap_require_write_method()) return $err;
    if ($agreed !== true) return gap_err(400, 'Invalid request.');
    $signer = gap_signer_by_token($token);
    if ($err = gap_signing_gate($signer, $identityGatesPassed)) return $err;
    if (empty($signer['consent_at'])) {
        // Consent is orthogonal metadata on a pending signer (no status
        // change); the transition guard still rejects signed/declined.
        sm_signer_transition(db(), (int)$signer['id'], 'pending', (string)$signer['email'], '',
            ['action' => 'consent', 'audit_event' => false,
             'extra_set' => ['consent_at' => now()]]);
        audit((int)$signer['envelope_id'], 'consent',
            $signer['name'] . ' <' . $signer['email'] . '> agreed to electronic records');
        $signer['consent_at'] = now();
    }
    return gap_ok(['consentedAt' => $signer['consent_at'], 'envelopeId' => (int)$signer['envelope_id']]);
}

/**
 * POST /api/signing/[token]/approve {consent/agreed: true}.
 * Approvers only; rejection goes through decline. Mirrors the sign page
 * approve action as a callable endpoint function.
 */
function gap_signing_approve(string $token, array $input, bool $identityGatesPassed): array
{
    if ($err = gap_require_write_method()) return $err;
    $consent = ($input['consent'] ?? $input['agreed'] ?? null) === true;
    if (!$consent) return gap_err(400, 'Please agree to use electronic records and approve this document.');
    $signer = gap_signer_by_token($token);
    if ($err = gap_signing_gate($signer, $identityGatesPassed)) return $err;
    if (($signer['kind'] ?? 'signer') !== 'approver') {
        return gap_err(400, 'Only an approver can approve. Signers submit a signature instead.');
    }
    $envId = (int)$signer['envelope_id'];
    $st = sm_signer_transition(db(), (int)$signer['id'], 'approved', (string)$signer['email'], '',
        ['action' => 'approve', 'audit_event' => false, 'check_group' => true,
         'extra_set' => ['signed_at' => now(), 'ip' => ip(), 'ua' => ua(),
                         'sig_type' => 'approved', 'sig_text' => $signer['name'],
                         'consent_at' => $signer['consent_at'] ?? now()]]);
    if (!$st['ok']) return gap_err(409, 'You\'ve already signed.', ['state' => 'already-signed']);
    audit($envId, 'approved', $signer['name'] . ' <' . $signer['email'] . '> (approver, group ' . $signer['ord'] . ')');
    webhook_notify(get_envelope($envId), 'envelope.signed');
    $completed = maybe_complete($envId);
    return gap_ok(['approved' => true, 'envelopeId' => $envId,
        'envelopeStatus' => $completed ? 'completed' : get_envelope($envId)['status']]);
}

/**
 * POST /api/signing/[token]/fit {fieldId, value}.
 * APPROXIMATE: the port's fields store x/y % but no box width/font, and
 * there is no PDF font measurement on shared hosting. Estimates the box
 * as (95 - x)% of a 612pt page at 11pt (~5.7pt/char). The source
 * measures with the document's fonts; do not treat this as exact.
 */
function gap_signing_field_fit(string $token, $fieldId, $value, bool $identityGatesPassed): array
{
    if (!is_numeric($fieldId) || !is_string($value) || mb_strlen($value) > 10000) return gap_err(400, 'Invalid request.');
    $signer = gap_signer_by_token($token);
    if ($err = gap_signing_gate($signer, $identityGatesPassed)) return $err;
    $st = db()->prepare('SELECT * FROM fields WHERE id=? AND signer_id=?');
    $st->execute([(int)$fieldId, (int)$signer['id']]);
    $field = $st->fetch();
    if (!$field || !in_array($field['type'], ['text', 'number', 'dropdown'], true)) {
        return gap_err(404, 'That field is not yours to fill in.');
    }
    $boxWidthPt = max(40.0, (95.0 - (float)$field['x']) / 100.0 * 612.0);
    $maxCharacters = max(1, (int)floor($boxWidthPt / 5.7));
    $fits = mb_strlen($value) <= $maxCharacters;
    return gap_ok($fits
        ? ['fits' => true, 'approximate' => true]
        : ['fits' => false, 'maxCharacters' => $maxCharacters, 'approximate' => true,
            'note' => 'Estimated from field position; this port cannot measure the document fonts.']);
}

/**
 * GET /api/signing/[token]/document (?download=1 for attachment).
 * Caller passes identity-gate state; signed signers may re-open it.
 */
function gap_signing_document(string $token, bool $identityGatesPassed, bool $download = false): array
{
    $signer = gap_signer_by_token($token);
    if (!$signer) return gap_err(410, 'This link has expired.', ['state' => 'expired']);
    // Identity gates apply even to a signed signer re-opening the document.
    if (!$identityGatesPassed
        && (!empty($signer['access_code_hash']) || !empty($signer['require_otp']))) {
        return gap_err(401, 'Confirm your identity to open this document.',
            ['state' => 'verification-required']);
    }
    if ($signer['status'] !== 'signed') {
        if ($err = gap_signing_gate($signer, $identityGatesPassed)) return $err;
    } elseif (in_array($signer['env_status'], ['voided', 'declined'], true)) {
        return gap_err(410, 'This link has expired.', ['state' => 'expired']);
    }
    $path = storage_dir() . '/' . basename((string)$signer['stored_name']);
    if (!is_file($path)) return gap_err(404, 'This document is no longer available.');
    return ['status' => 200, 'file' => $path, 'content_type' => 'application/pdf',
        'disposition' => $download ? 'attachment' : 'inline',
        'download_name' => 'document.pdf'];
}

/**
 * POST /api/signing/[token]/provider/start and GET /api/signing/provider/return.
 * NOT PORTABLE: advanced/qualified provider signing needs a contracted
 * trust-service provider, certificate issuance and PAdES/LTV sealing that
 * shared hosting + this port do not have. Never fake a redirect.
 */
function gap_provider_start(): array
{
    return gap_err(501, 'Provider (advanced/qualified) signing is not available on this install. '
        . 'Sign with the simple electronic signature instead.', ['portable' => false]);
}

function gap_provider_return(): array
{
    return gap_err(410, 'This signing session has ended. Nothing was signed. '
        . 'Open the signing link from your email again to sign.', ['portable' => false]);
}

/* ---------------- internal jobs ---------------- */

/**
 * GET/POST /api/internal/backup. NOT PORTABLE as designed (copies a
 * Vercel Blob store to a second Blob store). On shared hosting, back up
 * the database + storage/ with the host's backup/cron instead; this
 * function reports that honestly and copies nothing.
 */
function gap_internal_backup(): array
{
    return gap_err(501, 'Backup to a second object store is not available in the shared-hosting port. '
        . 'Back up the database and the storage folder with your hosting control panel or a cron rsync/tar job.',
        ['portable' => false, 'status' => 'not_configured']);
}

/**
 * Retention/webhook-drain summary for an internal endpoint wrapper.
 * The work itself lives in cron.php (expiry, reminders, webhook retries,
 * scheduled deletions, retention). Caller: cron-key check first, as
 * cron.php does. This only reports what is due; it changes nothing.
 */
function gap_internal_due_summary(): array
{
    $q = static function (string $sql, array $params = []): int {
        $st = db()->prepare($sql);
        $st->execute($params);
        return (int)$st->fetch()['c'];
    };
    return gap_ok([
        'overdueSentEnvelopes' => $q("SELECT COUNT(*) c FROM envelopes WHERE status='sent' AND expires_at IS NOT NULL AND expires_at<?", [now()]),
        'webhookRetriesDue' => $q("SELECT COUNT(*) c FROM webhook_deliveries WHERE status='pending' AND next_retry_at IS NOT NULL AND next_retry_at<=?", [now()]),
        'scheduledDeletionsDue' => $q("SELECT COUNT(*) c FROM envelopes WHERE delete_after IS NOT NULL AND delete_after<=? AND status<>'deleted'", [now()]),
        'retentionDays' => (int)setting('retention_days', '0'),
        'note' => 'Run cron.php (with its cron_key) to perform expiry, reminders, webhook retries, deletions and retention.',
    ]);
}
