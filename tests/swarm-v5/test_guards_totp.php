<?php
/**
 * Standalone test for v5_guards_totp.php (guards + TOTP replay +
 * TOTP encryption/migration). No lib.php, no network.
 * Run: php swarm-v5/test_guards_totp.php   (exit 0 = all pass)
 */
declare(strict_types=1);

putenv('HANKOSIGN_TOTP_ENCRYPTION_KEY');
putenv('HANKOSIGN_TOTP_ENCRYPTION_KEY_PREVIOUS');

$module = getenv('V5_MODULE') ?: __DIR__ . '/../../v5_guards_totp.php';
if (!is_file($module)) {
    fwrite(STDERR, "Module not found: $module\n");
    exit(2);
}
require_once $module;

$pass = 0;
$fail = 0;
$failures = [];
function check(string $name, bool $cond, string $detail = ''): void
{
    global $pass, $fail, $failures;
    if ($cond) {
        $pass++;
        echo "ok   $name\n";
    } else {
        $fail++;
        $failures[] = $name . ($detail !== '' ? " ($detail)" : '');
        echo "FAIL $name" . ($detail !== '' ? " ($detail)" : '') . "\n";
    }
}
function okGuard(string $name, array $r): void
{
    check($name, ($r['ok'] ?? false) === true, json_encode($r));
}
function badGuard(string $name, array $r, ?string $code = null): void
{
    check($name, ($r['ok'] ?? true) === false && ($code === null || ($r['code'] ?? '') === $code), json_encode($r));
}
function throwsCode(string $name, callable $fn, string $code): void
{
    try {
        $fn();
        check($name, false, 'no exception');
    } catch (V5TotpException $ex) {
        check($name, $ex->errorCode === $code, $ex->errorCode . ': ' . $ex->getMessage());
    } catch (Throwable $ex) {
        check($name, false, get_class($ex) . ': ' . $ex->getMessage());
    }
}

/* ---------------- envelope guards ---------------- */
okGuard('env create_draft', v5_guard_envelope_action('', 'create_draft'));
okGuard('env send draft', v5_guard_envelope_action('draft', 'send'));
okGuard('env void sent', v5_guard_envelope_action('sent', 'void'));
okGuard('env decline sent', v5_guard_envelope_action('sent', 'decline'));
okGuard('env remind sent', v5_guard_envelope_action('sent', 'remind'));
okGuard('env correct sent', v5_guard_envelope_action('sent', 'correct_email'));
okGuard('env copy completed', v5_guard_envelope_action('completed', 'copy_draft'));
okGuard('env complete all signed', v5_guard_envelope_action('sent', 'complete', ['all_signed' => true]));
okGuard('env complete signers list', v5_guard_envelope_action('sent', 'complete',
    ['signers' => [['status' => 'signed', 'kind' => 'signer'], ['status' => 'signed', 'kind' => 'approver']]]));
badGuard('env void completed blocked', v5_guard_envelope_action('completed', 'void'), 'GUARD_ILLEGAL_TRANSITION');
badGuard('env send already sent blocked', v5_guard_envelope_action('sent', 'send'));
badGuard('env sign completed blocked', v5_guard_envelope_action('completed', 'sign'));
badGuard('env decline draft blocked', v5_guard_envelope_action('draft', 'decline'));
badGuard('env remind voided blocked', v5_guard_envelope_action('voided', 'remind'));
badGuard('env correct completed blocked', v5_guard_envelope_action('completed', 'correct_email'));
badGuard('env complete not all signed', v5_guard_envelope_action('sent', 'complete', ['all_signed' => false]), 'GUARD_NOT_ALL_SIGNED');
badGuard('env complete missing ctx fail-closed', v5_guard_envelope_action('sent', 'complete'), 'GUARD_CONTEXT_MISSING');
badGuard('env unknown action fail-closed', v5_guard_envelope_action('sent', 'explode'), 'GUARD_UNKNOWN_ACTION');
badGuard('env deleted copy blocked', v5_guard_envelope_action('deleted', 'copy_draft'), 'GUARD_ENVELOPE_DELETED');
badGuard('env void draft strict blocked', v5_guard_envelope_action('draft', 'void'), 'GUARD_LEGACY_TRANSITION');
$r = v5_guard_envelope_action('draft', 'void', ['allow_php_legacy' => true]);
check('env void draft legacy allowed+flagged', $r['ok'] && $r['legacy'] === true, json_encode($r));
badGuard('env create_sent strict blocked', v5_guard_envelope_action('', 'create_sent'), 'GUARD_LEGACY_TRANSITION');
okGuard('env create_sent legacy', v5_guard_envelope_action('', 'create_sent', ['allow_php_legacy' => true]));
badGuard('env schedule deletion sent strict', v5_guard_envelope_action('sent', 'delete_schedule'), 'GUARD_LEGACY_TRANSITION');
okGuard('env schedule deletion completed', v5_guard_envelope_action('completed', 'delete_schedule'));
okGuard('env schedule deletion sent legacy', v5_guard_envelope_action('sent', 'delete_schedule', ['allow_php_legacy' => true]));
badGuard('env schedule deletion twice', v5_guard_envelope_action('completed', 'delete_schedule', ['deletion_scheduled' => true]), 'GUARD_DELETION_ALREADY_SCHEDULED');
badGuard('env expire strict blocked', v5_guard_envelope_action('sent', 'expire'), 'GUARD_LEGACY_TRANSITION');
okGuard('env expire legacy (cron)', v5_guard_envelope_action('sent', 'expire', ['allow_php_legacy' => true]));
$now = 1700000000;
badGuard('env scheduled_delete not due', v5_guard_envelope_action('completed', 'scheduled_delete',
    ['allow_php_legacy' => true, 'php_no_notice' => true, 'delete_after_epoch' => $now + 86400, 'now_epoch' => $now]), 'GUARD_DELETION_NOT_DUE');
okGuard('env scheduled_delete due legacy', v5_guard_envelope_action('completed', 'scheduled_delete',
    ['allow_php_legacy' => true, 'php_no_notice' => true, 'delete_after_epoch' => $now - 60, 'now_epoch' => $now]));
badGuard('env scheduled_delete cancelled', v5_guard_envelope_action('completed', 'scheduled_delete',
    ['allow_php_legacy' => true, 'php_no_notice' => true, 'delete_after_epoch' => $now - 60,
     'deletion_cancelled_at_epoch' => $now - 30, 'now_epoch' => $now]));
badGuard('env retention_delete no warning strict', v5_guard_envelope_action('completed', 'retention_delete',
    ['finished_at_epoch' => $now - 400 * 86400, 'retention_days' => 365, 'now_epoch' => $now]), 'GUARD_RETENTION_NOT_DUE');
okGuard('env retention_delete warned+elapsed', v5_guard_envelope_action('completed', 'retention_delete',
    ['finished_at_epoch' => $now - 400 * 86400, 'retention_days' => 365,
     'retention_warned_at_epoch' => $now - 31 * 86400, 'now_epoch' => $now]));
okGuard('env retention_delete php_no_warning legacy', v5_guard_envelope_action('completed', 'retention_delete',
    ['allow_php_legacy' => true, 'php_no_warning' => true,
     'finished_at_epoch' => $now - 400 * 86400, 'retention_days' => 365, 'now_epoch' => $now]));
badGuard('env retention_delete not elapsed even legacy', v5_guard_envelope_action('completed', 'retention_delete',
    ['allow_php_legacy' => true, 'php_no_warning' => true,
     'finished_at_epoch' => $now - 10 * 86400, 'retention_days' => 365, 'now_epoch' => $now]), 'GUARD_RETENTION_NOT_DUE');

/* ---------------- signer guards ---------------- */
$act = ['token_live' => true, 'is_active_step' => true];
okGuard('signer sign pending active', v5_guard_signer_action('sent', 'pending', 'signer', 'sign', $act));
okGuard('signer decline pending active', v5_guard_signer_action('sent', 'pending', 'signer', 'decline', $act));
okGuard('approver approve', v5_guard_signer_action('sent', 'pending', 'approver', 'approve', $act));
badGuard('approver cannot sign fields', v5_guard_signer_action('sent', 'pending', 'approver', 'sign', $act), 'GUARD_ROLE_MISMATCH');
badGuard('signer cannot approve', v5_guard_signer_action('sent', 'pending', 'signer', 'approve', $act), 'GUARD_ROLE_MISMATCH');
badGuard('cc cannot sign', v5_guard_signer_action('sent', 'pending', 'cc', 'sign', $act), 'GUARD_CC_CANNOT_SIGN');
badGuard('already signed blocked', v5_guard_signer_action('sent', 'signed', 'signer', 'sign', $act), 'GUARD_SIGNER_ALREADY_ACTED');
badGuard('already declined blocked', v5_guard_signer_action('sent', 'declined', 'signer', 'decline', $act));
badGuard('not your turn blocked', v5_guard_signer_action('sent', 'pending', 'signer', 'sign',
    ['token_live' => true, 'is_active_step' => false]), 'GUARD_NOT_ACTIVE_STEP');
badGuard('expired token blocked', v5_guard_signer_action('sent', 'pending', 'signer', 'sign',
    ['token_live' => false, 'is_active_step' => true]), 'GUARD_TOKEN_NOT_LIVE');
badGuard('sign voided envelope blocked', v5_guard_signer_action('voided', 'pending', 'signer', 'sign', $act), 'GUARD_ENVELOPE_NOT_SENT');
badGuard('sign missing ctx fail-closed', v5_guard_signer_action('sent', 'pending', 'signer', 'sign'), 'GUARD_CONTEXT_MISSING');
okGuard('signer remind pending sent', v5_guard_signer_action('sent', 'pending', 'signer', 'remind'));
badGuard('correct signed signer blocked', v5_guard_signer_action('sent', 'signed', 'signer', 'correct_email'), 'GUARD_SIGNER_ALREADY_ACTED');
badGuard('rotate spent token blocked', v5_guard_signer_action('sent', 'signed', 'signer', 'rotate_token', ['token_state' => 'spent']));
okGuard('rotate live token', v5_guard_signer_action('sent', 'pending', 'signer', 'rotate_token', ['token_state' => 'live']));

/* ---------------- template / team ---------------- */
okGuard('template create', v5_guard_template_action('create'));
okGuard('template use', v5_guard_template_action('use', ['exists' => true]));
okGuard('template delete', v5_guard_template_action('delete', ['exists' => true]));
badGuard('template use missing', v5_guard_template_action('use', ['exists' => false]), 'GUARD_NOT_FOUND');
badGuard('template missing ctx', v5_guard_template_action('use'), 'GUARD_CONTEXT_MISSING');
okGuard('team create', v5_guard_team_action('create'));
okGuard('team add member', v5_guard_team_action('add_member', ['exists' => true, 'member_exists' => false]));
badGuard('team add duplicate member', v5_guard_team_action('add_member', ['exists' => true, 'member_exists' => true]), 'GUARD_TEAM_MEMBER_EXISTS');
badGuard('team remove absent member', v5_guard_team_action('remove_member', ['exists' => true, 'member_exists' => false]), 'GUARD_TEAM_MEMBER_ABSENT');
okGuard('team remove member', v5_guard_team_action('remove_member', ['exists' => true, 'member_exists' => true]));
badGuard('team rename missing', v5_guard_team_action('rename', ['exists' => false]), 'GUARD_NOT_FOUND');
okGuard('team delete', v5_guard_team_action('delete', ['exists' => true]));

/* ---------------- api key / webhook / download / retention / user ---------------- */
okGuard('api key create write', v5_guard_api_key_action('create', ['scope' => 'write']));
badGuard('api key create bad scope', v5_guard_api_key_action('create', ['scope' => 'admin']), 'GUARD_UNKNOWN_SCOPE');
okGuard('api key revoke active', v5_guard_api_key_action('revoke', ['exists' => true, 'revoked_at' => null]));
badGuard('api key revoke twice strict', v5_guard_api_key_action('revoke', ['exists' => true, 'revoked_at' => '2026-01-01 00:00:00']), 'GUARD_API_KEY_REVOKED');
okGuard('api key revoke twice legacy idempotent', v5_guard_api_key_action('revoke',
    ['exists' => true, 'revoked_at' => '2026-01-01 00:00:00', 'allow_php_legacy' => true]));
badGuard('api key use revoked', v5_guard_api_key_action('use',
    ['exists' => true, 'revoked_at' => '2026-01-01 00:00:00', 'scope' => 'write', 'needed_scope' => 'read']), 'GUARD_API_KEY_REVOKED');
badGuard('api key read scope write blocked', v5_guard_api_key_action('use',
    ['exists' => true, 'revoked_at' => null, 'scope' => 'read', 'needed_scope' => 'write']), 'GUARD_API_KEY_SCOPE');
badGuard('api key use expired', v5_guard_api_key_action('use',
    ['exists' => true, 'revoked_at' => null, 'expires_at_epoch' => $now - 1, 'now_epoch' => $now,
     'scope' => 'write', 'needed_scope' => 'read']), 'GUARD_API_KEY_EXPIRED');
okGuard('api key use ok', v5_guard_api_key_action('use',
    ['exists' => true, 'revoked_at' => null, 'scope' => 'write', 'needed_scope' => 'write', 'now_epoch' => $now]));

okGuard('webhook endpoint create', v5_guard_webhook_endpoint_action('create'));
okGuard('webhook endpoint disable', v5_guard_webhook_endpoint_action('disable', ['exists' => true, 'enabled' => true]));
badGuard('webhook test disabled strict', v5_guard_webhook_endpoint_action('test', ['exists' => true, 'enabled' => false]), 'GUARD_WEBHOOK_DISABLED');
okGuard('webhook rotate enabled', v5_guard_webhook_endpoint_action('rotate_secret', ['exists' => true, 'enabled' => true]));
okGuard('webhook delivery attempt', v5_guard_webhook_delivery_action('attempt', ['status' => 'pending', 'attempts' => 2]));
badGuard('webhook delivery attempts exhausted', v5_guard_webhook_delivery_action('attempt', ['status' => 'pending', 'attempts' => 5]), 'GUARD_DELIVERY_ATTEMPTS_EXHAUSTED');
okGuard('webhook delivery resend failed', v5_guard_webhook_delivery_action('resend', ['status' => 'failed', 'attempts' => 5]));
badGuard('webhook delivery resend pending strict', v5_guard_webhook_delivery_action('resend', ['status' => 'pending', 'attempts' => 1]));
okGuard('webhook delivery resend pending legacy', v5_guard_webhook_delivery_action('resend',
    ['status' => 'pending', 'attempts' => 1, 'allow_php_legacy' => true]));
badGuard('webhook delivery delivered->failed illegal', v5_guard_webhook_delivery_action('failed', ['status' => 'delivered']));

okGuard('download issue completed', v5_guard_download_token_action('issue', ['envelope_status' => 'completed']));
badGuard('download issue sent blocked', v5_guard_download_token_action('issue', ['envelope_status' => 'sent']), 'GUARD_ENVELOPE_NOT_COMPLETED');
okGuard('download renew expired completed', v5_guard_download_token_action('renew',
    ['envelope_status' => 'completed', 'token_state' => 'expired']));
badGuard('download use expired blocked', v5_guard_download_token_action('use',
    ['envelope_status' => 'completed', 'token_state' => 'expired']), 'GUARD_DOWNLOAD_TOKEN_EXPIRED');
okGuard('download use live completed', v5_guard_download_token_action('use',
    ['envelope_status' => 'completed', 'token_state' => 'live']));

okGuard('retention schedule', v5_guard_retention_action('schedule', ['deletion_state' => 'none']));
badGuard('retention schedule twice', v5_guard_retention_action('schedule', ['deletion_state' => 'scheduled']), 'GUARD_DELETION_ALREADY_SCHEDULED');
okGuard('retention reschedule explicit', v5_guard_retention_action('schedule', ['deletion_state' => 'scheduled', 'allow_reschedule' => true]));
okGuard('retention cancel', v5_guard_retention_action('cancel', ['deletion_state' => 'scheduled']));
badGuard('retention delete_due not due', v5_guard_retention_action('delete_due',
    ['deletion_state' => 'scheduled', 'allow_php_legacy' => true, 'php_no_notice' => true,
     'delete_after_epoch' => $now + 3600, 'now_epoch' => $now]), 'GUARD_DELETION_NOT_DUE');

badGuard('user demote last admin', v5_guard_user_action('set_role',
    ['role' => 'admin', 'target_role' => 'member', 'other_admin_count' => 0]), 'GUARD_LAST_ADMIN');
okGuard('user demote with other admin', v5_guard_user_action('set_role',
    ['role' => 'admin', 'target_role' => 'member', 'other_admin_count' => 1]));
okGuard('user promote member', v5_guard_user_action('set_role', ['role' => 'member', 'target_role' => 'admin']));
badGuard('user disable last admin', v5_guard_user_action('disable',
    ['account_state' => 'active', 'role' => 'admin', 'other_admin_count' => 0]), 'GUARD_LAST_ADMIN');
okGuard('user two_factor enrol', v5_guard_user_action('two_factor_enrol', ['two_factor_state' => 'none']));
okGuard('user two_factor disable', v5_guard_user_action('two_factor_disable', ['two_factor_state' => 'verified']));

/* ---------------- dispatcher + assert + CAS ---------------- */
okGuard('dispatcher envelope void', v5_guard_mutation('envelope', 'void', ['status' => 'sent']));
badGuard('dispatcher envelope missing status', v5_guard_mutation('envelope', 'void'), 'GUARD_CONTEXT_MISSING');
badGuard('dispatcher unknown entity', v5_guard_mutation('spaceship', 'void', []), 'GUARD_UNKNOWN_ENTITY');
okGuard('dispatcher signer sign', v5_guard_mutation('signer', 'sign',
    ['envelope_status' => 'sent', 'signer_status' => 'pending', 'role' => 'signer',
     'token_live' => true, 'is_active_step' => true]));
try {
    v5_guard_assert_result(v5_guard_envelope_action('completed', 'void'));
    check('assert throws on illegal', false, 'no exception');
} catch (V5GuardException $ex) {
    check('assert throws on illegal', $ex->errorCode === 'GUARD_ILLEGAL_TRANSITION' && $ex->httpStatus === 409, $ex->errorCode);
}
try {
    v5_guard_assert_transition('envelope', 'draft', 'sent', 'send');
    check('assert transition legal passes', true);
} catch (Throwable $ex) {
    check('assert transition legal passes', false, $ex->getMessage());
}
badGuard('unknown machine fail-closed', v5_guard_transition('nope', 'a', 'b'), 'GUARD_UNKNOWN_MACHINE');

$pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$pdo->exec("CREATE TABLE envelopes (id INTEGER PRIMARY KEY, status TEXT NOT NULL, completed_at TEXT)");
$pdo->exec("INSERT INTO envelopes (id, status) VALUES (1, 'draft'), (2, 'completed')");
okGuard('cas draft->sent won', v5_guard_cas_transition($pdo, 'envelope', 'envelopes', '1', 'status', 'draft', 'sent', [], 'send'));
check('cas row updated', $pdo->query('SELECT status FROM envelopes WHERE id=1')->fetchColumn() === 'sent');
badGuard('cas lost race state_changed', v5_guard_cas_transition($pdo, 'envelope', 'envelopes', '1', 'status', 'draft', 'sent', [], 'send'),
    'GUARD_STATE_CHANGED');
badGuard('cas illegal transition pre-checked', v5_guard_cas_transition($pdo, 'envelope', 'envelopes', '2', 'status', 'completed', 'voided', [], 'void'),
    'GUARD_ILLEGAL_TRANSITION');
badGuard('cas whitelist enforced', v5_guard_cas_transition($pdo, 'envelope', 'envelopes', '1', 'status', 'sent', 'voided',
    ['pass_hash' => 'x'], 'void'), 'GUARD_CAS_NOT_WHITELISTED');

/* ---------------- TOTP codes ---------------- */
// RFC 4226 test secret "12345678901234567890" in base32.
$rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
check('rfc4226 counter0', v5_totp_code_for_counter($rfcSecret, 0) === '755224', (string)v5_totp_code_for_counter($rfcSecret, 0));
check('rfc4226 counter1', v5_totp_code_for_counter($rfcSecret, 1) === '287082');
check('rfc4226 counter2', v5_totp_code_for_counter($rfcSecret, 2) === '359152');
check('invalid secret rejected', v5_totp_code_for_counter('not!base32', 0) === null);
check('empty secret rejected', v5_totp_code_for_counter('', 0) === null);
$gen = v5_totp_generate_secret();
check('generated secret shape', (bool)preg_match('/^[A-Z2-7]{32}$/', $gen), $gen);

/* ---------------- encryption ---------------- */
$key = v5_totp_generate_key();
check('generated key parses to 32 bytes', strlen((string)v5_totp_parse_key($key)) === 32);
check('hex key equivalent', v5_totp_parse_key(bin2hex((string)v5_totp_parse_key($key))) === v5_totp_parse_key($key));
check('raw key equivalent', v5_totp_parse_key((string)v5_totp_parse_key($key)) === v5_totp_parse_key($key));
check('CHANGE_ME key rejected', v5_totp_parse_key('CHANGE_ME_LONG_RANDOM') === null);
check('short key rejected', v5_totp_parse_key(base64_encode('short')) === null);

$secret = 'JBSWY3DPEHPK3PXP'; // 16-char legacy shape
$enc = v5_totp_encrypt_secret($secret, $key);
check('encrypt prefix', str_starts_with($enc, 'enc:v1:'), $enc);
check('encrypted longer than VARCHAR(64)', strlen($enc) > 64, (string)strlen($enc));
check('encrypt/decrypt roundtrip', v5_totp_decrypt_secret($enc, $key) === $secret);
check('encrypt is non-deterministic (random IV)', v5_totp_encrypt_secret($secret, $key) !== $enc);
check('plaintext passthrough (legacy)', v5_totp_decrypt_secret($secret, $key) === $secret);
check('plaintext passthrough no key', v5_totp_decrypt_secret($secret) === $secret);
throwsCode('double encrypt refused', fn() => v5_totp_encrypt_secret($enc, $key), 'TOTP_ALREADY_ENCRYPTED');
throwsCode('encrypt without key fails closed', fn() => v5_totp_encrypt_secret($secret), 'TOTP_KEY_MISSING');
throwsCode('decrypt encrypted without key fails closed', fn() => v5_totp_decrypt_secret($enc), 'TOTP_KEY_MISSING');
throwsCode('decrypt wrong key rejected', fn() => v5_totp_decrypt_secret($enc, v5_totp_generate_key()), 'TOTP_SECRET_UNREADABLE');
// Tamper: flip a character in the ciphertext/tag region.
$tampered = $enc;
$pos = strlen($tampered) - 3;
$tampered[$pos] = $tampered[$pos] === 'A' ? 'B' : 'A';
throwsCode('tampered ciphertext rejected', fn() => v5_totp_decrypt_secret($tampered, $key), 'TOTP_SECRET_UNREADABLE');
throwsCode('malformed encrypted value rejected', fn() => v5_totp_decrypt_secret('enc:v1:!!!', $key), 'TOTP_SECRET_UNREADABLE');
check('store_value no key = legacy plaintext', v5_totp_store_value($secret) === $secret);
check('store_value with key = encrypted', v5_totp_secret_is_encrypted(v5_totp_store_value($secret, $key)));

/* ---------------- replay protection ---------------- */
check('mysql DDL has PK claim', str_contains(v5_totp_used_codes_ddl('mysql'), 'PRIMARY KEY (user_id, secret_fp, counter)')
    && str_contains(v5_totp_used_codes_ddl('mysql'), 'ENGINE=InnoDB'));
check('sqlite DDL has PK claim', str_contains(v5_totp_used_codes_ddl('sqlite'), 'PRIMARY KEY (user_id, secret_fp, counter)'));

$pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, totp_secret VARCHAR(64) NULL, totp_enabled INT NOT NULL DEFAULT 0)');
v5_totp_ensure_schema($pdo);
v5_totp_ensure_schema($pdo); // idempotent
check('ensure_schema idempotent', true);

$t0 = 1700000010; // inside a step
$code0 = v5_totp_code($secret, $t0);
$r = v5_totp_verify_and_consume($pdo, 1, $secret, (string)$code0, ['now' => $t0]);
check('fresh code accepted', $r['ok'] && $r['code'] === 'TOTP_OK', json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 1, $secret, (string)$code0, ['now' => $t0]);
check('replay same code rejected', !$r['ok'] && $r['code'] === 'TOTP_REPLAY', json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 1, $secret, (string)$code0, ['now' => $t0 + 30]);
check('replay within skew window rejected', !$r['ok'] && $r['code'] === 'TOTP_REPLAY', json_encode($r));
$codeNext = v5_totp_code($secret, $t0 + 30);
$r = v5_totp_verify_and_consume($pdo, 1, $secret, (string)$codeNext, ['now' => $t0 + 30]);
check('fresh next-counter code accepted', $r['ok'], json_encode($r));
// Wrong code does not consume the real one.
$wrong = $codeNext === '000000' ? '000001' : '000000';
if ($wrong === v5_totp_code($secret, $t0) || $wrong === v5_totp_code($secret, $t0 + 60)) {
    $wrong = '999999';
}
$r = v5_totp_verify_and_consume($pdo, 2, $secret, $wrong, ['now' => $t0 + 30]);
check('wrong code invalid', !$r['ok'] && $r['code'] === 'TOTP_INVALID', json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 2, $secret, (string)$codeNext, ['now' => $t0 + 30]);
check('same code other user accepted (per-user store)', $r['ok'], json_encode($r));
// Skew: previous-step code accepted once for a new user, then replay-blocked.
$codePrev = v5_totp_code($secret, $t0 - 30);
$r = v5_totp_verify_and_consume($pdo, 3, $secret, (string)$codePrev, ['now' => $t0]);
check('skew previous-step code accepted once', $r['ok'], json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 3, $secret, (string)$codePrev, ['now' => $t0]);
check('skew code replay rejected', !$r['ok'] && $r['code'] === 'TOTP_REPLAY', json_encode($r));
// Out-of-window code rejected.
$codeOld = v5_totp_code($secret, $t0 - 300);
$r = v5_totp_verify_and_consume($pdo, 4, $secret, (string)$codeOld, ['now' => $t0]);
check('out-of-window code invalid', !$r['ok'] && $r['code'] === 'TOTP_INVALID', json_encode($r));
// Re-enrolled secret: same counter, different secret is not a replay.
$secret2 = v5_totp_generate_secret();
$codeNew = v5_totp_code($secret2, $t0);
$r = v5_totp_verify_and_consume($pdo, 1, $secret2, (string)$codeNew, ['now' => $t0]);
check('new secret same counter accepted', $r['ok'], json_encode($r));
// Encrypted stored secret verifies; missing key fails closed.
$encStored = v5_totp_encrypt_secret($secret, $key);
$r = v5_totp_verify_and_consume($pdo, 5, $encStored, (string)$code0, ['now' => $t0, 'key' => $key]);
check('encrypted secret code accepted', $r['ok'], json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 6, $encStored, (string)$code0, ['now' => $t0]);
check('encrypted secret missing key fail-closed', !$r['ok'] && $r['code'] === 'TOTP_KEY_MISSING', json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 6, null, (string)$code0, ['now' => $t0]);
check('not enrolled rejected', !$r['ok'] && $r['code'] === 'TOTP_NOT_ENROLLED', json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 6, $secret, '12ab56', ['now' => $t0]);
check('malformed code rejected', !$r['ok'] && $r['code'] === 'TOTP_INVALID', json_encode($r));
// Cleanup removes stale rows only.
$pdo->prepare('INSERT INTO totp_used_codes (user_id, secret_fp, counter, used_at) VALUES (99, ?, 1, ?)')
    ->execute([str_repeat('a', 64), $t0 - 90000]);
$removed = v5_totp_cleanup($pdo, $t0);
check('cleanup removes stale used codes', $removed >= 1, (string)$removed);

/* ---------------- migration ---------------- */
$pdo->exec('DELETE FROM users');
$ins = $pdo->prepare('INSERT INTO users (id, totp_secret, totp_enabled) VALUES (?, ?, 1)');
$ins->execute([10, 'JBSWY3DPEHPK3PXP']);
$ins->execute([11, 'GEZDGNBVGY3TQOJQ']);
$ins->execute([12, v5_totp_encrypt_secret('JBSWY3DPEHPK3PXQ', $key)]);
$ins->execute([13, null]);
$ins->execute([14, '']);
$ins->execute([15, v5_totp_encrypt_secret('JBSWY3DPEHPK3PXR', v5_totp_generate_key())]); // wrong key

$dry = v5_totp_migrate_secrets($pdo, ['key' => $key, 'dry_run' => true]);
check('migration dry-run counts', $dry['migrated'] === 2 && $dry['already_encrypted'] === 1 && count($dry['errors']) === 1,
    json_encode($dry));
check('migration dry-run writes nothing',
    $pdo->query('SELECT totp_secret FROM users WHERE id=10')->fetchColumn() === 'JBSWY3DPEHPK3PXP');

$mig = v5_totp_migrate_secrets($pdo, ['key' => $key]);
check('migration migrates plaintext', $mig['migrated'] === 2 && $mig['already_encrypted'] === 1, json_encode($mig));
check('migration reports undecryptable row', count($mig['errors']) === 1 && $mig['errors'][0]['user_id'] === 15, json_encode($mig));
$stored10 = (string)$pdo->query('SELECT totp_secret FROM users WHERE id=10')->fetchColumn();
check('migrated value encrypted', v5_totp_secret_is_encrypted($stored10), $stored10);
check('migrated value decrypts to original', v5_totp_decrypt_secret($stored10, $key) === 'JBSWY3DPEHPK3PXP');
$stored15 = (string)$pdo->query('SELECT totp_secret FROM users WHERE id=15')->fetchColumn();
check('undecryptable row untouched', v5_totp_secret_is_encrypted($stored15));

$mig2 = v5_totp_migrate_secrets($pdo, ['key' => $key]);
check('migration idempotent', $mig2['migrated'] === 0 && $mig2['already_encrypted'] === 3, json_encode($mig2));

// Login still works with a migrated secret (and replay still blocked).
$codeMig = v5_totp_code('JBSWY3DPEHPK3PXP', $t0);
$r = v5_totp_verify_and_consume($pdo, 10, $stored10, (string)$codeMig, ['now' => $t0, 'key' => $key]);
check('migrated secret login accepted', $r['ok'], json_encode($r));
$r = v5_totp_verify_and_consume($pdo, 10, $stored10, (string)$codeMig, ['now' => $t0, 'key' => $key]);
check('migrated secret replay rejected', !$r['ok'] && $r['code'] === 'TOTP_REPLAY', json_encode($r));

// Rotation: previous key -> current key.
$oldKey = v5_totp_generate_key();
$newKey = v5_totp_generate_key();
$pdo->prepare('UPDATE users SET totp_secret=? WHERE id=11')
    ->execute([v5_totp_encrypt_secret('GEZDGNBVGY3TQOJQ', $oldKey)]);
$rot = v5_totp_migrate_secrets($pdo, ['key' => $newKey, 'previous_key' => $oldKey]);
check('migration rotates previous-key rows', $rot['rotated'] >= 1, json_encode($rot));
$stored11 = (string)$pdo->query('SELECT totp_secret FROM users WHERE id=11')->fetchColumn();
check('rotated value decrypts with new key', v5_totp_decrypt_secret($stored11, $newKey) === 'GEZDGNBVGY3TQOJQ');

throwsCode('migration without key refused', fn() => v5_totp_migrate_secrets($pdo), 'TOTP_KEY_MISSING');

echo "\n$pass passed, $fail failed\n";
if ($fail > 0) {
    echo "Failures:\n - " . implode("\n - ", $failures) . "\n";
    exit(1);
}
exit(0);
