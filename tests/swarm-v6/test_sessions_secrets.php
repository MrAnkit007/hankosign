<?php
declare(strict_types=1);

/*
 * Standalone tests for v6_sessions_secrets.php.
 * Run: php swarm-v6/test_sessions_secrets.php
 * SQLite in-memory only; cfg()/setting()/csrf_field() are stubbed here
 * (the module uses them only when they exist). Exit 0 = all pass.
 */

foreach ([
    'HANKOSIGN_WEBHOOK_ENCRYPTION_KEY', 'HANKOSIGN_WEBHOOK_ENCRYPTION_KEY_PREVIOUS',
    'HANKOSIGN_TOTP_ENCRYPTION_KEY', 'HANKOSIGN_TOTP_ENCRYPTION_KEY_PREVIOUS',
] as $envName) {
    putenv($envName); // deterministic: config comes from the cfg() stub
}

$GLOBALS['test_cfg'] = [];
$GLOBALS['test_settings'] = [];
function cfg(): array { return $GLOBALS['test_cfg']; }
function setting(string $k, string $default = ''): string { return $GLOBALS['test_settings'][$k] ?? $default; }
function csrf_field(): string { return '<input type="hidden" name="csrf" value="test-csrf-token">'; }

require __DIR__ . '/../../v6_sessions_secrets.php';

$pass = 0;
$fail = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $pass, $fail;
    if ($ok) {
        $pass++;
        echo "PASS  $name\n";
    } else {
        $fail++;
        echo "FAIL  $name" . ($detail !== '' ? "  -- $detail" : '') . "\n";
    }
}
function checkThrows(string $name, callable $fn): void
{
    try {
        $fn();
        check($name, false, 'no exception thrown');
    } catch (Throwable $ex) {
        check($name, true);
    }
}

$pdo = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$pdo->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255), name VARCHAR(255), role VARCHAR(32), disabled INT DEFAULT 0)");
$pdo->exec("INSERT INTO users (id,email,name,role) VALUES (1,'alice@example.com','Alice','admin'),(2,'bob@example.com','Bob','member')");

/* ---------------- sessions: register / check / revoke ---------------- */

v6_sessions_ensure_schema($pdo);
v6_sessions_ensure_schema($pdo); // idempotent
check('schema ensure is idempotent', true);

$sidAlice1 = 'alice-session-id-one-0123456789abcdef';
$sidAlice2 = 'alice-session-id-two-0123456789abcdef';
$sidBob = 'bob-session-id-0123456789abcdef0123';
v6_session_register($pdo, 1, $sidAlice1, '203.0.113.87', 'Mozilla/5.0 (iPhone) Safari', 3600);
v6_session_register($pdo, 1, $sidAlice2, '2001:db8:85a3:8d3:1319:8a2e:370:7348', str_repeat('A', 300), 3600);
v6_session_register($pdo, 2, $sidBob, '198.51.100.23', 'Firefox', 3600);

check('registered session passes touch/check', v6_session_touch_and_check($pdo, $sidAlice1, 1) === true);
check('touch with wrong expected user fails', v6_session_touch_and_check($pdo, $sidAlice1, 2) === false);

$dump = json_encode($pdo->query('SELECT * FROM user_sessions')->fetchAll());
check('raw session id is not stored anywhere', strpos($dump, $sidAlice1) === false && strpos($dump, $sidBob) === false);
check('SHA-256 of session id is stored', strpos($dump, hash('sha256', $sidAlice1)) !== false);

$row = $pdo->query('SELECT * FROM user_sessions WHERE user_id=1 ORDER BY id LIMIT 1')->fetch();
check('IPv4 truncated to /24', $row['ip_trunc'] === '203.0.113.0', (string)$row['ip_trunc']);
$row2 = $pdo->query('SELECT * FROM user_sessions WHERE user_id=1 ORDER BY id DESC LIMIT 1')->fetch();
check('IPv6 truncated to /64', $row2['ip_trunc'] === '2001:db8:85a3:8d3::', (string)$row2['ip_trunc']);
check('UA truncated to 160 chars', strlen((string)$row2['ua_trunc']) === 160);
check('IPv4-mapped IPv6 truncated as IPv4', v6_session_truncate_ip('::ffff:203.0.113.87') === '203.0.113.0');
check('invalid IP truncates to null', v6_session_truncate_ip('cli') === null && v6_session_truncate_ip('') === null);
check('UA control chars stripped', v6_session_truncate_ua("Bad\r\nUA\x00x") === 'Bad UA x');

/* unknown-session enforcement */
check('unknown session rejected when enforcement on (default)', v6_session_touch_and_check($pdo, 'never-registered-id', 1) === false);
check('unknown session allowed when enforcement explicitly off', v6_session_touch_and_check($pdo, 'never-registered-id', 1, false) === true);
$GLOBALS['test_settings']['session_registry_enforce'] = '0';
check('setting session_registry_enforce=0 is the rollback switch', v6_session_touch_and_check($pdo, 'never-registered-id', 1) === true);
unset($GLOBALS['test_settings']['session_registry_enforce']);
check('empty session id rejected', v6_session_touch_and_check($pdo, '', 1) === false);

/* last_seen throttling */
$pdo->prepare('UPDATE user_sessions SET last_seen_at=? WHERE session_hash=?')
    ->execute([gmdate('Y-m-d H:i:s', time() - 30), hash('sha256', $sidAlice1)]);
$before = $pdo->query('SELECT last_seen_at FROM user_sessions WHERE user_id=1 ORDER BY id LIMIT 1')->fetch()['last_seen_at'];
v6_session_touch_and_check($pdo, $sidAlice1, 1);
$after = $pdo->query('SELECT last_seen_at FROM user_sessions WHERE user_id=1 ORDER BY id LIMIT 1')->fetch()['last_seen_at'];
check('touch within throttle window does not rewrite last_seen', $before === $after, "$before -> $after");
$pdo->prepare('UPDATE user_sessions SET last_seen_at=? WHERE session_hash=?')
    ->execute([gmdate('Y-m-d H:i:s', time() - 3600), hash('sha256', $sidAlice1)]);
v6_session_touch_and_check($pdo, $sidAlice1, 1);
$after2 = $pdo->query('SELECT last_seen_at FROM user_sessions WHERE user_id=1 ORDER BY id LIMIT 1')->fetch()['last_seen_at'];
check('touch after throttle window updates last_seen', $after2 > $before && $after2 >= gmdate('Y-m-d H:i:s', time() - 5), $after2);

/* list: own only, current marked, no hash leaked */
$list = v6_session_list($pdo, 1, $sidAlice1);
check('list returns own sessions only', count($list) === 2 && array_reduce($list, fn($c, $r) => $c && $r['user_id'] === 1, true));
$currents = array_values(array_filter($list, fn($r) => $r['is_current']));
check('list marks exactly the current session', count($currents) === 1 && $currents[0]['status'] === 'active');
check('list does not expose session_hash', strpos(json_encode($list), hash('sha256', $sidAlice1)) === false);

/* IDOR + revoke */
$bobRowId = (int)$pdo->query('SELECT id FROM user_sessions WHERE user_id=2')->fetch()['id'];
check('IDOR: revoking another user\'s session fails', v6_session_revoke($pdo, 1, $bobRowId) === false);
check('IDOR: victim session still valid', v6_session_touch_and_check($pdo, $sidBob, 2) === true);

$st = $pdo->prepare('SELECT id FROM user_sessions WHERE session_hash=?');
$st->execute([hash('sha256', $sidAlice2)]);
$alice2RowId = (int)$st->fetch()['id'];
check('revoke own session succeeds', v6_session_revoke($pdo, 1, $alice2RowId) === true);
check('revoked session rejected immediately', v6_session_touch_and_check($pdo, $sidAlice2, 1) === false);
check('revoked session rejected even with enforcement off', v6_session_touch_and_check($pdo, $sidAlice2, 1, false) === false);
check('double revoke reports false', v6_session_revoke($pdo, 1, $alice2RowId) === false);

/* revoke others keeps current */
$sidAlice3 = 'alice-session-id-three-0123456789abc';
v6_session_register($pdo, 1, $sidAlice3, '203.0.113.9', 'Chrome', 3600);
$n = v6_session_revoke_others($pdo, 1, $sidAlice1);
check('revoke-others revokes the other live session', $n === 1, "n=$n");
check('revoke-others keeps current session valid', v6_session_touch_and_check($pdo, $sidAlice1, 1) === true);
check('revoke-others victim rejected', v6_session_touch_and_check($pdo, $sidAlice3, 1) === false);

/* expiry + prune */
$sidExpired = 'alice-expired-session-0123456789abcd';
v6_session_register($pdo, 1, $sidExpired, '203.0.113.10', 'Old browser', -10);
check('expired session rejected', v6_session_touch_and_check($pdo, $sidExpired, 1) === false);
$expiredList = array_values(array_filter(v6_session_list($pdo, 1, $sidAlice1), fn($r) => $r['status'] === 'expired'));
check('list reports expired status', count($expiredList) === 1);
$pruned = v6_session_prune($pdo);
check('prune deletes expired row', $pruned === 1, "pruned=$pruned");
check('prune keeps active and recently-revoked rows',
    (int)$pdo->query('SELECT COUNT(*) c FROM user_sessions')->fetch()['c'] === 4);
$pdo->exec("UPDATE user_sessions SET revoked_at='" . gmdate('Y-m-d H:i:s', time() - 40 * 86400) . "' WHERE revoked_at IS NOT NULL");
$pruned2 = v6_session_prune($pdo);
check('prune deletes revoked rows older than keep window', $pruned2 === 2, "pruned=$pruned2");

/* admin revoke-all + logout revoke */
check('revoke-all for user returns count', v6_session_revoke_all_for_user($pdo, 2) === 1);
check('revoke-all victim rejected immediately', v6_session_touch_and_check($pdo, $sidBob, 2) === false);
check('revoke by session id (logout hook)', v6_session_revoke_by_session_id($pdo, $sidAlice1) === true);
check('logged-out session rejected', v6_session_touch_and_check($pdo, $sidAlice1, 1) === false);

/* HTML fragments */
$sidHtml = 'alice-html-session-0123456789abcdef0';
$sidHtml2 = 'alice-html-session2-0123456789abcdef';
v6_session_register($pdo, 1, $sidHtml, '203.0.113.55', '<script>alert(1)</script> Browser', 3600);
v6_session_register($pdo, 1, $sidHtml2, '203.0.113.56', 'Other Browser', 3600);
$html = v6_sessions_profile_html($pdo, ['id' => 1, 'email' => 'alice@example.com'], $sidHtml);
check('profile html marks this device', strpos($html, 'This device') !== false);
check('profile html has revoke + revoke-others forms with csrf',
    strpos($html, 'value="revoke_session"') !== false
    && strpos($html, 'value="revoke_other_sessions"') !== false
    && strpos($html, 'test-csrf-token') !== false);
check('profile html escapes UA', strpos($html, '<script>alert(1)</script>') === false && strpos($html, '&lt;script&gt;') !== false);
check('profile html leaks no raw id or hash',
    strpos($html, $sidHtml) === false && strpos($html, hash('sha256', $sidHtml)) === false);
$adminHtml = v6_sessions_admin_html($pdo);
check('admin html summarises per user with revoke-all form',
    strpos($adminHtml, 'alice@example.com') !== false
    && strpos($adminHtml, 'bob@example.com') !== false
    && strpos($adminHtml, 'value="revoke_all_sessions"') !== false
    && strpos($adminHtml, 'test-csrf-token') !== false);

/* ---------------- webhook secret encryption ---------------- */

$keyA = base64_encode(str_repeat("\xA1", 32));
$keyB = base64_encode(str_repeat("\xB2", 32));
$keyC = base64_encode(str_repeat("\xC3", 32));
$plain = 'whsec_' . bin2hex(str_repeat("\x5a", 24));

$GLOBALS['test_cfg'] = ['webhook_encryption_key' => $keyA];
$enc = v6_secret_encrypt($plain);
check('encrypt uses enc:v1: prefix', str_starts_with($enc, 'enc:v1:'));
check('ciphertext does not contain plaintext', strpos($enc, $plain) === false);
check('decrypt roundtrip', v6_secret_decrypt($enc) === $plain);
check('encrypt is idempotent on ciphertext', v6_secret_encrypt($enc) === $enc);
check('decrypt of plaintext returns null', v6_secret_decrypt($plain) === null);
check('signing helper passes plaintext through (pre-migration)', v6_webhook_secret_for_signing($plain) === $plain);
check('signing helper decrypts ciphertext', v6_webhook_secret_for_signing($enc) === $plain);
check('signing helper: empty -> null', v6_webhook_secret_for_signing(null) === null && v6_webhook_secret_for_signing('') === null);
$payload = '{"event":"envelope.completed","envelope_id":42}';
check('HMAC with decrypted secret equals HMAC with plaintext',
    hash_equals(hash_hmac('sha256', $payload, $plain), hash_hmac('sha256', $payload, (string)v6_webhook_secret_for_signing($enc))));
check('wrong key decrypt fails closed (null)', v6_secret_decrypt($enc, $keyB) === null);
$tampered = substr($enc, 0, -4) . 'AAAA';
check('tampered ciphertext fails closed', v6_secret_decrypt($tampered) === null);
check('mask reveals nothing', v6_secret_mask($enc) === '********' && v6_secret_mask($plain) === '********' && v6_secret_mask(null) === '(not set)');
check('store_value encrypts plaintext', v6_secret_is_encrypted(v6_secret_store_value($plain)));
check('store_value passes ciphertext through', v6_secret_store_value($enc) === $enc);
check('store_value null/empty -> null', v6_secret_store_value(null) === null && v6_secret_store_value('') === null);
checkThrows('encrypt empty secret throws', fn() => v6_secret_encrypt(''));
checkThrows('encrypt oversized secret throws', fn() => v6_secret_encrypt(str_repeat('x', 701)));

/* key resolution: totp fallback, webhook precedence, previous key */
$GLOBALS['test_cfg'] = ['totp_encryption_key' => $keyA];
check('totp_encryption_key fallback encrypts/decrypts', v6_secret_decrypt(v6_secret_encrypt($plain)) === $plain);
$GLOBALS['test_cfg'] = ['webhook_encryption_key' => $keyA, 'totp_encryption_key' => $keyB];
$encPrec = v6_secret_encrypt($plain);
check('webhook key takes precedence over totp key',
    v6_secret_decrypt($encPrec, $keyA) === $plain && v6_secret_decrypt($encPrec, $keyB) === null);
$GLOBALS['test_cfg'] = ['webhook_encryption_key' => $keyB, 'webhook_encryption_key_previous' => $keyA];
check('previous key decrypts during rotation window', v6_secret_decrypt($encPrec) === $plain);
$GLOBALS['test_cfg'] = ['webhook_encryption_key' => $keyB];
check('signing fails closed when key cannot decrypt', v6_webhook_secret_for_signing($encPrec) === null);

/* no key / invalid key behaviour */
$GLOBALS['test_cfg'] = [];
checkThrows('encrypt with no key configured throws (never plaintext)', fn() => v6_secret_encrypt($plain));
check('store_value with no key anywhere is legacy plaintext', v6_secret_store_value($plain) === $plain);
$GLOBALS['test_cfg'] = ['webhook_encryption_key' => 'not-a-valid-key'];
checkThrows('configured-but-invalid key fails closed in store_value', fn() => v6_secret_store_value($plain));
checkThrows('configured-but-invalid key fails closed in encrypt', fn() => v6_secret_encrypt($plain));

/* ---------------- migration ---------------- */

$pdo->exec('CREATE TABLE envelopes (id INTEGER PRIMARY KEY, webhook_secret VARCHAR(255) NULL)');
$pdo->exec('CREATE TABLE api_keys (id INTEGER PRIMARY KEY, webhook_secret VARCHAR(255) NULL)');
$pdo->exec('CREATE TABLE webhook_deliveries (id INTEGER PRIMARY KEY, secret VARCHAR(255) NULL)');
$pdo->exec('CREATE TABLE settings (k VARCHAR(128) PRIMARY KEY, v TEXT NULL)');
$pdo->exec('CREATE TABLE gap_webhook_endpoints (id INTEGER PRIMARY KEY, secret VARCHAR(255) NOT NULL, prev_secret VARCHAR(255) NULL)');

$GLOBALS['test_cfg'] = ['webhook_encryption_key' => $keyA];
$alreadyEnc = v6_secret_encrypt('whsec_already_encrypted_value_123456');
$pdo->prepare('INSERT INTO envelopes (id,webhook_secret) VALUES (1,?),(2,?),(3,NULL),(4,?)')
    ->execute([$plain, $alreadyEnc, '']);
$pdo->prepare('INSERT INTO api_keys (id,webhook_secret) VALUES (1,?)')->execute(['whsec_api_key_secret_value_1234567']);
$pdo->prepare('INSERT INTO webhook_deliveries (id,secret) VALUES (1,?),(2,?)')
    ->execute([$plain, 'whsec_delivery_secret_value_123456']);
$pdo->prepare("INSERT INTO settings (k,v) VALUES ('webhook_secret',?),('org_name','Acme')")
    ->execute(['whsec_global_settings_secret_12345']);
$pdo->prepare('INSERT INTO gap_webhook_endpoints (id,secret,prev_secret) VALUES (1,?,?)')
    ->execute(['whsec_endpoint_secret_value_123456', 'whsec_endpoint_prev_secret_1234567']);

$counts = v6_webhook_secrets_migrate($pdo);
check('migration counts per table',
    $counts['envelopes'] === 1 && $counts['api_keys'] === 1 && $counts['webhook_deliveries'] === 2
    && $counts['settings'] === 1 && $counts['gap_webhook_endpoints'] === 2 && $counts['total'] === 7,
    json_encode($counts));
$storedEnv = $pdo->query('SELECT webhook_secret FROM envelopes WHERE id=1')->fetch()['webhook_secret'];
check('DB stored value is not plaintext', $storedEnv !== $plain && strpos((string)$storedEnv, $plain) === false && v6_secret_is_encrypted($storedEnv));
check('migrated value decrypts to original', v6_secret_decrypt((string)$storedEnv) === $plain);
check('migrated signing HMAC unchanged',
    hash_equals(hash_hmac('sha256', $payload, $plain), hash_hmac('sha256', $payload, (string)v6_webhook_secret_for_signing((string)$storedEnv))));
check('already-encrypted row untouched', $pdo->query('SELECT webhook_secret FROM envelopes WHERE id=2')->fetch()['webhook_secret'] === $alreadyEnc);
check('settings global secret encrypted too',
    v6_secret_decrypt((string)$pdo->query("SELECT v FROM settings WHERE k='webhook_secret'")->fetch()['v']) === 'whsec_global_settings_secret_12345');
check('unrelated settings untouched', $pdo->query("SELECT v FROM settings WHERE k='org_name'")->fetch()['v'] === 'Acme');

$counts2 = v6_webhook_secrets_migrate($pdo);
check('migration is idempotent (second run encrypts 0)', $counts2['total'] === 0 && $counts2['already_encrypted'] === 8, json_encode($counts2));

$GLOBALS['test_cfg'] = [];
$pdo->prepare('INSERT INTO api_keys (id,webhook_secret) VALUES (2,?)')->execute(['whsec_new_plaintext_value_12345678']);
checkThrows('migration with no key refuses', fn() => v6_webhook_secrets_migrate($pdo));
check('refused migration left secrets untouched',
    $pdo->query('SELECT webhook_secret FROM api_keys WHERE id=2')->fetch()['webhook_secret'] === 'whsec_new_plaintext_value_12345678');

/* ---------------- rotation ---------------- */

$GLOBALS['test_cfg'] = ['webhook_encryption_key' => $keyA];
$rot = v6_webhook_secrets_rotate($pdo, $keyB);
check('rotation re-encrypts all rows incl. plaintext', $rot['total'] === 9 && $rot['failed'] === 0, json_encode($rot));
$storedAfterRot = (string)$pdo->query('SELECT webhook_secret FROM envelopes WHERE id=1')->fetch()['webhook_secret'];
check('rotated value decrypts with new key', v6_secret_decrypt($storedAfterRot, $keyB) === $plain);
check('rotated value no longer decrypts with old key', v6_secret_decrypt($storedAfterRot, $keyA) === null);

/* documented procedure: previous=old, current=new, rotate with no arg */
$GLOBALS['test_cfg'] = ['webhook_encryption_key' => $keyB, 'webhook_encryption_key_previous' => $keyA];
check('signing works mid-rotation via previous key', v6_webhook_secret_for_signing($storedAfterRot) === $plain);
$rot2 = v6_webhook_secrets_rotate($pdo);
check('rotate under configured current key succeeds', $rot2['failed'] === 0 && $rot2['total'] === 9, json_encode($rot2));

/* undecryptable row is left untouched and counted failed */
$foreign = v6_secret_encrypt('whsec_foreign_key_secret_value_123', $keyC);
$pdo->prepare('INSERT INTO envelopes (id,webhook_secret) VALUES (9,?)')->execute([$foreign]);
$rot3 = v6_webhook_secrets_rotate($pdo);
check('undecryptable row counted failed', $rot3['failed'] === 1, json_encode($rot3));
check('undecryptable row left untouched',
    $pdo->query('SELECT webhook_secret FROM envelopes WHERE id=9')->fetch()['webhook_secret'] === $foreign);
check('rotate_value on undecryptable returns null', v6_secret_rotate_value($foreign, $keyB) === null);
checkThrows('rotate with invalid new key throws', fn() => v6_webhook_secrets_rotate($pdo, 'bogus'));

echo "\n$pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
