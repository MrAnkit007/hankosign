<?php
declare(strict_types=1);
/**
 * Standalone state-machine tests: php tests/test_state_machines.php
 * Exercises state_machines.php helpers directly against a temporary
 * SQLite database (no lib.php, no server). Exit 0 = all checks pass.
 */
require_once __DIR__ . '/../state_machines.php';

$fail = 0; $pass = 0;
function check(string $name, bool $cond, string $extra = ''): void
{
    global $fail, $pass;
    if ($cond) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name" . ($extra !== '' ? " -- $extra" : '') . "\n"; }
}
function okR(string $name, array $r): void
{
    check($name, !empty($r['ok']) && ($r['http'] ?? 0) === 200, json_encode($r));
}
function badR(string $name, array $r, int $http = 409): void
{
    check($name, empty($r['ok']) && ($r['http'] ?? 0) === $http, json_encode($r));
}

$dbFile = tempnam(sys_get_temp_dir(), 'sm-test-') . '.sqlite';
$pdo = new PDO('sqlite:' . $dbFile, null, null,
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$pdo->exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
$pdo->exec("CREATE TABLE envelopes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, status TEXT NOT NULL,
    expires_at TEXT, deadline_days INT, reminder_days INT, completed_at TEXT, deleted_at TEXT,
    delete_after TEXT, signed_name TEXT, signed_sha256 TEXT, cert_name TEXT, cert_sha256 TEXT, stored_name TEXT)");
$pdo->exec("CREATE TABLE signers (id INTEGER PRIMARY KEY AUTOINCREMENT, envelope_id INT NOT NULL,
    name TEXT, email TEXT, ord INT NOT NULL DEFAULT 1, kind TEXT NOT NULL DEFAULT 'signer',
    status TEXT NOT NULL DEFAULT 'pending', token_hash TEXT, token_expires TEXT, viewed_at TEXT,
    signed_at TEXT, consent_at TEXT, consent_version TEXT, decline_reason TEXT, ip TEXT, ua TEXT,
    sig_type TEXT, sig_text TEXT, sig_file TEXT, sig_style TEXT, meaning TEXT, initials_text TEXT,
    initials_file TEXT, initials_style TEXT, last_reminded_at TEXT, access_code_hash TEXT,
    otp_hash TEXT, otp_expires TEXT, delegated_from TEXT, phone TEXT)");
$pdo->exec("CREATE TABLE copy_recipients (id INTEGER PRIMARY KEY AUTOINCREMENT, envelope_id INT NOT NULL,
    name TEXT, email TEXT, token_hash TEXT, token_expires TEXT, notified_at TEXT)");
$pdo->exec("CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, envelope_id INT NOT NULL,
    event TEXT NOT NULL, detail TEXT, ip TEXT, ua TEXT, created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL)");
$pdo->exec("CREATE TABLE system_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT,
    event TEXT NOT NULL, detail TEXT, ip TEXT, created_at TEXT NOT NULL)");
$pdo->exec("CREATE TABLE direct_links (id INTEGER PRIMARY KEY AUTOINCREMENT, enabled INT NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL, max_uses INT, use_count INT NOT NULL DEFAULT 0, last_used_at TEXT)");
$pdo->exec("CREATE TABLE webhook_deliveries (id INTEGER PRIMARY KEY AUTOINCREMENT, envelope_id INT,
    status TEXT NOT NULL DEFAULT 'pending', attempts INT NOT NULL DEFAULT 0,
    next_retry_at TEXT, last_error TEXT, delivered_at TEXT)");
$pdo->exec("CREATE TABLE api_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, scope TEXT,
    expires_at TEXT, revoked_at TEXT)");
$pdo->exec("CREATE TABLE self_fills (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INT, name TEXT)");

$mkEnv = function (string $status) use ($pdo): int {
    $pdo->prepare('INSERT INTO envelopes (title,status) VALUES (?,?)')->execute(['T', $status]);
    return (int)$pdo->lastInsertId();
};
$mkSigner = function (int $env, int $ord = 1, string $kind = 'signer', string $status = 'pending') use ($pdo): int {
    $pdo->prepare('INSERT INTO signers (envelope_id,name,email,ord,kind,status) VALUES (?,?,?,?,?,?)')
        ->execute([$env, 'S' . $ord, "s$ord@example.com", $ord, $kind, $status]);
    return (int)$pdo->lastInsertId();
};
$envStatus = fn(int $id) => $pdo->query("SELECT status FROM envelopes WHERE id=$id")->fetchColumn();
$signerRow = function (int $id) use ($pdo) {
    $st = $pdo->prepare('SELECT * FROM signers WHERE id=?'); $st->execute([$id]); return $st->fetch();
};

/* ---- maps sanity ---- */
check('map envelope draft->sent', sm_can('envelope', 'draft', 'sent'));
check('map envelope completed-/->sent', !sm_can('envelope', 'completed', 'sent'));
check('map envelope deleted terminal', sm_can('envelope', 'deleted', 'sent') === false
    && in_array('deleted', sm_terminal_states('envelope'), true));
check('map signer signed terminal', !sm_can('signer', 'signed', 'pending'));
check('map webhook dead->pending resend', sm_can('webhook_delivery', 'dead', 'pending'));
check('map unknown machine', !sm_can('nope', 'a', 'b'));

/* ---- envelope valid paths ---- */
$e = $mkEnv('draft');
okR('env draft->sent', sm_envelope_transition($pdo, $e, 'sent', 'sender@example.com', 'sent by sender'));
check('env now sent', $envStatus($e) === 'sent');
okR('env sent->sent deadline', sm_envelope_transition($pdo, $e, 'sent', 'sender@example.com', '30 days',
    ['action' => 'deadline', 'audit_event' => 'deadline_changed', 'expected_from' => ['sent', 'draft'],
     'extra_set' => ['deadline_days' => 30]]));
okR('env sent->voided', sm_envelope_transition($pdo, $e, 'voided', 'sender@example.com'));
badR('env voided->voided again 409', sm_envelope_transition($pdo, $e, 'voided', 'sender@example.com'));
badR('env voided->sent 409', sm_envelope_transition($pdo, $e, 'sent', 'sender@example.com'));
check('env still voided', $envStatus($e) === 'voided');

$e2 = $mkEnv('sent'); $s2 = $mkSigner($e2, 1, 'signer', 'signed');
okR('env sent->completed all signed', sm_envelope_transition($pdo, $e2, 'completed', 'system', '',
    ['signers' => [['status' => 'signed']], 'extra_set' => ['completed_at' => gmdate('Y-m-d H:i:s')]]));
badR('env completed->voided 409', sm_envelope_transition($pdo, $e2, 'voided', 'sender@example.com'));
badR('env completed->sent 409', sm_envelope_transition($pdo, $e2, 'sent', 'sender@example.com'));
okR('env completed self-loop deletion schedule', sm_envelope_transition($pdo, $e2, 'completed',
    'sender@example.com', '', ['action' => 'delete_schedule', 'audit_event' => 'deletion_scheduled',
    'extra_set' => ['deleted_at' => gmdate('Y-m-d H:i:s')], 'where_sql' => 'deleted_at IS NULL']));
badR('env deletion schedule twice 409', sm_envelope_transition($pdo, $e2, 'completed',
    'sender@example.com', '', ['action' => 'delete_schedule', 'audit_event' => 'deletion_scheduled',
    'extra_set' => ['deleted_at' => gmdate('Y-m-d H:i:s')], 'where_sql' => 'deleted_at IS NULL']));

$e3 = $mkEnv('sent');
badR('env complete not all signed', sm_envelope_transition($pdo, $e3, 'completed', 'system', '',
    ['signers' => [['status' => 'pending']]]));
badR('env complete no signers', sm_envelope_transition($pdo, $e3, 'completed', 'system', '',
    ['signers' => []]));
okR('env sent->declined', sm_envelope_transition($pdo, $e3, 'declined', 's1@example.com'));
badR('env declined->completed', sm_envelope_transition($pdo, $e3, 'completed', 'system'));

$e4 = $mkEnv('draft');
okR('env draft->voided (web/API legacy)', sm_envelope_transition($pdo, $e4, 'voided', 'sender@example.com',
    '', ['expected_from' => ['sent', 'draft', 'expired']]));
$e5 = $mkEnv('draft');
badR('env draft void sent-only route 409', sm_envelope_transition($pdo, $e5, 'voided',
    'sender@example.com', '', ['expected_from' => 'sent']));

/* expiry + revival exception */
$e6 = $mkEnv('sent');
$pdo->prepare('UPDATE envelopes SET expires_at=? WHERE id=?')
    ->execute([gmdate('Y-m-d H:i:s', time() - 60), $e6]);
okR('env sent->expired cron', sm_envelope_transition($pdo, $e6, 'expired', 'cron', 'deadline passed',
    ['action' => 'expire', 'expected_from' => 'sent',
     'where_sql' => 'expires_at IS NOT NULL AND expires_at<?', 'where_params' => [gmdate('Y-m-d H:i:s')]]));
badR('env expired->sent without deadline route', sm_envelope_transition($pdo, $e6, 'sent', 'sender@example.com'));
okR('env expired->sent via deadline revival', sm_envelope_transition($pdo, $e6, 'sent',
    'sender@example.com', '30 days', ['action' => 'deadline', 'via' => 'deadline',
    'expected_from' => ['sent', 'expired'], 'audit_event' => 'deadline_changed',
    'extra_set' => ['expires_at' => gmdate('Y-m-d H:i:s', time() + 86400)]]));
$e7 = $mkEnv('expired');
okR('env expired->voided', sm_envelope_transition($pdo, $e7, 'voided', 'sender@example.com',
    '', ['expected_from' => ['sent', 'draft', 'expired']]));

/* deletion routes + rollback compensation */
$e8 = $mkEnv('completed');
badR('env ->deleted without route', sm_envelope_transition($pdo, $e8, 'deleted', 'sender@example.com'));
okR('env completed->deleted retention', sm_envelope_transition($pdo, $e8, 'deleted', 'cron', '',
    ['via' => 'retention_delete', 'audit_event' => false]));
badR('env deleted->sent plain', sm_envelope_transition($pdo, $e8, 'sent', 'cron'));
okR('env deleted rollback compensation', sm_envelope_transition($pdo, $e8, 'completed', 'cron', '',
    ['via' => 'deletion_rollback', 'audit_event' => false]));
check('env rolled back to completed', $envStatus($e8) === 'completed');

/* unknown / missing / race */
badR('env unknown target 422', sm_envelope_transition($pdo, $e8, 'cancelled', 'x'), 422);
badR('env missing row 404', sm_envelope_transition($pdo, 999999, 'sent', 'x'), 404);
$e9 = $mkEnv('sent');
$pdo->prepare('UPDATE envelopes SET expires_at=? WHERE id=?')
    ->execute([gmdate('Y-m-d H:i:s', time() + 86400), $e9]);
badR('env expire where-condition race 409', sm_envelope_transition($pdo, $e9, 'expired', 'cron', '',
    ['expected_from' => 'sent', 'where_sql' => 'expires_at<?',
     'where_params' => [gmdate('Y-m-d H:i:s')]]));
check('env race loser unchanged', $envStatus($e9) === 'sent');
/* Simulated concurrent change: status flipped between read and update is
   covered by the conditional UPDATE; here the where_sql variant proves a
   lost race returns 409 and writes no audit row. */
$auditBefore = (int)$pdo->query("SELECT COUNT(*) FROM audit WHERE envelope_id=$e9")->fetchColumn();
sm_envelope_transition($pdo, $e9, 'expired', 'cron', '',
    ['where_sql' => 'expires_at<?', 'where_params' => [gmdate('Y-m-d H:i:s')]]);
check('env lost race writes no audit',
    (int)$pdo->query("SELECT COUNT(*) FROM audit WHERE envelope_id=$e9")->fetchColumn() === $auditBefore);

/* audit content: actor named, hash chain present */
$row = $pdo->query("SELECT * FROM audit WHERE envelope_id=$e ORDER BY id LIMIT 1")->fetch();
check('audit actor in detail', str_contains((string)$row['detail'], 'sender@example.com'));
check('audit hash present', strlen((string)$row['hash']) === 64);

/* ---- signer paths ---- */
$es = $mkEnv('sent');
$a = $mkSigner($es, 1); $b = $mkSigner($es, 2);
check('signer derived pending', sm_signer_state($signerRow($a)) === 'pending');
badR('signer group2 cannot act first', sm_signer_can_act_db($pdo, $b));
okR('signer group1 can act', sm_signer_can_act_db($pdo, $a));
okR('signer pending->notified', sm_signer_transition($pdo, $a, 'notified', 'system', '',
    ['extra_set' => ['token_hash' => hash('sha256', 't'), 'token_expires' => gmdate('Y-m-d H:i:s', time() + 3600)]]));
check('signer derived notified', sm_signer_state($signerRow($a)) === 'notified');
check('signer db status still pending', $signerRow($a)['status'] === 'pending');
okR('signer notified->viewed', sm_signer_transition($pdo, $a, 'viewed', 's1@example.com',
    'S1 <s1@example.com>', ['extra_set' => ['viewed_at' => gmdate('Y-m-d H:i:s')],
    'where_sql' => 'viewed_at IS NULL']));
badR('signer viewed twice (where) 409', sm_signer_transition($pdo, $a, 'viewed', 's1@example.com', '',
    ['extra_set' => ['viewed_at' => gmdate('Y-m-d H:i:s')], 'where_sql' => 'viewed_at IS NULL']));
okR('signer viewed->signed', sm_signer_transition($pdo, $a, 'signed', 's1@example.com', '',
    ['audit_event' => false, 'check_group' => true,
     'extra_set' => ['signed_at' => gmdate('Y-m-d H:i:s'), 'sig_type' => 'typed']]));
badR('signer signed->signed 409', sm_signer_transition($pdo, $a, 'signed', 's1@example.com'));
badR('signer signed->declined 409', sm_signer_transition($pdo, $a, 'declined', 's1@example.com'));
badR('signer signed->notified 409', sm_signer_transition($pdo, $a, 'notified', 'system'));
okR('signer group2 can act after group1 signed', sm_signer_can_act_db($pdo, $b));
okR('signer pending->declined', sm_signer_transition($pdo, $b, 'declined', 's2@example.com', '',
    ['extra_set' => ['decline_reason' => 'no']]));
badR('signer declined->signed 409', sm_signer_transition($pdo, $b, 'signed', 's2@example.com'));

/* approver + role mismatch + delegate + envelope gate */
$ea = $mkEnv('sent');
$ap = $mkSigner($ea, 1, 'approver');
$sg = $mkSigner($ea, 1, 'signer');
badR('signer cannot approve 403', sm_signer_transition($pdo, $sg, 'approved', 's1@example.com'), 403);
okR('approver pending->approved', sm_signer_transition($pdo, $ap, 'approved', 's1@example.com', '',
    ['audit_event' => false, 'extra_set' => ['signed_at' => gmdate('Y-m-d H:i:s'), 'sig_type' => 'approved']]));
check('approver persisted signed', $signerRow($ap)['status'] === 'signed');

$ed = $mkEnv('sent');
$d1 = $mkSigner($ed, 1);
okR('signer delegated stays pending', sm_signer_transition($pdo, $d1, 'delegated', 's1@example.com',
    'S1 assigned to New', ['extra_set' => ['name' => 'New', 'email' => 'new@example.com',
    'viewed_at' => null, 'delegated_from' => 'S1 <s1@example.com>']]));
check('delegated row pending + new email',
    $signerRow($d1)['status'] === 'pending' && $signerRow($d1)['email'] === 'new@example.com');
$ev = $mkEnv('voided');
$v1 = $mkSigner($ev, 1);
badR('signer cannot sign voided envelope', sm_signer_transition($pdo, $v1, 'signed', 's1@example.com'));
badR('signer unknown target 422', sm_signer_transition($pdo, $v1, 'cancelled', 'x'), 422);
badR('signer missing 404', sm_signer_transition($pdo, 999999, 'signed', 'x'), 404);

/* copy recipient */
$pdo->prepare('INSERT INTO copy_recipients (envelope_id,name,email) VALUES (?,?,?)')
    ->execute([$es, 'Copy', 'copy@example.com']);
$cc = (int)$pdo->lastInsertId();
okR('cc pending->notified', sm_copy_recipient_transition($pdo, $cc, 'notified', 'system'));
okR('cc notified->notified renotify', sm_copy_recipient_transition($pdo, $cc, 'notified', 'system'));
badR('cc cannot sign', sm_copy_recipient_transition($pdo, $cc, 'signed', 'copy@example.com'));

/* ---- direct links ---- */
$mkLink = function (int $enabled, string $expires, ?int $max, int $used) use ($pdo): int {
    $pdo->prepare('INSERT INTO direct_links (enabled,expires_at,max_uses,use_count) VALUES (?,?,?,?)')
        ->execute([$enabled, $expires, $max, $used]);
    return (int)$pdo->lastInsertId();
};
$future = gmdate('Y-m-d H:i:s', time() + 86400);
$past = gmdate('Y-m-d H:i:s', time() - 60);
$lActive = $mkLink(1, $future, 2, 0);
$lDisabled = $mkLink(0, $future, null, 0);
$lExpired = $mkLink(1, $past, null, 0);
$lExhausted = $mkLink(1, $future, 1, 1);
$linkRow = function (int $id) use ($pdo) {
    $st = $pdo->prepare('SELECT * FROM direct_links WHERE id=?'); $st->execute([$id]); return $st->fetch();
};
check('link state active', sm_direct_link_state($linkRow($lActive)) === 'active');
check('link state disabled', sm_direct_link_state($linkRow($lDisabled)) === 'disabled');
check('link state expired', sm_direct_link_state($linkRow($lExpired)) === 'expired');
check('link state exhausted', sm_direct_link_state($linkRow($lExhausted)) === 'exhausted');
check('link disabled wins over expired',
    sm_direct_link_state(['enabled' => 0, 'expires_at' => $past, 'max_uses' => 1, 'use_count' => 1]) === 'disabled');
okR('link guard use active', sm_direct_link_guard($linkRow($lActive), 'use'));
badR('link guard use disabled', sm_direct_link_guard($linkRow($lDisabled), 'use'));
badR('link guard use expired', sm_direct_link_guard($linkRow($lExpired), 'use'));
badR('link guard use exhausted', sm_direct_link_guard($linkRow($lExhausted), 'use'));
okR('link claim use 1', sm_direct_link_claim_use($pdo, $lActive));
okR('link claim use 2 (now exhausted)', sm_direct_link_claim_use($pdo, $lActive));
badR('link claim beyond max_uses', sm_direct_link_claim_use($pdo, $lActive));
sm_direct_link_release_use($pdo, $lActive);
okR('link claim after release', sm_direct_link_claim_use($pdo, $lActive));
okR('link disable', sm_direct_link_set_enabled($pdo, $lActive, false, 'owner@example.com'));
check('link now disabled', sm_direct_link_state($linkRow($lActive)) === 'disabled');
okR('link disable idempotent', sm_direct_link_set_enabled($pdo, $lActive, false, 'owner@example.com'));
okR('link enable exhausted stays exhausted', sm_direct_link_set_enabled($pdo, $lExhausted, true, 'owner@example.com'));
check('link exhausted after enable', sm_direct_link_state($linkRow($lExhausted)) === 'exhausted');
badR('link missing 404', sm_direct_link_set_enabled($pdo, 999999, true, 'x'), 404);

/* ---- webhook deliveries ---- */
$mkHook = function (string $status, int $attempts) use ($pdo, $es): int {
    $pdo->prepare('INSERT INTO webhook_deliveries (envelope_id,status,attempts) VALUES (?,?,?)')
        ->execute([$es, $status, $attempts]);
    return (int)$pdo->lastInsertId();
};
$hookRow = function (int $id) use ($pdo) {
    $st = $pdo->prepare('SELECT * FROM webhook_deliveries WHERE id=?'); $st->execute([$id]); return $st->fetch();
};
$w = $mkHook('pending', 0);
check('webhook state pending', sm_webhook_state($hookRow($w)) === 'pending');
okR('webhook claim pending->pending attempts=1', sm_webhook_transition($pdo, $w, 'pending', 'system', '',
    ['extra_set' => ['attempts' => 1], 'where_sql' => 'attempts=?', 'where_params' => [0]]));
check('webhook state retrying', sm_webhook_state($hookRow($w)) === 'retrying');
badR('webhook claim race attempts CAS', sm_webhook_transition($pdo, $w, 'pending', 'system', '',
    ['extra_set' => ['attempts' => 1], 'where_sql' => 'attempts=?', 'where_params' => [0]]));
okR('webhook retrying->retrying backoff', sm_webhook_transition($pdo, $w, 'retrying', 'system', '',
    ['extra_set' => ['next_retry_at' => $future, 'last_error' => 'HTTP 500']]));
check('webhook retrying persisted pending', $hookRow($w)['status'] === 'pending');
okR('webhook retrying->delivered', sm_webhook_transition($pdo, $w, 'delivered', 'system', '',
    ['extra_set' => ['delivered_at' => gmdate('Y-m-d H:i:s'), 'next_retry_at' => null]]));
badR('webhook delivered->delivered', sm_webhook_transition($pdo, $w, 'delivered', 'system'));
badR('webhook delivered->dead', sm_webhook_transition($pdo, $w, 'dead', 'system'));
okR('webhook delivered->pending manual resend', sm_webhook_transition($pdo, $w, 'pending', 'admin', '',
    ['extra_set' => ['attempts' => 0, 'delivered_at' => null]]));

$w2 = $mkHook('pending', 4);
badR('webhook dead before max attempts', sm_webhook_transition($pdo, $w2, 'dead', 'system'));
okR('webhook claim to attempt 5', sm_webhook_transition($pdo, $w2, 'pending', 'system', '',
    ['extra_set' => ['attempts' => 5], 'where_sql' => 'attempts=?', 'where_params' => [4]]));
okR('webhook retrying->dead at cap', sm_webhook_transition($pdo, $w2, 'dead', 'system'));
check('webhook dead persisted failed', $hookRow($w2)['status'] === 'failed');
check('webhook state dead derived', sm_webhook_state($hookRow($w2)) === 'dead');
badR('webhook dead->delivered', sm_webhook_transition($pdo, $w2, 'delivered', 'system'));
okR('webhook dead->pending manual resend resets', sm_webhook_transition($pdo, $w2, 'pending', 'admin', '',
    ['extra_set' => ['attempts' => 0, 'next_retry_at' => null, 'last_error' => null]]));
$w3 = $mkHook('failed', 2);
check('webhook failed under cap not dead', sm_webhook_state($hookRow($w3)) === 'failed');
badR('webhook failed->delivered', sm_webhook_transition($pdo, $w3, 'delivered', 'system'));

/* ---- API keys ---- */
$mkKey = function (?string $expires, ?string $revoked, string $scope = 'write') use ($pdo): int {
    $pdo->prepare('INSERT INTO api_keys (name,scope,expires_at,revoked_at) VALUES (?,?,?,?)')
        ->execute(['k', $scope, $expires, $revoked]);
    return (int)$pdo->lastInsertId();
};
$keyRow = function (int $id) use ($pdo) {
    $st = $pdo->prepare('SELECT * FROM api_keys WHERE id=?'); $st->execute([$id]); return $st->fetch();
};
$kActive = $mkKey($future, null);
$kExpired = $mkKey($past, null);
$kRevoked = $mkKey($future, gmdate('Y-m-d H:i:s'));
$kRead = $mkKey(null, null, 'read');
check('key state active', sm_api_key_state($keyRow($kActive)) === 'active');
check('key state expired', sm_api_key_state($keyRow($kExpired)) === 'expired');
check('key state revoked wins', sm_api_key_state(['revoked_at' => $past, 'expires_at' => $past]) === 'revoked');
okR('key guard use active write', sm_api_key_guard($keyRow($kActive), 'use', '', 'write'));
badR('key guard use expired 401', sm_api_key_guard($keyRow($kExpired), 'use'), 401);
badR('key guard use revoked 401', sm_api_key_guard($keyRow($kRevoked), 'use'), 401);
badR('key guard read key write 403', sm_api_key_guard($keyRow($kRead), 'use', '', 'write'), 403);
okR('key guard read key read', sm_api_key_guard($keyRow($kRead), 'use', '', 'read'));
okR('key revoke stamp', sm_api_key_revoke($pdo, $kActive, 'admin@example.com'));
check('key now revoked', sm_api_key_state($keyRow($kActive)) === 'revoked');
okR('key revoke idempotent', sm_api_key_revoke($pdo, $kActive, 'admin@example.com'));
okR('key guard rotate revoked (web UI)', sm_api_key_guard($keyRow($kActive), 'rotate'));
okR('key revoke delete mode', sm_api_key_revoke($pdo, $kRead, 'admin@example.com', ['mode' => 'delete']));
check('key row deleted', $keyRow($kRead) === false);
badR('key revoke missing 404', sm_api_key_revoke($pdo, 999999, 'x'), 404);

/* ---- fill ---- */
okR('fill landing->filling', sm_fill_session_guard('landing', 'filling'));
okR('fill filling->result', sm_fill_session_guard('filling', 'result'));
okR('fill result->saved', sm_fill_session_guard('result', 'saved'));
okR('fill saved->filling', sm_fill_session_guard('saved', 'filling'));
badR('fill landing->result', sm_fill_session_guard('landing', 'result'));
badR('fill landing->saved', sm_fill_session_guard('landing', 'saved'));
badR('fill unknown state 422', sm_fill_session_guard('nope', 'filling'), 422);
$pdo->prepare('INSERT INTO self_fills (user_id,name) VALUES (1,?)')->execute(['Form']);
$fill = ['id' => (int)$pdo->lastInsertId()];
check('self_fill state saved', sm_self_fill_state($fill) === 'saved');
okR('fill convert saved->template', sm_fill_convert_guard($fill, 'template'));
okR('fill convert saved->envelope', sm_fill_convert_guard($fill, 'envelope'));
badR('fill convert bad mode 422', sm_fill_convert_guard($fill, 'delete'), 422);
badR('fill convert missing 404', sm_fill_convert_guard(null, 'template'), 404);
okR('details sync enable', sm_details_sync_guard(false, 'enable'));
okR('details sync save while on', sm_details_sync_guard(true, 'save'));
badR('details sync save while off 409', sm_details_sync_guard(false, 'save'));
okR('details sync save while enabling', sm_details_sync_guard(false, 'save', true));
okR('details sync disable', sm_details_sync_guard(true, 'disable'));
okR('details sync clear while off', sm_details_sync_guard(false, 'clear'));

echo "\n$pass passed, $fail failed\n";
@unlink($dbFile); @unlink($dbFile . '-wal'); @unlink($dbFile . '-shm');
exit($fail === 0 ? 0 : 1);
