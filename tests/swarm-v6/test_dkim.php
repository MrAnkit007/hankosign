<?php
declare(strict_types=1);

/**
 * Standalone tests for v6_dkim.php. No lib.php, no network:
 * DNS is a mock resolver, config comes from environment variables,
 * e()/csrf_field() are stubbed the way lib.php provides them.
 * Usage: php swarm-v6/test_dkim.php   (exit 0 = all pass)
 */

function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf_field(): string { return '<input type="hidden" name="csrf" value="test-token">'; }

require __DIR__ . '/../../v6_dkim.php';

$pass = 0;
$fail = 0;
function check(string $name, bool $cond, string $detail = ''): void
{
    global $pass, $fail;
    if ($cond) {
        $pass++;
        echo "PASS  $name\n";
    } else {
        $fail++;
        echo "FAIL  $name" . ($detail !== '' ? " -- $detail" : '') . "\n";
    }
}
function throws(string $name, callable $fn, string $needle = ''): void
{
    try {
        $fn();
        check($name, false, 'no exception thrown');
    } catch (Throwable $ex) {
        check($name, $needle === '' || stripos($ex->getMessage(), $needle) !== false,
            'threw: ' . $ex->getMessage());
    }
}
function fresh_pdo(): PDO
{
    $pdo = new PDO('sqlite::memory:', null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    v6_dkim_ensure_schema($pdo);
    return $pdo;
}
/** Mock resolver from a name => TXT-values map. */
function mock_resolver(array $map): callable
{
    return fn(string $name, string $type): array => $map[strtolower($name)] ?? [];
}
/** DNS map that exactly matches what v6_dkim_dns_records() asks to publish. */
function published_map(array $row): array
{
    $map = [];
    foreach (v6_dkim_dns_records($row) as $rec) {
        $map[strtolower($rec['name'])][] = $rec['value'];
    }
    return $map;
}

$testKey = base64_encode(random_bytes(32));
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY=' . $testKey);
putenv('HANKOSIGN_DKIM_ALLOW_PLAINTEXT_KEY=');
putenv('HANKOSIGN_DKIM_ENABLED=');
putenv('HANKOSIGN_DKIM_SPF_INCLUDE=');

/* ---- schema ---- */
$pdo = fresh_pdo();
v6_dkim_ensure_schema($pdo); // idempotent second call
$cols = array_column($pdo->query('PRAGMA table_info(sending_domains)')->fetchAll(), 'name');
check('schema: sending_domains columns', $cols === [
    'id', 'domain', 'selector', 'public_key_pem', 'private_key_encrypted', 'status',
    'spf_ok', 'dmarc_ok', 'dkim_ok', 'created_at', 'verified_at', 'last_checked_at',
], implode(',', $cols));

/* ---- domain / selector validation ---- */
check('validate: normalises case + trailing dot',
    v6_dkim_validate_domain('Example.COM.') === 'example.com');
check('validate: subdomain ok', v6_dkim_validate_domain('mail.example.co.uk') === 'mail.example.co.uk');
check('validate: punycode ok', v6_dkim_validate_domain('xn--nxasmqxa.example.com') === 'xn--nxasmqxa.example.com');
foreach ([
    '' => 'empty',
    'localhost' => 'localhost',
    'foo.localhost' => 'localhost suffix',
    '192.168.1.1' => 'IPv4',
    '::1' => 'IPv6-ish',
    'example' => 'single label',
    '-bad.example.com' => 'leading hyphen label',
    'bad-.example.com' => 'trailing hyphen label',
    'under_score.example.com' => 'underscore',
    'exa mple.com' => 'space',
    'https://example.com' => 'URL',
    'example.com:8080' => 'port',
    '*.example.com' => 'wildcard',
    'example..com' => 'empty label',
    'example.c' => 'one-char TLD',
    'example.123' => 'numeric TLD',
    'host.local' => '.local',
    str_repeat('a', 64) . '.example.com' => 'label too long',
] as $bad => $why) {
    throws("validate: rejects $why", fn() => v6_dkim_validate_domain($bad));
}
throws('validate: rejects bad selector', fn() => v6_dkim_validate_selector('bad selector!'));
throws('validate: rejects selector with dot', fn() => v6_dkim_validate_selector('a.b'));
check('validate: selector normalises', v6_dkim_validate_selector('Mail-2026') === 'mail-2026');

/* ---- add domain: keygen + encryption at rest ---- */
$row = v6_dkim_add_domain($pdo, 'Example.com');
check('add: status pending', $row['status'] === 'pending');
check('add: default selector', $row['selector'] === 'hankosign');
check('add: domain normalised', $row['domain'] === 'example.com');
check('add: public key PEM stored', str_contains($row['public_key_pem'], 'BEGIN PUBLIC KEY'));
$details = openssl_pkey_get_details(openssl_pkey_get_public($row['public_key_pem']));
check('add: RSA 2048 keypair', ($details['bits'] ?? 0) === 2048
    && ($details['type'] ?? null) === OPENSSL_KEYTYPE_RSA);
$dbValue = (string)$pdo->query('SELECT private_key_encrypted FROM sending_domains WHERE id=' . (int)$row['id'])->fetchColumn();
check('add: private key encrypted at rest (enc:v1: prefix)', str_starts_with($dbValue, 'enc:v1:'));
check('add: DB value is not PEM plaintext',
    !str_contains($dbValue, 'PRIVATE KEY') && !str_contains($dbValue, '-----'));
$privPem = v6_dkim_private_key_pem($row);
check('add: private key decrypts to PEM', str_contains($privPem, 'PRIVATE KEY'));
$fromPriv = openssl_pkey_get_details(openssl_pkey_get_private($privPem));
check('add: decrypted private matches public', ($fromPriv['key'] ?? '') === $row['public_key_pem']);
throws('add: duplicate domain rejected', fn() => v6_dkim_add_domain($pdo, 'example.com'), 'already exists');
check('add: duplicate left one row',
    (int)$pdo->query('SELECT COUNT(*) FROM sending_domains')->fetchColumn() === 1);

/* ---- encryption key handling ---- */
$pdo2 = fresh_pdo();
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY=');
throws('key: no key configured refuses to add',
    fn() => v6_dkim_add_domain($pdo2, 'nokey.example.com'), 'refusing to store a plaintext');
check('key: refusal inserted no row',
    (int)$pdo2->query('SELECT COUNT(*) FROM sending_domains')->fetchColumn() === 0);
putenv('HANKOSIGN_DKIM_ALLOW_PLAINTEXT_KEY=1');
$plainRow = v6_dkim_add_domain($pdo2, 'plain.example.com');
check('key: explicit plaintext opt-in is clearly flagged',
    str_starts_with($plainRow['private_key_encrypted'], 'plain:v1:')
    && !str_contains($plainRow['private_key_encrypted'], 'PRIVATE KEY'));
check('key: plaintext-flagged key still decrypts for signing',
    str_contains(v6_dkim_private_key_pem($plainRow), 'PRIVATE KEY'));
putenv('HANKOSIGN_DKIM_ALLOW_PLAINTEXT_KEY=');
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY=' . base64_encode(random_bytes(32))); // wrong key
throws('key: wrong key cannot decrypt', fn() => v6_dkim_decrypt_private_key($dbValue));
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY_PREVIOUS=' . $testKey); // rotation: old key as previous
check('key: previous (rotation) key decrypts',
    str_contains(v6_dkim_decrypt_private_key($dbValue), 'PRIVATE KEY'));
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY=' . $testKey);
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY_PREVIOUS=');
$tampered = substr($dbValue, 0, -4) . 'AAAA';
throws('key: tampered ciphertext rejected', fn() => v6_dkim_decrypt_private_key($tampered));
// TOTP key fallback when no dedicated DKIM key is set.
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY=');
putenv('HANKOSIGN_TOTP_ENCRYPTION_KEY=' . $testKey);
$totpRow = v6_dkim_add_domain($pdo2, 'totpfallback.example.com');
check('key: totp_encryption_key fallback encrypts',
    str_starts_with($totpRow['private_key_encrypted'], 'enc:v1:'));
putenv('HANKOSIGN_TOTP_ENCRYPTION_KEY=');
putenv('HANKOSIGN_DKIM_ENCRYPTION_KEY=' . $testKey);

/* ---- DNS records format ---- */
$records = v6_dkim_dns_records($row);
check('dns: three records', count($records) === 3);
[$dkimRec, $spfRec, $dmarcRec] = $records;
check('dns: DKIM name/host', $dkimRec['name'] === 'hankosign._domainkey.example.com'
    && $dkimRec['host'] === 'hankosign._domainkey' && $dkimRec['type'] === 'TXT');
check('dns: DKIM value format', (bool)preg_match(
    '/^v=DKIM1; k=rsa; p=[A-Za-z0-9+\/]+={0,2}$/', $dkimRec['value']));
check('dns: DKIM p= matches stored public key',
    str_ends_with($dkimRec['value'], v6_dkim_public_key_b64($row['public_key_pem'])));
check('dns: DKIM chunks are <=255 and reassemble',
    max(array_map('strlen', $dkimRec['value_chunks'])) <= 255
    && implode('', $dkimRec['value_chunks']) === $dkimRec['value']
    && count($dkimRec['value_chunks']) >= 2);
check('dns: SPF suggestion', $spfRec['name'] === 'example.com' && $spfRec['host'] === '@'
    && str_starts_with($spfRec['value'], 'v=spf1 ') && str_contains($spfRec['note'], 'exactly one SPF'));
check('dns: DMARC suggestion', $dmarcRec['name'] === '_dmarc.example.com'
    && $dmarcRec['host'] === '_dmarc'
    && str_starts_with($dmarcRec['value'], 'v=DMARC1; p=none; rua=mailto:dmarc@example.com'));
putenv('HANKOSIGN_DKIM_SPF_INCLUDE=_spf.provider.example');
$spfInc = v6_dkim_dns_records($row)[1];
check('dns: configured SPF include used', $spfInc['value'] === 'v=spf1 include:_spf.provider.example ~all');
putenv('HANKOSIGN_DKIM_SPF_INCLUDE=');

/* ---- DNS verification: pass / partial / fail / transitions ---- */
$map = published_map($row);
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($map));
check('verify: all published -> verified', $res['status'] === 'verified'
    && $res['dkim_ok'] && $res['spf_ok'] && $res['dmarc_ok']);
check('verify: verified_at + last_checked_at set',
    !empty($res['verified_at']) && !empty($res['last_checked_at']));
$dbRow = v6_dkim_get_domain($pdo, (int)$row['id']);
check('verify: DB flags persisted', (int)$dbRow['dkim_ok'] === 1
    && (int)$dbRow['spf_ok'] === 1 && (int)$dbRow['dmarc_ok'] === 1
    && $dbRow['status'] === 'verified');
$firstVerifiedAt = $res['verified_at'];
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($map));
check('verify: re-verify keeps original verified_at',
    $res['status'] === 'verified' && $res['verified_at'] === $firstVerifiedAt);

// Partial: DKIM ok, DMARC missing -> back to pending.
$partial = $map;
unset($partial['_dmarc.example.com']);
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($partial));
check('verify: DKIM ok but DMARC missing -> pending (partial)',
    $res['status'] === 'pending' && $res['dkim_ok'] && $res['spf_ok'] && !$res['dmarc_ok']);
check('verify: partial explains itself', stripos(implode(' ', $res['messages']), 'DMARC') !== false);

// Partial: SPF present but authorises nobody.
$noMech = $map;
$noMech['example.com'] = ['v=spf1 -all'];
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($noMech));
check('verify: SPF with no mechanism -> spf not ok, pending',
    $res['status'] === 'pending' && !$res['spf_ok'] && $res['dkim_ok']);

// Multiple SPF records = permanent error.
$multiSpf = $map;
$multiSpf['example.com'] = ['v=spf1 mx ~all', 'v=spf1 include:_spf.other.example ~all'];
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($multiSpf));
check('verify: multiple SPF records -> spf not ok', !$res['spf_ok']);

// Fail: DKIM record missing entirely.
$noDkim = $map;
unset($noDkim['hankosign._domainkey.example.com']);
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($noDkim));
check('verify: DKIM missing -> failed', $res['status'] === 'failed' && !$res['dkim_ok']);

// Fail: DKIM published with a different (old) key.
$other = v6_dkim_add_domain($pdo, 'other.example.com');
$wrongKey = $map;
$wrongKey['hankosign._domainkey.example.com'] = [v6_dkim_dns_records($other)[0]['value']];
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($wrongKey));
check('verify: DKIM wrong p= -> failed', $res['status'] === 'failed' && !$res['dkim_ok']);

// Fail: revoked key (empty p=) and testing mode (t=y).
$revoked = $map;
$revoked['hankosign._domainkey.example.com'] = ['v=DKIM1; k=rsa; p='];
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($revoked));
check('verify: revoked DKIM key -> failed', $res['status'] === 'failed' && !$res['dkim_ok']);
$testing = $map;
$testing['hankosign._domainkey.example.com'] = [$dkimRec['value'] . '; t=y'];
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($testing));
check('verify: DKIM t=y testing mode -> not ok', !$res['dkim_ok']);

// Whitespace inside published p= (chunked TXT reassembly) still matches.
$spaced = $map;
$spaced['hankosign._domainkey.example.com'] = [
    'v=DKIM1; k=rsa; p=' . chunk_split(v6_dkim_public_key_b64($row['public_key_pem']), 64, ' '),
];
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($spaced));
check('verify: whitespace in published p= tolerated', $res['dkim_ok'] && $res['status'] === 'verified');

// Resolver blowing up is a failed check with a message, not an exception.
$res = v6_dkim_verify_dns($pdo, (int)$row['id'],
    fn(string $n, string $t): array => throw new RuntimeException('resolver down'));
check('verify: resolver exception -> failed + message',
    $res['status'] === 'failed' && stripos(implode(' ', $res['messages']), 'resolver down') !== false);
throws('verify: unknown id throws', fn() => v6_dkim_verify_dns($pdo, 99999, mock_resolver([])));

/* ---- disable / enable / delete transitions ---- */
v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($map)); // verified again
check('disable: returns true', v6_dkim_disable_domain($pdo, (int)$row['id']));
check('disable: status disabled',
    v6_dkim_get_domain($pdo, (int)$row['id'])['status'] === 'disabled');
$res = v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($map));
check('disable: verify updates flags but stays disabled',
    $res['status'] === 'disabled' && $res['dkim_ok'] && $res['spf_ok'] && $res['dmarc_ok']);
check('enable: disabled -> pending', v6_dkim_enable_domain($pdo, (int)$row['id'])
    && v6_dkim_get_domain($pdo, (int)$row['id'])['status'] === 'pending');
check('enable: pending cannot be re-enabled', !v6_dkim_enable_domain($pdo, (int)$row['id']));
v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($map));
check('transition: pending -> verified again',
    v6_dkim_get_domain($pdo, (int)$row['id'])['status'] === 'verified');

/* ---- sign + verify roundtrip ---- */
$headers = [
    'From' => 'sign@example.com',
    'To' => 'signer@example.net',
    'Subject' => 'Please sign: Test envelope',
    'Date' => 'Sat, 12 Dec 2026 21:05:36 +1100',
    'MIME-Version' => '1.0',
    'Content-Type' => 'text/plain; charset=UTF-8',
];
$body = "Hello,\r\n\r\nPlease sign the document:\r\nhttps://example.com/sign?token=abc\r\n\r\nThanks\r\n";
$sigValue = v6_dkim_sign_message($headers, $body, $row, $privPem);
check('sign: header value shape', (bool)preg_match(
    '/^v=1; a=rsa-sha256; c=relaxed\/relaxed; d=example\.com; s=hankosign; t=\d+; '
    . 'h=from:to:subject:date:mime-version:content-type; bh=[A-Za-z0-9+\/]+={0,2}; b=[A-Za-z0-9+\/]+={0,2}$/',
    $sigValue), $sigValue);
$signed = array_merge(['DKIM-Signature' => $sigValue], $headers);
check('sign: verify roundtrip', v6_dkim_verify_message($signed, $body, $row['public_key_pem']));
check('sign: LF body verifies against CRLF signing (relaxed)',
    v6_dkim_verify_message($signed, str_replace("\r\n", "\n", $body), $row['public_key_pem']));
check('sign: trailing blank lines tolerated (relaxed)',
    v6_dkim_verify_message($signed, $body . "\r\n\r\n", $row['public_key_pem']));
$refolded = $signed;
$refolded['Subject'] = "Please sign:\r\n\tTest   envelope";
check('sign: refolded/extra-WSP header tolerated (relaxed)',
    v6_dkim_verify_message($refolded, $body, $row['public_key_pem']));

// Only present headers are signed.
$minimal = ['From' => 'sign@example.com', 'To' => 'a@b.example.net'];
$minSig = v6_dkim_sign_message($minimal, 'hi', $row, $privPem);
check('sign: h= lists only present headers', str_contains($minSig, 'h=from:to;'));
check('sign: minimal roundtrip',
    v6_dkim_verify_message(array_merge(['DKIM-Signature' => $minSig], $minimal), 'hi', $row['public_key_pem']));
throws('sign: no From header refused',
    fn() => v6_dkim_sign_message(['To' => 'a@b.example.net'], 'hi', $row, $privPem), 'From');

/* ---- tamper detection ---- */
check('tamper: modified body fails',
    !v6_dkim_verify_message($signed, str_replace('abc', 'xyz', $body), $row['public_key_pem']));
check('tamper: appended body line fails',
    !v6_dkim_verify_message($signed, $body . "extra line\r\n", $row['public_key_pem']));
$badSubject = $signed;
$badSubject['Subject'] = 'Please sign: Different envelope';
check('tamper: modified Subject fails',
    !v6_dkim_verify_message($badSubject, $body, $row['public_key_pem']));
$badFrom = $signed;
$badFrom['From'] = 'attacker@example.com';
check('tamper: modified From fails',
    !v6_dkim_verify_message($badFrom, $body, $row['public_key_pem']));
$noSubject = $signed;
unset($noSubject['Subject']);
check('tamper: deleted signed header fails',
    !v6_dkim_verify_message($noSubject, $body, $row['public_key_pem']));
check('tamper: no DKIM-Signature header fails',
    !v6_dkim_verify_message($headers, $body, $row['public_key_pem']));
check('tamper: wrong public key fails',
    !v6_dkim_verify_message($signed, $body, $other['public_key_pem']));
$garbage = $signed;
$garbage['DKIM-Signature'] = 'v=1; a=rsa-sha256; b=not-base64!!';
check('tamper: malformed signature fails closed',
    !v6_dkim_verify_message($garbage, $body, $row['public_key_pem']));

/* ---- mailer hook: sign_outgoing ---- */
$out = v6_dkim_sign_outgoing($pdo, $headers, $body);
check('mailer: verified From domain signs', is_string($out) && str_contains($out, 'd=example.com'));
check('mailer: outgoing signature verifies',
    is_string($out) && v6_dkim_verify_message(
        array_merge(['DKIM-Signature' => $out], $headers), $body, $row['public_key_pem']));
$subHeaders = $headers;
$subHeaders['From'] = 'HankoSign <sign@mail.example.com>';
$outSub = v6_dkim_sign_outgoing($pdo, $subHeaders, $body);
check('mailer: subdomain From signs with parent d= (relaxed alignment)',
    is_string($outSub) && str_contains($outSub, 'd=example.com'));
$alienHeaders = $headers;
$alienHeaders['From'] = 'sign@unrelated.example.org';
check('mailer: unaligned From sends unsigned (null)',
    v6_dkim_sign_outgoing($pdo, $alienHeaders, $body) === null);
// NB other.example.com is pending but its parent example.com is verified,
// so it signs via relaxed alignment (checked above); use a pending domain
// with no verified parent here.
v6_dkim_add_domain($pdo, 'pending.example.org');
check('mailer: pending domain does not sign',
    v6_dkim_sign_outgoing($pdo, array_merge($headers, ['From' => 'x@pending.example.org']), $body) === null);
putenv('HANKOSIGN_DKIM_ENABLED=0');
check('mailer: dkim_enabled=false kill switch',
    v6_dkim_sign_outgoing($pdo, $headers, $body) === null);
putenv('HANKOSIGN_DKIM_ENABLED=');
v6_dkim_disable_domain($pdo, (int)$row['id']);
check('mailer: disabled domain does not sign',
    v6_dkim_sign_outgoing($pdo, $headers, $body) === null);
v6_dkim_enable_domain($pdo, (int)$row['id']);
v6_dkim_verify_dns($pdo, (int)$row['id'], mock_resolver($map));

/* ---- admin HTML + POST handler ---- */
$html = v6_dkim_admin_html($pdo);
check('admin: lists domain + status', str_contains($html, 'example.com')
    && str_contains($html, 'verified'));
check('admin: add form posts to sending_domains with csrf',
    str_contains($html, 'action="index.php?page=sending_domains"')
    && str_contains($html, 'name="csrf" value="test-token"')
    && str_contains($html, 'name="action" value="add"'));
check('admin: DNS records + copy buttons rendered',
    str_contains($html, 'hankosign._domainkey') && str_contains($html, 'data-dkim-copy')
    && str_contains($html, 'navigator.clipboard'));
check('admin: verify/disable/delete actions rendered',
    str_contains($html, 'value="verify"') && str_contains($html, 'value="disable"')
    && str_contains($html, 'value="delete"') && str_contains($html, 'confirm_delete'));
check('admin: no browser dialogues', !str_contains($html, 'alert(')
    && !str_contains($html, 'confirm(') && !str_contains($html, 'prompt('));
check('admin: private key never rendered',
    !str_contains($html, 'PRIVATE KEY') && !str_contains($html, $dbValue));
// Escaping: a hostile row inserted directly must render escaped.
$pdo->prepare('INSERT INTO sending_domains (domain, selector, public_key_pem, private_key_encrypted, status, created_at) VALUES (?,?,?,?,?,?)')
    ->execute(['<script>alert(1)</script>.example.com', 'hankosign', $row['public_key_pem'], $dbValue, 'pending', v6_dkim_now()]);
$html2 = v6_dkim_admin_html($pdo);
check('admin: hostile domain escaped', !str_contains($html2, '<script>alert(1)</script>')
    && str_contains($html2, '&lt;script&gt;'));
$pdo->exec("DELETE FROM sending_domains WHERE domain LIKE '<script>%'");

$msg = v6_dkim_handle_admin_post($pdo, ['action' => 'add', 'domain' => 'added.example.com', 'selector' => 's1']);
check('admin-post: add works', str_contains($msg, 'added.example.com'));
$addedId = (int)$pdo->query("SELECT id FROM sending_domains WHERE domain='added.example.com'")->fetchColumn();
throws('admin-post: delete without confirm refused',
    fn() => v6_dkim_handle_admin_post($pdo, ['action' => 'delete', 'id' => $addedId]), 'confirm');
$msg = v6_dkim_handle_admin_post($pdo, ['action' => 'delete', 'id' => $addedId, 'confirm_delete' => '1']);
check('admin-post: delete with confirm works', str_contains($msg, 'deleted')
    && v6_dkim_get_domain($pdo, $addedId) === null);
throws('admin-post: unknown action rejected',
    fn() => v6_dkim_handle_admin_post($pdo, ['action' => 'bogus']));

echo "\n$pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
