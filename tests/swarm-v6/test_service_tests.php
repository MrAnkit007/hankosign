<?php
declare(strict_types=1);
/**
 * Standalone mock tests for v6_service_tests.php.
 * Run: php swarm-v6/test_service_tests.php   (exit 0 = all pass)
 * No network, no live services: every transport is injected.
 */
require_once __DIR__ . '/../../v6_service_tests.php';

$PASS = 0; $FAIL = 0; $FAILURES = [];
function ok(bool $cond, string $name): void
{
    global $PASS, $FAIL, $FAILURES;
    if ($cond) { $PASS++; echo "PASS $name\n"; }
    else { $FAIL++; $FAILURES[] = $name; echo "FAIL $name\n"; }
}
function shape(array $r, string $service): bool
{
    return ($r['service'] ?? null) === $service && is_bool($r['ok'] ?? null)
        && is_array($r['checks'] ?? null) && is_string($r['diagnosis'] ?? null)
        && array_reduce($r['checks'], static fn($c, $x) => $c
            && isset($x['name'], $x['ok'], $x['detail']) && is_bool($x['ok']), true);
}
function noSecrets(array $r, array $secrets): bool
{
    $json = (string)json_encode($r);
    foreach ($secrets as $s) {
        if ($s !== '' && (str_contains($json, $s) || str_contains($json, base64_encode($s)))) return false;
    }
    return true;
}
function checkNamed(array $r, string $name): ?array
{
    foreach ($r['checks'] as $c) if ($c['name'] === $name) return $c;
    return null;
}

/* ---------------------------------------------------------------- MySQL */
final class FakeStmt
{
    public function __construct(private mixed $v) {}
    public function fetchColumn(): mixed { return $this->v; }
}
final class FakePdo
{
    public array $execs = [];
    public function __construct(private bool $createFails = false) {}
    public function query(string $sql): FakeStmt
    {
        return new FakeStmt(match (true) {
            str_contains($sql, 'VERSION') => '8.0.36',
            str_contains($sql, 'character_set') => 'utf8mb4',
            default => '1',
        });
    }
    public function exec(string $sql): int
    {
        $this->execs[] = $sql;
        if ($this->createFails && str_contains($sql, 'CREATE TEMPORARY')) {
            throw new RuntimeException('SQLSTATE[42000]: 1142 CREATE command denied to user');
        }
        return 0;
    }
}
$mysqlCfg = ['db_driver' => 'mysql', 'db_host' => 'localhost', 'db_name' => 'cp_hankosign',
             'db_user' => 'cp_hankosign', 'db_pass' => 'mysql-secret-pw'];
$fake = new FakePdo();
$r = v6_test_mysql($mysqlCfg, static fn() => $fake);
ok(shape($r, 'mysql') && $r['ok'], 'mysql pass shape+ok');
ok(str_contains(implode(' ', $fake->execs), 'DROP TEMPORARY TABLE'), 'mysql probe table dropped');
ok(noSecrets($r, ['mysql-secret-pw']), 'mysql pass masks password');

foreach ([
    ['1045 Access denied for user', 'Access denied'],
    ['1049 Unknown database', 'Unknown database'],
    ['2002 Connection refused', 'Host unreachable'],
] as [$msg, $expect]) {
    $r = v6_test_mysql($mysqlCfg, static function () use ($msg) {
        throw new RuntimeException($msg . ' using password mysql-secret-pw');
    });
    ok(!$r['ok'] && str_contains($r['diagnosis'], $expect), "mysql diagnosis: $expect");
    ok(noSecrets($r, ['mysql-secret-pw']), "mysql failure masks password ($expect)");
}
$r = v6_test_mysql($mysqlCfg, static fn() => new FakePdo(true));
ok(!$r['ok'] && str_contains($r['diagnosis'], 'CREATE'), 'mysql create-privilege diagnosis');
$r = v6_test_mysql(['db_driver' => 'sqlite']);
ok(!$r['ok'] && checkNamed($r, 'config')['ok'] === false, 'mysql sqlite config fails closed');

/* ----------------------------------------------------------------- SMTP */
final class FakeSmtp
{
    public array $writes = [];
    public bool $tls = true;
    public function __construct(private array $replies) {}
    public function read(): string { return array_shift($this->replies) ?? "250 OK\r\n"; }
    public function write(string $line): void { $this->writes[] = $line; }
    public function startTls(): bool { return $this->tls; }
    public function close(): void {}
}
$smtpCfg = ['smtp_host' => 'mail.example.com', 'smtp_port' => 587, 'smtp_secure' => 'tls',
            'smtp_user' => 'sign@example.com', 'smtp_pass' => 'smtp-secret-pw',
            'mail_from' => 'sign@example.com', 'app_url' => 'https://example.com/sign'];
$goodReplies = ["220 mail ready\r\n", "250-Hello\r\n250 STARTTLS\r\n", "220 go tls\r\n",
                "250 Hello again\r\n", "334 user\r\n", "334 pass\r\n", "235 authenticated\r\n",
                "221 bye\r\n"];
$conn = new FakeSmtp($goodReplies);
$r = v6_test_smtp($smtpCfg, static fn() => $conn);
ok(shape($r, 'smtp') && $r['ok'], 'smtp pass (no send)');
ok(!str_contains(implode("\n", $conn->writes), 'MAIL FROM'), 'smtp does not send without flag');
ok(noSecrets($r, ['smtp-secret-pw']), 'smtp masks password');

$conn = new FakeSmtp(array_merge(array_slice($goodReplies, 0, 7),
    ["250 sender ok\r\n", "250 rcpt ok\r\n", "354 data\r\n", "250 queued\r\n", "221 bye\r\n"]));
$r = v6_test_smtp($smtpCfg, static fn() => $conn, 'admin@example.com', true);
ok($r['ok'] && str_contains(implode("\n", $conn->writes), 'RCPT TO: <admin@example.com>'),
   'smtp sends only with recipient+explicit flag');

$conn = new FakeSmtp($goodReplies);
$r = v6_test_smtp($smtpCfg, static fn() => $conn, 'admin@example.com', false);
ok($r['ok'] && !str_contains(implode("\n", $conn->writes), 'MAIL FROM'),
   'smtp recipient without flag still does not send');

$authFail = $goodReplies; $authFail[6] = "535 authentication failed\r\n";
$r = v6_test_smtp($smtpCfg, static fn() => new FakeSmtp($authFail));
ok(!$r['ok'] && checkNamed($r, 'auth')['ok'] === false
   && str_contains($r['diagnosis'], 'Authentication failed'), 'smtp auth fail diagnosis');

$tlsFail = $goodReplies; $tlsFail[2] = "454 TLS not available\r\n";
$r = v6_test_smtp($smtpCfg, static fn() => new FakeSmtp($tlsFail));
ok(!$r['ok'] && checkNamed($r, 'starttls')['ok'] === false, 'smtp STARTTLS refused');

$conn = new FakeSmtp($goodReplies); $conn->tls = false;
$r = v6_test_smtp($smtpCfg, static fn() => $conn);
ok(!$r['ok'] && checkNamed($r, 'starttls')['ok'] === false, 'smtp TLS handshake fail');

$r = v6_test_smtp($smtpCfg, static function () {
    throw new RuntimeException('connect failed smtp-secret-pw');
});
ok(!$r['ok'] && noSecrets($r, ['smtp-secret-pw']), 'smtp connect fail masks password');

$plain = $smtpCfg; $plain['smtp_secure'] = 'none'; $plain['smtp_port'] = 25;
$r = v6_test_smtp($plain, static fn() => new FakeSmtp($goodReplies));
ok(!$r['ok'] && str_contains($r['diagnosis'], 'plaintext'), 'smtp plaintext AUTH refused');
$r = v6_test_smtp([]);
ok(!$r['ok'], 'smtp unconfigured fails closed');


/* -------------------------------------------------------------- Brevo API */
$brevoCfg = ['brevo_api_key' => 'xkeysib-test-secret-key', 'mail_from' => 'sign@example.com'];
$brevoCalls = [];
$brevoHttp = static function (string $m, string $u, array $h, array $o) use (&$brevoCalls): array {
    $brevoCalls[] = [$m, $u, $h, $o];
    return ['status' => $m === 'POST' ? 201 : 200, 'headers' => [], 'body' => '{"messageId":"<test>"}'];
};
$r = v6_test_brevo($brevoCfg, $brevoHttp);
ok(shape($r, 'brevo') && $r['ok'], 'brevo account lookup pass (no send)');
ok(count($brevoCalls) === 1 && $brevoCalls[0][0] === 'GET'
   && $brevoCalls[0][1] === 'https://api.brevo.com/v3/account'
   && ($brevoCalls[0][2]['api-key'] ?? '') === 'xkeysib-test-secret-key', 'brevo lookup uses api-key header');
ok(noSecrets($r, ['xkeysib-test-secret-key']), 'brevo masks api key');
$brevoCalls = [];
$r = v6_test_brevo($brevoCfg, $brevoHttp, 'admin@example.com', true);
$sentPayload = json_decode((string)($brevoCalls[1][3]['body'] ?? ''), true);
ok($r['ok'] && count($brevoCalls) === 2 && $brevoCalls[1][0] === 'POST'
   && $brevoCalls[1][1] === 'https://api.brevo.com/v3/smtp/email'
   && ($sentPayload['sender']['email'] ?? '') === 'sign@example.com'
   && ($sentPayload['to'][0]['email'] ?? '') === 'admin@example.com', 'brevo sends only with recipient+explicit flag');
$brevoCalls = [];
$r = v6_test_brevo($brevoCfg, $brevoHttp, 'admin@example.com', false);
ok($r['ok'] && count($brevoCalls) === 1, 'brevo recipient without flag does not send');
$r = v6_test_brevo($brevoCfg, static fn() => ['status' => 401, 'headers' => [],
    'body' => '{"code":"unauthorized","message":"bad key xkeysib-test-secret-key"}']);
ok(!$r['ok'] && str_contains($r['diagnosis'], 'rejected the API key')
   && noSecrets($r, ['xkeysib-test-secret-key']), 'brevo 401 diagnosis masks key');
$r = v6_test_brevo([]);
ok(!$r['ok'] && checkNamed($r, 'config')['ok'] === false, 'brevo unconfigured fails closed');
$r = v6_service_tests_run('brevo', $brevoCfg, ['http' => $brevoHttp]);
ok($r['ok'] === true, 'dispatcher routes brevo');

/* ------------------------------------------------------------ S3/WebDAV */
function objectStoreHttp(array &$log, int $putStatus = 200): callable
{
    $store = [];
    return static function (string $method, string $url, array $headers, array $opts)
        use (&$store, &$log, $putStatus): array {
        $log[] = [$method, $url, $headers];
        $path = (string)parse_url($url, PHP_URL_PATH);
        return match ($method) {
            'HEAD' => ['status' => isset($store[$path]) ? 200 : 404, 'headers' => [], 'body' => ''],
            'PUT' => $putStatus === 200
                ? (static function () use (&$store, $path, $opts) {
                      $store[$path] = (string)$opts['body'];
                      return ['status' => 200, 'headers' => ['etag' => '"x"'], 'body' => ''];
                  })()
                : ['status' => $putStatus, 'headers' => [], 'body' => '<Code>AccessDenied</Code>'],
            'GET' => isset($store[$path])
                ? ['status' => 200, 'headers' => [], 'body' => $store[$path]]
                : ['status' => 404, 'headers' => [], 'body' => ''],
            'DELETE' => (static function () use (&$store, $path) {
                unset($store[$path]);
                return ['status' => 204, 'headers' => [], 'body' => ''];
            })(),
            default => ['status' => 405, 'headers' => [], 'body' => ''],
        };
    };
}
$s3Cfg = ['s3_endpoint' => 'https://s3.example.test', 's3_bucket' => 'hankosign-backups',
          's3_region' => 'ap-southeast-2', 's3_access_key' => 'AKIDEXAMPLE123',
          's3_secret_key' => 's3-secret-key-value', 'backup_prefix' => 'hankosign/'];
$log = [];
$r = v6_test_s3($s3Cfg, objectStoreHttp($log));
ok(shape($r, 's3') && $r['ok'], 's3 probe pass');
ok(array_column($log, 0) === ['HEAD', 'PUT', 'GET', 'DELETE', 'HEAD'], 's3 probe sequence');
ok(str_contains($log[0][1], 'hankosign/hankosign-test.txt'), 's3 probe object key');
$auth = '';
foreach ($log[0][2] as $k => $v) if (strtolower($k) === 'authorization') $auth = $v;
ok(str_starts_with($auth, 'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE123/'), 's3 SigV4 signed');
ok(noSecrets($r, ['s3-secret-key-value', 'AKIDEXAMPLE123']), 's3 output masks keys');

$log = [];
$r = v6_test_s3($s3Cfg, objectStoreHttp($log, 403));
ok(!$r['ok'] && str_contains($r['diagnosis'], '403'), 's3 put 403 diagnosis');
$bad = $s3Cfg; $bad['s3_endpoint'] = 'http://s3.example.test';
$r = v6_test_s3($bad, objectStoreHttp($log));
ok(!$r['ok'] && str_contains((string)checkNamed($r, 'config')['detail'], 'https'), 's3 http endpoint blocked');
$bad = $s3Cfg; $bad['s3_endpoint'] = 'https://169.254.169.254';
$r = v6_test_s3($bad, objectStoreHttp($log));
ok(!$r['ok'] && str_contains((string)checkNamed($r, 'config')['detail'], 'metadata'), 's3 metadata endpoint blocked');
$bad = $s3Cfg; $bad['s3_endpoint'] = 'https://10.0.0.5:9000';
$r = v6_test_s3($bad, objectStoreHttp($log));
ok(!$r['ok'] && str_contains((string)checkNamed($r, 'config')['detail'], 'private'), 's3 private IP blocked');

$davCfg = ['webdav_url' => 'https://dav.example.test/remote.php/dav/files/ankit/hankosign',
           'webdav_user' => 'ankit', 'webdav_pass' => 'dav-secret-pw', 'backup_prefix' => 'hankosign/'];
$log = [];
$r = v6_test_webdav($davCfg, objectStoreHttp($log));
ok(shape($r, 'webdav') && $r['ok'], 'webdav probe pass');
ok(noSecrets($r, ['dav-secret-pw', base64_encode('ankit:dav-secret-pw')]), 'webdav output masks password');
$log = [];
$r = v6_test_webdav($davCfg, objectStoreHttp($log, 401));
ok(!$r['ok'] && str_contains($r['diagnosis'], '401'), 'webdav put 401 diagnosis');
$r = v6_test_webdav([]);
ok(!$r['ok'], 'webdav unconfigured fails closed');

/* ----------------------------------------------------------------- SAML */
function makeCert(string $cn, int $days): array
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $csr = openssl_csr_new(['commonName' => $cn], $key, ['digest_alg' => 'sha256']);
    $cert = openssl_csr_sign($csr, null, $key, $days, ['digest_alg' => 'sha256']);
    openssl_x509_export($cert, $pem);
    openssl_pkey_export($key, $keyPem);
    return [$pem, $keyPem];
}
function metadataXml(string $entityId, string $sso, string $certPem): string
{
    $b64 = preg_replace('/-----[^-]+-----|\s+/', '', $certPem);
    return '<?xml version="1.0" encoding="UTF-8"?>'
        . '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
        . ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="' . $entityId . '">'
        . '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        . '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>'
        . $b64 . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
        . '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"'
        . ' Location="' . $sso . '"/></md:IDPSSODescriptor></md:EntityDescriptor>';
}
[$idpCert] = makeCert('Test IdP', 365);
$samlCfg = ['app_url' => 'https://example.com/sign',
            'saml_idp_entity_id' => 'https://idp.example.test/entity',
            'saml_idp_sso_url' => 'https://idp.example.test/sso',
            'saml_idp_cert_pem' => $idpCert,
            'saml_require_assertion_signature' => true];
$meta = metadataXml('https://idp.example.test/entity', 'https://idp.example.test/sso', $idpCert);
$r = v6_test_saml($samlCfg, $meta);
ok(shape($r, 'saml') && $r['ok'], 'saml metadata match pass');
ok(str_contains((string)checkNamed($r, 'sp_acs_url')['detail'],
   'https://example.com/sign/index.php?page=saml_acs'), 'saml ACS derived https');

$badMeta = metadataXml('https://other.example.test/entity', 'https://idp.example.test/sso', $idpCert);
$r = v6_test_saml($samlCfg, $badMeta);
ok(!$r['ok'] && checkNamed($r, 'idp_entity_id')['ok'] === false, 'saml entity mismatch');

[$expiredCert] = makeCert('Expired IdP', 0);
$expiredCfg = $samlCfg; $expiredCfg['saml_idp_cert_pem'] = $expiredCert;
$r = v6_test_saml($expiredCfg, metadataXml(
    'https://idp.example.test/entity', 'https://idp.example.test/sso', $expiredCert));
ok(!$r['ok'] && checkNamed($r, 'idp_cert_expiry')['ok'] === false
   && str_contains((string)checkNamed($r, 'idp_cert_expiry')['detail'], 'EXPIRED'),
   'saml expired cert');

[$otherCert] = makeCert('Rotated IdP', 365);
$r = v6_test_saml($samlCfg, metadataXml(
    'https://idp.example.test/entity', 'https://idp.example.test/sso', $otherCert));
ok(!$r['ok'] && checkNamed($r, 'idp_cert_match')['ok'] === false, 'saml cert mismatch (rotation)');

$xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
     . '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="&xxe;"/>';
$r = v6_test_saml($samlCfg, $xxe);
ok(!$r['ok'] && str_contains((string)checkNamed($r, 'metadata_parse')['detail'], 'XXE'),
   'saml XXE metadata refused');

$httpAcs = $samlCfg; $httpAcs['app_url'] = 'http://example.com/sign';
$r = v6_test_saml($httpAcs, $meta);
ok(!$r['ok'] && checkNamed($r, 'sp_acs_url')['ok'] === false, 'saml http ACS blocked');
$r = v6_test_saml($samlCfg);
ok($r['ok'], 'saml config-only pass');
$r = v6_test_saml([]);
ok(!$r['ok'], 'saml unconfigured fails closed');

/* -------------------------------------------------------------- SMS/IDV */
$smsCfg = ['sms_provider' => 'twilio', 'sms_api_base' => 'https://api.twilio.com',
           'sms_account_sid' => 'ACTESTACCOUNT123',
           'sms_auth_token' => 'sms-secret-token', 'sms_from' => '+61400000000',
           'cron_key' => 'cron-secret-value'];
$smsLog = [];
$smsHttp = static function (string $m, string $u, array $h, array $o) use (&$smsLog, $smsCfg): array {
    $smsLog[] = [$m, $u];
    return ['status' => 200, 'headers' => [],
            'body' => json_encode(['sid' => $smsCfg['sms_account_sid'], 'status' => 'active'])];
};
$r = v6_test_sms($smsCfg, $smsHttp);
ok(shape($r, 'sms') && $r['ok'], 'sms account lookup pass');
ok($smsLog[0][0] === 'GET' && !str_contains($smsLog[0][1], 'Messages'),
   'sms tester never sends (GET lookup only)');
ok(noSecrets($r, ['sms-secret-token', $smsCfg['sms_account_sid'], 'cron-secret-value']),
   'sms output masks token/sid');

$r = v6_test_sms($smsCfg, static fn() => ['status' => 401, 'headers' => [], 'body' => '{}']);
ok(!$r['ok'] && str_contains($r['diagnosis'], 'credentials'), 'sms 401 diagnosis');
$r = v6_test_sms($smsCfg, static function () {
    throw new RuntimeException('boom sms-secret-token');
});
ok(!$r['ok'] && noSecrets($r, ['sms-secret-token']), 'sms transport fail masks token');
$r = v6_test_sms(['sms_provider' => 'mock', 'cron_key' => 'x']);
ok($r['ok'] && str_contains($r['diagnosis'], 'Mock'), 'sms mock sandbox pass');
$bad = $smsCfg; $bad['sms_from'] = 'not-a-number!';
$r = v6_test_sms($bad, $smsHttp);
ok(!$r['ok'], 'sms bad sender fails closed');

$idvCfg = ['idv_provider' => 'generic', 'idv_api_base' => 'https://idv.example.test',
           'idv_api_key' => 'idv-secret-key', 'idv_webhook_secret' => str_repeat('w', 32),
           'app_url' => 'https://example.com/sign'];
$idvCalled = false;
$r = v6_test_idv($idvCfg, static function () use (&$idvCalled) {
    $idvCalled = true;
    return ['status' => 200, 'headers' => [], 'body' => '{}'];
});
ok(shape($r, 'idv') && $r['ok'], 'idv pass');
ok($idvCalled === false, 'idv tester creates no provider session');
ok(checkNamed($r, 'webhook_self_check')['ok'] === true, 'idv signed webhook self-check');
ok(noSecrets($r, ['idv-secret-key', str_repeat('w', 32)]), 'idv output masks secrets');
$bad = $idvCfg; $bad['idv_webhook_secret'] = 'short';
$r = v6_test_idv($bad);
ok(!$r['ok'] && checkNamed($r, 'webhook_self_check')['ok'] === false, 'idv short webhook secret');
$bad = $idvCfg; $bad['idv_api_base'] = 'http://idv.example.test';
$r = v6_test_idv($bad);
ok(!$r['ok'], 'idv http api base blocked');

/* --------------------------------------------------------------- CA/TSA */
$tmp = sys_get_temp_dir() . '/v6-service-tests-' . bin2hex(random_bytes(4));
mkdir($tmp, 0700, true);
[$sealCert, $sealKey] = makeCert('HankoSign Seal', 365);
file_put_contents("$tmp/seal.crt", $sealCert);
file_put_contents("$tmp/seal.key", $sealKey);
chmod("$tmp/seal.key", 0600);
$sealCfg = ['seal_mode' => 'pem', 'seal_cert_file' => "$tmp/seal.crt",
            'seal_key_file' => "$tmp/seal.key",
            'seal_tsa_url' => 'https://tsa.example.test/tsr'];
$r = v6_test_ca_tsa($sealCfg, static fn() => ['status' => 405, 'headers' => [], 'body' => '']);
ok(shape($r, 'ca_tsa') && $r['ok'], 'ca_tsa self-signed + TSA reachable pass');
ok(str_contains($r['diagnosis'], 'self-signed'), 'ca_tsa self-signed diagnosis');
ok(checkNamed($r, 'tsa')['ok'] === true, 'ca_tsa TSA 405 counts reachable');

[, $otherKey] = makeCert('Other', 365);
file_put_contents("$tmp/other.key", $otherKey); chmod("$tmp/other.key", 0600);
$bad = $sealCfg; $bad['seal_key_file'] = "$tmp/other.key";
$r = v6_test_ca_tsa($bad, static fn() => ['status' => 200]);
ok(!$r['ok'] && checkNamed($r, 'key_match')['ok'] === false, 'ca_tsa key mismatch');

chmod("$tmp/seal.key", 0644);
$r = v6_test_ca_tsa($sealCfg, static fn() => ['status' => 200]);
ok(!$r['ok'] && checkNamed($r, 'key_file')['ok'] === false, 'ca_tsa loose key perms flagged');
chmod("$tmp/seal.key", 0600);

[$expCert, $expKey] = makeCert('Expired Seal', 0);
file_put_contents("$tmp/exp.crt", $expCert);
file_put_contents("$tmp/exp.key", $expKey); chmod("$tmp/exp.key", 0600);
$bad = $sealCfg; $bad['seal_cert_file'] = "$tmp/exp.crt"; $bad['seal_key_file'] = "$tmp/exp.key";
$r = v6_test_ca_tsa($bad, static fn() => ['status' => 200]);
ok(!$r['ok'] && checkNamed($r, 'cert_expiry')['ok'] === false, 'ca_tsa expired cert');

// CA-signed leaf + chain.
[$caCert, $caKeyPem] = makeCert('Test CA', 730);
$leafKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$leafCsr = openssl_csr_new(['commonName' => 'Leaf Seal'], $leafKey, ['digest_alg' => 'sha256']);
$caKey = openssl_pkey_get_private($caKeyPem);
$leafCert = openssl_csr_sign($leafCsr, $caCert, $caKey, 365, ['digest_alg' => 'sha256']);
openssl_x509_export($leafCert, $leafPem);
openssl_pkey_export($leafKey, $leafKeyPem);
file_put_contents("$tmp/leaf.crt", $leafPem);
file_put_contents("$tmp/leaf.key", $leafKeyPem); chmod("$tmp/leaf.key", 0600);
file_put_contents("$tmp/chain.crt", $caCert);
$caCfg = ['seal_mode' => 'pem', 'seal_cert_file' => "$tmp/leaf.crt",
          'seal_key_file' => "$tmp/leaf.key", 'seal_chain_file' => "$tmp/chain.crt"];
$r = v6_test_ca_tsa($caCfg, static fn() => ['status' => 200]);
ok($r['ok'] && checkNamed($r, 'chain')['ok'] === true
   && str_contains((string)checkNamed($r, 'cert_issuer')['detail'], 'CA-issued'),
   'ca_tsa CA leaf + chain pass');
$noChain = $caCfg; unset($noChain['seal_chain_file']);
$r = v6_test_ca_tsa($noChain, static fn() => ['status' => 200]);
ok(!$r['ok'] && checkNamed($r, 'chain')['ok'] === false, 'ca_tsa CA leaf without chain flagged');

// PKCS#12 mode.
openssl_pkcs12_export($sealCert, $p12, openssl_pkey_get_private($sealKey), 'p12-secret-pw');
file_put_contents("$tmp/seal.p12", $p12);
$r = v6_test_ca_tsa(['seal_mode' => 'pkcs12', 'seal_pkcs12_file' => "$tmp/seal.p12",
                     'seal_pkcs12_password' => 'p12-secret-pw'],
                    static fn() => ['status' => 200]);
ok($r['ok'] && noSecrets($r, ['p12-secret-pw']), 'ca_tsa pkcs12 pass + masked');
$r = v6_test_ca_tsa(['seal_mode' => 'pkcs12', 'seal_pkcs12_file' => "$tmp/seal.p12",
                     'seal_pkcs12_password' => 'wrong-pw'],
                    static fn() => ['status' => 200]);
ok(!$r['ok'], 'ca_tsa pkcs12 wrong password');

$r = v6_test_ca_tsa($sealCfg, static function () {
    throw new RuntimeException('tsa unreachable');
});
ok(!$r['ok'] && checkNamed($r, 'tsa')['ok'] === false, 'ca_tsa TSA unreachable');
$bad = $sealCfg; $bad['seal_tsa_url'] = 'http://tsa.example.test/tsr';
$r = v6_test_ca_tsa($bad, static fn() => ['status' => 200]);
ok(!$r['ok'] && checkNamed($r, 'tsa')['ok'] === false, 'ca_tsa http TSA blocked');
$r = v6_test_ca_tsa([]);
ok(!$r['ok'], 'ca_tsa seal off fails closed');
foreach (glob("$tmp/*") ?: [] as $f) @unlink($f);
@rmdir($tmp);

/* ------------------------------------------------------------ admin HTML */
$_SESSION['csrf'] = 'test-csrf-token';
$html = v6_service_tests_admin_html([
    'mysql' => ['ok' => false, 'service' => 'mysql',
                'checks' => [['name' => 'connect', 'ok' => false,
                              'detail' => '<script>alert(1)</script> Authorization: Basic abcdef']],
                'diagnosis' => 'Fix <b>db_pass</b>'],
]);
foreach (['mysql', 'smtp', 'brevo', 's3', 'webdav', 'saml', 'sms', 'idv', 'ca_tsa'] as $svc) {
    ok(str_contains($html, 'action="index.php?page=service_tests&amp;service=' . $svc . '"'),
       "admin form for $svc");
}
ok(str_contains($html, 'name="csrf" value="test-csrf-token"'), 'admin csrf field');
ok(str_contains($html, 'name="test_to"') && str_contains($html, 'name="send_test"'),
   'admin smtp send controls');
ok(str_contains($html, 'name="metadata_xml"'), 'admin saml metadata input');
ok(str_contains($html, 'Inputs needed') && str_contains($html, 'db_pass')
   && str_contains($html, 'saml_idp_cert_pem'), 'admin inputs-needed lists');
ok(!str_contains($html, '<script>alert(1)</script>')
   && str_contains($html, '&lt;script&gt;'), 'admin output escaped');
ok(!str_contains($html, 'Basic abcdef'), 'admin scrubs credential fragments');
ok(!preg_match('/[\x{1F300}-\x{1FAFF}\x{2600}-\x{27BF}]/u', $html), 'admin no emojis');
ok(count(v6_service_test_definitions()) === 9, 'registry has 9 services');
$r = v6_service_tests_run('nope', []);
ok($r['ok'] === false, 'dispatcher unknown service fails');
$r = v6_service_tests_run('idv', $idvCfg);
ok($r['ok'] === true, 'dispatcher routes idv');

/* V5S3Client reuse path (subprocess: classes must load before the tester). */
$v5 = __DIR__ . '/../../v5_backup_sms.php';
if (is_file($v5)) {
    $code = 'require ' . var_export($v5, true) . ';'
        . 'require ' . var_export(__DIR__ . '/../../v6_service_tests.php', true) . ';'
        . '$store=[]; $http=function($m,$u,$h,$o) use (&$store){'
        . ' $p=parse_url($u,PHP_URL_PATH);'
        . ' if($m==="HEAD") return ["status"=>isset($store[$p])?200:404,"headers"=>[],"body"=>""];'
        . ' if($m==="PUT"){$store[$p]=$o["body"];return ["status"=>200,"headers"=>["etag"=>"x"],"body"=>""];}'
        . ' if($m==="GET") return ["status"=>200,"headers"=>[],"body"=>$store[$p]??""];'
        . ' unset($store[$p]); return ["status"=>204,"headers"=>[],"body"=>""];};'
        . '$r=v6_test_s3(["s3_endpoint"=>"https://s3.example.test","s3_bucket"=>"hankosign-backups",'
        . '"s3_region"=>"ap-southeast-2","s3_access_key"=>"AKIDEXAMPLE123",'
        . '"s3_secret_key"=>"s3-secret-key-value","backup_prefix"=>"hankosign/"],$http);'
        . 'echo $r["ok"]?"V5S3_OK":"V5S3_FAIL";'
        . 'echo str_contains(json_encode($r),"s3-secret")?" LEAK":" CLEAN";'
        . '$store=[];'
        . '$r=v6_test_webdav(["webdav_url"=>"https://dav.example.test/dav/hankosign",'
        . '"webdav_user"=>"ankit","webdav_pass"=>"dav-secret-pw","backup_prefix"=>"hankosign/"],$http);'
        . 'echo $r["ok"]?" V5DAV_OK":" V5DAV_FAIL";'
        . 'echo str_contains(json_encode($r),"dav-secret")?" LEAK":" CLEAN";';
    $out = (string)shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' 2>&1');
    ok(str_contains($out, 'V5S3_OK') && str_contains($out, 'V5DAV_OK')
       && substr_count($out, 'CLEAN') === 2 && !str_contains($out, 'LEAK'),
       's3/webdav reuse V5 clients when loaded (' . trim($out) . ')');
}

echo "\n$PASS passed, $FAIL failed\n";
if ($FAILURES) echo 'Failed: ' . implode('; ', $FAILURES) . "\n";
exit($FAIL === 0 ? 0 : 1);
