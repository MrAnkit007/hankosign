<?php
declare(strict_types=1);
/**
 * Tests for v5_backup_sms.php. Run: php swarm-v5/test_backup_sms.php
 * Spawns a local mock S3/WebDAV server (php -S + router below) that
 * independently recomputes SigV4 signatures; SMS/IDV use mock
 * transports. No live provider is contacted.
 */
require __DIR__ . '/../../v5_backup_sms.php';

$PASS = 0; $FAIL = 0; $FAILURES = [];
function ok(bool $cond, string $name): void {
    global $PASS, $FAIL, $FAILURES;
    if ($cond) { $PASS++; echo "ok   $name\n"; }
    else { $FAIL++; $FAILURES[] = $name; echo "FAIL $name\n"; }
}
function eq($got, $want, string $name): void {
    ok($got === $want, $name . ($got === $want ? '' : ' (got ' . var_export($got, true) . ', want ' . var_export($want, true) . ')'));
}
function throws(callable $fn, string $needle, string $name): void {
    try { $fn(); ok(false, "$name (no exception)"); }
    catch (Throwable $ex) {
        ok(str_contains($ex->getMessage(), $needle) || (($ex->problem ?? '') === $needle),
            "$name (threw: " . $ex->getMessage() . ')');
    }
}

/* ---------- temp workspace + source install ---------- */
$tmp = sys_get_temp_dir() . '/v5-backup-sms-test-' . bin2hex(random_bytes(4));
$storage = $tmp . '/storage';
mkdir($storage . '/sub', 0770, true);
file_put_contents($storage . '/doc1.pdf', "%PDF-1.4 fake one\n");
file_put_contents($storage . '/sub/doc2.pdf', "%PDF-1.4 fake two\n");
file_put_contents($storage . '/notes.txt', "hello\n");
file_put_contents($storage . '/config.php', "<?php return ['db_pass'=>'SECRET'];");
file_put_contents($storage . '/.env', "SECRET=1\n");
file_put_contents($storage . '/seal.key', "PRIVATE KEY\n");
file_put_contents($storage . '/app.log', "log line\n");
$dbPath = $tmp . '/app.sqlite';
file_put_contents($dbPath, "SQLite format 3\0 fake db bytes");

$encKey = 'base64:' . base64_encode(str_repeat("\x01", 32)); // test-only key
$wrongKey = 'base64:' . base64_encode(str_repeat("\x02", 32));

/* ---------- mock S3/WebDAV server ---------- */
$mockDir = $tmp . '/mock';
mkdir($mockDir . '/objects', 0770, true);
$router = $mockDir . '/router.php';
file_put_contents($router, <<<'ROUTER'
<?php
$root = getenv('MOCK_DIR') . '/objects';
$method = $_SERVER['REQUEST_METHOD'];
$uri = $_SERVER['REQUEST_URI'];
$path = urldecode((string)parse_url($uri, PHP_URL_PATH));
$body = (string)file_get_contents('php://input');
$headers = function_exists('getallheaders') ? getallheaders() : [];
$lower = [];
foreach ($headers as $k => $v) $lower[strtolower($k)] = $v;
file_put_contents(getenv('MOCK_DIR') . '/requests.jsonl',
    json_encode(['method'=>$method,'uri'=>$uri,'headers'=>$lower,'body_sha256'=>hash('sha256',$body)]) . "\n",
    FILE_APPEND | LOCK_EX);
function deny($code, $msg) {
    http_response_code($code);
    header('Content-Type: application/xml');
    echo "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>$code</Code><Message>$msg</Message></Error>";
    exit;
}
if (str_contains($path, '..')) deny(400, 'bad path');
$auth = $lower['authorization'] ?? '';
if (str_starts_with($auth, 'AWS4-HMAC-SHA256')) {
    // Independently recompute SigV4 and reject on mismatch.
    if (!preg_match('/Credential=([^\/]+)\/(\d{8})\/([^\/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})/', $auth, $m)) {
        deny(403, 'malformed Authorization');
    }
    [, $akid, $dateStamp, $region, $signedHeaders, $signature] = $m;
    if ($akid !== getenv('MOCK_S3_ACCESS')) deny(403, 'unknown access key');
    $payloadHash = hash('sha256', $body);
    if (!hash_equals($payloadHash, $lower['x-amz-content-sha256'] ?? '')) deny(403, 'payload hash mismatch');
    $canonHeaders = '';
    foreach (explode(';', $signedHeaders) as $h) {
        $value = $h === 'host' ? ($_SERVER['HTTP_HOST'] ?? '') : ($lower[$h] ?? '');
        $canonHeaders .= $h . ':' . preg_replace('/\s+/', ' ', trim($value)) . "\n";
    }
    $query = [];
    parse_str((string)parse_url($uri, PHP_URL_QUERY), $query);
    $pairs = [];
    foreach ($query as $k => $v) $pairs[] = rawurlencode($k) . '=' . rawurlencode((string)$v);
    sort($pairs);
    $canonPath = implode('/', array_map('rawurlencode', explode('/', (string)parse_url($uri, PHP_URL_PATH))));
    $canonReq = implode("\n", [$method, $canonPath, implode('&', $pairs), $canonHeaders, $signedHeaders, $payloadHash]);
    $amzDate = $lower['x-amz-date'] ?? '';
    $scope = "$dateStamp/$region/s3/aws4_request";
    $toSign = "AWS4-HMAC-SHA256\n$amzDate\n$scope\n" . hash('sha256', $canonReq);
    $k = hash_hmac('sha256', $dateStamp, 'AWS4' . getenv('MOCK_S3_SECRET'), true);
    $k = hash_hmac('sha256', $region, $k, true);
    $k = hash_hmac('sha256', 's3', $k, true);
    $k = hash_hmac('sha256', 'aws4_request', $k, true);
    if (!hash_equals(hash_hmac('sha256', $toSign, $k), $signature)) deny(403, 'signature mismatch');
} elseif (str_starts_with($auth, 'Basic ')) {
    $expect = 'Basic ' . base64_encode(getenv('MOCK_DAV_USER') . ':' . getenv('MOCK_DAV_PASS'));
    if (!hash_equals($expect, $auth)) deny(401, 'bad basic auth');
} else {
    deny(401, 'no auth');
}
$fsPath = $root . $path;
if ($method === 'GET' && isset($_GET['list-type'])) {
    // S3 ListObjectsV2: /bucket/?list-type=2&prefix=...
    $prefix = (string)($_GET['prefix'] ?? '');
    $bucketDir = $root . '/' . trim($path, '/');
    $out = '<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        . '<Name>test-bucket</Name><Prefix>' . htmlspecialchars($prefix, ENT_XML1) . '</Prefix><IsTruncated>false</IsTruncated>';
    $walk = function ($dir, $rel) use (&$walk, &$out, $prefix) {
        foreach (scandir($dir) ?: [] as $fn) {
            if ($fn === '.' || $fn === '..') continue;
            $p = $dir . '/' . $fn; $r = $rel === '' ? $fn : $rel . '/' . $fn;
            if (is_dir($p)) { $walk($p, $r); continue; }
            if (!str_starts_with($r, $prefix)) continue;
            $out .= '<Contents><Key>' . htmlspecialchars($r, ENT_XML1) . '</Key>'
                . '<LastModified>' . gmdate('Y-m-d\TH:i:s.000\Z', filemtime($p)) . '</LastModified>'
                . '<ETag>"' . md5_file($p) . '"</ETag><Size>' . filesize($p) . '</Size></Contents>';
        }
    };
    if (is_dir($bucketDir)) $walk($bucketDir, '');
    echo $out . '</ListBucketResult>';
    exit;
}
switch ($method) {
    case 'PUT':
        if (!is_dir(dirname($fsPath))) mkdir(dirname($fsPath), 0770, true);
        file_put_contents($fsPath, $body);
        header('ETag: "' . md5($body) . '"');
        http_response_code(200);
        break;
    case 'GET':
        if (!is_file($fsPath)) deny(404, 'NoSuchKey');
        header('Content-Type: application/octet-stream');
        echo file_get_contents($fsPath);
        break;
    case 'DELETE':
        if (is_file($fsPath)) unlink($fsPath);
        http_response_code(204);
        break;
    case 'MKCOL':
        if (is_dir($fsPath)) { http_response_code(405); }
        else { mkdir($fsPath, 0770, true); http_response_code(201); }
        break;
    case 'PROPFIND':
        if (!is_dir($fsPath)) deny(404, 'not found');
        header('Content-Type: application/xml');
        http_response_code(207);
        $out = '<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">';
        $out .= '<d:response><d:href>' . htmlspecialchars($path, ENT_XML1) . '/</d:href></d:response>';
        foreach (scandir($fsPath) ?: [] as $fn) {
            if ($fn === '.' || $fn === '..' || !is_file($fsPath . '/' . $fn)) continue;
            $out .= '<d:response><d:href>' . htmlspecialchars(rtrim($path, '/') . '/' . rawurlencode($fn), ENT_XML1) . '</d:href>'
                . '<d:propstat><d:prop><d:getcontentlength>' . filesize($fsPath . '/' . $fn) . '</d:getcontentlength>'
                . '<d:getlastmodified>' . gmdate('D, d M Y H:i:s \G\M\T', filemtime($fsPath . '/' . $fn)) . '</d:getlastmodified>'
                . '</d:prop></d:propstat></d:response>';
        }
        echo $out . '</d:multistatus>';
        break;
    default:
        deny(405, 'method not allowed');
}
ROUTER);

$sock = stream_socket_server('tcp://127.0.0.1:0');
$port = (int)substr(strrchr(stream_socket_get_name($sock, false), ':'), 1);
fclose($sock);
$serverLog = fopen($mockDir . '/server.log', 'ab');
$proc = proc_open(
    [PHP_BINARY, '-S', "127.0.0.1:$port", $router],
    [0 => ['pipe', 'r'], 1 => $serverLog, 2 => $serverLog],
    $pipes,
    null,
    ['PATH' => getenv('PATH') ?: '/usr/bin:/bin', 'MOCK_DIR' => $mockDir,
     'MOCK_S3_ACCESS' => 'AKIDEXAMPLE', 'MOCK_S3_SECRET' => 'test-secret-key',
     'MOCK_DAV_USER' => 'davuser', 'MOCK_DAV_PASS' => 'davpass']
);
register_shutdown_function(static function () use ($proc) {
    if (is_resource($proc)) { proc_terminate($proc); proc_close($proc); }
});
$up = false;
for ($i = 0; $i < 50; $i++) {
    $c = @fsockopen('127.0.0.1', $port, $e, $s, 0.2);
    if ($c) { fclose($c); $up = true; break; }
    usleep(100000);
}
ok($up, 'mock S3/WebDAV server started');

$s3cfg = [
    'backup_enabled' => true, 'backup_driver' => 's3',
    'backup_encryption_key' => $encKey, 'backup_prefix' => 'hankosign/',
    'backup_allow_http_loopback' => true,
    's3_endpoint' => "http://127.0.0.1:$port", 's3_region' => 'us-east-1',
    's3_bucket' => 'test-bucket', 's3_access_key' => 'AKIDEXAMPLE',
    's3_secret_key' => 'test-secret-key', 's3_style' => 'path',
    'storage_dir' => $storage, 'db_path' => $dbPath, 'db_driver' => 'sqlite',
];

/* ---------- config gating ---------- */
$status = v5_feature_status([]);
ok(!$status['backup']['enabled'] && !$status['sms']['enabled'] && !$status['idv']['enabled'],
    'all features OFF by default');
throws(fn() => v5_backup_driver([]), 'disabled', 'backup driver refuses when unconfigured');
throws(fn() => v5_backup_driver(['backup_enabled' => true]), 'disabled',
    'backup refuses without encryption key (no plaintext fallback)');
$pdo0 = new PDO('sqlite::memory:');
$svcOff = new V5VerificationService([], $pdo0);
throws(fn() => $svcOff->smsSend('signer:1', '+61412345678'), 'disabled', 'SMS send refuses when off');
throws(fn() => $svcOff->smsVerify('signer:1', '+61412345678', '123456'), 'disabled', 'SMS verify refuses when off');
throws(fn() => $svcOff->idvCreate('signer:1', 'Jane Smith', 'jane@example.test'), 'disabled', 'IDV create refuses when off');
throws(fn() => $svcOff->idvWebhook('{}', 'abc'), 'disabled', 'IDV webhook refuses when off');

/* ---------- archive create / verify ---------- */
$archive = v5_backup_create($s3cfg);
$names = array_column($archive['manifest']['files'], 'name');
ok(in_array('app.sqlite', $names, true), 'archive includes SQLite DB');
ok(in_array('storage/doc1.pdf', $names, true) && in_array('storage/sub/doc2.pdf', $names, true),
    'archive includes storage recursively');
ok(!in_array('storage/config.php', $names, true) && !in_array('config.php', $names, true),
    'config.php excluded by default');
ok(!in_array('storage/.env', $names, true) && !in_array('storage/seal.key', $names, true)
    && !in_array('storage/app.log', $names, true), '.env / keys / logs excluded');
ok(str_starts_with($archive['bytes'], 'SDCBK001'), 'archive has encrypted envelope magic');
ok(!str_contains($archive['bytes'], 'fake one'), 'archive ciphertext does not leak plaintext');
$verified = v5_backup_verify_archive($archive['bytes'], $s3cfg);
eq($verified['files']['storage/doc1.pdf'], "%PDF-1.4 fake one\n", 'decrypt+verify roundtrip content');
foreach ($verified['manifest']['files'] as $f) {
    if (!hash_equals($f['sha256'], hash('sha256', $verified['files'][$f['name']]))) {
        ok(false, 'manifest hash matches for ' . $f['name']);
    }
}
ok(true, 'manifest per-file SHA-256 all match');
throws(fn() => v5_backup_verify_archive($archive['bytes'], array_merge($s3cfg, ['backup_encryption_key' => $wrongKey])),
    'different key', 'wrong encryption key rejected');
$tampered = $archive['bytes'];
$tampered[strlen($tampered) - 1] = chr(ord($tampered[strlen($tampered) - 1]) ^ 0xFF);
throws(fn() => v5_backup_verify_archive($tampered, $s3cfg), 'authentication failed',
    'tampered ciphertext rejected (GCM)');
$tamperedHeader = $archive['bytes'];
$tamperedHeader[20] = $tamperedHeader[20] === 'A' ? 'B' : 'A';
throws(fn() => v5_backup_verify_archive($tamperedHeader, $s3cfg), 'archive',
    'tampered header rejected');
throws(fn() => v5_backup_verify_archive(v5_zip_build(['a.txt' => 'x']), $s3cfg), 'not a HankoSign encrypted backup',
    'plain ZIP refused for restore');

/* crafted archives: traversal, hash mismatch, unlisted file */
function raw_zip(array $files): string { // allows unsafe names, for attack tests
    $out = ''; $central = ''; $offset = 0;
    foreach ($files as $name => $data) {
        $crc = crc32($data); $size = strlen($data);
        $local = pack('VvvvvvVVVvv', 0x04034b50, 20, 0x0800, 0, 0, 0x21, $crc, $size, $size, strlen($name), 0) . $name;
        $out .= $local . $data;
        $central .= pack('VvvvvvvVVVvvvvvVV', 0x02014b50, 20, 20, 0x0800, 0, 0, 0x21, $crc, $size, $size,
            strlen($name), 0, 0, 0, 0, 0, $offset) . $name;
        $offset += strlen($local) + $size;
    }
    return $out . $central . pack('VvvvvVVv', 0x06054b50, 0, 0, count($files), count($files), strlen($central), $offset, 0);
}
function craft_archive(array $members, array $manifestFiles, array $cfg): string {
    $manifest = ['format' => 'hankosign-backup', 'version' => 5, 'files' => $manifestFiles];
    return v5_backup_encrypt(raw_zip(array_merge(
        ['manifest.json' => json_encode($manifest)], $members)), $cfg);
}
$evil = craft_archive(['../evil.txt' => 'pwned'],
    [['name' => '../evil.txt', 'sha256' => hash('sha256', 'pwned'), 'bytes' => 5]], $s3cfg);
throws(fn() => v5_backup_verify_archive($evil, $s3cfg), 'unsafe path', 'path traversal entry rejected');
$abs = craft_archive(['/etc/passwd' => 'x'],
    [['name' => '/etc/passwd', 'sha256' => hash('sha256', 'x'), 'bytes' => 1]], $s3cfg);
throws(fn() => v5_backup_verify_archive($abs, $s3cfg), 'unsafe path', 'absolute path entry rejected');
$badHash = craft_archive(['a.txt' => 'real'],
    [['name' => 'a.txt', 'sha256' => hash('sha256', 'other'), 'bytes' => 4]], $s3cfg);
throws(fn() => v5_backup_verify_archive($badHash, $s3cfg), 'Hash/size mismatch', 'manifest hash mismatch rejected');
$unlisted = craft_archive(['a.txt' => 'real', 'b.txt' => 'sneaky'],
    [['name' => 'a.txt', 'sha256' => hash('sha256', 'real'), 'bytes' => 4]], $s3cfg);
throws(fn() => v5_backup_verify_archive($unlisted, $s3cfg), 'not in the manifest', 'unlisted extra file rejected');
$missing = craft_archive([],
    [['name' => 'a.txt', 'sha256' => hash('sha256', 'real'), 'bytes' => 4]], $s3cfg);
throws(fn() => v5_backup_verify_archive($missing, $s3cfg), 'does not contain', 'manifest file missing from archive rejected');

/* ---------- S3 roundtrip vs mock (server verifies SigV4) ---------- */
$up1 = v5_backup_upload($s3cfg);
ok(str_starts_with($up1['key'], 'hankosign/hankosign-backup-') && str_ends_with($up1['key'], '.sdocbk'),
    'upload returns prefixed .sdocbk key');
$listed = v5_backup_list($s3cfg);
eq(count($listed), 1, 'S3 LIST finds the uploaded backup');
eq($listed[0]['key'], $up1['key'], 'S3 LIST key matches');
eq($listed[0]['size'], $up1['size'], 'S3 LIST size matches');
$downloaded = v5_backup_download($up1['key'], $s3cfg);
eq(hash('sha256', $downloaded), $up1['sha256'], 'S3 GET roundtrip bytes identical');

$requests = array_map(static fn($l) => json_decode($l, true),
    file($mockDir . '/requests.jsonl', FILE_IGNORE_NEW_LINES));
$putReq = null;
foreach ($requests as $r) if ($r['method'] === 'PUT') $putReq = $r;
ok($putReq !== null, 'mock server saw PUT');
$authHeader = $putReq['headers']['authorization'] ?? '';
ok((bool)preg_match('#^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/\d{8}/us-east-1/s3/aws4_request, SignedHeaders=[^,]+, Signature=[0-9a-f]{64}$#', $authHeader),
    'SigV4 Authorization header shape');
ok(str_contains($authHeader, 'host') && str_contains($authHeader, 'x-amz-content-sha256')
    && str_contains($authHeader, 'x-amz-date'), 'SigV4 signed headers include host/content-sha256/date');
eq($putReq['headers']['x-amz-content-sha256'] ?? '', $putReq['body_sha256'],
    'x-amz-content-sha256 equals body hash');
ok(str_starts_with($putReq['uri'], '/test-bucket/hankosign/'), 'path-style URL /bucket/prefix/key');

/* virtual-host + auto style signing (unit, no network) */
$aws = new V5S3Client(array_merge($s3cfg, [
    's3_endpoint' => 'https://s3.eu-west-1.amazonaws.com', 's3_region' => 'eu-west-1',
    's3_style' => 'auto', 'backup_allow_http_loopback' => false,
]));
ok($aws->isVirtualHost(), 'auto style = virtual-host for AWS endpoint');
[$vUrl, $vHeaders] = $aws->sign('GET', 'hankosign/a b.sdocbk', [], '');
eq($vUrl, 'https://test-bucket.s3.eu-west-1.amazonaws.com/hankosign/a%20b.sdocbk',
    'virtual-host URL with encoded key');
eq($vHeaders['Host'], 'test-bucket.s3.eu-west-1.amazonaws.com', 'virtual-host Host header signed');
$r2 = new V5S3Client(array_merge($s3cfg, [
    's3_endpoint' => 'https://acct123.r2.cloudflarestorage.com', 's3_style' => 'auto',
]));
ok(!$r2->isVirtualHost(), 'auto style = path for S3-compatible endpoint');
[$pUrl] = $r2->sign('PUT', 'hankosign/x.sdocbk', [], 'body');
eq($pUrl, 'https://acct123.r2.cloudflarestorage.com/test-bucket/hankosign/x.sdocbk', 'path-style URL');
$tok = new V5S3Client(array_merge($s3cfg, ['s3_session_token' => 'session-token-123']));
[, $tokHeaders] = $tok->sign('GET', 'k.sdocbk', [], '');
ok(($tokHeaders['X-Amz-Security-Token'] ?? '') === 'session-token-123'
    && str_contains($tokHeaders['Authorization'], 'x-amz-security-token'),
    'session token sent and signed');

/* SSRF / scheme guards */
throws(fn() => new V5S3Client(array_merge($s3cfg, ['s3_endpoint' => 'https://169.254.169.254'])),
    'metadata', 'metadata endpoint blocked even when configured');
throws(fn() => new V5S3Client(array_merge($s3cfg, ['s3_endpoint' => 'https://metadata.google.internal'])),
    'metadata', 'metadata hostname blocked');
throws(fn() => new V5S3Client(array_merge($s3cfg, ['s3_endpoint' => 'http://s3.example.com'])),
    'https', 'plain http to public host blocked');
throws(fn() => new V5S3Client(array_merge($s3cfg, ['backup_allow_http_loopback' => false])),
    'https', 'http loopback blocked without explicit test flag');
throws(fn() => new V5S3Client(array_merge($s3cfg, ['s3_endpoint' => 'https://user:pass@s3.example.com'])),
    'credentials', 'endpoint with embedded credentials blocked');
$redirectTransport = static fn() => ['status' => 302, 'headers' => ['location' => 'https://169.254.169.254/'], 'body' => ''];
throws(fn() => v5_backup_upload($s3cfg, ['transport' => $redirectTransport]), 'redirect',
    'redirect response not followed');

/* ---------- restore: dry-run, real, conflicts, tamper ---------- */
$target = $tmp . '/restore1';
$dry = v5_backup_restore($downloaded, $target, $s3cfg, ['dry_run' => true]);
ok($dry['dry_run'] && !file_exists($target), 'dry-run writes nothing (target not created)');
ok(count($dry['plan']) >= 4 && $dry['conflicts'] === [], 'dry-run plan lists files, no conflicts');
$restored = v5_backup_restore($downloaded, $target, $s3cfg);
eq(file_get_contents($target . '/storage/doc1.pdf'), "%PDF-1.4 fake one\n", 'restore writes storage file');
eq(file_get_contents($target . '/storage/sub/doc2.pdf'), "%PDF-1.4 fake two\n", 'restore writes nested file');
ok(is_file($target . '/app.sqlite'), 'restore writes app.sqlite');
ok(!file_exists($target . '/storage/config.php') && !file_exists($target . '/config.php'),
    'restore contains no config/secrets');
throws(fn() => v5_backup_restore($downloaded, $target, $s3cfg), 'overwrite',
    'restore over existing files refused by default');
$target2 = $tmp . '/restore2';
mkdir($target2 . '/storage', 0770, true);
file_put_contents($target2 . '/storage/doc1.pdf', 'pre-existing');
throws(fn() => v5_backup_restore($downloaded, $target2, $s3cfg), 'overwrite',
    'conflicting restore refused');
ok(!file_exists($target2 . '/app.sqlite'), 'conflicting restore wrote nothing at all');
$target3 = $tmp . '/restore3';
throws(fn() => v5_backup_restore($tampered, $target3, $s3cfg), 'authentication failed',
    'tampered archive restore rejected');
ok(!file_exists($target3), 'tampered restore wrote nothing');
$byKey = v5_backup_restore(['key' => $up1['key']], $tmp . '/restore4', $s3cfg, ['dry_run' => true]);
ok($byKey['dry_run'] && count($byKey['plan']) >= 4, 'restore-by-key downloads then dry-runs');

/* include_config archive: restore gate */
$withConfig = v5_backup_create($s3cfg, ['include_config' => true, 'config_path' => $storage . '/config.php']);
ok(in_array('config.php', array_column($withConfig['manifest']['files'], 'name'), true),
    'include_config explicitly adds config.php');
throws(fn() => v5_backup_restore($withConfig['bytes'], $tmp . '/restore5', $s3cfg), 'allow_config',
    'archive containing config refused at restore by default');
$cfgRestore = v5_backup_restore($withConfig['bytes'], $tmp . '/restore5', $s3cfg, ['allow_config' => true]);
ok(is_file($tmp . '/restore5/config.php'), 'allow_config restore writes config.php');

/* prune */
v5_backup_upload($s3cfg);
v5_backup_upload($s3cfg);
eq(count(v5_backup_list($s3cfg)), 3, 'three backups before prune');
$pruneDry = v5_backup_prune(1, $s3cfg, ['dry_run' => true]);
eq(count($pruneDry['deleted']), 2, 'prune dry-run plans 2 deletions');
eq(count(v5_backup_list($s3cfg)), 3, 'prune dry-run deletes nothing');
$prune = v5_backup_prune(1, $s3cfg);
eq(count($prune['deleted']), 2, 'prune deletes down to keep=1');
eq(count(v5_backup_list($s3cfg)), 1, 'one backup remains after prune');
$remaining = v5_backup_list($s3cfg);
v5_backup_delete($remaining[0]['key'], $s3cfg);
eq(count(v5_backup_list($s3cfg)), 0, 'S3 DELETE removes backup');
throws(fn() => v5_backup_download('hankosign/nope.sdocbk', $s3cfg), '404', 'missing key download errors');

/* ---------- WebDAV fallback vs mock ---------- */
$davCfg = array_merge($s3cfg, [
    'backup_driver' => 'webdav',
    'webdav_url' => "http://127.0.0.1:$port/dav", 'webdav_user' => 'davuser', 'webdav_pass' => 'davpass',
]);
$davUp = v5_backup_upload($davCfg);
$davList = v5_backup_list($davCfg);
eq(count($davList), 1, 'WebDAV PROPFIND lists backup');
eq($davList[0]['key'], $davUp['key'], 'WebDAV list key matches');
$davBytes = v5_backup_download($davUp['key'], $davCfg);
eq(hash('sha256', $davBytes), $davUp['sha256'], 'WebDAV GET roundtrip identical');
$davDry = v5_backup_restore($davBytes, $tmp . '/dav-restore', $davCfg, ['dry_run' => true]);
ok($davDry['dry_run'] && count($davDry['plan']) >= 4, 'WebDAV backup restores (dry-run)');
v5_backup_delete($davUp['key'], $davCfg);
eq(count(v5_backup_list($davCfg)), 0, 'WebDAV DELETE removes backup');
throws(fn() => v5_backup_upload(array_merge($davCfg, ['webdav_pass' => 'wrong'])), '401',
    'WebDAV wrong password rejected by server');

/* ---------- SMS OTP (Twilio-style, mock transport) ---------- */
$now = 1_800_000_000;
$clock = static function () use (&$now) { return $now; };
$smsCfg = [
    'sms_enabled' => true, 'sms_provider' => 'twilio',
    'sms_api_base' => 'https://api.twilio.example.test',
    'sms_account_sid' => 'ACTESTACCOUNT123', 'sms_auth_token' => 'twilio-token',
    'sms_from' => '+61400000000', 'sms_code_pepper' => 'test-pepper-0123456789abcdef',
    'sms_resend_cooldown_seconds' => 0, 'app_name' => 'HankoSign Test',
];
$captured = [];
$twilioTransport = static function ($method, $url, $headers, $opts) use (&$captured) {
    $captured[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $opts['body']];
    return ['status' => 201, 'headers' => [], 'body' => json_encode(['sid' => 'SM123', 'status' => 'queued'])];
};
$pdo = new PDO('sqlite::memory:');
$svc = new V5VerificationService($smsCfg, $pdo, ['transport' => $twilioTransport, 'clock' => $clock]);
$sent = $svc->smsSend('signer:42', '+61 412 345 678', '203.0.113.9');
eq($sent['status'], 'sent', 'SMS send ok');
eq($sent['phone_masked'], '**********78', 'phone masked in result');
eq(count($captured), 1, 'Twilio transport called once');
eq($captured[0]['url'], 'https://api.twilio.example.test/2010-04-01/Accounts/ACTESTACCOUNT123/Messages.json',
    'Twilio Messages URL shape');
eq($captured[0]['headers']['Authorization'],
    'Basic ' . base64_encode('ACTESTACCOUNT123:twilio-token'), 'Twilio Basic auth header');
parse_str($captured[0]['body'], $form);
eq($form['To'], '+61412345678', 'Twilio form To normalized E.164');
eq($form['From'], '+61400000000', 'Twilio form From');
ok(preg_match('/code: (\d{6})/', $form['Body'], $cm) === 1, 'SMS body carries 6-digit code');
$code = $cm[1];
$row = $pdo->query('SELECT * FROM v5_sms_otps')->fetch(PDO::FETCH_ASSOC);
ok($row['code_hash'] !== $code && !str_contains(json_encode($row), $code),
    'only HMAC of code stored, code nowhere in row');
ok(!str_contains(json_encode($row), '+61412345678'), 'full phone number not stored');
$wrong = $code === '000000' ? '000001' : '000000';
eq($svc->smsVerify('signer:42', '+61412345678', $wrong)['reason'], 'wrong_code', 'wrong code rejected');
eq($svc->smsVerify('signer:42', '+61412345678', $code)['ok'], true, 'correct code verifies');
eq($svc->smsVerify('signer:42', '+61412345678', $code)['reason'], 'no_code', 'code is single-use (replay rejected)');
throws(fn() => $svc->smsSend('signer:43', '0412345678'), 'international format', 'non-E.164 phone rejected');

/* attempts lockout + expiry + supersede (deterministic codes) */
$codes = ['111111', '222222', '333333', '444444', '555555', '666666'];
$gen = static function () use (&$codes) { return array_shift($codes); };
$pdo2 = new PDO('sqlite::memory:');
$svc2 = new V5VerificationService(array_merge($smsCfg, ['sms_otp_max_attempts' => 3]),
    $pdo2, ['transport' => $twilioTransport, 'clock' => $clock, 'otp_code_generator' => $gen]);
$svc2->smsSend('signer:1', '+61411111111'); // 111111
eq($svc2->smsVerify('signer:1', '+61411111111', '999999')['reason'], 'wrong_code', 'attempt 1 wrong');
eq($svc2->smsVerify('signer:1', '+61411111111', '999999')['reason'], 'wrong_code', 'attempt 2 wrong');
eq($svc2->smsVerify('signer:1', '+61411111111', '999999')['reason'], 'locked', 'attempt 3 locks');
eq($svc2->smsVerify('signer:1', '+61411111111', '111111')['ok'], false, 'correct code refused after lockout');
$svc2->smsSend('signer:2', '+61422222222'); // 222222
$now += 601; // past 600s TTL
eq($svc2->smsVerify('signer:2', '+61422222222', '222222')['reason'], 'expired', 'expired code rejected');
$svc2->smsSend('signer:3', '+61433333333'); // 333333
$svc2->smsSend('signer:3', '+61433333333'); // 444444 supersedes
eq($svc2->smsVerify('signer:3', '+61433333333', '333333')['ok'], false, 'superseded code rejected');
eq($svc2->smsVerify('signer:3', '+61433333333', '444444')['ok'], true, 'newest code verifies');

/* rate limits */
$pdo3 = new PDO('sqlite::memory:');
$svc3 = new V5VerificationService(array_merge($smsCfg, [
    'sms_rate_limit_per_hour' => 2, 'sms_rate_limit_phone_per_hour' => 100,
    'sms_rate_limit_ip_per_hour' => 100,
]), $pdo3, ['transport' => $twilioTransport, 'clock' => $clock]);
$svc3->smsSend('signer:9', '+61499999999', '198.51.100.1');
$svc3->smsSend('signer:9', '+61499999999', '198.51.100.1');
throws(fn() => $svc3->smsSend('signer:9', '+61499999999', '198.51.100.1'), 'rate_limited',
    'per-signer rate limit enforced');
$pdo4 = new PDO('sqlite::memory:');
$svc4 = new V5VerificationService(array_merge($smsCfg, [
    'sms_rate_limit_per_hour' => 100, 'sms_rate_limit_phone_per_hour' => 100,
    'sms_rate_limit_ip_per_hour' => 1,
]), $pdo4, ['transport' => $twilioTransport, 'clock' => $clock]);
$svc4->smsSend('signer:a', '+61400000001', '198.51.100.2');
throws(fn() => $svc4->smsSend('signer:b', '+61400000002', '198.51.100.2'), 'rate_limited',
    'per-IP rate limit enforced');
/* provider failure + mock provider */
$failTransport = static fn() => ['status' => 400, 'headers' => [], 'body' => json_encode(['message' => 'Invalid To'])];
$pdo5 = new PDO('sqlite::memory:');
$svc5 = new V5VerificationService($smsCfg, $pdo5, ['transport' => $failTransport, 'clock' => $clock]);
throws(fn() => $svc5->smsSend('signer:x', '+61412345678'), 'refused', 'provider refusal surfaces');
eq($svc5->smsVerify('signer:x', '+61412345678', '123456')['reason'], 'no_code',
    'failed send leaves no verifiable code');
$mockSms = new V5MockSmsProvider();
$svc6 = new V5VerificationService(array_merge($smsCfg, ['sms_provider' => 'mock']),
    new PDO('sqlite::memory:'), ['sms_provider' => $mockSms, 'clock' => $clock,
    'otp_code_generator' => static fn() => '654321']);
$svc6->smsSend('signer:m', '+61412345678');
eq(count($mockSms->sent), 1, 'mock SMS provider records message');
eq($svc6->smsVerify('signer:m', '+61412345678', '654321')['ok'], true, 'mock SMS e2e verifies');

/* ---------- ID verification (generic provider, mock transport) ---------- */
$idvCfg = [
    'idv_enabled' => true, 'idv_provider' => 'generic',
    'idv_api_base' => 'https://idv.example.test', 'idv_api_key' => 'idv-key-123',
    'idv_webhook_secret' => 'webhook-secret-0123456789',
    'app_url' => 'https://sign.example.test',
];
$idvCaptured = [];
$idvTransport = static function ($method, $url, $headers, $opts) use (&$idvCaptured) {
    $idvCaptured[] = ['url' => $url, 'headers' => $headers, 'json' => json_decode($opts['body'], true)];
    return ['status' => 201, 'headers' => [], 'body' => json_encode([
        'id' => 'prov-session-1',
        'redirect_url' => 'https://verify.example.test/session/abc',
    ])];
};
$pdoIdv = new PDO('sqlite::memory:');
$idv = new V5VerificationService($idvCfg, $pdoIdv, ['transport' => $idvTransport, 'clock' => $clock]);
$session = $idv->idvCreate('signer:42', 'Jane Smith', 'jane@example.test');
eq($session['status'], 'pending', 'IDV session starts pending');
eq($session['redirect_url'], 'https://verify.example.test/session/abc', 'IDV redirect URL returned');
eq($idvCaptured[0]['url'], 'https://idv.example.test/v1/verification-sessions', 'IDV create URL shape');
eq($idvCaptured[0]['headers']['Authorization'], 'Bearer idv-key-123', 'IDV Bearer auth');
eq($idvCaptured[0]['json']['reference'], $session['session_id'], 'IDV reference is our session id');
eq($idvCaptured[0]['json']['return_url'], 'https://sign.example.test/index.php?page=idv_return', 'IDV return URL');
eq($idvCaptured[0]['json']['webhook_url'], 'https://sign.example.test/index.php?page=idv_webhook', 'IDV webhook URL');
eq($idv->idvIsVerified('signer:42'), false, 'not verified before webhook (return URL proves nothing)');

$sign = static fn(string $body) => 'sha256=' . hash_hmac('sha256', $body, 'webhook-secret-0123456789');
$body = json_encode(['reference' => $session['session_id'], 'status' => 'verified',
    'evidence' => ['document_type' => 'passport', 'issuing_country' => 'AU',
                   'name_match' => true, 'document_number' => 'X1234567', 'date_of_birth' => '1990-01-01']]);
throws(fn() => $idv->idvWebhook($body, 'sha256=' . str_repeat('0', 64)), 'bad_signature',
    'bad webhook signature rejected');
eq($idv->idvStatus($session['session_id'])['status'], 'pending', 'bad signature changed nothing');
$hook = $idv->idvWebhook($body, $sign($body));
eq($hook['ok'], true, 'signed verified webhook accepted');
eq($idv->idvStatus($session['session_id'])['status'], 'verified', 'session verified');
eq($idv->idvIsVerified('signer:42'), true, 'signing gate sees verified');
$evidence = $idv->idvStatus($session['session_id'])['evidence'];
eq($evidence['document_type'], 'passport', 'whitelisted evidence kept');
ok(!isset($evidence['document_number']) && !isset($evidence['date_of_birth']),
    'document number / DOB stripped from evidence');
eq($idv->idvWebhook($body, $sign($body))['reason'], 'duplicate', 'duplicate webhook idempotent');
$conflictBody = json_encode(['reference' => $session['session_id'], 'status' => 'failed']);
$conflict = $idv->idvWebhook($conflictBody, $sign($conflictBody));
eq($conflict['ok'], false, 'conflicting terminal webhook refused');
eq($conflict['reason'], 'conflict', 'conflict reason reported');
eq($idv->idvStatus($session['session_id'])['status'], 'verified', 'terminal state immutable');
$unknownBody = json_encode(['reference' => $session['session_id'], 'status' => 'maybe']);
throws(fn() => $idv->idvWebhook($unknownBody, $sign($unknownBody)), 'unknown_status',
    'unknown status fails closed');
$ghostBody = json_encode(['reference' => 'no-such-session', 'status' => 'verified']);
throws(fn() => $idv->idvWebhook($ghostBody, $sign($ghostBody)), 'unknown_session',
    'unknown session webhook rejected');

/* expiry + Stripe-style signature + failed path */
$session2 = $idv->idvCreate('signer:43', 'Bob Jones', 'bob@example.test');
$now += 1801; // past default 1800s TTL
$lateBody = json_encode(['reference' => $session2['session_id'], 'status' => 'verified']);
$late = $idv->idvWebhook($lateBody, $sign($lateBody));
eq($late['ok'], false, 'verified webhook after expiry refused');
eq($idv->idvStatus($session2['session_id'])['status'], 'expired', 'session expired');
eq($idv->idvIsVerified('signer:43'), false, 'expired signer not verified');
$session3 = $idv->idvCreate('signer:44', 'Ann Lee', 'ann@example.test');
$failBody = json_encode(['provider_session_id' => 'prov-session-1', 'status' => 'declined']);
$stripeSig = 't=' . $now . ',v1=' . hash_hmac('sha256', $now . '.' . $failBody, 'webhook-secret-0123456789');
$failHook = $idv->idvWebhook($failBody, $stripeSig);
eq($failHook['status'], 'failed', 'Stripe-style t,v1 signature + provider id lookup works');
eq($idv->idvIsVerified('signer:44'), false, 'failed signer not verified');
$staleSig = 't=' . ($now - 3600) . ',v1=' . hash_hmac('sha256', ($now - 3600) . '.' . $failBody, 'webhook-secret-0123456789');
throws(fn() => $idv->idvWebhook($failBody, $staleSig), 'bad_signature', 'stale webhook timestamp rejected');

/* unsafe redirect from provider fails closed */
$evilTransport = static fn() => ['status' => 201, 'headers' => [],
    'body' => json_encode(['id' => 'x', 'redirect_url' => 'javascript:alert(1)'])];
$idvEvil = new V5VerificationService($idvCfg, new PDO('sqlite::memory:'),
    ['transport' => $evilTransport, 'clock' => $clock]);
throws(fn() => $idvEvil->idvCreate('signer:z', 'Eve Evil', 'eve@example.test'), 'unsafe redirect',
    'javascript: redirect URL refused');
/* mock IDV provider */
$mockIdv = new V5MockIdvProvider();
$idvMock = new V5VerificationService(array_merge($idvCfg, ['idv_provider' => 'mock']),
    new PDO('sqlite::memory:'), ['idv_provider' => $mockIdv, 'clock' => $clock]);
$mockSession = $idvMock->idvCreate('signer:mock', 'Mock User', 'mock@example.test');
ok(str_starts_with($mockSession['redirect_url'], 'https://'), 'mock IDV session redirect https');
$mockBody = json_encode(['reference' => $mockSession['session_id'], 'status' => 'approved']);
eq($idvMock->idvWebhook($mockBody, $sign($mockBody))['ok'], true, 'mock IDV e2e verifies');

/* pruneExpired */
$pruned = $svc2->pruneExpired();
ok(isset($pruned['sms_expired'], $pruned['idv_expired']), 'pruneExpired returns counts');

echo "\n$PASS passed, $FAIL failed\n";
if ($FAIL) { echo "Failures:\n - " . implode("\n - ", $FAILURES) . "\nTemp kept: $tmp\n"; exit(1); }
exit(0);
