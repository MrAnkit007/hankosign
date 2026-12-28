<?php
declare(strict_types=1);
/** GitHub auto-update tests: mock release, checksum mismatch abort,
 *  protected-path preservation, rollback, webhook HMAC.
 *  Run: php tests/test_github_update.php   (exit 0 = pass) */
error_reporting(E_ALL & ~E_DEPRECATED);

$fail = 0; $pass = 0;
function ok(bool $cond, string $name): void {
    global $fail, $pass;
    if ($cond) { $pass++; echo "ok - $name\n"; }
    else { $fail++; echo "FAIL - $name\n"; }
}

$base = sys_get_temp_dir() . '/ghupd-test-' . bin2hex(random_bytes(4));
$root = $base . '/app';
mkdir($root . '/storage', 0700, true);
mkdir($root . '/assets', 0755, true);
file_put_contents($root . '/VERSION', "6.0.0\n");
file_put_contents($root . '/index.php', "<?php echo 'old';\n");
file_put_contents($root . '/lib.php', "<?php // old lib\n");
file_put_contents($root . '/github_update.php', "<?php // placeholder\n");
file_put_contents($root . '/config.php', "<?php return ['secret'=>'keep-me'];\n");
chmod($root . '/config.php', 0600);
file_put_contents($root . '/storage/data.txt', "user data\n");
file_put_contents($root . '/assets/old.js', "old\n");

$GLOBALS['GH_UPDATE_CONFIG'] = [
    'github_update_enabled' => true,
    'github_update_owner' => 'MrAnkit007',
    'github_update_repo' => 'hankosign',
    'github_update_root' => $root,
    'storage_dir' => $root . '/storage',
    'app_version' => '6.0.0',
];
$audit = [];
$GLOBALS['GH_UPDATE_AUDIT'] = function ($e, $d) use (&$audit) { $audit[] = $e; };
require dirname(__DIR__) . '/v6_sbom_update.php'; // signature verifier
require dirname(__DIR__) . '/github_update.php';

ok(gh_update_current_version() === '6.0.0', 'current version from VERSION');

/** Build a release zip + sums; returns [zipBytes, sumsText]. */
function make_release(string $version, array $files, bool $badSums = false): array {
    $tmp = tempnam(sys_get_temp_dir(), 'rel') . '.zip';
    $zip = new ZipArchive();
    $zip->open($tmp, ZipArchive::CREATE | ZipArchive::OVERWRITE);
    foreach ($files as $name => $content) $zip->addFromString($name, $content);
    $zip->close();
    $bytes = (string)file_get_contents($tmp);
    unlink($tmp);
    $sha = $badSums ? str_repeat('0', 64) : hash('sha256', $bytes);
    return [$bytes, $sha . '  hankosign-' . $version . ".zip\n"];
}

function mock_github(string $version, string $zipBytes, string $sums, ?string $sig = null): void {
    $assets = [
        ['name' => "hankosign-$version.zip", 'size' => strlen($zipBytes),
         'browser_download_url' => "https://github.com/MrAnkit007/hankosign/releases/download/v$version/hankosign-$version.zip",
         'url' => 'https://api.github.com/repos/MrAnkit007/hankosign/releases/assets/1'],
        ['name' => 'SHA256SUMS', 'size' => strlen($sums),
         'browser_download_url' => "https://github.com/MrAnkit007/hankosign/releases/download/v$version/SHA256SUMS",
         'url' => 'https://api.github.com/repos/MrAnkit007/hankosign/releases/assets/2'],
    ];
    if ($sig !== null) $assets[] = ['name' => 'SHA256SUMS.sig', 'size' => strlen($sig),
        'browser_download_url' => "https://github.com/MrAnkit007/hankosign/releases/download/v$version/SHA256SUMS.sig",
        'url' => 'https://api.github.com/repos/MrAnkit007/hankosign/releases/assets/3'];
    $release = ['tag_name' => "v$version", 'draft' => false, 'prerelease' => false,
        'body' => 'notes', 'published_at' => '2026-12-15T00:00:00Z',
        'html_url' => "https://github.com/MrAnkit007/hankosign/releases/tag/v$version",
        'assets' => $assets];
    $GLOBALS['GH_UPDATE_FETCHER'] = function ($url, $headers, $max) use ($release, $zipBytes, $sums, $sig) {
        if (str_contains($url, 'api.github.com')) return ['status' => 200, 'body' => json_encode($release), 'location' => null];
        if (str_ends_with($url, '.zip')) return ['status' => 200, 'body' => $zipBytes, 'location' => null];
        if (str_ends_with($url, 'SHA256SUMS.sig')) return ['status' => 200, 'body' => (string)$sig, 'location' => null];
        if (str_ends_with($url, 'SHA256SUMS')) return ['status' => 200, 'body' => $sums, 'location' => null];
        return false;
    };
}

$newFiles = [
    'VERSION' => "6.1.0\n",
    'index.php' => "<?php echo 'new';\n",
    'lib.php' => "<?php // new lib\n",
    'github_update.php' => "<?php // new updater\n",
    'assets/new.js' => "new\n",
    // Hostile entries that must be dropped, never applied:
    'config.php' => "<?php return ['secret'=>'PWNED'];\n",
    'storage/data.txt' => "PWNED\n",
    '.env' => "PWNED=1\n",
];

// --- check finds update ---
[$zipBytes, $sums] = make_release('6.1.0', $newFiles);
mock_github('6.1.0', $zipBytes, $sums);
$check = gh_update_check();
ok($check['status'] === 'update_available' && $check['latest_version'] === '6.1.0', 'check: update available');

// --- checksum mismatch aborts, nothing changes ---
[$badZip, $badSums] = make_release('6.1.0', $newFiles, true);
mock_github('6.1.0', $badZip, $badSums);
$r = gh_update_apply(['expect_version' => '6.1.0']);
ok(!$r['ok'] && str_contains($r['message'], 'SHA-256 mismatch'), 'checksum mismatch aborts');
ok(file_get_contents($root . '/index.php') === "<?php echo 'old';\n", 'checksum abort: code untouched');
ok(gh_update_current_version() === '6.0.0', 'checksum abort: version untouched');

// --- happy path apply ---
mock_github('6.1.0', $zipBytes, $sums);
$r = gh_update_apply(['expect_version' => '6.1.0', 'actor' => 'test']);
ok($r['ok'], 'apply succeeds: ' . $r['message']);
ok(gh_update_current_version() === '6.1.0', 'apply: VERSION updated');
ok(str_contains((string)file_get_contents($root . '/index.php'), 'new'), 'apply: code swapped');
ok(is_file($root . '/assets/new.js'), 'apply: new file added');
ok(str_contains((string)file_get_contents($root . '/config.php'), 'keep-me'), 'apply: config.php preserved');
ok(file_get_contents($root . '/storage/data.txt') === "user data\n", 'apply: storage preserved');
ok(!is_file($root . '/.env'), 'apply: .env from zip dropped');
ok((fileperms($root . '/config.php') & 0777) === 0600, 'apply: config 600');
ok((fileperms($root . '/index.php') & 0777) === 0644, 'apply: code 644');
ok((fileperms($root . '/storage') & 0777) === 0700, 'apply: storage 700');
ok(count(gh_update_backups()) === 1, 'apply: one backup kept');
ok(in_array('apply_succeeded', $audit, true), 'apply: audited');

// --- up to date now ---
$check = gh_update_check();
ok($check['status'] === 'up_to_date', 'check: up to date after apply');

// --- health failure rolls back ---
$files62 = $newFiles;
$files62['VERSION'] = "6.2.0\n";
$files62['index.php'] = "<?php echo 'broken release';\n";
$files62['assets/added62.js'] = "x\n";
[$zip62, $sums62] = make_release('6.2.0', $files62);
mock_github('6.2.0', $zip62, $sums62);
$GLOBALS['GH_UPDATE_HEALTH'] = fn() => 'simulated health failure';
$r = gh_update_apply(['expect_version' => '6.2.0']);
unset($GLOBALS['GH_UPDATE_HEALTH']);
ok(!$r['ok'] && $r['rolled_back'], 'health failure: rolled back');
ok(gh_update_current_version() === '6.1.0', 'rollback: version restored');
ok(str_contains((string)file_get_contents($root . '/index.php'), "'new'"), 'rollback: code restored');
ok(!is_file($root . '/assets/added62.js'), 'rollback: added file deleted');
ok(str_contains((string)file_get_contents($root . '/config.php'), 'keep-me'), 'rollback: config preserved');

// --- traversal zip rejected ---
$evil = $newFiles; $evil['VERSION'] = "6.3.0\n"; $evil['../evil.php'] = "<?php // evil\n";
[$zipEvil, $sumsEvil] = make_release('6.3.0', $evil);
mock_github('6.3.0', $zipEvil, $sumsEvil);
$r = gh_update_apply(['expect_version' => '6.3.0']);
ok(!$r['ok'] && str_contains($r['message'], 'unsafe path'), 'traversal zip rejected');
ok(!is_file($base . '/evil.php'), 'traversal: nothing written outside root');

// --- expect_version guard ---
mock_github('6.3.0', $zipBytes, $sums);
$r = gh_update_apply(['expect_version' => '9.9.9']);
ok(!$r['ok'] && str_contains($r['message'], 'changed since'), 'expect_version mismatch refused');

// --- signature required when key configured ---
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($key, $privPem);
$pubPem = openssl_pkey_get_details($key)['key'];
$GLOBALS['V6_UPDATE_CONFIG'] = ['update_public_key_pem' => $pubPem];
$files64 = $newFiles; $files64['VERSION'] = "6.4.0\n";
[$zip64, $sums64] = make_release('6.4.0', $files64);
mock_github('6.4.0', $zip64, $sums64); // no .sig asset
$r = gh_update_apply(['expect_version' => '6.4.0']);
ok(!$r['ok'] && str_contains($r['message'], 'no checksum signature'), 'unsigned release refused when key pinned');
openssl_sign($sums64, $sigRaw, $key, OPENSSL_ALGO_SHA256);
mock_github('6.4.0', $zip64, $sums64, base64_encode($sigRaw));
$r = gh_update_apply(['expect_version' => '6.4.0']);
ok($r['ok'] && gh_update_current_version() === '6.4.0', 'signed release applies');
unset($GLOBALS['V6_UPDATE_CONFIG']);

// --- webhook HMAC: mark only ---
$GLOBALS['GH_UPDATE_CONFIG']['github_update_webhook_secret'] = 'test-secret';
$payload = json_encode(['action' => 'published',
    'repository' => ['full_name' => 'MrAnkit007/hankosign'],
    'release' => ['tag_name' => 'v6.5.0']]);
[$st, $msg] = gh_update_webhook($payload, ['x-github-event' => 'release',
    'x-hub-signature-256' => 'sha256=' . hash_hmac('sha256', $payload, 'wrong')]);
ok($st === 401, 'webhook: bad HMAC rejected');
[$st, $msg] = gh_update_webhook($payload, ['x-github-event' => 'release',
    'x-hub-signature-256' => 'sha256=' . hash_hmac('sha256', $payload, 'test-secret')]);
ok($st === 200 && (gh_update_state()['available_version'] ?? '') === '6.5.0', 'webhook: marks available');
ok(gh_update_current_version() === '6.4.0', 'webhook: never applies');

// --- disabled = no contact ---
$GLOBALS['GH_UPDATE_CONFIG']['github_update_enabled'] = false;
$GLOBALS['GH_UPDATE_FETCHER'] = function () { throw new Exception('must not fetch'); };
$check = gh_update_check();
ok($check['status'] === 'disabled', 'disabled: no GitHub contact');

// cleanup
$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
@rmdir($base);

echo "\n$pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
