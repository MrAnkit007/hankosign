<?php
declare(strict_types=1);
/**
 * Standalone tests: php swarm-v6/test_sbom_update.php
 * Prints PASS/FAIL counts, exit 0 only if all pass. No network, no DB.
 * Defines cfg()/e()/csrf_field() stubs the way lib.php provides them.
 */
$GLOBALS['V6_UPDATE_CONFIG'] = [];
function cfg(): array { return $GLOBALS['V6_UPDATE_CONFIG']; }
function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf_field(): string { return '<input type="hidden" name="csrf" value="test-token">'; }

require __DIR__ . '/../../v6_sbom_update.php';

$pass = 0; $fail = 0;
function check(string $name, bool $ok, string $extra = ''): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "PASS  $name\n"; }
    else { $fail++; echo "FAIL  $name" . ($extra !== '' ? "  ($extra)" : '') . "\n"; }
}
function setcfg(array $c): void { $GLOBALS['V6_UPDATE_CONFIG'] = $c; }

// ------------------------------------------------------------- SBOM fixture
$root = sys_get_temp_dir() . '/v6sbom_' . bin2hex(random_bytes(4));
mkdir("$root/vendor/acme", 0777, true);
mkdir("$root/storage", 0777, true);
file_put_contents("$root/index.php", "<?php echo 1;\n");
file_put_contents("$root/theme.css", "body{}\n");
file_put_contents("$root/config.php", "<?php return ['db_pass'=>'TOPSECRET'];\n");
file_put_contents("$root/.env", "SECRET=TOPSECRET\n");
file_put_contents("$root/storage/app.sqlite", "TOPSECRET");
file_put_contents("$root/storage/signed.pdf", "TOPSECRET");
file_put_contents("$root/signing.key", "TOPSECRET");
file_put_contents("$root/NOTICE.md", "This port's own code is MIT licensed.\n");
file_put_contents("$root/vendor/acme/lib.php", "<?php // acme\n");
file_put_contents("$root/vendor/acme/LICENSE.txt",
    "The MIT License (MIT)\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\n"
    . "of this software. The above copyright notice and this permission notice shall be included in all copies.\n"
    . "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND.\n");

$opts = ['root' => $root, 'timestamp' => '2026-12-12T00:00:00Z', 'version' => '6.0.0'];
$sbom = v6_sbom_generate($opts);
$names = array_column($sbom['components'], 'name');
check('cyclonedx format/spec', $sbom['bomFormat'] === 'CycloneDX' && $sbom['specVersion'] === '1.5');
check('cyclonedx metadata tool+timestamp+version',
    ($sbom['metadata']['timestamp'] ?? '') === '2026-12-12T00:00:00Z'
    && ($sbom['metadata']['component']['version'] ?? '') === '6.0.0'
    && !empty($sbom['metadata']['tools']));
check('sbom includes app php+css', in_array('index.php', $names, true) && in_array('theme.css', $names, true));
check('sbom includes vendor file as library', in_array('vendor/acme/lib.php', $names, true));
$byName = array_column($sbom['components'], null, 'name');
check('vendor licence detected MIT',
    ($byName['vendor/acme/lib.php']['licenses'][0]['license']['id'] ?? '') === 'MIT');
check('hashes are sha256 of file contents',
    ($byName['index.php']['hashes'][0]['alg'] ?? '') === 'SHA-256'
    && ($byName['index.php']['hashes'][0]['content'] ?? '') === hash_file('sha256', "$root/index.php"));
check('sbom excludes config.php/.env/storage/key',
    !in_array('config.php', $names, true) && !in_array('.env', $names, true)
    && !in_array('signing.key', $names, true)
    && !array_filter($names, fn($n) => str_starts_with($n, 'storage/')));
check('sbom json contains no secret value', !str_contains(json_encode($sbom), 'TOPSECRET'));
$refs = array_column($sbom['components'], 'bom-ref');
$sorted = $refs; sort($sorted, SORT_STRING);
check('deterministic ordering', $refs === $sorted && v6_sbom_generate($opts) === $sbom);

// composer.lock path
file_put_contents("$root/composer.lock", json_encode(['packages' => [[
    'name' => 'acme/lib', 'version' => '1.2.3', 'license' => ['MIT'],
    'dist' => ['shasum' => str_repeat('a', 40)],
]], 'packages-dev' => []]));
$sbom2 = v6_sbom_generate($opts);
$names2 = array_column($sbom2['components'], 'name');
check('composer.lock package component + purl',
    in_array('acme/lib', $names2, true)
    && str_contains(json_encode($sbom2, JSON_UNESCAPED_SLASHES), 'pkg:composer/acme/lib@1.2.3'));
check('composer.lock replaces vendor file inventory',
    !in_array('vendor/acme/lib.php', $names2, true) && in_array('index.php', $names2, true));
unlink("$root/composer.lock");

// SPDX
$spdx = v6_sbom_spdx($opts);
check('spdx 2.3 structure',
    $spdx['spdxVersion'] === 'SPDX-2.3' && $spdx['SPDXID'] === 'SPDXRef-DOCUMENT'
    && $spdx['dataLicense'] === 'CC0-1.0' && !empty($spdx['documentNamespace'])
    && ($spdx['creationInfo']['created'] ?? '') === '2026-12-12T00:00:00Z');
$spdxNames = array_column($spdx['files'], 'fileName');
check('spdx files + checksums, no secrets',
    in_array('./index.php', $spdxNames, true)
    && ($spdx['files'][0]['checksums'][0]['algorithm'] ?? '') === 'SHA256'
    && !str_contains(json_encode($spdx), 'TOPSECRET')
    && !array_filter($spdxNames, fn($n) => str_contains($n, 'config.php') || str_contains($n, 'storage/')));
check('spdx relationships describe/contains',
    array_filter($spdx['relationships'], fn($r) => $r['relationshipType'] === 'DESCRIBES') !== []
    && array_filter($spdx['relationships'], fn($r) => $r['relationshipType'] === 'CONTAINS') !== []);

// Real app tree smoke test (no config.php exists there, but storage/ does)
$real = v6_sbom_generate(['timestamp' => '2026-12-12T00:00:00Z']);
$realNames = array_column($real['components'], 'name');
check('real app sbom: vendor + css present, storage absent',
    in_array('theme.css', $realNames, true)
    && in_array('vendor/fpdi/LICENSE.txt', $realNames, true)
    && !array_filter($realNames, fn($n) => str_starts_with($n, 'storage/') || $n === 'config.php'));

// Download handler (headers via pure helper; body via output buffering)
$h = v6_sbom_download_headers('cyclonedx');
check('download headers cyclonedx',
    $h['status'] === 200
    && in_array('Content-Type: application/json; charset=utf-8', $h['headers'], true)
    && (bool)array_filter($h['headers'], fn($l) => str_contains($l, 'attachment; filename="hankosign-'))
    && in_array('X-Content-Type-Options: nosniff', $h['headers'], true));
check('download headers bad format = 400', v6_sbom_download_headers('yaml')['status'] === 400);
ob_start(); v6_sbom_handle_download('spdx'); $body = ob_get_clean();
$decoded = json_decode((string)$body, true);
check('download handler emits spdx json body', ($decoded['spdxVersion'] ?? '') === 'SPDX-2.3');
ob_start(); v6_sbom_handle_download('nope'); $body = ob_get_clean();
check('download handler bad format emits error json', isset(json_decode((string)$body, true)['error']));

// Admin HTML
$html = v6_sbom_admin_html();
check('sbom admin html links both formats',
    str_contains($html, 'page=sbom_download&amp;format=cyclonedx')
    && str_contains($html, 'page=sbom_download&amp;format=spdx'));

// ------------------------------------------------------------ update checks
// Keypair: Ed25519 via sodium if present, else RSA-2048 (PHP openssl cannot
// generate/verify Ed25519; module verifies Ed25519 via sodium/GMP fallback).
$ed = function_exists('sodium_crypto_sign_keypair');
if ($ed) {
    $kp = sodium_crypto_sign_keypair();
    $priv = sodium_crypto_sign_secretkey($kp);
    $pubRaw = sodium_crypto_sign_publickey($kp);
    $pubPem = "-----BEGIN PUBLIC KEY-----\n"
        . chunk_split(base64_encode(hex2bin('302a300506032b6570032100') . $pubRaw), 64, "\n")
        . "-----END PUBLIC KEY-----\n";
    $sign = fn(string $msg): string => base64_encode(sodium_crypto_sign_detached($msg, $priv));
    echo "INFO  signing with Ed25519 (sodium)\n";
} else {
    $k = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_export($k, $priv);
    $pubPem = openssl_pkey_get_details($k)['key'];
    $sign = function (string $msg) use ($priv): string {
        openssl_sign($msg, $sig, $priv, OPENSSL_ALGO_SHA256);
        return base64_encode($sig);
    };
    echo "INFO  signing with RSA-2048 (no sodium for Ed25519 keygen)\n";
}
// Wrong keypair (same algorithm family)
if ($ed) {
    $kp2 = sodium_crypto_sign_keypair();
    $wrongPub = "-----BEGIN PUBLIC KEY-----\n"
        . chunk_split(base64_encode(hex2bin('302a300506032b6570032100') . sodium_crypto_sign_publickey($kp2)), 64, "\n")
        . "-----END PUBLIC KEY-----\n";
} else {
    $k2 = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $wrongPub = openssl_pkey_get_details($k2)['key'];
}

// RFC 8032 TEST 1 vector proves the pure-PHP Ed25519 verifier regardless.
check('ed25519 rfc8032 vector verifies', v6_update_ed25519_verify('',
    hex2bin('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555'
           . 'fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
    hex2bin('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')));
check('ed25519 rfc8032 tampered msg rejected', !v6_update_ed25519_verify('x',
    hex2bin('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555'
           . 'fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
    hex2bin('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')));

$feed = 'https://updates.example.com/hankosign.json';
// VERSION file is the real current version (config app_version may be
// stale), so the offered update must be newer than it.
$curVer = v6_app_version();
$nextVer = ((int)explode('.', $curVer)[0] + 1) . '.0.0';
setcfg(['app_version' => '0.0.1']);
check('VERSION file wins over stale config app_version', v6_app_version() === $curVer && $curVer !== '0.0.1');
$manifest = [
    'version' => $nextVer, 'released' => '2027-01-15',
    'changelog_url' => 'https://example.com/changelog',
    'download_url' => 'https://example.com/hankosign-' . $nextVer . '.zip',
    'sha256' => str_repeat('b', 64), 'notes' => 'Bug fixes.',
];
$signedManifest = $manifest + ['signature' => $sign(v6_update_canonical_manifest($manifest))];
$fetcherFor = function (array $routes, ?int &$calls = null): callable {
    return function (string $url) use ($routes, &$calls) {
        $calls = ($calls ?? 0) + 1;
        return $routes[$url] ?? ['status' => 404, 'body' => 'not found'];
    };
};

// 1. Disabled by default: fetcher must not be called.
setcfg(['app_version' => '6.0.0']);
$calls = 0;
$r = v6_update_check($fetcherFor([], $calls));
check('disabled by default, fetcher not called', $r['status'] === 'disabled' && $calls === 0 && $r['download_url'] === null);

// 2. Update available, embedded signature.
setcfg(['app_version' => '6.0.0', 'update_feed_url' => $feed, 'update_public_key_pem' => $pubPem]);
$r = v6_update_check($fetcherFor([$feed => json_encode($signedManifest)]));
check('update available with valid signature',
    $r['status'] === 'update_available' && $r['latest_version'] === $nextVer
    && $r['download_url'] === $manifest['download_url'] && $r['sha256'] === $manifest['sha256'],
    json_encode($r));

// 3. Detached .sig over exact bytes.
$rawManifest = json_encode($manifest, JSON_PRETTY_PRINT);
$r = v6_update_check($fetcherFor([$feed => $rawManifest, $feed . '.sig' => $sign($rawManifest)]));
check('update available with detached .sig', $r['status'] === 'update_available', json_encode($r));

// 4. Up to date.
$old = $manifest; $old['version'] = $curVer;
$oldSigned = $old + ['signature' => $sign(v6_update_canonical_manifest($old))];
$r = v6_update_check($fetcherFor([$feed => json_encode($oldSigned)]));
check('up to date', $r['status'] === 'up_to_date' && $r['download_url'] === null);

// 5. Tampered manifest (version bumped after signing) rejected.
$tampered = $signedManifest; $tampered['version'] = '9.9.9';
$r = v6_update_check($fetcherFor([$feed => json_encode($tampered)]));
check('tampered manifest untrusted, no download', $r['status'] === 'untrusted' && $r['download_url'] === null);

// 6. Unsigned (no signature field, .sig 404) rejected.
$r = v6_update_check($fetcherFor([$feed => json_encode($manifest)]));
check('unsigned manifest untrusted', $r['status'] === 'untrusted' && $r['download_url'] === null);

// 7. Wrong key rejected.
setcfg(['app_version' => '6.0.0', 'update_feed_url' => $feed, 'update_public_key_pem' => $wrongPub]);
$r = v6_update_check($fetcherFor([$feed => json_encode($signedManifest)]));
check('wrong key untrusted', $r['status'] === 'untrusted' && $r['download_url'] === null);

// 8. No public key configured: refuse before fetching.
setcfg(['app_version' => '6.0.0', 'update_feed_url' => $feed]);
$calls = 0;
$r = v6_update_check($fetcherFor([$feed => json_encode($signedManifest)], $calls));
check('no key configured untrusted, fetcher not called', $r['status'] === 'untrusted' && $calls === 0);

// 9. SSRF guards.
setcfg(['app_version' => '6.0.0', 'update_feed_url' => 'http://updates.example.com/x.json',
        'update_public_key_pem' => $pubPem]);
$calls = 0;
$r = v6_update_check($fetcherFor([], $calls));
check('http feed rejected', $r['status'] === 'error' && $calls === 0);
setcfg(['app_version' => '6.0.0', 'update_feed_url' => 'https://169.254.169.254/latest/meta-data',
        'update_public_key_pem' => $pubPem]);
$r = v6_update_check($fetcherFor([], $calls));
check('private-IP feed rejected', $r['status'] === 'error' && $calls === 0);
setcfg(['app_version' => '6.0.0', 'update_feed_url' => 'https://10.0.0.5/x.json',
        'update_public_key_pem' => $pubPem]);
$r = v6_update_check($fetcherFor([], $calls));
check('rfc1918 feed rejected', $r['status'] === 'error' && $calls === 0);

// 10. Redirect to private IP rejected.
setcfg(['app_version' => '6.0.0', 'update_feed_url' => $feed, 'update_public_key_pem' => $pubPem]);
$r = v6_update_check($fetcherFor([$feed => ['status' => 302, 'body' => '',
    'location' => 'https://127.0.0.1/admin']]));
check('redirect to private rejected', $r['status'] === 'error' && $r['download_url'] === null);

// 11. Fetch failure / garbage manifest.
$r = v6_update_check(fn($u) => false);
check('fetch failure is error', $r['status'] === 'error');
$r = v6_update_check($fetcherFor([$feed => 'not json']));
check('garbage manifest is error', $r['status'] === 'error');

// 12. Signed but download_url is http: not offered.
$badDl = $manifest; $badDl['download_url'] = 'http://example.com/x.zip';
$badDlSigned = $badDl + ['signature' => $sign(v6_update_canonical_manifest($badDl))];
$r = v6_update_check($fetcherFor([$feed => json_encode($badDlSigned)]));
check('signed http download_url not offered', $r['status'] === 'error' && $r['download_url'] === null);

// 13. Public key from file.
$keyFile = "$root/update.pub";
file_put_contents($keyFile, $pubPem);
setcfg(['app_version' => '6.0.0', 'update_feed_url' => $feed, 'update_public_key_file' => $keyFile]);
$r = v6_update_check($fetcherFor([$feed => json_encode($signedManifest)]));
check('public key from file works', $r['status'] === 'update_available');

// 14. Admin HTML: escaping, csrf, form, no download link when untrusted.
setcfg(['app_version' => '6.0.0<script>', 'update_feed_url' => $feed, 'update_public_key_pem' => $pubPem]);
$html = v6_update_admin_html(['status' => 'untrusted', 'message' => 'bad <b>sig</b>', 'download_url' => null]);
check('update admin html escaped + csrf + form',
    !str_contains($html, '<script>') && !str_contains($html, '<b>sig</b>')
    && str_contains($html, '&lt;b&gt;sig&lt;/b&gt;')
    && str_contains($html, 'name="csrf"') && str_contains($html, 'page=update_check')
    && !str_contains($html, 'Download version'));
setcfg(['app_version' => '6.0.0']);
$html = v6_update_admin_html();
check('update admin html shows off by default', str_contains($html, 'off') && str_contains($html, $curVer));

// Cleanup fixture
$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname()); }
rmdir($root);

echo "\n$pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
