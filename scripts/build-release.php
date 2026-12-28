<?php
declare(strict_types=1);
/**
 * Build a HankoSign GitHub release: hankosign-<version>.zip + SHA256SUMS
 * (+ SHA256SUMS.sig when a signing key is given).
 *
 * Usage:
 *   php scripts/build-release.php 6.1.0 [path-to-ed25519-or-rsa-private-key.pem]
 *
 * Writes to dist/. The zip contains code only — never config.php, .env*,
 * storage/ or uploads/ (the updater also refuses to overwrite those).
 * Then: git tag v6.1.0, push, create the GitHub release from that tag and
 * attach both files. See docs/AUTO-UPDATE.md.
 */
$version = $argv[1] ?? '';
if (!preg_match('/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/', $version)) {
    fwrite(STDERR, "Usage: php scripts/build-release.php X.Y.Z [private-key.pem]\n");
    exit(1);
}
$root = dirname(__DIR__);
$dist = $root . '/dist';
if (!is_dir($dist)) mkdir($dist, 0755, true);

// Stamp VERSION so installed copies know what they are running.
file_put_contents($root . '/VERSION', $version . "\n");

$exclude = function (string $rel): bool {
    $base = basename($rel);
    if ($base === 'config.php' || str_starts_with($base, '.env')) return true;
    if (preg_match('#^(storage|uploads|\.git|dist|tests)(/|$)#', $rel)) return true;
    if (preg_match('/\.(sqlite3?|db|key|pem|p12|pfx|log)$/i', $base)) return true;
    // Internal working docs (checklists, audits, deployment notes) stay out
    // of the public release; only allowlisted public docs ship.
    if (str_starts_with($rel, 'docs/')) {
        $publicDocs = ['docs/API.md', 'docs/AUTO-UPDATE.md', 'docs/BRAND.md',
            'docs/STATE-MACHINES.md', 'docs/favicon.ico', 'docs/favicon.png',
            'docs/logo.svg', 'docs/logo.png', 'docs/logo-wordmark.svg',
            'docs/social-preview.png'];
        if (!in_array($rel, $publicDocs, true)) return true;
    }
    return false;
};

$zipName = 'hankosign-' . $version . '.zip';
$zipPath = $dist . '/' . $zipName;
@unlink($zipPath);
$zip = new ZipArchive();
if ($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::EXCL) !== true) {
    fwrite(STDERR, "Cannot create $zipPath\n"); exit(1);
}
$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::LEAVES_ONLY
);
$count = 0;
foreach ($it as $f) {
    if (!$f->isFile() || $f->isLink()) continue;
    $rel = str_replace('\\', '/', substr($f->getPathname(), strlen($root) + 1));
    if ($exclude($rel)) continue;
    $zip->addFile($f->getPathname(), $rel);
    $count++;
}
$zip->close();

$sums = hash_file('sha256', $zipPath) . '  ' . $zipName . "\n";
file_put_contents($dist . '/SHA256SUMS', $sums);
echo "Built dist/$zipName ($count files)\nSHA256SUMS:\n$sums";

$keyFile = $argv[2] ?? '';
if ($keyFile !== '') {
    $key = openssl_pkey_get_private((string)file_get_contents($keyFile));
    if ($key === false) { fwrite(STDERR, "Cannot load signing key\n"); exit(1); }
    $details = openssl_pkey_get_details($key);
    if (($details['type'] ?? -1) === OPENSSL_KEYTYPE_ED25519) {
        // openssl_sign needs the raw-message API for Ed25519 in PHP 8.3+;
        // fall back to sodium when available.
        $raw = null;
        if (function_exists('sodium_crypto_sign_detached')) {
            // Export PKCS8 DER and take the last 32 bytes as the seed.
            openssl_pkey_export($key, $pem);
            $der = base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem));
            $seed = substr($der, -32);
            $kp = sodium_crypto_sign_seed_keypair($seed);
            $sig = sodium_crypto_sign_detached($sums, sodium_crypto_sign_secretkey($kp));
            file_put_contents($dist . '/SHA256SUMS.sig', base64_encode($sig) . "\n");
            echo "Signed dist/SHA256SUMS.sig (Ed25519)\n";
        } else {
            fwrite(STDERR, "Ed25519 signing needs ext-sodium; sign SHA256SUMS manually.\n");
            exit(1);
        }
    } else {
        if (!openssl_sign($sums, $sig, $key, OPENSSL_ALGO_SHA256)) {
            fwrite(STDERR, "Signing failed\n"); exit(1);
        }
        file_put_contents($dist . '/SHA256SUMS.sig', base64_encode($sig) . "\n");
        echo "Signed dist/SHA256SUMS.sig\n";
    }
}
echo "Next: git tag v$version && git push origin v$version, then create the\n"
   . "GitHub release from that tag and attach dist/$zipName + dist/SHA256SUMS"
   . ($keyFile !== '' ? ' + dist/SHA256SUMS.sig' : '') . ".\n";
