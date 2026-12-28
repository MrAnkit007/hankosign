<?php
declare(strict_types=1);
/**
 * HankoSign shared-hosting v6 — SBOM generation + signed update checking.
 *
 * No dependencies beyond PHP 8.1+ core (hash/json/openssl; GMP only for the
 * pure-PHP Ed25519 fallback). Uses cfg()/e()/csrf_field() from lib.php when
 * present, but never requires them, so it can be unit-tested standalone.
 *
 * SECURITY INVARIANTS
 *  - SBOM never includes config.php, .env*, key/cert material, or anything
 *    under storage/ (signed PDFs, SQLite DB). Only code + licence files.
 *  - LEGACY update feed: superseded by GitHub Releases updates
 *    (github_update.php, docs/AUTO-UPDATE.md), which is the only update
 *    path Settings should show. The feed check below is kept only for
 *    installs that already configured update_feed_url, and for its
 *    signature verifier, which the GitHub updater reuses. It is OFF
 *    unless config update_feed_url is set. No phone-home by default, no
 *    telemetry, no auto-download, no auto-apply: a trusted result only
 *    *shows* the admin a download link + SHA-256 to verify manually.
 *  - An update is offered only if its manifest signature verifies against
 *    the configured public key. Unsigned / tampered / wrong-key manifests
 *    return status "untrusted" with download_url = null.
 *
 * Config keys (all optional; coordinator adds defaults to lib.php cfg()):
 *  'app_version'                  => '6.0.0'
 *  'update_feed_url'              => ''      // '' = disabled (default)
 *  'update_public_key_pem'        => ''      // PEM public key (Ed25519/RSA/EC)
 *  'update_public_key_file'       => ''      // ...or path to PEM file (preferred)
 *  'update_allow_http_loopback'   => false   // TEST ONLY: http://127.0.0.1 feeds
 *
 * Test seam: $GLOBALS['V6_UPDATE_CONFIG'] (array) overrides cfg() values.
 * Production code must never set it.
 */

// ---------------------------------------------------------------- helpers

function v6_sbom_config(): array {
    $c = [];
    if (function_exists('cfg')) {
        try { $c = cfg(); } catch (Throwable) { $c = []; }
    }
    if (!empty($GLOBALS['V6_UPDATE_CONFIG']) && is_array($GLOBALS['V6_UPDATE_CONFIG'])) {
        $c = array_merge($c, $GLOBALS['V6_UPDATE_CONFIG']);
    }
    return is_array($c) ? $c : [];
}

function v6_sbom_e($v): string {
    return function_exists('e')
        ? e($v)
        : htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// ------------------------------------------------- shared safe defaults
// Retention and session-timeout semantics live here because lib.php loads
// this file on every request and cron.php loads lib.php, so Settings and
// cron share one definition instead of drifting apart.

/** Warn in Settings when completed documents are deleted this quickly. */
const HANKOSIGN_RETENTION_WARN_DAYS = 30;

/**
 * Retention days from the stored setting. 0, empty, negative or
 * non-numeric all mean "keep forever": cron must never delete on those.
 * Only a value of 1 or more enables timer deletion.
 */
function hankosign_retention_days($raw): int {
    if ($raw === null) return 0;
    $raw = trim((string)$raw);
    if ($raw === '' || !is_numeric($raw)) return 0;
    return max(0, (int)$raw);
}

/** Plain-language warning for Settings, or null when no warning is due. */
function hankosign_retention_warning($raw): ?string {
    $days = hankosign_retention_days($raw);
    if ($days < 1 || $days >= HANKOSIGN_RETENTION_WARN_DAYS) return null;
    return 'Warning: completed documents are deleted after ' . $days
        . ($days === 1 ? ' day' : ' days')
        . '. That is less than ' . HANKOSIGN_RETENTION_WARN_DAYS
        . ' days, so signed documents and their audit records will be removed quickly. '
        . 'Set retention to 0 to keep completed documents forever.';
}

/** New-install session timeout: 8 hours of inactivity. */
const HANKOSIGN_SESSION_TIMEOUT_DEFAULT_MINUTES = 480;

/**
 * Session timeout minutes from the stored setting. An absent/empty
 * setting (new install, never saved) uses the 8-hour default; an
 * explicitly saved 0 still means "never" for installs that chose it,
 * and any positive value is used as saved.
 */
function hankosign_session_timeout_minutes($raw): int {
    if ($raw === null || trim((string)$raw) === '' || !is_numeric(trim((string)$raw))) {
        return HANKOSIGN_SESSION_TIMEOUT_DEFAULT_MINUTES;
    }
    return max(0, (int)trim((string)$raw));
}

function v6_app_version(): string {
    // VERSION file ships with the code and is stamped by the release
    // builder/updater, so it wins over a stale config app_version.
    $v = trim((string)@file_get_contents(__DIR__ . '/VERSION'));
    if ($v !== '') return $v;
    if (defined('HANKOSIGN_VERSION')) return (string)constant('HANKOSIGN_VERSION');
    if (defined('APP_VERSION')) return (string)constant('APP_VERSION');
    $v = trim((string)(v6_sbom_config()['app_version'] ?? ''));
    return $v !== '' ? $v : '6.0.0'; // fallback: v6 release line
}

/** Deterministic UUID (v5-shaped) from a seed string. */
function v6_sbom_uuid(string $seed): string {
    $h = hash('sha256', $seed);
    return sprintf('%s-%s-5%s-%s-%s',
        substr($h, 0, 8), substr($h, 8, 4), substr($h, 13, 3),
        dechex(0x8 | (hexdec($h[16]) & 0x3)) . substr($h, 17, 3),
        substr($h, 20, 12));
}

// ------------------------------------------------------------------- SBOM

/** Files/dirs that must never appear in an SBOM (secrets, user data). */
function v6_sbom_is_excluded(string $rel): bool {
    $rel = str_replace('\\', '/', $rel);
    $base = basename($rel);
    if (preg_match('#(^|/)(storage|\.git|node_modules)(/|$)#', $rel)) return true;
    if ($base === 'config.php' || str_starts_with($base, '.env')) return true;
    if (preg_match('/\.(sqlite3?|db|key|pem|p12|pfx|crt|cer|der|log)$/i', $base)) return true;
    if (preg_match('/(secret|credential|passwd|password)/i', $base)) return true;
    return false;
}

/**
 * Scan the app tree. Returns sorted list of
 * ['path'=>rel, 'sha256'=>hex, 'size'=>int, 'vendor'=>?string, 'licence'=>?string]
 * App files: *.php / *.css (plus root NOTICE/README licence docs).
 * Vendor files: everything under vendor/ except excluded names.
 * Symlinks are not followed.
 */
function v6_sbom_inventory(string $root): array {
    $root = rtrim($root, '/');
    $files = [];
    if (!is_dir($root)) return $files;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::LEAVES_ONLY
    );
    foreach ($it as $f) {
        if (!$f->isFile() || $f->isLink()) continue;
        $rel = str_replace('\\', '/', substr($f->getPathname(), strlen($root) + 1));
        if (v6_sbom_is_excluded($rel)) continue;
        $isVendor = str_starts_with($rel, 'vendor/');
        $ext = strtolower(pathinfo($rel, PATHINFO_EXTENSION));
        if (!$isVendor && !in_array($ext, ['php', 'css'], true)
            && !preg_match('#^(NOTICE|README|LICENSE|LICENCE)[^/]*$#i', $rel)) continue;
        $hash = @hash_file('sha256', $f->getPathname());
        if ($hash === false) continue;
        $vendor = null;
        if ($isVendor && preg_match('#^vendor/([^/]+)/#', $rel, $m)) $vendor = $m[1];
        $files[] = ['path' => $rel, 'sha256' => $hash, 'size' => (int)$f->getSize(),
                    'vendor' => $vendor, 'licence' => null];
    }
    usort($files, fn($a, $b) => strcmp($a['path'], $b['path']));

    // Licence detection: per-vendor licence file, else NOTICE.md for app code.
    $vendorLic = [];
    foreach ($files as $f) {
        if ($f['vendor'] !== null && preg_match('#^vendor/[^/]+/(licen[cs]e|copying)[^/]*$#i', $f['path'])) {
            $vendorLic[$f['vendor']] = v6_sbom_detect_licence((string)@file_get_contents($root . '/' . $f['path']));
        }
    }
    $appLic = null;
    if (is_file($root . '/NOTICE.md')) {
        $appLic = v6_sbom_detect_licence((string)@file_get_contents($root . '/NOTICE.md'));
    }
    foreach ($files as &$f) {
        $f['licence'] = $f['vendor'] !== null ? ($vendorLic[$f['vendor']] ?? null) : $appLic;
    }
    unset($f);
    return $files;
}

/** Best-effort SPDX licence id from licence text; null if not recognisable. */
function v6_sbom_detect_licence(string $text): ?string {
    if ($text === '') return null;
    if (preg_match('/Apache License\s+Version 2\.0/i', $text)) return 'Apache-2.0';
    if (preg_match('/GNU AFFERO GENERAL PUBLIC LICENSE\s+Version 3/i', $text)) return 'AGPL-3.0-only';
    if (preg_match('/GNU GENERAL PUBLIC LICENSE\s+Version 3/i', $text)) return 'GPL-3.0-only';
    if (preg_match('/GNU GENERAL PUBLIC LICENSE\s+Version 2/i', $text)) return 'GPL-2.0-only';
    if (preg_match('/GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3/i', $text)) return 'LGPL-3.0-only';
    if (preg_match('/Mozilla Public License Version 2\.0/i', $text)) return 'MPL-2.0';
    if (preg_match('/Redistribution and use in source and binary forms/i', $text)) {
        return preg_match('/Neither the name/i', $text) ? 'BSD-3-Clause' : 'BSD-2-Clause';
    }
    // Require the MIT conditions clause too: FPDF's shorter permissive text
    // (no copyright-notice condition) is NOT MIT and must stay NOASSERTION.
    if (preg_match('/Permission is hereby granted, free of charge/i', $text)
        && preg_match('/above copyright notice and this permission notice shall be included/i', $text)
        && preg_match('/THE SOFTWARE IS PROVIDED "AS IS"/i', $text)) return 'MIT';
    if (preg_match('/\bMIT License\b/i', $text) || preg_match('/MIT licensed/i', $text)) return 'MIT';
    if (preg_match('/Permission to use, copy, modify, and(?:\/or)? distribute this software/i', $text)) return 'ISC';
    return null; // e.g. FPDF's custom permissive text: reported as NOASSERTION/name only
}

/** Parse composer.lock packages (prod + dev flagged). [] if absent/invalid. */
function v6_sbom_composer_packages(string $root): array {
    $file = rtrim($root, '/') . '/composer.lock';
    if (!is_file($file)) return [];
    $data = json_decode((string)@file_get_contents($file), true);
    if (!is_array($data)) return [];
    $out = [];
    foreach (['packages' => false, 'packages-dev' => true] as $key => $dev) {
        foreach ((array)($data[$key] ?? []) as $p) {
            if (!is_array($p) || empty($p['name'])) continue;
            $out[] = [
                'name' => (string)$p['name'],
                'version' => (string)($p['version'] ?? ''),
                'licences' => array_values(array_filter(array_map('strval', (array)($p['license'] ?? [])))),
                'sha1' => (string)($p['dist']['shasum'] ?? ''),
                'dev' => $dev,
            ];
        }
    }
    usort($out, fn($a, $b) => strcmp($a['name'], $b['name']));
    return $out;
}

function v6_sbom_licence_list(?string $spdxId, ?string $fallbackName = null): array {
    if ($spdxId !== null && $spdxId !== '') return [['license' => ['id' => $spdxId]]];
    if ($fallbackName !== null && $fallbackName !== '') return [['license' => ['name' => $fallbackName]]];
    return [['license' => ['name' => 'NOASSERTION']]];
}

/**
 * CycloneDX 1.5 SBOM as a PHP array (json_encode it for the wire).
 * $opts: root (default app dir), timestamp (ISO-8601, for deterministic tests),
 *        app_name, version.
 * With composer.lock: library components come from the lock file and vendor/
 * file entries are omitted (the lock covers them); app files are still listed.
 * Without it: full file-hash inventory including vendor/.
 */
function v6_sbom_generate(array $opts = []): array {
    $root = (string)($opts['root'] ?? __DIR__);
    $version = (string)($opts['version'] ?? v6_app_version());
    $appName = (string)($opts['app_name'] ?? (v6_sbom_config()['app_name'] ?? 'HankoSign (shared hosting)'));
    $timestamp = (string)($opts['timestamp'] ?? gmdate('Y-m-d\TH:i:s\Z'));

    $packages = v6_sbom_composer_packages($root);
    $inventory = v6_sbom_inventory($root);
    $components = [];

    foreach ($packages as $p) {
        $c = [
            'type' => 'library',
            'bom-ref' => 'pkg:composer/' . $p['name'] . '@' . $p['version'],
            'name' => $p['name'],
            'version' => $p['version'],
            'purl' => 'pkg:composer/' . $p['name'] . '@' . $p['version'],
            'licenses' => $p['licences']
                ? array_map(fn($l) => ['license' => ['id' => $l]], $p['licences'])
                : v6_sbom_licence_list(null),
            'properties' => [['name' => 'hankosign:dev-dependency', 'value' => $p['dev'] ? 'true' : 'false']],
        ];
        if (preg_match('/^[0-9a-f]{40}$/i', $p['sha1'])) {
            $c['hashes'] = [['alg' => 'SHA-1', 'content' => strtolower($p['sha1'])]];
        }
        $components[] = $c;
    }

    foreach ($inventory as $f) {
        if ($packages && $f['vendor'] !== null) continue; // covered by composer.lock
        $components[] = [
            'type' => $f['vendor'] !== null ? 'library' : 'file',
            'bom-ref' => 'file:' . $f['path'],
            'name' => $f['path'],
            'hashes' => [['alg' => 'SHA-256', 'content' => $f['sha256']]],
            'licenses' => v6_sbom_licence_list($f['licence'],
                $f['vendor'] !== null ? 'See vendor/' . $f['vendor'] . ' licence file' : null),
            'properties' => [
                ['name' => 'hankosign:path', 'value' => $f['path']],
                ['name' => 'hankosign:size-bytes', 'value' => (string)$f['size']],
            ],
        ];
    }
    usort($components, fn($a, $b) => strcmp($a['bom-ref'], $b['bom-ref']));

    return [
        'bomFormat' => 'CycloneDX',
        'specVersion' => '1.5',
        'serialNumber' => 'urn:uuid:' . v6_sbom_uuid(json_encode(array_column($components, 'bom-ref')) . $version),
        'version' => 1,
        'metadata' => [
            'timestamp' => $timestamp,
            'tools' => [['vendor' => 'HankoSign', 'name' => 'v6_sbom_update', 'version' => $version]],
            'component' => [
                'type' => 'application',
                'bom-ref' => 'app:hankosign',
                'name' => $appName,
                'version' => $version,
                'licenses' => v6_sbom_licence_list('MIT'),
            ],
            'properties' => [
                ['name' => 'hankosign:inventory', 'value' => $packages ? 'composer.lock + app files' : 'file-hash inventory (no composer.lock)'],
                ['name' => 'hankosign:exclusions', 'value' => 'config.php, .env*, key material and storage/ are never included'],
            ],
        ],
        'components' => $components,
        'dependencies' => [[
            'ref' => 'app:hankosign',
            'dependsOn' => array_column($components, 'bom-ref'),
        ]],
    ];
}

/** SPDX 2.3 JSON SBOM as a PHP array. Same $opts as v6_sbom_generate(). */
function v6_sbom_spdx(array $opts = []): array {
    $root = (string)($opts['root'] ?? __DIR__);
    $version = (string)($opts['version'] ?? v6_app_version());
    $appName = (string)($opts['app_name'] ?? (v6_sbom_config()['app_name'] ?? 'HankoSign (shared hosting)'));
    $timestamp = (string)($opts['timestamp'] ?? gmdate('Y-m-d\TH:i:s\Z'));
    $packages = v6_sbom_composer_packages($root);
    $inventory = v6_sbom_inventory($root);

    $spdxPackages = [[
        'SPDXID' => 'SPDXRef-Package-HankoSign',
        'name' => $appName,
        'versionInfo' => $version,
        'downloadLocation' => 'NOASSERTION',
        'filesAnalyzed' => false,
        'licenseConcluded' => 'MIT',
        'licenseDeclared' => 'MIT',
        'copyrightText' => 'NOASSERTION',
    ]];
    $relationships = [[
        'spdxElementId' => 'SPDXRef-DOCUMENT',
        'relationshipType' => 'DESCRIBES',
        'relatedSpdxElement' => 'SPDXRef-Package-HankoSign',
    ]];
    foreach ($packages as $i => $p) {
        $id = 'SPDXRef-Package-' . preg_replace('/[^A-Za-z0-9.-]+/', '-', $p['name']);
        $spdxPackages[] = [
            'SPDXID' => $id,
            'name' => $p['name'],
            'versionInfo' => $p['version'],
            'downloadLocation' => 'NOASSERTION',
            'filesAnalyzed' => false,
            'licenseConcluded' => $p['licences'] ? implode(' AND ', $p['licences']) : 'NOASSERTION',
            'copyrightText' => 'NOASSERTION',
            'externalRefs' => [[
                'referenceCategory' => 'PACKAGE-MANAGER',
                'referenceType' => 'purl',
                'referenceLocator' => 'pkg:composer/' . $p['name'] . '@' . $p['version'],
            ]],
        ];
        // SPDX direction: "A DEPENDS_ON B"; "A DEV_DEPENDENCY_OF B" = A is a
        // dev dependency of B.
        $relationships[] = $p['dev']
            ? ['spdxElementId' => $id, 'relationshipType' => 'DEV_DEPENDENCY_OF',
               'relatedSpdxElement' => 'SPDXRef-Package-HankoSign']
            : ['spdxElementId' => 'SPDXRef-Package-HankoSign', 'relationshipType' => 'DEPENDS_ON',
               'relatedSpdxElement' => $id];
    }

    $files = [];
    foreach ($inventory as $f) {
        if ($packages && $f['vendor'] !== null) continue;
        $id = 'SPDXRef-File-' . substr(hash('sha256', $f['path']), 0, 16);
        $files[] = [
            'SPDXID' => $id,
            'fileName' => './' . $f['path'],
            'checksums' => [['algorithm' => 'SHA256', 'checksumValue' => $f['sha256']]],
            'fileTypes' => [str_ends_with($f['path'], '.css') ? 'OTHER' : 'SOURCE'],
            'licenseConcluded' => $f['licence'] ?? 'NOASSERTION',
            'licenseInfoInFiles' => [$f['licence'] ?? 'NOASSERTION'],
            'copyrightText' => 'NOASSERTION',
        ];
        $relationships[] = ['spdxElementId' => 'SPDXRef-Package-HankoSign',
            'relationshipType' => 'CONTAINS', 'relatedSpdxElement' => $id];
    }

    $seed = json_encode(array_column($inventory, 'path')) . $version;
    return [
        'spdxVersion' => 'SPDX-2.3',
        'dataLicense' => 'CC0-1.0',
        'SPDXID' => 'SPDXRef-DOCUMENT',
        'name' => 'hankosign-' . $version,
        'documentNamespace' => 'urn:hankosign:sbom:' . v6_sbom_uuid($seed),
        'creationInfo' => [
            'created' => $timestamp,
            'creators' => ['Tool: HankoSign-v6_sbom_update-' . $version],
        ],
        'packages' => $spdxPackages,
        'files' => $files,
        'relationships' => $relationships,
    ];
}

/** Pure header list for the download (testable without a web SAPI). */
function v6_sbom_download_headers(string $format): array {
    $format = strtolower(trim($format));
    if (!in_array($format, ['cyclonedx', 'spdx'], true)) {
        return ['status' => 400, 'headers' => ['Content-Type: application/json; charset=utf-8']];
    }
    $name = 'hankosign-' . v6_app_version() . '-sbom-' . $format . '.json';
    return ['status' => 200, 'headers' => [
        'Content-Type: application/json; charset=utf-8',
        'Content-Disposition: attachment; filename="' . $name . '"',
        'X-Content-Type-Options: nosniff',
        'Cache-Control: private, no-store',
    ]];
}

/**
 * Emit the SBOM download. Coordinator MUST require_admin() first and exit
 * after calling. Does not exit itself (so tests can capture output).
 */
function v6_sbom_handle_download(string $format): void {
    $h = v6_sbom_download_headers($format);
    if (!headers_sent()) {
        http_response_code($h['status']);
        foreach ($h['headers'] as $line) header($line);
    }
    if ($h['status'] !== 200) {
        echo json_encode(['error' => 'format must be cyclonedx or spdx']);
        return;
    }
    $doc = strtolower(trim($format)) === 'spdx' ? v6_sbom_spdx() : v6_sbom_generate();
    echo json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
}

function v6_sbom_admin_html(): string {
    $v = v6_sbom_e(v6_app_version());
    return '<div class="card"><h2>Software bill of materials (SBOM)</h2>'
        . '<p class="muted">Inventory of the code running on this server (app version ' . $v . '), '
        . 'with SHA-256 hashes and detected licences. Configuration, secrets and stored documents '
        . 'are never included. Give this file to whoever audits your supply chain.</p>'
        . '<p><a class="btn" href="index.php?page=sbom_download&amp;format=cyclonedx">Download CycloneDX 1.5 JSON</a> '
        . '<a class="btn btn-secondary" href="index.php?page=sbom_download&amp;format=spdx">Download SPDX 2.3 JSON</a></p></div>';
}

// ---------------------------------------------------------- update checking

/** Canonical JSON for signing: sorted keys, no whitespace, no signature field. */
function v6_update_canonical_manifest(array $manifest): string {
    unset($manifest['signature']);
    $sort = function ($v) use (&$sort) {
        if (!is_array($v)) return $v;
        if (!array_is_list($v)) ksort($v);
        return array_map($sort, $v);
    };
    return (string)json_encode($sort($manifest), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}

function v6_update_public_key(): ?string {
    $c = v6_sbom_config();
    $pem = trim((string)($c['update_public_key_pem'] ?? ''));
    if ($pem !== '') return $pem;
    $file = trim((string)($c['update_public_key_file'] ?? ''));
    if ($file !== '' && is_file($file)) {
        $data = trim((string)@file_get_contents($file));
        return $data !== '' ? $data : null;
    }
    return null;
}

/** Raw 32-byte Ed25519 key from a PEM SPKI key, or null if not Ed25519. */
function v6_update_ed25519_raw_key(string $pem): ?string {
    if (preg_match('/-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----/s', $pem, $m)) {
        $der = base64_decode(preg_replace('/\s+/', '', $m[1]), true);
        // SPKI prefix for Ed25519: 302a300506032b6570032100 || 32-byte key
        if ($der !== false && strlen($der) === 44
            && bin2hex(substr($der, 0, 12)) === '302a300506032b6570032100') {
            return substr($der, 12);
        }
        return null;
    }
    $raw = base64_decode(trim($pem), true); // bare base64 raw key convenience
    return ($raw !== false && strlen($raw) === 32) ? $raw : null;
}

/**
 * Ed25519 verification (RFC 8032). Order: libsodium, openssl_verify (future
 * PHP), then a pure-PHP GMP implementation — current PHP openssl cannot
 * verify Ed25519 and sodium is absent on some shared hosts.
 */
function v6_update_ed25519_verify(string $msg, string $sig, string $pubRaw): bool {
    if (strlen($sig) !== 64 || strlen($pubRaw) !== 32) return false;
    if (function_exists('sodium_crypto_sign_verify_detached')) {
        try { return sodium_crypto_sign_verify_detached($sig, $msg, $pubRaw); }
        catch (Throwable) { /* fall through */ }
    }
    if (!extension_loaded('gmp')) return false;
    try {
        return v6_ed25519_verify_gmp($msg, $sig, $pubRaw);
    } catch (Throwable) {
        return false;
    }
}

function v6_ed25519_verify_gmp(string $msg, string $sig, string $pubRaw): bool {
    $p = gmp_sub(gmp_pow(2, 255), 19);
    $mod = fn($a) => gmp_mod($a, $p);
    $inv = fn($a) => gmp_invert(gmp_mod($a, $p), $p);
    $d = $mod(gmp_mul(-121665, $inv(121666)));
    $I = gmp_powm(2, gmp_div_q(gmp_sub($p, 1), 4), $p);

    $decode = function (string $bytes) use ($p, $mod, $inv, $d, $I) {
        $b = $bytes; $b[31] = chr(ord($b[31]) & 0x7f); // y, sign bit cleared
        $y = gmp_import(strrev($b), 1, GMP_MSW_FIRST);
        $sign = (ord($bytes[31]) >> 7) & 1;
        if (gmp_cmp($y, $p) >= 0) return null;
        $y2 = $mod(gmp_mul($y, $y));
        $u = $mod(gmp_sub($y2, 1));
        $v = $mod(gmp_add(gmp_mul($d, $y2), 1));
        $x = $mod(gmp_mul($u, $inv($v)));
        $x = gmp_powm($x, gmp_div_q(gmp_add($p, 3), 8), $p);
        $check = $mod(gmp_sub(gmp_mul($v, $mod(gmp_mul($x, $x))), $u));
        if (gmp_cmp($check, 0) !== 0) {
            $x = $mod(gmp_mul($x, $I));
            $check = $mod(gmp_sub(gmp_mul($v, $mod(gmp_mul($x, $x))), $u));
            if (gmp_cmp($check, 0) !== 0) return null;
        }
        if ((int)gmp_mod($x, 2) !== $sign) $x = gmp_sub($p, $x);
        return [$x, $y];
    };
    $add = function (array $P, array $Q) use ($mod, $inv, $d) {
        $t = $mod(gmp_mul($d, $mod(gmp_mul($mod(gmp_mul($P[0], $Q[0])), $mod(gmp_mul($P[1], $Q[1]))))));
        $x = $mod(gmp_mul($mod(gmp_add(gmp_mul($P[0], $Q[1]), gmp_mul($Q[0], $P[1]))), $inv(gmp_add(1, $t))));
        $y = $mod(gmp_mul($mod(gmp_add(gmp_mul($P[1], $Q[1]), gmp_mul($P[0], $Q[0]))), $inv(gmp_sub(1, $t))));
        return [$x, $y];
    };
    $mul = function (array $P, $n) use ($add) {
        $R = [gmp_init(0), gmp_init(1)];
        while (gmp_cmp($n, 0) > 0) {
            if ((int)gmp_mod($n, 2) === 1) $R = $add($R, $P);
            $P = $add($P, $P);
            $n = gmp_div_q($n, 2);
        }
        return $R;
    };

    $A = $decode($pubRaw);
    $Rbytes = substr($sig, 0, 32);
    $R = $decode($Rbytes);
    if ($A === null || $R === null) return false;
    $S = gmp_import(strrev(substr($sig, 32)), 1, GMP_MSW_FIRST);
    $L = gmp_add(gmp_pow(2, 252), gmp_init('27742317777372353535851937790883648493'));
    if (gmp_cmp($S, $L) >= 0) return false;

    $By = $mod(gmp_mul(4, $inv(5)));
    $B = $decode(strrev(str_pad(gmp_export($By, 1, GMP_MSW_FIRST), 32, "\0", STR_PAD_LEFT)));
    // Base point x is even-negative convention: decode() above picks sign 0;
    // RFC 8032 base point has x with sign bit 0 in its encoding, so this is B.
    if ($B === null) return false;

    $h = hash('sha512', $Rbytes . $pubRaw . $msg, true);
    $k = gmp_import(strrev($h), 1, GMP_MSW_FIRST);
    $left = $mul($B, $S);
    $right = $add($R, $mul($A, $k));
    return gmp_cmp($left[0], $right[0]) === 0 && gmp_cmp($left[1], $right[1]) === 0;
}

/** Verify a manifest signature (base64) against the configured public key. */
function v6_update_verify_signature(string $signedBytes, string $sigB64, string $pubKey): bool {
    $sig = base64_decode(preg_replace('/\s+/', '', $sigB64), true);
    if ($sig === false || $sig === '') return false;
    $raw = v6_update_ed25519_raw_key($pubKey);
    if ($raw !== null) return v6_update_ed25519_verify($signedBytes, $sig, $raw);
    $key = @openssl_pkey_get_public($pubKey);
    if ($key === false) return false;
    $details = openssl_pkey_get_details($key);
    if (!in_array($details['type'] ?? -1, [OPENSSL_KEYTYPE_RSA, OPENSSL_KEYTYPE_EC], true)) return false;
    return @openssl_verify($signedBytes, $sig, $key, OPENSSL_ALGO_SHA256) === 1;
}

function v6_update_is_private_host(string $host): bool {
    $host = strtolower(trim($host, '[]'));
    if ($host === 'localhost' || str_ends_with($host, '.localhost')
        || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) return true;
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return filter_var($host, FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }
    return false; // DNS checked separately for the real fetcher
}

function v6_update_is_loopback(string $host): bool {
    $host = strtolower(trim($host, '[]'));
    return $host === 'localhost' || $host === '::1' || str_starts_with($host, '127.');
}

/** SSRF guard for feed/download URLs. Returns error string or null if OK. */
function v6_update_url_error(string $url, bool $allowHttpLoopback): ?string {
    $parts = parse_url($url);
    if (!$parts || empty($parts['host']) || empty($parts['scheme'])) return 'URL is not valid.';
    if (!empty($parts['user']) || !empty($parts['pass'])) return 'URL must not contain credentials.';
    $scheme = strtolower($parts['scheme']);
    $host = (string)$parts['host'];
    if ($scheme === 'http' && $allowHttpLoopback && v6_update_is_loopback($host)) return null;
    if ($scheme !== 'https') return 'Only https URLs are allowed.';
    if (v6_update_is_private_host($host)) return 'URL host is private or reserved.';
    return null;
}

/**
 * Default fetcher: https GET, TLS verified, 10s timeout, 1 MiB cap, no
 * redirect following (the caller re-validates each redirect target).
 * Returns ['status'=>int,'body'=>string,'location'=>?string] or false.
 */
function v6_update_default_fetch(string $url) {
    // Resolve-and-check for DNS names (basic anti-rebinding; a determined
    // attacker can still race DNS — the signature check is the real guard).
    $host = (string)parse_url($url, PHP_URL_HOST);
    if (!filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) && !v6_update_is_loopback($host)) {
        $ips = @gethostbynamel($host) ?: [];
        foreach ($ips as $ip) {
            if (v6_update_is_private_host($ip)) return false;
        }
    }
    $ctx = stream_context_create([
        'http' => ['method' => 'GET', 'timeout' => 10, 'follow_location' => 0,
                   'ignore_errors' => true,
                   'header' => "Accept: application/json\r\nUser-Agent: HankoSign-update-check\r\n"],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
    ]);
    $fp = @fopen($url, 'rb', false, $ctx);
    if ($fp === false) return false;
    $body = stream_get_contents($fp, 1048577);
    $meta = stream_get_meta_data($fp);
    fclose($fp);
    if ($body === false || strlen($body) > 1048576) return false;
    $status = 0; $location = null;
    foreach ((array)($meta['wrapper_data'] ?? []) as $line) {
        if (preg_match('#^HTTP/\S+ (\d{3})#', (string)$line, $m)) $status = (int)$m[1];
        if (preg_match('/^Location:\s*(.+)$/i', (string)$line, $m)) $location = trim($m[1]);
    }
    return ['status' => $status, 'body' => $body, 'location' => $location];
}

/** Fetch with redirect re-validation (max 3 hops, each SSRF-checked). */
function v6_update_fetch(callable $fetcher, string $url, bool $allowHttpLoopback) {
    for ($hop = 0; $hop <= 3; $hop++) {
        if (($err = v6_update_url_error($url, $allowHttpLoopback)) !== null) {
            return ['error' => $err];
        }
        $res = $fetcher($url);
        if (is_string($res)) $res = ['status' => 200, 'body' => $res, 'location' => null];
        if (!is_array($res) || !isset($res['body'])) return ['error' => 'Fetch failed.'];
        $status = (int)($res['status'] ?? 200);
        if (in_array($status, [301, 302, 303, 307, 308], true) && !empty($res['location'])) {
            $url = v6_update_resolve_url($url, (string)$res['location']);
            continue;
        }
        if ($status < 200 || $status >= 300) return ['error' => 'Feed returned HTTP ' . $status . '.'];
        if (strlen((string)$res['body']) > 1048576) return ['error' => 'Feed response too large.'];
        return ['body' => (string)$res['body']];
    }
    return ['error' => 'Too many redirects.'];
}

function v6_update_resolve_url(string $base, string $loc): string {
    if (preg_match('#^[a-z][a-z0-9+.-]*://#i', $loc)) return $loc;
    $p = parse_url($base);
    if (str_starts_with($loc, '//')) return $p['scheme'] . ':' . $loc;
    if (str_starts_with($loc, '/')) {
        return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '') . $loc;
    }
    $dir = preg_replace('#/[^/]*$#', '/', (string)($p['path'] ?? '/'));
    return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '') . $dir . $loc;
}

/**
 * Check for an update. NEVER downloads or applies code.
 * $fetcher: callable(string $url): string|array|false (test seam).
 * Returns [status, current_version, latest_version, released, changelog_url,
 *          download_url, sha256, notes, message, checked_at, feed_host]
 * status: disabled|up_to_date|update_available|error|untrusted
 * download_url/sha256 are non-null ONLY for a signature-verified manifest.
 */
function v6_update_check(?callable $fetcher = null): array {
    $c = v6_sbom_config();
    $current = v6_app_version();
    $base = ['status' => 'error', 'current_version' => $current, 'latest_version' => null,
             'released' => null, 'changelog_url' => null, 'download_url' => null,
             'sha256' => null, 'notes' => null, 'message' => '',
             'checked_at' => gmdate('Y-m-d\TH:i:s\Z'), 'feed_host' => null];

    $feed = trim((string)($c['update_feed_url'] ?? ''));
    if ($feed === '') {
        return array_merge($base, ['status' => 'disabled',
            'message' => 'The legacy update feed is off and superseded by GitHub updates. '
                       . 'Nothing was contacted.']);
    }
    $allowLoop = !empty($c['update_allow_http_loopback']);
    $base['feed_host'] = (string)(parse_url($feed, PHP_URL_HOST) ?? '');
    if (($err = v6_update_url_error($feed, $allowLoop)) !== null) {
        return array_merge($base, ['message' => 'Update feed URL rejected: ' . $err]);
    }
    $pubKey = v6_update_public_key();
    if ($pubKey === null) {
        return array_merge($base, ['status' => 'untrusted',
            'message' => 'No update public key configured (update_public_key_pem / update_public_key_file). '
                       . 'Refusing to trust any manifest.']);
    }

    $fetcher ??= 'v6_update_default_fetch';
    $res = v6_update_fetch($fetcher, $feed, $allowLoop);
    if (isset($res['error'])) return array_merge($base, ['message' => $res['error']]);
    $raw = $res['body'];
    $manifest = json_decode($raw, true);
    if (!is_array($manifest) || empty($manifest['version'])) {
        return array_merge($base, ['message' => 'Feed did not return a valid update manifest.']);
    }

    // Signature: embedded "signature" field (over canonical JSON without it),
    // else detached <feed>.sig (base64, over the exact manifest bytes; the
    // canonical form is also accepted so publishers can sign either way).
    $sigB64 = isset($manifest['signature']) ? (string)$manifest['signature'] : null;
    $signedCandidates = [];
    if ($sigB64 !== null && $sigB64 !== '') {
        $signedCandidates[] = v6_update_canonical_manifest($manifest);
    } else {
        $sigRes = v6_update_fetch($fetcher, $feed . '.sig', $allowLoop);
        if (isset($sigRes['error'])) {
            return array_merge($base, ['status' => 'untrusted',
                'message' => 'Manifest has no signature and ' . $base['feed_host'] . ' served no detached signature. Rejected.']);
        }
        $sigB64 = trim($sigRes['body']);
        $signedCandidates = [$raw, v6_update_canonical_manifest($manifest)];
    }
    $verified = false;
    foreach (array_unique($signedCandidates) as $bytes) {
        if (v6_update_verify_signature($bytes, (string)$sigB64, $pubKey)) { $verified = true; break; }
    }
    if (!$verified) {
        return array_merge($base, ['status' => 'untrusted',
            'latest_version' => (string)$manifest['version'],
            'message' => 'Manifest signature did not verify against the configured public key. '
                       . 'Rejected — no download offered.']);
    }

    // Trusted from here. Validate fields before offering anything.
    $latest = trim((string)$manifest['version']);
    if (!preg_match('/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/', $latest)) {
        return array_merge($base, ['message' => 'Manifest version is not a valid version number.']);
    }
    $download = trim((string)($manifest['download_url'] ?? ''));
    $sha = strtolower(trim((string)($manifest['sha256'] ?? '')));
    $changelog = trim((string)($manifest['changelog_url'] ?? ''));
    $out = array_merge($base, [
        'latest_version' => $latest,
        'released' => isset($manifest['released']) ? (string)$manifest['released'] : null,
        'notes' => isset($manifest['notes']) ? (string)$manifest['notes'] : null,
        'changelog_url' => ($changelog !== '' && v6_update_url_error($changelog, $allowLoop) === null)
            ? $changelog : null,
    ]);
    if (version_compare($latest, $current, '<=')) {
        return array_merge($out, ['status' => 'up_to_date',
            'message' => 'Version ' . $current . ' is current (feed offers ' . $latest . ').']);
    }
    if ($download === '' || v6_update_url_error($download, $allowLoop) !== null
        || !preg_match('/^[0-9a-f]{64}$/', $sha)) {
        return array_merge($out, ['message' => 'Signed manifest lacks a valid https download_url / sha256. Not offered.']);
    }
    return array_merge($out, ['status' => 'update_available',
        'download_url' => $download, 'sha256' => $sha,
        'message' => 'Version ' . $latest . ' is available. Download it manually, verify the SHA-256, '
                   . 'back up, then upload the files — nothing is installed automatically.']);
}

/**
 * Legacy feed status. 'superseded' is always true: GitHub Releases
 * (gh_update_status() in github_update.php) is the supported update
 * path, and Settings must show that one section only.
 */
function v6_update_legacy_status(): array {
    $feed = trim((string)(v6_sbom_config()['update_feed_url'] ?? ''));
    return [
        'superseded' => true,
        'enabled' => $feed !== '',
        'feed_host' => $feed !== '' ? (string)(parse_url($feed, PHP_URL_HOST) ?? '') : null,
        'signature_key_configured' => v6_update_public_key() !== null,
        'current_version' => v6_app_version(),
    ];
}

/**
 * Legacy feed card, kept only so an install that already configured
 * update_feed_url can still check it. Settings and the Updates page
 * should NOT render this next to gh_update_admin_html(): two update
 * sections read as a contradiction. When the feed is off (the default)
 * this says so plainly and offers no button.
 */
function v6_update_admin_html(?array $result = null): string {
    $legacy = v6_update_legacy_status();
    $host = (string)($legacy['feed_host'] ?? '');
    $keySet = $legacy['signature_key_configured'];
    $html = '<div class="card"><h2>Legacy update feed (superseded)</h2>'
        . '<p>Current version: <strong>' . v6_sbom_e(v6_app_version()) . '</strong></p>'
        . '<p class="muted">Superseded by GitHub updates above; this legacy feed is not '
        . 'the update path for this install. Legacy feed: ' . (!$legacy['enabled']
            ? 'off, and it should stay off. Updates are checked and installed from the '
              . 'GitHub updates section.'
            : 'configured (' . v6_sbom_e($host) . '), checked only when you press the button. '
              . 'Signature key: ' . ($keySet ? 'configured.' : 'NOT configured, so checks will be refused.'))
        . ' Nothing is downloaded or installed automatically from this feed.</p>';
    if ($result !== null) {
        $status = (string)($result['status'] ?? 'error');
        $cls = $status === 'update_available' ? 'flash' : (in_array($status, ['error', 'untrusted'], true) ? 'err' : 'muted');
        $html .= '<p class="' . $cls . '">' . v6_sbom_e($result['message'] ?? '') . '</p>';
        if ($status === 'update_available' && !empty($result['download_url'])) {
            $html .= '<p><a class="btn" href="' . v6_sbom_e($result['download_url']) . '" rel="noopener noreferrer">'
                . 'Download version ' . v6_sbom_e($result['latest_version'] ?? '') . '</a></p>'
                . '<p class="muted">Expected SHA-256: <code>' . v6_sbom_e($result['sha256'] ?? '') . '</code>'
                . (!empty($result['released']) ? ' &middot; released ' . v6_sbom_e($result['released']) : '')
                . (!empty($result['changelog_url'])
                    ? ' &middot; <a href="' . v6_sbom_e($result['changelog_url']) . '" rel="noopener noreferrer">Changelog</a>' : '')
                . '</p>';
            if (!empty($result['notes'])) $html .= '<p>' . v6_sbom_e($result['notes']) . '</p>';
        }
    }
    if ($legacy['enabled']) {
        $html .= '<form method="post" action="index.php?page=update_check">'
            . (function_exists('csrf_field') ? csrf_field() : '')
            . '<button type="submit" class="btn btn-secondary">Check legacy feed</button></form>';
    }
    return $html . '</div>';
}
