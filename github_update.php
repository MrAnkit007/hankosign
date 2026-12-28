<?php
declare(strict_types=1);
/**
 * HankoSign — secure GitHub Releases auto-update.
 *
 * Threat model summary (full version: docs/AUTO-UPDATE.md):
 *  - Code is only ever taken from GitHub *Releases* (tags) of the one
 *    configured owner/repo — never a branch, never an arbitrary URL.
 *  - The release zip must match the SHA-256 published in the release's
 *    checksum asset (SHA256SUMS / *.sha256). Mismatch = abort, nothing
 *    extracted. If an update public key is configured, the checksum file
 *    must also carry a valid detached signature (SHA256SUMS.sig, base64)
 *    verified with the existing v6 verifier (Ed25519/RSA/EC).
 *  - All network traffic is HTTPS with TLS verification to an allowlist
 *    of GitHub hosts. The optional API token is only ever sent to
 *    api.github.com, never across a redirect.
 *  - Applying is admin-triggered (CSRF + password re-auth in index.php)
 *    or, only if the admin explicitly enabled it, by the daily cron.
 *    The webhook can only *mark* an update available; it never applies.
 *  - config.php, .env*, storage/ and uploads/ are never overwritten,
 *    even if a (compromised) release zip contains them. Zip entries
 *    with traversal, absolute paths or symlinks abort the update.
 *  - Before swapping, current code is zipped to storage/update/backups
 *    (last 3 kept). Files are staged, syntax-checked, then copied over;
 *    a health check runs afterwards and any failure rolls back from
 *    the backup (including deleting files the update added).
 *
 * Test seams (production must never set these):
 *  $GLOBALS['GH_UPDATE_CONFIG']  array overriding cfg() values
 *  $GLOBALS['GH_UPDATE_FETCHER'] callable(url, headers, maxBytes):
 *      ['status'=>int,'body'=>string,'location'=>?string] | false
 *  $GLOBALS['GH_UPDATE_HEALTH']  callable(root): bool|string (true = ok)
 *  $GLOBALS['GH_UPDATE_AUDIT']   callable(event, detail)
 */

// The one default update source. An operator may point config.php at a
// fork, but a fresh install (or a config with these keys absent) must
// always resolve to this repository, never to a placeholder owner.
const GH_UPDATE_DEFAULT_OWNER = 'MrAnkit007';
const GH_UPDATE_DEFAULT_REPO = 'hankosign';

function gh_update_config(): array {
    $c = [];
    if (function_exists('cfg')) { try { $c = cfg(); } catch (Throwable) { $c = []; } }
    if (!empty($GLOBALS['GH_UPDATE_CONFIG']) && is_array($GLOBALS['GH_UPDATE_CONFIG'])) {
        $c = array_merge($c, $GLOBALS['GH_UPDATE_CONFIG']);
    }
    return array_merge([
        'github_update_enabled' => false,
        'github_update_owner' => GH_UPDATE_DEFAULT_OWNER,
        'github_update_repo' => GH_UPDATE_DEFAULT_REPO,
        'github_update_token' => '',          // private repos only; config.php 600
        'github_update_webhook_secret' => '', // '' = webhook endpoint disabled
        'github_update_allow_prerelease' => false,
        'github_update_root' => '',           // default: this file's directory
        'github_update_max_zip_mb' => 64,
        'app_version' => '6.0.0',
    ], $c);
}

function gh_update_root(): string {
    $r = trim((string)gh_update_config()['github_update_root']);
    return rtrim($r !== '' ? $r : __DIR__, '/');
}

/** Installed version: VERSION file (shipped in releases) wins over config,
 *  because config.php is preserved across updates and would go stale. */
function gh_update_current_version(): string {
    $f = gh_update_root() . '/VERSION';
    if (is_file($f)) {
        $v = trim((string)@file_get_contents($f));
        if (preg_match('/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/', $v)) return $v;
    }
    $v = trim((string)gh_update_config()['app_version']);
    return $v !== '' ? $v : '0.0.0';
}

function gh_update_audit(string $event, string $detail = '', ?string $actor = null): void {
    if (!empty($GLOBALS['GH_UPDATE_AUDIT']) && is_callable($GLOBALS['GH_UPDATE_AUDIT'])) {
        ($GLOBALS['GH_UPDATE_AUDIT'])($event, $detail);
        return;
    }
    if (function_exists('system_audit')) {
        try { system_audit('github_update_' . $event, $detail, $actor); return; } catch (Throwable) {}
    }
    error_log('HankoSign github_update ' . $event . ': ' . $detail);
}

// ------------------------------------------------------------ state file
// Kept under storage/ (web-denied, preserved across updates), never in DB,
// so it also works before/without a database during recovery.

function gh_update_state_dir(): string {
    $c = gh_update_config();
    $storage = trim((string)($c['storage_dir'] ?? ''));
    if ($storage === '') $storage = gh_update_root() . '/storage';
    $dir = rtrim($storage, '/') . '/update';
    if (!is_dir($dir)) @mkdir($dir, 0700, true);
    @chmod($dir, 0700);
    foreach (['backups', 'staging'] as $sub) {
        if (!is_dir("$dir/$sub")) @mkdir("$dir/$sub", 0700, true);
        @chmod("$dir/$sub", 0700);
    }
    return $dir;
}

function gh_update_state(): array {
    $f = gh_update_state_dir() . '/state.json';
    $s = is_file($f) ? json_decode((string)@file_get_contents($f), true) : null;
    return is_array($s) ? $s : [];
}

function gh_update_state_save(array $patch): array {
    $s = array_merge(gh_update_state(), $patch);
    $f = gh_update_state_dir() . '/state.json';
    $tmp = $f . '.tmp' . bin2hex(random_bytes(4));
    file_put_contents($tmp, json_encode($s, JSON_PRETTY_PRINT), LOCK_EX);
    @chmod($tmp, 0600);
    rename($tmp, $f);
    return $s;
}

/** Simple persisted rate limit. Returns true if the action may proceed. */
function gh_update_rate_ok(string $bucket, int $max, int $windowSeconds): bool {
    $now = time();
    $s = gh_update_state();
    $hits = array_values(array_filter(
        (array)($s['rate'][$bucket] ?? []),
        fn($t) => is_int($t) && $t > $now - $windowSeconds
    ));
    if (count($hits) >= $max) return false;
    $hits[] = $now;
    $rate = (array)($s['rate'] ?? []);
    $rate[$bucket] = $hits;
    gh_update_state_save(['rate' => $rate]);
    return true;
}

// ------------------------------------------------------------ HTTP layer

const GH_UPDATE_HOSTS = ['api.github.com', 'github.com', 'objects.githubusercontent.com',
    'release-assets.githubusercontent.com', 'codeload.github.com'];

/** Only https + allowlisted GitHub hosts; no credentials in URL. */
function gh_update_url_error(string $url): ?string {
    $p = parse_url($url);
    if (!$p || empty($p['host']) || empty($p['scheme'])) return 'URL is not valid.';
    if (!empty($p['user']) || !empty($p['pass'])) return 'URL must not contain credentials.';
    if (strtolower((string)$p['scheme']) !== 'https') return 'Only https URLs are allowed.';
    if (!in_array(strtolower((string)$p['host']), GH_UPDATE_HOSTS, true)) {
        return 'Host is not an allowed GitHub host.';
    }
    return null;
}

/** Default fetcher: HTTPS, TLS verified, no auto-redirect (caller
 *  re-validates each hop and strips the token off api.github.com). */
function gh_update_default_fetch(string $url, array $headers, int $maxBytes) {
    $headerLines = ['User-Agent: HankoSign-github-update', 'Accept: application/vnd.github+json'];
    foreach ($headers as $k => $v) $headerLines[] = $k . ': ' . $v;
    $ctx = stream_context_create([
        'http' => ['method' => 'GET', 'timeout' => 30, 'follow_location' => 0,
                   'ignore_errors' => true, 'header' => implode("\r\n", $headerLines) . "\r\n"],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
    ]);
    $fp = @fopen($url, 'rb', false, $ctx);
    if ($fp === false) return false;
    $body = stream_get_contents($fp, $maxBytes + 1);
    $meta = stream_get_meta_data($fp);
    fclose($fp);
    if ($body === false || strlen($body) > $maxBytes) return false;
    $status = 0; $location = null;
    foreach ((array)($meta['wrapper_data'] ?? []) as $line) {
        if (preg_match('#^HTTP/\S+ (\d{3})#', (string)$line, $m)) $status = (int)$m[1];
        if (preg_match('/^Location:\s*(.+)$/i', (string)$line, $m)) $location = trim($m[1]);
    }
    return ['status' => $status, 'body' => $body, 'location' => $location];
}

/**
 * Fetch an allowlisted GitHub URL following <=5 redirects, re-validating
 * every hop. The API token is attached only while the host is exactly
 * api.github.com, so a redirect can never leak it to a CDN host.
 * Returns ['body'=>string] or ['error'=>string].
 */
function gh_update_fetch(string $url, int $maxBytes, bool $binary = false): array {
    $fetcher = (!empty($GLOBALS['GH_UPDATE_FETCHER']) && is_callable($GLOBALS['GH_UPDATE_FETCHER']))
        ? $GLOBALS['GH_UPDATE_FETCHER'] : 'gh_update_default_fetch';
    $token = trim((string)gh_update_config()['github_update_token']);
    for ($hop = 0; $hop <= 5; $hop++) {
        if (($err = gh_update_url_error($url)) !== null) return ['error' => $err];
        $headers = [];
        if ($token !== '' && strtolower((string)parse_url($url, PHP_URL_HOST)) === 'api.github.com') {
            $headers['Authorization'] = 'Bearer ' . $token;
            if ($binary) $headers['Accept'] = 'application/octet-stream';
        }
        $res = $fetcher($url, $headers, $maxBytes);
        if (is_string($res)) $res = ['status' => 200, 'body' => $res, 'location' => null];
        if (!is_array($res) || !isset($res['body'])) return ['error' => 'Fetch failed.'];
        $status = (int)($res['status'] ?? 200);
        if (in_array($status, [301, 302, 303, 307, 308], true) && !empty($res['location'])) {
            $url = function_exists('v6_update_resolve_url')
                ? v6_update_resolve_url($url, (string)$res['location'])
                : (string)$res['location'];
            continue;
        }
        if ($status === 404) return ['error' => 'GitHub returned 404 (no release yet, or private repo without a token).'];
        if ($status === 403 || $status === 429) return ['error' => 'GitHub rate limit / forbidden (HTTP ' . $status . '). Try later or set a token.'];
        if ($status < 200 || $status >= 300) return ['error' => 'GitHub returned HTTP ' . $status . '.'];
        if (strlen((string)$res['body']) > $maxBytes) return ['error' => 'Response too large.'];
        return ['body' => (string)$res['body']];
    }
    return ['error' => 'Too many redirects.'];
}

// ------------------------------------------------------------ release pick

/** Validate owner/repo config; returns [owner, repo] or null. */
function gh_update_repo(): ?array {
    $c = gh_update_config();
    $owner = trim((string)$c['github_update_owner']);
    $repo = trim((string)$c['github_update_repo']);
    if (!preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/', $owner)) return null;
    if (!preg_match('/^[A-Za-z0-9._-]{1,100}$/', $repo) || str_contains($repo, '..')) return null;
    return [$owner, $repo];
}

/**
 * Auto-apply is OFF unless an admin explicitly saved github_auto_apply=1.
 * An absent setting (new install, setting never saved) is off, and so is
 * every value other than exactly '1'. This is the only place that reads
 * the setting, so cron and Settings can never disagree about it.
 */
function gh_update_auto_apply_enabled(): bool {
    return function_exists('setting') && setting('github_auto_apply', '0') === '1';
}

/**
 * Truthful update status for the one Settings section. Settings should
 * render this (or gh_update_admin_html(), which uses it) and nothing
 * else about updates: the legacy update feed in v6_sbom_update.php is
 * superseded and must not be shown as a second, contradictory section.
 * 'source' is the configured owner/repo (the default above when config
 * omits it), or null when the configured value is invalid.
 */
function gh_update_status(): array {
    $c = gh_update_config();
    $repo = gh_update_repo();
    $s = gh_update_state();
    return [
        'enabled' => !empty($c['github_update_enabled']),
        'owner' => $repo[0] ?? null,
        'repo' => $repo[1] ?? null,
        'source' => $repo !== null ? $repo[0] . '/' . $repo[1] : null,
        'is_default_source' => $repo !== null
            && $repo[0] === GH_UPDATE_DEFAULT_OWNER && $repo[1] === GH_UPDATE_DEFAULT_REPO,
        'auto_apply' => gh_update_auto_apply_enabled(),
        'current_version' => gh_update_current_version(),
        'last_check_at' => $s['last_check_at'] ?? null,
        'last_check_status' => $s['last_check_status'] ?? null,
        'available_version' => $s['available_version'] ?? null,
    ];
}

/**
 * Pick the installable assets from a GitHub release object.
 * Required: hankosign-<version>.zip (or hankosign.zip) + checksum asset
 * (SHA256SUMS, SHA256SUMS.txt, <zip>.sha256). Optional: checksum .sig.
 * Asset download URLs must belong to the configured repo's releases
 * (or be api.github.com asset URLs for private repos).
 */
function gh_update_pick_assets(array $release, string $version, string $owner, string $repo): ?array {
    $zip = null; $sums = null; $sig = null;
    foreach ((array)($release['assets'] ?? []) as $a) {
        if (!is_array($a)) continue;
        $name = (string)($a['name'] ?? '');
        $url = (string)($a['browser_download_url'] ?? '');
        $apiUrl = (string)($a['url'] ?? '');
        $okUrl = false;
        if (gh_update_url_error($url) === null
            && preg_match('#^https://github\.com/' . preg_quote($owner, '#') . '/' . preg_quote($repo, '#')
                          . '/releases/download/#i', $url)) $okUrl = true;
        if (!$okUrl && gh_update_url_error($apiUrl) === null
            && preg_match('#^https://api\.github\.com/repos/' . preg_quote($owner, '#') . '/'
                          . preg_quote($repo, '#') . '/releases/assets/\d+$#i', $apiUrl)) {
            $url = $apiUrl; $okUrl = true;
        }
        if (!$okUrl) continue;
        $entry = ['name' => $name, 'url' => $url, 'size' => (int)($a['size'] ?? 0)];
        if (preg_match('/^hankosign-' . preg_quote($version, '/') . '\.zip$/i', $name)
            || preg_match('/^hankosign\.zip$/i', $name)) $zip = $entry;
        elseif (preg_match('/^(SHA256SUMS(\.txt)?|hankosign(-' . preg_quote($version, '/') . ')?\.zip\.sha256)$/i', $name)) $sums = $entry;
        elseif (preg_match('/^(SHA256SUMS(\.txt)?\.sig|hankosign(-' . preg_quote($version, '/') . ')?\.zip\.sha256\.sig)$/i', $name)) $sig = $entry;
    }
    if ($zip === null || $sums === null) return null;
    return ['zip' => $zip, 'sums' => $sums, 'sig' => $sig];
}

/** Parse a checksum file; return expected sha256 for $zipName or null. */
function gh_update_expected_sha256(string $sumsText, string $zipName): ?string {
    foreach (preg_split('/\r?\n/', $sumsText) ?: [] as $line) {
        $line = trim($line);
        if ($line === '') continue;
        // "<sha256>  <name>" / "<sha256> *<name>" / bare "<sha256>"
        if (preg_match('/^([0-9a-fA-F]{64})(?:\s+\*?(.+))?$/', $line, $m)) {
            $name = isset($m[2]) ? basename(trim($m[2])) : $zipName;
            if (strcasecmp($name, $zipName) === 0) return strtolower($m[1]);
        }
    }
    return null;
}

/**
 * Check GitHub for the latest release. Never downloads code.
 * Returns [status, current_version, latest_version, tag, notes,
 *          published_at, html_url, assets, message, checked_at]
 * status: disabled|up_to_date|update_available|error
 */
function gh_update_check(bool $recordState = true): array {
    $c = gh_update_config();
    $current = gh_update_current_version();
    $base = ['status' => 'error', 'current_version' => $current, 'latest_version' => null,
             'tag' => null, 'notes' => null, 'published_at' => null, 'html_url' => null,
             'assets' => null, 'message' => '', 'checked_at' => gmdate('Y-m-d\TH:i:s\Z')];
    if (empty($c['github_update_enabled'])) {
        return array_merge($base, ['status' => 'disabled',
            'message' => 'GitHub updates are off (set github_update_enabled in config.php). Nothing was contacted.']);
    }
    $repo = gh_update_repo();
    if ($repo === null) return array_merge($base, ['message' => 'Configured GitHub owner/repo is invalid.']);
    [$owner, $repoName] = $repo;

    // /releases/latest already excludes drafts and prereleases. Only when
    // prereleases are explicitly allowed do we list and pick ourselves.
    if (!empty($c['github_update_allow_prerelease'])) {
        $url = "https://api.github.com/repos/$owner/$repoName/releases?per_page=10";
    } else {
        $url = "https://api.github.com/repos/$owner/$repoName/releases/latest";
    }
    $res = gh_update_fetch($url, 1048576);
    if (isset($res['error'])) return array_merge($base, ['message' => $res['error']]);
    $data = json_decode($res['body'], true);
    if (!is_array($data)) return array_merge($base, ['message' => 'GitHub did not return valid JSON.']);

    $release = null;
    $candidates = isset($data['tag_name']) ? [$data] : $data;
    foreach ($candidates as $r) {
        if (!is_array($r) || !empty($r['draft'])) continue;
        if (!empty($r['prerelease']) && empty($c['github_update_allow_prerelease'])) continue;
        $release = $r; break;
    }
    if ($release === null) {
        return array_merge($base, ['status' => 'up_to_date',
            'message' => 'No published release found. Version ' . $current . ' stays.']);
    }
    $tag = trim((string)($release['tag_name'] ?? ''));
    $version = ltrim($tag, 'vV');
    if (!preg_match('/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/', $version)) {
        return array_merge($base, ['message' => 'Latest release tag "' . $tag . '" is not a version tag (expected vX.Y.Z). Refusing.']);
    }
    $htmlUrl = (string)($release['html_url'] ?? '');
    $out = array_merge($base, [
        'latest_version' => $version, 'tag' => $tag,
        'notes' => isset($release['body']) ? mb_substr((string)$release['body'], 0, 4000) : null,
        'published_at' => isset($release['published_at']) ? (string)$release['published_at'] : null,
        'html_url' => gh_update_url_error($htmlUrl) === null ? $htmlUrl : null,
    ]);
    if (version_compare($version, $current, '<=')) {
        $out = array_merge($out, ['status' => 'up_to_date',
            'message' => 'Version ' . $current . ' is current (latest release ' . $tag . ').']);
    } else {
        $assets = gh_update_pick_assets($release, $version, $owner, $repoName);
        if ($assets === null) {
            return array_merge($out, ['message' => 'Release ' . $tag . ' has no hankosign-' . $version
                . '.zip + SHA256SUMS assets. Refusing to update without a checksum.']);
        }
        $out = array_merge($out, ['status' => 'update_available', 'assets' => $assets,
            'message' => 'Version ' . $version . ' is available (' . $tag . ').']);
    }
    if ($recordState) {
        gh_update_state_save([
            'last_check_at' => $out['checked_at'],
            'last_check_status' => $out['status'],
            'available_version' => $out['status'] === 'update_available' ? $version : null,
            'available_tag' => $out['status'] === 'update_available' ? $tag : null,
        ]);
    }
    return $out;
}

// ------------------------------------------------------------ file safety

/** Paths an update must never create/overwrite/delete. */
function gh_update_is_protected(string $rel): bool {
    $rel = str_replace('\\', '/', ltrim($rel, '/'));
    $base = basename($rel);
    if ($base === 'config.php' || str_starts_with($base, '.env')) return true;
    if (preg_match('#^(storage|uploads|\.git)(/|$)#', $rel)) return true;
    return false;
}

/**
 * Validate every zip entry before extracting anything: no traversal,
 * absolute paths, drive letters, NULs, symlinks or hardlinks, and a
 * sane entry count / uncompressed size. Returns error string or null.
 */
function gh_update_zip_error(ZipArchive $zip, int $maxUncompressed): ?string {
    if ($zip->numFiles === 0) return 'Release zip is empty.';
    if ($zip->numFiles > 20000) return 'Release zip has too many files.';
    $total = 0;
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $st = $zip->statIndex($i);
        if ($st === false) return 'Release zip is unreadable.';
        $name = str_replace('\\', '/', (string)$st['name']);
        if ($name === '' || str_contains($name, "\0") || str_starts_with($name, '/')
            || preg_match('#^[A-Za-z]:/#', $name)
            || preg_match('#(^|/)\.\.(/|$)#', $name)) {
            return 'Release zip contains an unsafe path: ' . $name;
        }
        $opsys = 0; $attr = 0;
        if ($zip->getExternalAttributesIndex($i, $opsys, $attr) && $opsys === ZipArchive::OPSYS_UNIX) {
            $mode = ($attr >> 16) & 0xFFFF;
            if (($mode & 0xF000) === 0xA000) return 'Release zip contains a symlink: ' . $name;
        }
        $total += (int)$st['size'];
        if ($total > $maxUncompressed) return 'Release zip uncompressed size exceeds the limit.';
    }
    return null;
}

/** List code files under root (relative paths), excluding protected data. */
function gh_update_code_files(string $root): array {
    $files = [];
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::LEAVES_ONLY
    );
    foreach ($it as $f) {
        if (!$f->isFile() || $f->isLink()) continue;
        $rel = str_replace('\\', '/', substr($f->getPathname(), strlen($root) + 1));
        if (gh_update_is_protected($rel)) continue;
        $files[] = $rel;
    }
    sort($files);
    return $files;
}

/** Zip current code (not config/storage) into backups/, keep last 3. */
function gh_update_backup(string $root, string $fromVersion): ?string {
    $dir = gh_update_state_dir() . '/backups';
    $name = 'backup-' . $fromVersion . '-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(3)) . '.zip';
    $path = $dir . '/' . $name;
    $zip = new ZipArchive();
    if ($zip->open($path, ZipArchive::CREATE | ZipArchive::EXCL) !== true) return null;
    foreach (gh_update_code_files($root) as $rel) {
        $zip->addFile($root . '/' . $rel, $rel);
    }
    $zip->close();
    @chmod($path, 0600);
    // Prune to last 3 (by mtime, name tiebreak).
    $all = glob($dir . '/backup-*.zip') ?: [];
    usort($all, fn($a, $b) => [filemtime($b), $b] <=> [filemtime($a), $a]);
    foreach (array_slice($all, 3) as $old) @unlink($old);
    return $path;
}

function gh_update_backups(): array {
    $all = glob(gh_update_state_dir() . '/backups/backup-*.zip') ?: [];
    usort($all, fn($a, $b) => [filemtime($b), $b] <=> [filemtime($a), $a]);
    return array_map(fn($p) => ['name' => basename($p), 'size' => (int)filesize($p),
        'mtime' => gmdate('Y-m-d H:i:s', (int)filemtime($p)) . ' UTC'], $all);
}

/** Recursively delete a directory we created under staging (guarded). */
function gh_update_rmtree(string $dir): void {
    $staging = gh_update_state_dir() . '/staging';
    $real = realpath($dir);
    if ($real === false || !str_starts_with($real, $staging)) return;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $f) {
        if ($f->isDir() && !$f->isLink()) @rmdir($f->getPathname());
        else @unlink($f->getPathname());
    }
    @rmdir($real);
}

/** Fix permissions: dirs 755, files 644, config.php 600, storage 700. */
function gh_update_fix_permissions(string $root): void {
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );
    foreach ($it as $f) {
        $rel = str_replace('\\', '/', substr($f->getPathname(), strlen($root) + 1));
        if (preg_match('#^(storage|uploads)(/|$)#', $rel)) continue; // handled below / untouched
        if ($f->isLink()) continue;
        if ($f->isDir()) @chmod($f->getPathname(), 0755);
        elseif ($f->isFile()) @chmod($f->getPathname(), basename($rel) === 'config.php' ? 0600 : 0644);
    }
    if (is_file($root . '/config.php')) @chmod($root . '/config.php', 0600);
    $storage = rtrim((string)(gh_update_config()['storage_dir'] ?? ''), '/');
    if ($storage === '') $storage = $root . '/storage';
    if (is_dir($storage)) @chmod($storage, 0700);
}

/** Syntax-check PHP files with the tokenizer (no exec needed). */
function gh_update_syntax_error(string $dir, array $rels): ?string {
    foreach ($rels as $rel) {
        if (!str_ends_with(strtolower($rel), '.php')) continue;
        $code = @file_get_contents($dir . '/' . $rel);
        if ($code === false) return 'Cannot read staged file ' . $rel;
        try { token_get_all($code, TOKEN_PARSE); }
        catch (ParseError $ex) { return 'Syntax error in ' . $rel . ': ' . $ex->getMessage(); }
    }
    return null;
}

/**
 * Post-swap health check. Default: required files exist, VERSION matches
 * the release, key PHP files parse, and (when running inside the app)
 * the DB schema initialises. Test seam: $GLOBALS['GH_UPDATE_HEALTH'].
 * Returns true, or an error string.
 */
function gh_update_health(string $root, string $expectedVersion) {
    if (!empty($GLOBALS['GH_UPDATE_HEALTH']) && is_callable($GLOBALS['GH_UPDATE_HEALTH'])) {
        return ($GLOBALS['GH_UPDATE_HEALTH'])($root, $expectedVersion);
    }
    foreach (['index.php', 'lib.php', 'github_update.php', 'VERSION'] as $req) {
        if (!is_file($root . '/' . $req)) return 'Missing required file ' . $req;
    }
    $v = trim((string)@file_get_contents($root . '/VERSION'));
    if ($v !== $expectedVersion) return 'VERSION file says ' . $v . ', expected ' . $expectedVersion;
    $err = gh_update_syntax_error($root, array_values(array_filter(
        ['index.php', 'lib.php', 'github_update.php', 'cron.php'],
        fn($f) => is_file($root . '/' . $f))));
    if ($err !== null) return $err;
    if (function_exists('db')) {
        try { db()->query('SELECT 1'); }
        catch (Throwable $ex) { return 'Database check failed: ' . $ex->getMessage(); }
    }
    return true;
}

/**
 * Restore code from a backup zip and delete files the failed update
 * added. Protected paths are never touched in either direction.
 */
function gh_update_rollback(string $root, string $backupZip, array $addedFiles): bool {
    $zip = new ZipArchive();
    if ($zip->open($backupZip) !== true) return false;
    $ok = true;
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = str_replace('\\', '/', (string)$zip->getNameIndex($i));
        if ($name === '' || str_ends_with($name, '/') || gh_update_is_protected($name)
            || preg_match('#(^|/)\.\.(/|$)#', $name) || str_starts_with($name, '/')) continue;
        $bytes = $zip->getFromIndex($i);
        if ($bytes === false) { $ok = false; continue; }
        $dest = $root . '/' . $name;
        if (!is_dir(dirname($dest))) @mkdir(dirname($dest), 0755, true);
        if (@file_put_contents($dest, $bytes) === false) $ok = false;
    }
    $zip->close();
    foreach ($addedFiles as $rel) {
        if (gh_update_is_protected($rel)) continue;
        $p = $root . '/' . $rel;
        if (is_file($p)) @unlink($p);
    }
    gh_update_fix_permissions($root);
    return $ok;
}

// ------------------------------------------------------------ apply

/**
 * Download, verify and apply the latest release.
 * $opts: actor (for audit), expect_version (must match fetched release,
 *        so a stale confirmation page cannot install something else)
 * Returns ['ok'=>bool,'message'=>string,'from'=>,'to'=>,'backup'=>?string,
 *          'rolled_back'=>bool]
 */
function gh_update_apply(array $opts = []): array {
    $actor = isset($opts['actor']) ? (string)$opts['actor'] : null;
    $fail = function (string $msg, array $extra = []) use ($actor): array {
        gh_update_audit('apply_failed', $msg, $actor);
        gh_update_state_save(['last_apply_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'last_apply_result' => 'failed: ' . $msg]);
        return array_merge(['ok' => false, 'message' => $msg, 'from' => gh_update_current_version(),
            'to' => null, 'backup' => null, 'rolled_back' => false], $extra);
    };

    $c = gh_update_config();
    if (empty($c['github_update_enabled'])) return $fail('GitHub updates are off in config.php.');
    if (!class_exists('ZipArchive')) return $fail('PHP zip extension is not available on this host.');

    // One update at a time.
    $lockFh = @fopen(gh_update_state_dir() . '/update.lock', 'c');
    if ($lockFh === false || !flock($lockFh, LOCK_EX | LOCK_NB)) {
        return $fail('Another update is already running.');
    }
    try {
        return gh_update_apply_locked($opts, $actor, $fail);
    } finally {
        flock($lockFh, LOCK_UN);
        fclose($lockFh);
    }
}

function gh_update_apply_locked(array $opts, ?string $actor, callable $fail): array {
    $c = gh_update_config();
    $root = gh_update_root();
    $from = gh_update_current_version();

    // Always re-check against GitHub; never trust a version from a form.
    $check = gh_update_check(false);
    if ($check['status'] !== 'update_available') {
        return $fail($check['status'] === 'up_to_date'
            ? 'Already up to date (' . $from . ').' : $check['message']);
    }
    $to = (string)$check['latest_version'];
    if (!empty($opts['expect_version']) && (string)$opts['expect_version'] !== $to) {
        return $fail('Release changed since you confirmed (now ' . $to . '). Check again and re-confirm.');
    }
    $assets = $check['assets'];
    $maxZip = max(1, min(512, (int)$c['github_update_max_zip_mb'])) * 1048576;
    if ($assets['zip']['size'] > $maxZip) return $fail('Release zip exceeds the configured size limit.');

    gh_update_audit('apply_started', $from . ' -> ' . $to . ' (' . $check['tag'] . ')', $actor);

    // 1) Download checksum file (+ optional signature), then the zip.
    $sumsRes = gh_update_fetch($assets['sums']['url'], 65536, true);
    if (isset($sumsRes['error'])) return $fail('Checksum download failed: ' . $sumsRes['error']);
    $sumsText = $sumsRes['body'];
    $expected = gh_update_expected_sha256($sumsText, $assets['zip']['name']);
    if ($expected === null) return $fail('Checksum file has no entry for ' . $assets['zip']['name'] . '. Aborting.');

    // Signature: required when a public key is configured; verified when
    // both key and .sig asset exist. Reuses the v6 verifier.
    $pubKey = function_exists('v6_update_public_key') ? v6_update_public_key() : null;
    if ($pubKey !== null) {
        if (empty($assets['sig'])) {
            return $fail('An update public key is configured but the release has no checksum signature. Aborting.');
        }
        $sigRes = gh_update_fetch($assets['sig']['url'], 65536, true);
        if (isset($sigRes['error'])) return $fail('Signature download failed: ' . $sigRes['error']);
        if (!function_exists('v6_update_verify_signature')
            || !v6_update_verify_signature($sumsText, trim($sigRes['body']), $pubKey)) {
            return $fail('Checksum signature did not verify against the configured public key. Aborting.');
        }
        gh_update_audit('signature_verified', $to, $actor);
    }

    $zipRes = gh_update_fetch($assets['zip']['url'], $maxZip, true);
    if (isset($zipRes['error'])) return $fail('Release download failed: ' . $zipRes['error']);
    $zipBytes = $zipRes['body'];

    // 2) Checksum gate — nothing is extracted before this passes.
    if (!hash_equals($expected, hash('sha256', $zipBytes))) {
        return $fail('SHA-256 mismatch for ' . $assets['zip']['name']
            . ' (expected ' . $expected . '). Aborting; nothing was changed.');
    }
    gh_update_audit('checksum_verified', $to . ' sha256=' . $expected, $actor);

    // 3) Stage + validate the zip.
    $stageBase = gh_update_state_dir() . '/staging/' . $to . '-' . bin2hex(random_bytes(4));
    if (!@mkdir($stageBase, 0700, true)) return $fail('Cannot create staging directory.');
    $zipPath = $stageBase . '/release.zip';
    file_put_contents($zipPath, $zipBytes);
    @chmod($zipPath, 0600);
    unset($zipBytes);
    $zip = new ZipArchive();
    if ($zip->open($zipPath) !== true) { gh_update_rmtree($stageBase); return $fail('Release zip cannot be opened.'); }
    $zipErr = gh_update_zip_error($zip, $maxZip * 4);
    if ($zipErr !== null) { $zip->close(); gh_update_rmtree($stageBase); return $fail($zipErr); }

    $stage = $stageBase . '/tree';
    @mkdir($stage, 0700, true);
    $staged = [];
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = str_replace('\\', '/', (string)$zip->getNameIndex($i));
        if ($name === '' || str_ends_with($name, '/')) continue;
        // A release must never overwrite local config/data, even if the
        // zip (maliciously or by mistake) contains those paths.
        if (gh_update_is_protected($name)) continue;
        $bytes = $zip->getFromIndex($i);
        if ($bytes === false) { $zip->close(); gh_update_rmtree($stageBase); return $fail('Cannot read ' . $name . ' from release zip.'); }
        $dest = $stage . '/' . $name;
        if (!is_dir(dirname($dest))) @mkdir(dirname($dest), 0700, true);
        file_put_contents($dest, $bytes);
        $staged[] = $name;
    }
    $zip->close();
    foreach (['index.php', 'lib.php', 'VERSION'] as $req) {
        if (!in_array($req, $staged, true)) {
            gh_update_rmtree($stageBase);
            return $fail('Release zip is missing ' . $req . ' — not a HankoSign release. Aborting.');
        }
    }
    $stageVersion = trim((string)@file_get_contents($stage . '/VERSION'));
    if ($stageVersion !== $to) {
        gh_update_rmtree($stageBase);
        return $fail('Release VERSION (' . $stageVersion . ') does not match tag (' . $to . '). Aborting.');
    }
    $synErr = gh_update_syntax_error($stage, $staged);
    if ($synErr !== null) { gh_update_rmtree($stageBase); return $fail($synErr . ' Aborting before swap.'); }

    // 4) Backup current code (keep last 3).
    $backup = gh_update_backup($root, $from);
    if ($backup === null) { gh_update_rmtree($stageBase); return $fail('Could not create pre-update backup. Aborting.'); }
    gh_update_audit('backup_created', basename($backup), $actor);

    // 5) Swap staged files over the live tree, tracking added files so
    //    rollback can remove them. Protected paths are not in $staged.
    $added = [];
    $swapError = null;
    foreach ($staged as $rel) {
        $dest = $root . '/' . $rel;
        if (!file_exists($dest)) $added[] = $rel;
        if (!is_dir(dirname($dest))) @mkdir(dirname($dest), 0755, true);
        // Write-then-rename per file so a crash never leaves a torn file.
        $tmp = $dest . '.ghupd' . bin2hex(random_bytes(3));
        if (@copy($stage . '/' . $rel, $tmp) === false || !@rename($tmp, $dest)) {
            @unlink($tmp);
            $swapError = 'Failed writing ' . $rel;
            break;
        }
    }
    gh_update_rmtree($stageBase);
    gh_update_fix_permissions($root);

    // 6) Migrations + health check; roll back on any failure.
    //    Schema migrations are idempotent (init_schema on db()); an
    //    optional migrations.php in the release root may define
    //    hankosign_update_migrate(PDO) for data migrations.
    $health = $swapError ?? true;
    if ($health === true && is_file($root . '/migrations.php')) {
        try {
            require_once $root . '/migrations.php';
            if (function_exists('hankosign_update_migrate') && function_exists('db')) {
                hankosign_update_migrate(db());
                gh_update_audit('migrations_run', $to, $actor);
            }
        } catch (Throwable $ex) {
            $health = 'Migration failed: ' . $ex->getMessage();
        }
    }
    if ($health === true) $health = gh_update_health($root, $to);

    if ($health !== true) {
        $rolled = gh_update_rollback($root, $backup, $added);
        gh_update_audit('rollback', $from . ' <- ' . $to . ': ' . (string)$health
            . ($rolled ? ' (restored)' : ' (ROLLBACK INCOMPLETE)'), $actor);
        return $fail('Update to ' . $to . ' failed health check (' . (string)$health . '). '
            . ($rolled ? 'Rolled back to ' . $from . '.' : 'Rollback incomplete — restore from ' . basename($backup) . ' manually.'),
            ['to' => $to, 'backup' => $backup, 'rolled_back' => $rolled]);
    }

    if (function_exists('opcache_reset')) @opcache_reset();
    gh_update_state_save([
        'last_apply_at' => gmdate('Y-m-d\TH:i:s\Z'),
        'last_apply_result' => 'ok: ' . $from . ' -> ' . $to,
        'available_version' => null, 'available_tag' => null,
        'notified_version' => null,
    ]);
    gh_update_audit('apply_succeeded', $from . ' -> ' . $to . ', backup ' . basename($backup), $actor);
    return ['ok' => true, 'message' => 'Updated ' . $from . ' -> ' . $to
            . '. Backup kept: ' . basename($backup) . '.',
        'from' => $from, 'to' => $to, 'backup' => $backup, 'rolled_back' => false];
}

// ------------------------------------------------------------ cron + notify

/**
 * Daily cron entry: check once per day, email admins once per new
 * version, and apply only if the admin enabled auto-apply
 * (setting github_auto_apply=1; default off = never silent-apply).
 * Returns a short status string for the cron log line.
 */
function gh_update_cron_daily(): string {
    $c = gh_update_config();
    if (empty($c['github_update_enabled'])) return 'github_update=off';
    $s = gh_update_state();
    $last = strtotime((string)($s['last_check_at'] ?? '')) ?: 0;
    if ($last > time() - 20 * 3600) return 'github_update=checked_recently';
    if (!gh_update_rate_ok('cron_check', 4, 86400)) return 'github_update=rate_limited';

    $check = gh_update_check(true);
    if ($check['status'] !== 'update_available') {
        return 'github_update=' . $check['status'];
    }
    $version = (string)$check['latest_version'];
    gh_update_audit('update_available', $version . ' (' . $check['tag'] . ')', 'cron');

    if (gh_update_auto_apply_enabled()) {
        $r = gh_update_apply(['actor' => 'cron(auto-apply)', 'expect_version' => $version]);
        gh_update_notify_admins($r['ok']
            ? 'HankoSign auto-updated to ' . $version
            : 'HankoSign auto-update to ' . $version . ' FAILED',
            $r['message'] . "\n\nRelease: " . ($check['html_url'] ?? ''));
        return 'github_update=' . ($r['ok'] ? 'auto_applied_' . $version : 'auto_apply_failed');
    }
    if (($s['notified_version'] ?? null) !== $version) {
        gh_update_notify_admins('HankoSign ' . $version . ' is available',
            'Version ' . $version . ' (' . $check['tag'] . ') is available. '
            . 'Current version: ' . $check['current_version'] . ".\n\n"
            . "Nothing has been installed. An admin can review and update in Settings.\n"
            . 'Release: ' . ($check['html_url'] ?? ''));
        gh_update_state_save(['notified_version' => $version]);
    }
    return 'github_update=available_' . $version;
}

function gh_update_notify_admins(string $subject, string $body): void {
    if (!function_exists('db') || !function_exists('send_mail')) return;
    try {
        $rows = db()->query("SELECT email FROM users WHERE role='admin' AND disabled=0")->fetchAll();
        foreach ($rows as $r) send_mail((string)$r['email'], $subject, $body);
    } catch (Throwable $ex) {
        error_log('HankoSign github_update notify: ' . $ex->getMessage());
    }
}

// ------------------------------------------------------------ webhook

/**
 * GitHub webhook receiver logic (github_webhook.php is the thin entry).
 * Verifies X-Hub-Signature-256 HMAC, and for release/published events
 * from the configured repo ONLY marks an update available in state.
 * It never downloads or applies anything.
 * Returns [httpStatus, message].
 */
function gh_update_webhook(string $rawBody, array $headers): array {
    $secret = trim((string)gh_update_config()['github_update_webhook_secret']);
    if ($secret === '') return [404, 'Webhook disabled.'];
    if (strlen($rawBody) > 1048576) return [413, 'Payload too large.'];
    if (!gh_update_rate_ok('webhook', 60, 3600)) return [429, 'Rate limited.'];
    $sig = (string)($headers['x-hub-signature-256'] ?? '');
    $expected = 'sha256=' . hash_hmac('sha256', $rawBody, $secret);
    if ($sig === '' || !hash_equals($expected, $sig)) {
        gh_update_audit('webhook_rejected', 'bad signature', 'webhook');
        return [401, 'Bad signature.'];
    }
    $event = (string)($headers['x-github-event'] ?? '');
    if ($event === 'ping') return [200, 'pong'];
    if ($event !== 'release') return [200, 'Ignored event.'];
    $payload = json_decode($rawBody, true);
    if (!is_array($payload) || ($payload['action'] ?? '') !== 'published') {
        return [200, 'Ignored release action.'];
    }
    $repo = gh_update_repo();
    $full = (string)($payload['repository']['full_name'] ?? '');
    if ($repo === null || strcasecmp($full, $repo[0] . '/' . $repo[1]) !== 0) {
        gh_update_audit('webhook_rejected', 'repo mismatch: ' . $full, 'webhook');
        return [403, 'Repository mismatch.'];
    }
    $tag = trim((string)($payload['release']['tag_name'] ?? ''));
    $version = ltrim($tag, 'vV');
    if (!preg_match('/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/', $version)) {
        return [200, 'Ignored non-version tag.'];
    }
    if (version_compare($version, gh_update_current_version(), '>')) {
        gh_update_state_save([
            'available_version' => $version, 'available_tag' => $tag,
            'last_check_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'last_check_status' => 'update_available',
            'webhook_seen_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
        gh_update_audit('webhook_update_available', $version . ' (' . $tag . ') — marked only, not applied', 'webhook');
        return [200, 'Update ' . $version . ' marked available. Not applied.'];
    }
    return [200, 'Release is not newer than installed version.'];
}

// ------------------------------------------------------------ admin UI

function gh_update_e($v): string {
    return function_exists('e') ? e($v)
        : htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** The one Settings update card: status, check, one-click update
 *  (password confirm), auto-apply toggle, backups. Forms post to
 *  index.php pages handled there (admin + CSRF + re-auth in index.php).
 *  Do not render the legacy feed card (v6_update_admin_html) alongside
 *  this one; it is superseded and reads as a contradiction. */
function gh_update_admin_html(?array $result = null): string {
    $status = gh_update_status();
    $current = $status['current_version'];
    $s = gh_update_state();
    $csrf = function_exists('csrf_field') ? csrf_field() : '';
    $autoApply = $status['auto_apply'];
    $source = $status['source'] ?? '(invalid repo config)';

    $html = '<div class="card"><h2>GitHub updates</h2>'
        . '<p>Current version: <strong>' . gh_update_e($current) . '</strong>'
        . ' &middot; Source: <strong>' . gh_update_e($source) . '</strong>'
        . ' &middot; Auto-apply: <strong>' . ($autoApply ? 'on' : 'off') . '</strong></p>';
    if (!$status['enabled']) {
        $html .= '<p class="muted">Off. Set <code>github_update_enabled</code> in config.php to enable '
            . 'checking GitHub Releases of ' . gh_update_e($source)
            . '. Nothing contacts GitHub while this is off, and nothing is installed '
            . 'automatically: auto-apply is off unless an admin turns it on here.</p></div>';
        return $html;
    }
    $html .= '<p class="muted">Source: GitHub Releases of <strong>'
        . gh_update_e($source) . '</strong> only (tags, never branches). '
        . 'Downloads are SHA-256 verified against the release checksum file'
        . ((function_exists('v6_update_public_key') && v6_update_public_key() !== null)
            ? ' and signature-verified against your configured public key' : '')
        . '. config.php and storage are never overwritten; a code backup is kept before every update.</p>';
    if (!empty($s['last_check_at'])) {
        $html .= '<p class="muted">Last checked: ' . gh_update_e($s['last_check_at'])
            . ' — ' . gh_update_e($s['last_check_status'] ?? '') . '</p>';
    }
    if (!empty($s['last_apply_result'])) {
        $html .= '<p class="muted">Last update attempt: ' . gh_update_e($s['last_apply_at'] ?? '')
            . ' — ' . gh_update_e($s['last_apply_result']) . '</p>';
    }
    if ($result !== null) {
        $cls = (($result['status'] ?? '') === 'update_available' || !empty($result['ok']))
            ? 'flash' : (in_array($result['status'] ?? '', ['error'], true) || isset($result['ok']) ? 'err' : 'muted');
        $html .= '<p class="' . $cls . '">' . gh_update_e($result['message'] ?? '') . '</p>';
        if (($result['status'] ?? '') === 'update_available') {
            if (!empty($result['html_url'])) {
                $html .= '<p><a href="' . gh_update_e($result['html_url'])
                    . '" rel="noopener noreferrer">Release notes</a></p>';
            }
            if (!empty($result['notes'])) {
                $html .= '<details><summary>What is new</summary><pre>'
                    . gh_update_e(mb_substr((string)$result['notes'], 0, 2000)) . '</pre></details>';
            }
            $html .= '<form method="post" action="index.php?page=github_update_apply">' . $csrf
                . '<input type="hidden" name="expect_version" value="' . gh_update_e($result['latest_version']) . '">'
                . '<label>Confirm your admin password to update to '
                . gh_update_e($result['latest_version'])
                . '<input type="password" name="confirm_password" autocomplete="current-password" required></label>'
                . '<button type="submit">Back up and update now</button></form>';
        }
    } elseif (!empty($s['available_version'])) {
        $html .= '<p class="flash">Version ' . gh_update_e($s['available_version'])
            . ' is available. Press Check for updates to review and install.</p>';
    }
    $html .= '<form method="post" action="index.php?page=github_update_check">' . $csrf
        . '<button type="submit" class="btn btn-secondary">Check for updates</button></form>'
        . '<form method="post" action="index.php?page=github_update_autoapply">' . $csrf
        . '<label class="check"><input type="checkbox" name="auto_apply" value="1"'
        . ($autoApply ? ' checked' : '')
        . '> Automatically apply verified updates from the daily check (off by default; '
        . 'admins are emailed either way)</label>'
        . '<button type="submit" class="btn btn-secondary">Save auto-update preference</button></form>';
    $backups = gh_update_backups();
    if ($backups) {
        $html .= '<p class="muted">Code backups (last ' . count($backups) . '): '
            . implode(', ', array_map(fn($b) => gh_update_e($b['name']), $backups)) . '</p>';
    }
    return $html . '</div>';
}
