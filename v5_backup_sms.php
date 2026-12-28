<?php
declare(strict_types=1);
/**
 * v5_backup_sms.php — HankoSign shared-hosting port, v5 additions:
 *   (1) Cloud backup/restore: S3-compatible object storage (pure-PHP
 *       SigV4, PUT/GET/LIST/DELETE, path + virtual-host style) with a
 *       WebDAV fallback, AES-256-GCM encrypted archives, manifest with
 *       per-file SHA-256, dry-run restore with hash verification and
 *       path-traversal rejection. config.php / secrets excluded by
 *       default (same rule as the v4 backup ZIP).
 *   (2) SMS one-time codes (Twilio-style API) and a generic
 *       ID-verification session/webhook flow for signer verification.
 *
 * Everything is config-gated OFF by default and fails closed: enabling
 * a feature without its keys/secrets raises a 'disabled' error instead
 * of silently skipping verification or uploading plaintext.
 *
 * Honest limits (see swarm-v5/backup-sms.md):
 *   - Live S3 / Twilio / ID-provider calls are UNTESTED here; they need
 *     paid provider accounts. Tests use a local mock S3/WebDAV server
 *     and mock transports.
 *   - Backups are built and uploaded in memory as a single PUT (no
 *     multipart), so backup_max_bytes caps the archive size.
 *   - MySQL installs: the database itself is NOT in the archive (same
 *     as v4); dump it with host tools. SQLite installs include it.
 *   - The generic IDV contract must be mapped to a real provider
 *     (Persona / Stripe Identity / Onfido / ...) before live use.
 *
 * No dependency on lib.php beyond optional cfg()/db()/storage_dir()/
 * system_audit() when present; every entry point takes config
 * overrides so tests (and the coordinator) can inject everything,
 * including the HTTP transport callable and the clock.
 *
 * Transport callable shape (mockable everywhere):
 *   fn(string $method, string $url, array $headers, array $opts): array
 *   $headers: ['Name' => 'value', ...]
 *   $opts:    ['body' => string, 'timeout' => int, 'max_bytes' => int]
 *   returns:  ['status' => int, 'headers' => [lower-name => value],
 *              'body' => string]
 */

final class V5BackupException extends RuntimeException
{
    /** @var string disabled|config|ssrf|http|archive|restore|too_large */
    public string $problem;
    public function __construct(string $message, string $problem = 'http')
    {
        parent::__construct($message);
        $this->problem = $problem;
    }
}

final class V5VerificationException extends RuntimeException
{
    /** @var string disabled|config|validation|rate_limited|provider|
     *              bad_signature|unknown_session|unknown_status|conflict */
    public string $problem;
    public function __construct(string $message, string $problem = 'provider')
    {
        parent::__construct($message);
        $this->problem = $problem;
    }
}

/** Defaults + cfg() (when lib.php is loaded) + explicit overrides. */
function v5_cfg(array $overrides = []): array
{
    $defaults = [
        // ---- cloud backup (OFF by default) ----
        'backup_enabled' => false,
        'backup_driver' => 's3',            // s3 | webdav
        'backup_prefix' => 'hankosign/',     // object key prefix / DAV folder
        'backup_encryption_key' => '',      // base64:.. | hex:.. | passphrase
        'backup_include_config' => false,   // DANGER: puts secrets in backup
        'backup_max_bytes' => 200 * 1024 * 1024,
        'backup_max_files' => 10000,
        'backup_timeout_seconds' => 120,
        // Dev/test only: allow http:// to loopback endpoints (mock server).
        'backup_allow_http_loopback' => false,
        // S3-compatible (AWS S3, Cloudflare R2, Backblaze B2, MinIO, ...)
        's3_endpoint' => '',                // e.g. https://s3.eu-west-1.amazonaws.com
        's3_region' => 'us-east-1',
        's3_bucket' => '',
        's3_access_key' => '',
        's3_secret_key' => '',
        's3_session_token' => '',           // optional temporary credentials
        's3_style' => 'auto',               // auto | path | virtual
        // WebDAV fallback (Nextcloud, ownCloud, many shared hosts)
        'webdav_url' => '',                 // e.g. https://host/remote.php/dav/files/user/hankosign
        'webdav_user' => '',
        'webdav_pass' => '',
        // ---- SMS one-time codes (OFF by default) ----
        'sms_enabled' => false,
        'sms_provider' => 'twilio',         // twilio | mock (tests only)
        'sms_api_base' => 'https://api.twilio.com',
        'sms_account_sid' => '',
        'sms_auth_token' => '',
        'sms_from' => '',                   // E.164 sender number / sender id
        'sms_code_pepper' => '',            // empty = fall back to cron_key
        'sms_otp_ttl_seconds' => 600,
        'sms_otp_max_attempts' => 5,
        'sms_rate_limit_per_hour' => 5,     // per signer
        'sms_rate_limit_ip_per_hour' => 20, // per IP (hashed)
        'sms_rate_limit_phone_per_hour' => 5,
        'sms_resend_cooldown_seconds' => 60,
        // ---- ID verification (OFF by default) ----
        'idv_enabled' => false,
        'idv_provider' => 'generic',        // generic | mock (tests only)
        'idv_api_base' => '',               // generic provider API base (https)
        'idv_api_key' => '',
        'idv_webhook_secret' => '',         // HMAC secret for callbacks
        'idv_return_url' => '',             // empty = app_url + ?page=idv_return
        'idv_webhook_url' => '',            // empty = app_url + ?page=idv_webhook
        'idv_session_ttl_seconds' => 1800,
        'idv_allow_http_loopback' => false, // dev/test only
    ];
    $base = function_exists('cfg') ? cfg() : [];
    return array_merge($defaults, is_array($base) ? $base : [], $overrides);
}

function v5_audit(string $event, string $detail = ''): void
{
    if (function_exists('system_audit')) {
        try { system_audit($event, $detail); } catch (Throwable $ex) { /* audit must not break backup */ }
    }
}

/** Why each feature is on/off — for admin UI + fail-closed checks. */
function v5_feature_status(array $cfg): array
{
    $c = v5_cfg($cfg);
    $backup = ['enabled' => false, 'reason' => 'backup_enabled is off'];
    if (!empty($c['backup_enabled'])) {
        if ((string)$c['backup_encryption_key'] === '') {
            $backup['reason'] = 'backup_encryption_key is not set';
        } elseif ($c['backup_driver'] === 'webdav') {
            $backup = !empty($c['webdav_url']) && !empty($c['webdav_user'])
                ? ['enabled' => true, 'reason' => 'webdav']
                : ['enabled' => false, 'reason' => 'webdav_url/webdav_user not set'];
        } elseif ($c['backup_driver'] === 's3') {
            $backup = !empty($c['s3_endpoint']) && !empty($c['s3_bucket'])
                && !empty($c['s3_access_key']) && !empty($c['s3_secret_key'])
                ? ['enabled' => true, 'reason' => 's3']
                : ['enabled' => false, 'reason' => 's3_endpoint/bucket/access_key/secret_key not set'];
        } else {
            $backup['reason'] = 'unknown backup_driver';
        }
    }
    $sms = ['enabled' => false, 'reason' => 'sms_enabled is off'];
    if (!empty($c['sms_enabled'])) {
        if ($c['sms_provider'] === 'mock') {
            $sms = ['enabled' => true, 'reason' => 'mock (test only)'];
        } elseif (!empty($c['sms_account_sid']) && !empty($c['sms_auth_token']) && !empty($c['sms_from'])) {
            $sms = ['enabled' => true, 'reason' => 'twilio'];
        } else {
            $sms['reason'] = 'sms_account_sid/sms_auth_token/sms_from not set';
        }
    }
    $idv = ['enabled' => false, 'reason' => 'idv_enabled is off'];
    if (!empty($c['idv_enabled'])) {
        if (strlen((string)$c['idv_webhook_secret']) < 16) {
            $idv['reason'] = 'idv_webhook_secret must be at least 16 characters';
        } elseif ($c['idv_provider'] === 'mock') {
            $idv = ['enabled' => true, 'reason' => 'mock (test only)'];
        } elseif (!empty($c['idv_api_base']) && !empty($c['idv_api_key'])) {
            $idv = ['enabled' => true, 'reason' => 'generic'];
        } else {
            $idv['reason'] = 'idv_api_base/idv_api_key not set';
        }
    }
    return ['backup' => $backup, 'sms' => $sms, 'idv' => $idv];
}

/* ---------------- HTTP transport + SSRF guard ---------------- */

function v5_is_loopback_host(string $host): bool
{
    $host = strtolower(trim($host, '[]'));
    return $host === 'localhost' || $host === '::1' || str_starts_with($host, '127.');
}

/** Cloud metadata endpoints are blocked even if "configured": no backup,
 *  SMS or IDV endpoint legitimately lives there, and a pasted/configured
 *  metadata URL is exactly the SSRF/credential-theft shape. */
function v5_is_metadata_host(string $host): bool
{
    $host = strtolower(trim($host, '[]'));
    return in_array($host, [
        '169.254.169.254', '169.254.170.2', 'fd00:ec2::254',
        'metadata.google.internal', 'metadata.goog', 'instance-data',
    ], true);
}

/**
 * Validate an outbound URL. The admin-configured endpoint host is the
 * allowlist (so a LAN MinIO / Nextcloud works), but: https only (http
 * only to loopback when explicitly allowed for tests), no userinfo or
 * fragment, no metadata hosts, host must be on the allowlist when one
 * is given. Redirects are never followed by the transport, so a 3xx
 * from the endpoint cannot bounce credentials to another host.
 * DNS-rebinding TOCTOU on the configured host remains (documented).
 */
function v5_url_guard(string $url, array $allowedHosts, bool $allowHttpLoopback, string $what): void
{
    if (preg_match('/[\s\x00-\x1f\x7f]/', $url)) {
        throw new V5BackupException("$what contains invalid characters.", 'ssrf');
    }
    $p = parse_url($url);
    $scheme = strtolower((string)($p['scheme'] ?? ''));
    $host = strtolower(trim((string)($p['host'] ?? ''), '[]'));
    if ($host === '' || isset($p['user']) || isset($p['pass']) || isset($p['fragment'])) {
        throw new V5BackupException("$what is malformed or carries credentials/fragment.", 'ssrf');
    }
    if (v5_is_metadata_host($host)) {
        throw new V5BackupException("$what points at a cloud metadata address; refusing.", 'ssrf');
    }
    if ($scheme === 'http' && !($allowHttpLoopback && v5_is_loopback_host($host))) {
        throw new V5BackupException("$what must be https (http only to loopback in tests).", 'ssrf');
    }
    if (!in_array($scheme, ['http', 'https'], true)) {
        throw new V5BackupException("$what must be https.", 'ssrf');
    }
    if ($allowedHosts) {
        $ok = false;
        foreach ($allowedHosts as $h) {
            if (strtolower(trim((string)$h, '[]')) === $host) { $ok = true; break; }
        }
        if (!$ok) throw new V5BackupException("$what host is not the configured endpoint; refusing.", 'ssrf');
    }
}

/** Default transport: PHP streams (no cURL dependency), TLS verified,
 *  redirects not followed, response capped. */
function v5_http_transport(string $method, string $url, array $headers, array $opts = []): array
{
    $body = (string)($opts['body'] ?? '');
    $timeout = max(1, min(600, (int)($opts['timeout'] ?? 30)));
    $maxBytes = max(1024, (int)($opts['max_bytes'] ?? 8388608));
    $lines = [];
    foreach ($headers as $k => $v) {
        if (preg_match('/[^A-Za-z0-9-]/', (string)$k) || preg_match('/[\r\n]/', (string)$v)) {
            throw new V5BackupException('Invalid request header.', 'config');
        }
        $lines[] = "$k: $v";
    }
    if ($body !== '' || in_array($method, ['PUT', 'POST'], true)) {
        $lines[] = 'Content-Length: ' . strlen($body);
    }
    $ctx = stream_context_create([
        'http' => [
            'method' => $method,
            'header' => implode("\r\n", $lines) . "\r\n",
            'content' => $body,
            'timeout' => $timeout,
            'ignore_errors' => true,
            'follow_location' => 0,
            'max_redirects' => 1,
            'protocol_version' => 1.1,
        ],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'SNI_enabled' => true],
    ]);
    $fp = @fopen($url, 'rb', false, $ctx);
    if ($fp === false) {
        $err = error_get_last();
        // Never echo the URL query (may carry tokens) or credentials.
        throw new V5BackupException('Could not reach the configured endpoint'
            . (!empty($err['message']) ? ': ' . preg_replace('#https?://\S+#', '[url]', (string)$err['message']) : '') . '.', 'http');
    }
    stream_set_timeout($fp, $timeout);
    $meta = stream_get_meta_data($fp);
    $status = 0; $respHeaders = [];
    foreach (($meta['wrapper_data'] ?? []) as $h) {
        if (preg_match('#^HTTP/\S+ (\d+)#', (string)$h, $m)) { $status = (int)$m[1]; $respHeaders = []; }
        elseif (preg_match('/^([^:]+):\s*(.*)$/', (string)$h, $m)) {
            $respHeaders[strtolower(trim($m[1]))] = trim($m[2]);
        }
    }
    $data = '';
    while (!feof($fp)) {
        $chunk = fread($fp, 262144);
        if ($chunk === false || $chunk === '') {
            if (stream_get_meta_data($fp)['timed_out'] ?? false) {
                fclose($fp);
                throw new V5BackupException('Endpoint timed out.', 'http');
            }
            break;
        }
        $data .= $chunk;
        if (strlen($data) > $maxBytes) {
            fclose($fp);
            throw new V5BackupException('Endpoint response exceeds the size cap; refusing.', 'too_large');
        }
    }
    fclose($fp);
    return ['status' => $status, 'headers' => $respHeaders, 'body' => $data];
}

/* ---------------- ZIP (store) build/parse ---------------- */

/** Archive member names: relative, forward slashes, no traversal. */
function v5_safe_arcname(string $name): bool
{
    if ($name === '' || strlen($name) > 512) return false;
    if (str_contains($name, '\\') || str_contains($name, "\0")) return false;
    if (str_starts_with($name, '/') || preg_match('#^[A-Za-z]:#', $name)) return false;
    foreach (explode('/', $name) as $seg) {
        if ($seg === '' || $seg === '.' || $seg === '..') return false;
    }
    return true;
}

/** Build a store-method ZIP from [arcname => data]. Deterministic order
 *  is the caller's; names are validated here too. */
function v5_zip_build(array $files): string
{
    $out = ''; $central = ''; $offset = 0;
    foreach ($files as $name => $data) {
        $name = (string)$name; $data = (string)$data;
        if (!v5_safe_arcname($name)) throw new V5BackupException("Unsafe archive name: $name", 'archive');
        if (strlen($data) > 0xFFFFFFFF) throw new V5BackupException('File too large for backup archive.', 'too_large');
        $crc = crc32($data); $size = strlen($data);
        $local = pack('VvvvvvVVVvv', 0x04034b50, 20, 0x0800, 0, 0, 0x21, $crc, $size, $size, strlen($name), 0) . $name;
        $out .= $local . $data;
        $central .= pack('VvvvvvvVVVvvvvvVV', 0x02014b50, 20, 20, 0x0800, 0, 0, 0x21, $crc, $size, $size,
            strlen($name), 0, 0, 0, 0, 0, $offset) . $name;
        $offset += strlen($local) + $size;
    }
    $count = count($files);
    return $out . $central . pack('VvvvvVVv', 0x06054b50, 0, 0, $count, $count, strlen($central), $offset, 0);
}

/**
 * Parse + verify a ZIP (store, or deflate when zlib is present).
 * Rejects: traversal/absolute/backslash names, duplicates, symlinks,
 * encrypted entries, zip64, CRC/size mismatches, trailing garbage
 * beyond the end-of-central-directory record.
 * Returns [arcname => data].
 */
function v5_zip_parse(string $bytes, int $maxFiles = 10000, int $maxTotalBytes = 536870912): array
{
    $len = strlen($bytes);
    if ($len < 22) throw new V5BackupException('Archive is too small to be a ZIP.', 'archive');
    // Find EOCD (comment up to 64KiB).
    $eocd = -1;
    for ($i = $len - 22; $i >= max(0, $len - 22 - 65536); $i--) {
        if (substr($bytes, $i, 4) === "PK\x05\x06") { $eocd = $i; break; }
    }
    if ($eocd < 0) throw new V5BackupException('Archive has no ZIP end record (corrupt or truncated).', 'archive');
    $tail = unpack('vdisk/vcdDisk/vcountDisk/vcount/VcdSize/VcdOffset/vcomment', substr($bytes, $eocd + 4, 18));
    if ($tail === false || $tail['disk'] !== 0 || $tail['cdDisk'] !== 0) {
        throw new V5BackupException('Multi-disk archives are not accepted.', 'archive');
    }
    if ($eocd + 22 + $tail['comment'] !== $len) {
        throw new V5BackupException('Archive has trailing data after the ZIP end record.', 'archive');
    }
    $count = (int)$tail['count'];
    if ($count > $maxFiles) throw new V5BackupException('Archive has too many files.', 'too_large');
    if ($tail['cdOffset'] + $tail['cdSize'] !== $eocd) {
        throw new V5BackupException('Archive central directory does not line up (corrupt).', 'archive');
    }
    $files = []; $total = 0; $pos = (int)$tail['cdOffset'];
    for ($n = 0; $n < $count; $n++) {
        if ($pos + 46 > $eocd || substr($bytes, $pos, 4) !== "PK\x01\x02") {
            throw new V5BackupException('Archive central directory is corrupt.', 'archive');
        }
        $h = unpack('vmadeBy/vneeded/vflags/vmethod/vtime/vdate/Vcrc/VcompSize/Vsize/vnameLen/vextraLen/vcommentLen/vdiskStart/vintAttr/VextAttr/VlocalOffset',
            substr($bytes, $pos + 4, 42));
        if ($h === false) throw new V5BackupException('Archive central directory is corrupt.', 'archive');
        $name = substr($bytes, $pos + 46, (int)$h['nameLen']);
        $pos += 46 + (int)$h['nameLen'] + (int)$h['extraLen'] + (int)$h['commentLen'];
        if (!v5_safe_arcname($name)) {
            throw new V5BackupException("Archive contains an unsafe path: $name", 'archive');
        }
        if (isset($files[$name])) throw new V5BackupException("Archive contains a duplicate path: $name", 'archive');
        if (((int)$h['flags'] & 0x0001) !== 0) throw new V5BackupException('Encrypted ZIP entries are not accepted.', 'archive');
        if ((int)$h['compSize'] === 0xFFFFFFFF || (int)$h['size'] === 0xFFFFFFFF || (int)$h['localOffset'] === 0xFFFFFFFF) {
            throw new V5BackupException('Zip64 archives are not accepted.', 'archive');
        }
        // Unix symlink entries carry file-type 0120000 in external attrs.
        if ((((int)$h['extAttr'] >> 16) & 0xF000) === 0xA000) {
            throw new V5BackupException("Archive contains a symlink: $name", 'archive');
        }
        $total += (int)$h['size'];
        if ($total > $maxTotalBytes) throw new V5BackupException('Archive expands beyond the size cap.', 'too_large');
        $lo = (int)$h['localOffset'];
        if ($lo + 30 > $len || substr($bytes, $lo, 4) !== "PK\x03\x04") {
            throw new V5BackupException("Archive entry $name has a corrupt local header.", 'archive');
        }
        $lh = unpack('vneeded/vflags/vmethod/vtime/vdate/Vcrc/VcompSize/Vsize/vnameLen/vextraLen',
            substr($bytes, $lo + 4, 26));
        if ($lh === false || substr($bytes, $lo + 30, (int)$lh['nameLen']) !== $name) {
            throw new V5BackupException("Archive entry $name does not match its local header.", 'archive');
        }
        $dataStart = $lo + 30 + (int)$lh['nameLen'] + (int)$lh['extraLen'];
        $comp = substr($bytes, $dataStart, (int)$h['compSize']);
        if (strlen($comp) !== (int)$h['compSize']) {
            throw new V5BackupException("Archive entry $name is truncated.", 'archive');
        }
        if ((int)$h['method'] === 0) {
            $data = $comp;
        } elseif ((int)$h['method'] === 8 && function_exists('gzinflate')) {
            $data = gzinflate($comp);
            if ($data === false) throw new V5BackupException("Archive entry $name does not inflate.", 'archive');
        } else {
            throw new V5BackupException("Archive entry $name uses an unsupported compression method.", 'archive');
        }
        if (strlen($data) !== (int)$h['size'] || (crc32($data) & 0xFFFFFFFF) !== (int)$h['crc']) {
            throw new V5BackupException("Archive entry $name fails its CRC/size check.", 'archive');
        }
        $files[$name] = $data;
    }
    if ($pos !== $eocd) throw new V5BackupException('Archive central directory size mismatch.', 'archive');
    return $files;
}

/* ---------------- Archive encryption (AES-256-GCM) ----------------
 * Envelope: "SDCBK001" | uint32BE headerLen | header JSON | tag(16) |
 * ciphertext. AAD = magic|headerLen|header, so tampering with any
 * header field (iv, key id, timestamps) also fails authentication.
 * Key config: "base64:<32 bytes>" or "hex:<64 hex>" preferred; any
 * other string >= 16 chars is treated as a passphrase and hashed with
 * a domain separator (weaker than a random key — documented). */

function v5_backup_key(array $cfg): string
{
    $raw = trim((string)($cfg['backup_encryption_key'] ?? ''));
    if ($raw === '') throw new V5BackupException('backup_encryption_key is not set; refusing to handle a plaintext backup.', 'disabled');
    if (str_starts_with($raw, 'base64:')) {
        $key = base64_decode(substr($raw, 7), true);
        if ($key === false || strlen($key) !== 32) {
            throw new V5BackupException('backup_encryption_key base64: value must decode to exactly 32 bytes.', 'config');
        }
        return $key;
    }
    if (str_starts_with($raw, 'hex:')) {
        $hex = substr($raw, 4);
        if (!preg_match('/^[0-9a-fA-F]{64}$/', $hex)) {
            throw new V5BackupException('backup_encryption_key hex: value must be 64 hex characters.', 'config');
        }
        return (string)hex2bin($hex);
    }
    if (strlen($raw) < 16 || stripos($raw, 'change_me') !== false || stripos($raw, 'changeme') !== false) {
        throw new V5BackupException('backup_encryption_key passphrase must be at least 16 characters (not a placeholder). Prefer base64: + 32 random bytes.', 'config');
    }
    return hash('sha256', "hankosign-backup-key-v1\0" . $raw, true);
}

function v5_backup_encrypt(string $plaintext, array $cfg): string
{
    if (!function_exists('openssl_encrypt')) {
        throw new V5BackupException('The openssl extension is required for encrypted backups.', 'config');
    }
    $key = v5_backup_key($cfg);
    $iv = random_bytes(12);
    $header = json_encode([
        'v' => 1, 'alg' => 'AES-256-GCM',
        'iv' => base64_encode($iv),
        'key_id' => substr(hash('sha256', $key), 0, 16),
        'created_at' => gmdate('Y-m-d\TH:i:s\Z'),
        'plaintext_bytes' => strlen($plaintext),
    ], JSON_UNESCAPED_SLASHES);
    $prefix = 'SDCBK001' . pack('N', strlen($header)) . $header;
    $tag = '';
    $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $prefix, 16);
    if ($ct === false || strlen($tag) !== 16) {
        throw new V5BackupException('Backup encryption failed.', 'archive');
    }
    return $prefix . $tag . $ct;
}

function v5_backup_decrypt(string $bytes, array $cfg): string
{
    if (!function_exists('openssl_decrypt')) {
        throw new V5BackupException('The openssl extension is required for encrypted backups.', 'config');
    }
    if (strlen($bytes) < 8 + 4 + 2 + 16 || substr($bytes, 0, 8) !== 'SDCBK001') {
        throw new V5BackupException('This is not a HankoSign encrypted backup (bad magic). Plain ZIPs are not accepted for restore.', 'archive');
    }
    $headerLen = unpack('N', substr($bytes, 8, 4))[1];
    if ($headerLen < 2 || $headerLen > 8192 || 12 + $headerLen + 16 > strlen($bytes)) {
        throw new V5BackupException('Backup header is corrupt.', 'archive');
    }
    $headerJson = substr($bytes, 12, $headerLen);
    $header = json_decode($headerJson, true);
    if (!is_array($header) || ($header['v'] ?? null) !== 1 || ($header['alg'] ?? null) !== 'AES-256-GCM') {
        throw new V5BackupException('Backup header is not a supported format.', 'archive');
    }
    $iv = base64_decode((string)($header['iv'] ?? ''), true);
    if ($iv === false || strlen($iv) !== 12) throw new V5BackupException('Backup header IV is corrupt.', 'archive');
    $key = v5_backup_key($cfg);
    if (!hash_equals(substr(hash('sha256', $key), 0, 16), (string)($header['key_id'] ?? ''))) {
        throw new V5BackupException('Backup was encrypted with a different key (key_id mismatch). Check backup_encryption_key.', 'archive');
    }
    $prefix = substr($bytes, 0, 12 + $headerLen);
    $tag = substr($bytes, 12 + $headerLen, 16);
    $ct = substr($bytes, 12 + $headerLen + 16);
    $pt = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $prefix);
    if ($pt === false) {
        throw new V5BackupException('Backup authentication failed: wrong key or the archive was tampered with/corrupted. Nothing was restored.', 'archive');
    }
    if (isset($header['plaintext_bytes']) && (int)$header['plaintext_bytes'] !== strlen($pt)) {
        throw new V5BackupException('Backup plaintext size does not match its header.', 'archive');
    }
    return $pt;
}

/* ---------------- Backup collect / create ---------------- */

/** Files that must never ride along by default (secrets, locks, logs). */
function v5_backup_is_secret_name(string $basename): bool
{
    $b = strtolower($basename);
    if (in_array($b, ['config.php', '.env', '.htaccess', 'index.html', 'cron.lock', '.gitkeep'], true)) return true;
    if (str_starts_with($b, '.env.') || str_starts_with($b, 'secret')) return true;
    return (bool)preg_match('/\.(key|pem|p12|pfx|log|tmp|sqlite-journal|sqlite-wal|sqlite-shm)$/', $b);
}

/**
 * Collect backup members. Options: storage_dir, db_path, db_driver,
 * include_config (default from config; still explicit), extra_files
 * [arcname => path], clock. Returns ['files'=>[arcname=>data],
 * 'manifest'=>array]. The manifest itself is added by create().
 */
function v5_backup_collect(array $cfg, array $opts = []): array
{
    $c = v5_cfg($cfg);
    $maxBytes = max(1048576, (int)$c['backup_max_bytes']);
    $maxFiles = max(1, (int)$c['backup_max_files']);
    $storageDir = (string)($opts['storage_dir'] ?? $c['storage_dir'] ?? '');
    if ($storageDir === '' && function_exists('storage_dir')) $storageDir = storage_dir();
    $dbDriver = strtolower((string)($opts['db_driver'] ?? $c['db_driver'] ?? 'sqlite'));
    $dbPath = (string)($opts['db_path'] ?? $c['db_path'] ?? '');
    $includeConfig = array_key_exists('include_config', $opts)
        ? (bool)$opts['include_config'] : !empty($c['backup_include_config']);
    $clock = $opts['clock'] ?? static fn() => time();

    $files = []; $total = 0;
    $add = function (string $arc, string $path) use (&$files, &$total, $maxBytes, $maxFiles): void {
        if (!v5_safe_arcname($arc)) throw new V5BackupException("Unsafe backup name: $arc", 'archive');
        if (isset($files[$arc])) throw new V5BackupException("Duplicate backup name: $arc", 'archive');
        if (count($files) >= $maxFiles) throw new V5BackupException('Too many files for one backup.', 'too_large');
        $size = filesize($path);
        if ($size === false) throw new V5BackupException("Cannot read $arc for backup.", 'archive');
        $total += $size;
        if ($total > $maxBytes) {
            throw new V5BackupException('Backup exceeds backup_max_bytes (' . $maxBytes . '); raise it or trim storage. Nothing was uploaded.', 'too_large');
        }
        $data = file_get_contents($path);
        if ($data === false || strlen($data) !== $size) {
            throw new V5BackupException("File changed while backing up: $arc. Retry.", 'archive');
        }
        $files[$arc] = $data;
    };

    if ($dbDriver !== 'mysql' && $dbPath !== '' && is_file($dbPath)) {
        // Checkpoint WAL so the copied SQLite file is complete (v4 parity).
        if (function_exists('db') && empty($opts['storage_dir']) && empty($opts['db_path'])) {
            try { db()->exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch (Throwable $ex) { /* copy anyway */ }
        }
        $add('app.sqlite', $dbPath);
    }
    if ($storageDir !== '' && is_dir($storageDir)) {
        $base = rtrim($storageDir, '/');
        $walk = function (string $dir, string $rel) use (&$walk, $add, $includeConfig): void {
            $entries = scandir($dir);
            if ($entries === false) return;
            sort($entries);
            foreach ($entries as $fn) {
                if ($fn === '.' || $fn === '..') continue;
                $path = $dir . '/' . $fn;
                $arcRel = $rel === '' ? $fn : $rel . '/' . $fn;
                if (is_link($path)) continue; // never follow symlinks out of storage
                if (is_dir($path)) { $walk($path, $arcRel); continue; }
                if (!is_file($path)) continue;
                if (preg_match('/\.sqlite$/i', $fn)) continue; // DB added once as app.sqlite
                if (v5_backup_is_secret_name($fn)) {
                    if (!($includeConfig && strtolower($fn) === 'config.php')) continue;
                }
                $add('storage/' . $arcRel, $path);
            }
        };
        $walk($base, '');
    }
    if ($includeConfig) {
        $configPath = (string)($opts['config_path'] ?? (__DIR__ . '/config.php'));
        if (is_file($configPath) && !isset($files['config.php'])) $add('config.php', $configPath);
    }
    foreach (($opts['extra_files'] ?? []) as $arc => $path) {
        if (v5_backup_is_secret_name(basename((string)$arc)) && !$includeConfig) {
            throw new V5BackupException("extra_files entry $arc looks like a secret; refusing without include_config.", 'archive');
        }
        $add((string)$arc, (string)$path);
    }
    if (!$files) throw new V5BackupException('Nothing to back up (no database or storage files found).', 'archive');

    ksort($files);
    $manifestFiles = [];
    foreach ($files as $arc => $data) {
        $manifestFiles[] = ['name' => $arc, 'sha256' => hash('sha256', $data), 'bytes' => strlen($data)];
    }
    $manifest = [
        'app' => 'HankoSign shared-hosting port',
        'format' => 'hankosign-backup',
        'version' => 5,
        'created_at' => gmdate('Y-m-d\TH:i:s\Z', (int)$clock()),
        'db_driver' => $dbDriver,
        'includes_config' => $includeConfig,
        'restore' => 'Decrypt + verify manifest hashes, restore into a staging folder, then move app.sqlite + storage/ into place and restore config.php from your own copy.'
            . ($dbDriver === 'mysql' ? ' MySQL: the database is NOT in this archive; restore your host MySQL dump separately.' : ''),
        'files' => $manifestFiles,
    ];
    return ['files' => $files, 'manifest' => $manifest];
}

/** Create the encrypted archive bytes (no upload). */
function v5_backup_create(array $cfg, array $opts = []): array
{
    $c = v5_cfg($cfg);
    $collected = v5_backup_collect($c, $opts);
    $members = ['manifest.json' => json_encode($collected['manifest'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)];
    foreach ($collected['files'] as $arc => $data) $members[$arc] = $data;
    $zip = v5_zip_build($members);
    if (strlen($zip) > max(1048576, (int)$c['backup_max_bytes'])) {
        throw new V5BackupException('Backup archive exceeds backup_max_bytes. Nothing was uploaded.', 'too_large');
    }
    $bytes = v5_backup_encrypt($zip, $c);
    $clock = $opts['clock'] ?? static fn() => time();
    $prefix = v5_backup_prefix($c);
    $key = $prefix . 'hankosign-backup-' . gmdate('Ymd-His', (int)$clock())
        . '-' . bin2hex(random_bytes(3)) . '.sdocbk';
    return [
        'key' => $key, 'bytes' => $bytes,
        'sha256' => hash('sha256', $bytes), 'size' => strlen($bytes),
        'manifest' => $collected['manifest'],
    ];
}

function v5_backup_prefix(array $cfg): string
{
    $prefix = trim((string)($cfg['backup_prefix'] ?? 'hankosign/'), '/');
    if ($prefix === '') return '';
    if (!preg_match('#^[A-Za-z0-9._\-/]+$#', $prefix) || str_contains($prefix, '..')) {
        throw new V5BackupException('backup_prefix contains unsafe characters.', 'config');
    }
    return $prefix . '/';
}

/** Decrypt + parse + fully verify an archive. Returns
 *  ['manifest'=>array, 'files'=>[arcname=>data]] with manifest.json
 *  removed from files. Any mismatch rejects the whole archive. */
function v5_backup_verify_archive(string $bytes, array $cfg): array
{
    $c = v5_cfg($cfg);
    $zip = v5_backup_decrypt($bytes, $c);
    $members = v5_zip_parse($zip, max(1, (int)$c['backup_max_files']) + 1,
        max(1048576, (int)$c['backup_max_bytes']));
    if (!isset($members['manifest.json'])) {
        throw new V5BackupException('Archive has no manifest.json; refusing to restore.', 'archive');
    }
    $manifest = json_decode($members['manifest.json'], true);
    unset($members['manifest.json']);
    if (!is_array($manifest) || ($manifest['format'] ?? null) !== 'hankosign-backup'
        || !isset($manifest['files']) || !is_array($manifest['files'])) {
        throw new V5BackupException('Archive manifest is not a HankoSign backup manifest.', 'archive');
    }
    $listed = [];
    foreach ($manifest['files'] as $entry) {
        $name = (string)($entry['name'] ?? '');
        if (!v5_safe_arcname($name) || isset($listed[$name])) {
            throw new V5BackupException("Manifest contains an unsafe/duplicate name: $name", 'archive');
        }
        $listed[$name] = $entry;
        if (!isset($members[$name])) {
            throw new V5BackupException("Manifest lists $name but the archive does not contain it.", 'archive');
        }
        if ((int)($entry['bytes'] ?? -1) !== strlen($members[$name])
            || !hash_equals(strtolower((string)($entry['sha256'] ?? '')), hash('sha256', $members[$name]))) {
            throw new V5BackupException("Hash/size mismatch for $name; archive is corrupt or tampered. Nothing was restored.", 'archive');
        }
    }
    foreach (array_keys($members) as $name) {
        if (!isset($listed[$name])) {
            throw new V5BackupException("Archive contains $name which is not in the manifest; refusing.", 'archive');
        }
    }
    return ['manifest' => $manifest, 'files' => $members];
}

/* ---------------- S3-compatible client (SigV4, pure PHP) ---------------- */

final class V5S3Client
{
    private array $cfg;
    /** @var callable */
    private $transport;
    /** @var callable():int */
    private $clock;
    private string $scheme;
    private string $endpointHost;
    private ?int $endpointPort;
    private string $endpointPath; // '' or '/base' (rare; some gateways)
    private bool $virtualHost;

    public function __construct(array $cfg, ?callable $transport = null, ?callable $clock = null)
    {
        $this->cfg = v5_cfg($cfg);
        $this->transport = $transport ?? 'v5_http_transport';
        $this->clock = $clock ?? static fn() => time();
        $endpoint = rtrim((string)$this->cfg['s3_endpoint'], '/');
        if ($endpoint === '') throw new V5BackupException('s3_endpoint is not set.', 'disabled');
        v5_url_guard($endpoint, [], !empty($this->cfg['backup_allow_http_loopback']), 's3_endpoint');
        $p = parse_url($endpoint);
        $this->scheme = strtolower((string)$p['scheme']);
        $this->endpointHost = strtolower(trim((string)$p['host'], '[]'));
        $this->endpointPort = isset($p['port']) ? (int)$p['port'] : null;
        $this->endpointPath = rtrim((string)($p['path'] ?? ''), '/');
        $bucket = (string)$this->cfg['s3_bucket'];
        if (!preg_match('/^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$/', $bucket) || str_contains($bucket, '..')) {
            throw new V5BackupException('s3_bucket is not a valid bucket name.', 'config');
        }
        if ((string)$this->cfg['s3_access_key'] === '' || (string)$this->cfg['s3_secret_key'] === '') {
            throw new V5BackupException('s3_access_key/s3_secret_key are not set.', 'disabled');
        }
        if (!preg_match('/^[a-z0-9\-]{1,32}$/', (string)$this->cfg['s3_region'])) {
            throw new V5BackupException('s3_region is invalid.', 'config');
        }
        $style = strtolower((string)$this->cfg['s3_style']);
        if (!in_array($style, ['auto', 'path', 'virtual'], true)) {
            throw new V5BackupException("s3_style must be auto, path or virtual.", 'config');
        }
        // auto: virtual-host for AWS, path for S3-compatibles (R2/B2/MinIO
        // all accept path style; MinIO on an IP requires it).
        $this->virtualHost = $style === 'virtual'
            || ($style === 'auto' && str_ends_with($this->endpointHost, '.amazonaws.com'));
        if ($this->virtualHost && (v5_is_loopback_host($this->endpointHost)
            || filter_var($this->endpointHost, FILTER_VALIDATE_IP))) {
            throw new V5BackupException('Virtual-host style needs a DNS endpoint host; use s3_style=path for IP/loopback endpoints.', 'config');
        }
    }

    public function isVirtualHost(): bool { return $this->virtualHost; }

    private function hostHeader(): string
    {
        $host = $this->virtualHost
            ? $this->cfg['s3_bucket'] . '.' . $this->endpointHost
            : $this->endpointHost;
        if (str_contains($host, ':')) $host = '[' . $host . ']'; // IPv6 literal
        $defaultPort = $this->scheme === 'https' ? 443 : 80;
        if ($this->endpointPort !== null && $this->endpointPort !== $defaultPort) {
            $host .= ':' . $this->endpointPort;
        }
        return $host;
    }

    /** Encoded canonical URI for an object key ('' = bucket itself). */
    private function canonicalUri(string $key): string
    {
        $segments = [];
        if ($this->endpointPath !== '') {
            foreach (explode('/', trim($this->endpointPath, '/')) as $s) $segments[] = rawurlencode($s);
        }
        if (!$this->virtualHost) $segments[] = rawurlencode((string)$this->cfg['s3_bucket']);
        if ($key !== '') {
            foreach (explode('/', $key) as $s) $segments[] = rawurlencode($s);
        }
        return '/' . implode('/', $segments) . ($key === '' && $segments ? '/' : '');
    }

    private static function validateKey(string $key): void
    {
        if ($key === '' || strlen($key) > 1024 || preg_match('/[\x00-\x1f\x7f\\\\]/', $key)
            || str_starts_with($key, '/') || str_contains($key, '//')
            || preg_match('#(^|/)\.\.(/|$)#', $key)) {
            throw new V5BackupException('Invalid object key.', 'config');
        }
    }

    /**
     * Build a signed request. Public so tests/coordinator can inspect
     * the SigV4 shape without sending. Returns [url, headers].
     */
    public function sign(string $method, string $key, array $query, string $body, array $extraHeaders = []): array
    {
        if ($key !== '') self::validateKey($key);
        $now = (int)($this->clock)();
        $amzDate = gmdate('Ymd\THis\Z', $now);
        $dateStamp = gmdate('Ymd', $now);
        $payloadHash = hash('sha256', $body);
        $headers = [
            'host' => $this->hostHeader(),
            'x-amz-content-sha256' => $payloadHash,
            'x-amz-date' => $amzDate,
        ];
        if ((string)$this->cfg['s3_session_token'] !== '') {
            $headers['x-amz-security-token'] = (string)$this->cfg['s3_session_token'];
        }
        foreach ($extraHeaders as $k => $v) $headers[strtolower((string)$k)] = trim((string)$v);
        ksort($headers);
        $canonicalHeaders = '';
        foreach ($headers as $k => $v) {
            $canonicalHeaders .= $k . ':' . preg_replace('/\s+/', ' ', $v) . "\n";
        }
        $signedHeaders = implode(';', array_keys($headers));
        $pairs = [];
        foreach ($query as $k => $v) $pairs[] = rawurlencode((string)$k) . '=' . rawurlencode((string)$v);
        sort($pairs);
        $canonicalQuery = implode('&', $pairs);
        $canonicalRequest = implode("\n", [
            strtoupper($method), $this->canonicalUri($key), $canonicalQuery,
            $canonicalHeaders, $signedHeaders, $payloadHash,
        ]);
        $scope = $dateStamp . '/' . $this->cfg['s3_region'] . '/s3/aws4_request';
        $stringToSign = "AWS4-HMAC-SHA256\n$amzDate\n$scope\n" . hash('sha256', $canonicalRequest);
        $kDate = hash_hmac('sha256', $dateStamp, 'AWS4' . (string)$this->cfg['s3_secret_key'], true);
        $kRegion = hash_hmac('sha256', (string)$this->cfg['s3_region'], $kDate, true);
        $kService = hash_hmac('sha256', 's3', $kRegion, true);
        $kSigning = hash_hmac('sha256', 'aws4_request', $kService, true);
        $signature = hash_hmac('sha256', $stringToSign, $kSigning);
        $headers['authorization'] = 'AWS4-HMAC-SHA256 Credential=' . $this->cfg['s3_access_key']
            . '/' . $scope . ', SignedHeaders=' . $signedHeaders . ', Signature=' . $signature;
        $url = $this->scheme . '://' . $this->hostHeader() . $this->canonicalUri($key)
            . ($canonicalQuery !== '' ? '?' . $canonicalQuery : '');
        // Present headers with conventional casing for the transport.
        $out = [];
        foreach ($headers as $k => $v) {
            $out[implode('-', array_map('ucfirst', explode('-', $k)))] = $v;
        }
        return [$url, $out];
    }

    private function request(string $method, string $key, array $query, string $body, array $extraHeaders, int $maxBytes): array
    {
        [$url, $headers] = $this->sign($method, $key, $query, $body, $extraHeaders);
        $allowed = [$this->endpointHost];
        if ($this->virtualHost) $allowed[] = $this->cfg['s3_bucket'] . '.' . $this->endpointHost;
        v5_url_guard($url, $allowed, !empty($this->cfg['backup_allow_http_loopback']), 'S3 request URL');
        $res = ($this->transport)($method, $url, $headers, [
            'body' => $body,
            'timeout' => max(5, (int)$this->cfg['backup_timeout_seconds']),
            'max_bytes' => $maxBytes,
        ]);
        $status = (int)($res['status'] ?? 0);
        if ($status >= 300 && $status < 400) {
            throw new V5BackupException("S3 endpoint redirected ($status); redirects are not followed. Check s3_endpoint/s3_style (region redirects are common with the wrong endpoint).", 'http');
        }
        if ($status < 200 || $status >= 300) {
            $code = ''; $msg = '';
            if (preg_match('#<Code>([^<]+)</Code>#', (string)($res['body'] ?? ''), $m)) $code = $m[1];
            if (preg_match('#<Message>([^<]+)</Message>#', (string)($res['body'] ?? ''), $m)) $msg = html_entity_decode($m[1], ENT_QUOTES, 'UTF-8');
            throw new V5BackupException("S3 $method failed (HTTP $status"
                . ($code !== '' ? ", $code" : '') . ($msg !== '' ? ": $msg" : '') . ').', 'http');
        }
        return $res;
    }

    public function put(string $key, string $body, string $contentType = 'application/octet-stream'): array
    {
        $res = $this->request('PUT', $key, [], $body, ['Content-Type' => $contentType], 1048576);
        return ['key' => $key, 'etag' => $res['headers']['etag'] ?? null, 'status' => (int)$res['status']];
    }

    public function get(string $key): string
    {
        $max = max(1048576, (int)$this->cfg['backup_max_bytes']) + 1048576;
        $res = $this->request('GET', $key, [], '', [], $max);
        return (string)$res['body'];
    }

    public function delete(string $key): void
    {
        $this->request('DELETE', $key, [], '', [], 1048576);
    }

    /** ListObjectsV2 under a prefix. Returns rows
     *  [['key','size','last_modified','etag'], ...] sorted by key. */
    public function list(string $prefix): array
    {
        $rows = []; $token = null; $pages = 0;
        do {
            $query = ['list-type' => '2', 'prefix' => $prefix, 'max-keys' => '1000'];
            if ($token !== null) $query['continuation-token'] = $token;
            $res = $this->request('GET', '', $query, '', [], 8388608);
            $xml = (string)$res['body'];
            if (preg_match_all('#<Contents>(.*?)</Contents>#s', $xml, $blocks)) {
                foreach ($blocks[1] as $block) {
                    $get = static function (string $tag) use ($block): string {
                        return preg_match("#<$tag>([^<]*)</$tag>#", $block, $m)
                            ? html_entity_decode($m[1], ENT_QUOTES | ENT_XML1, 'UTF-8') : '';
                    };
                    $rows[] = [
                        'key' => $get('Key'),
                        'size' => (int)$get('Size'),
                        'last_modified' => $get('LastModified'),
                        'etag' => trim($get('ETag'), '"'),
                    ];
                }
            }
            $token = null;
            if (preg_match('#<IsTruncated>true</IsTruncated>#', $xml)
                && preg_match('#<NextContinuationToken>([^<]+)</NextContinuationToken>#', $xml, $m)) {
                $token = html_entity_decode($m[1], ENT_QUOTES | ENT_XML1, 'UTF-8');
            }
            if (++$pages > 100) throw new V5BackupException('S3 listing has too many pages; narrow backup_prefix.', 'too_large');
        } while ($token !== null);
        usort($rows, static fn($a, $b) => strcmp($a['key'], $b['key']));
        return $rows;
    }
}

/* ---------------- WebDAV fallback client ---------------- */

final class V5WebDavClient
{
    private array $cfg;
    /** @var callable */
    private $transport;
    private string $base;   // no trailing slash
    private string $host;

    public function __construct(array $cfg, ?callable $transport = null)
    {
        $this->cfg = v5_cfg($cfg);
        $this->transport = $transport ?? 'v5_http_transport';
        $this->base = rtrim((string)$this->cfg['webdav_url'], '/');
        if ($this->base === '') throw new V5BackupException('webdav_url is not set.', 'disabled');
        v5_url_guard($this->base, [], !empty($this->cfg['backup_allow_http_loopback']), 'webdav_url');
        $this->host = strtolower(trim((string)parse_url($this->base, PHP_URL_HOST), '[]'));
        if ((string)$this->cfg['webdav_user'] === '') {
            throw new V5BackupException('webdav_user is not set.', 'disabled');
        }
    }

    private function urlFor(string $key): string
    {
        if ($key === '') return $this->base . '/';
        $segments = array_map('rawurlencode', explode('/', $key));
        return $this->base . '/' . implode('/', $segments);
    }

    private function request(string $method, string $key, string $body, array $extraHeaders, int $maxBytes, array $okStatuses = []): array
    {
        $url = $this->urlFor($key);
        v5_url_guard($url, [$this->host], !empty($this->cfg['backup_allow_http_loopback']), 'WebDAV request URL');
        $headers = array_merge([
            'Authorization' => 'Basic ' . base64_encode($this->cfg['webdav_user'] . ':' . $this->cfg['webdav_pass']),
        ], $extraHeaders);
        $res = ($this->transport)($method, $url, $headers, [
            'body' => $body,
            'timeout' => max(5, (int)$this->cfg['backup_timeout_seconds']),
            'max_bytes' => $maxBytes,
        ]);
        $status = (int)($res['status'] ?? 0);
        if ($status >= 300 && $status < 400 && !in_array($status, $okStatuses, true)) {
            throw new V5BackupException("WebDAV endpoint redirected ($status); redirects are not followed. Check webdav_url (trailing path/scheme).", 'http');
        }
        if (($status < 200 || $status >= 300) && !in_array($status, $okStatuses, true)) {
            throw new V5BackupException("WebDAV $method failed (HTTP $status).", 'http');
        }
        return $res;
    }

    public function put(string $key, string $body, string $contentType = 'application/octet-stream'): array
    {
        // Best-effort MKCOL for each parent folder (201 created, 405
        // already exists, 301 some servers); the PUT decides success.
        $parts = explode('/', $key);
        array_pop($parts);
        $acc = '';
        foreach ($parts as $part) {
            $acc = $acc === '' ? $part : $acc . '/' . $part;
            try { $this->request('MKCOL', $acc, '', [], 65536, [301, 405]); }
            catch (V5BackupException $ex) { /* PUT will surface real errors */ }
        }
        $res = $this->request('PUT', $key, $body, ['Content-Type' => $contentType], 1048576);
        return ['key' => $key, 'etag' => $res['headers']['etag'] ?? null, 'status' => (int)$res['status']];
    }

    public function get(string $key): string
    {
        $max = max(1048576, (int)$this->cfg['backup_max_bytes']) + 1048576;
        return (string)$this->request('GET', $key, '', [], $max)['body'];
    }

    public function delete(string $key): void
    {
        $this->request('DELETE', $key, '', [], 1048576);
    }

    /** PROPFIND Depth:1 on the prefix folder. WebDAV dialects vary;
     *  rows mirror the S3 shape. A 404 folder lists as empty. */
    public function list(string $prefix): array
    {
        try {
            $res = $this->request('PROPFIND', rtrim($prefix, '/'), '', [
                'Depth' => '1', 'Content-Type' => 'application/xml',
            ], 8388608);
        } catch (V5BackupException $ex) {
            if (str_contains($ex->getMessage(), 'HTTP 404')) return [];
            throw $ex;
        }
        $xml = (string)$res['body'];
        $rows = [];
        if (preg_match_all('#<(?:\w+:)?response[^>]*>(.*?)</(?:\w+:)?response>#s', $xml, $blocks)) {
            foreach ($blocks[1] as $block) {
                if (!preg_match('#<(?:\w+:)?href>([^<]+)</(?:\w+:)?href>#', $block, $m)) continue;
                $href = html_entity_decode($m[1], ENT_QUOTES | ENT_XML1, 'UTF-8');
                $name = basename(rtrim(urldecode((string)parse_url($href, PHP_URL_PATH)), '/'));
                if (!str_ends_with($name, '.sdocbk')) continue;
                $size = preg_match('#<(?:\w+:)?getcontentlength>(\d+)</#', $block, $sm) ? (int)$sm[1] : 0;
                $modified = preg_match('#<(?:\w+:)?getlastmodified>([^<]+)</#', $block, $lm) ? trim($lm[1]) : '';
                $rows[] = ['key' => $prefix . $name, 'size' => $size,
                           'last_modified' => $modified, 'etag' => ''];
            }
        }
        usort($rows, static fn($a, $b) => strcmp($a['key'], $b['key']));
        return $rows;
    }
}

/* ---------------- Backup operations ---------------- */

function v5_backup_driver(array $cfg, ?callable $transport = null, ?callable $clock = null): object
{
    $c = v5_cfg($cfg);
    $status = v5_feature_status($c)['backup'];
    if (!$status['enabled']) {
        throw new V5BackupException('Cloud backup is not configured: ' . $status['reason'] . '.', 'disabled');
    }
    return $c['backup_driver'] === 'webdav'
        ? new V5WebDavClient($c, $transport)
        : new V5S3Client($c, $transport, $clock);
}

/** Create + upload a backup. Options pass through to collect/create;
 *  'transport'/'clock' injectable for tests. */
function v5_backup_upload(array $cfg, array $opts = []): array
{
    $c = v5_cfg($cfg);
    $driver = v5_backup_driver($c, $opts['transport'] ?? null, $opts['clock'] ?? null);
    $archive = v5_backup_create($c, $opts);
    $put = $driver->put($archive['key'], $archive['bytes'], 'application/octet-stream');
    v5_audit('cloud_backup_uploaded', $archive['key'] . ' ' . $archive['size'] . ' bytes sha256=' . $archive['sha256']);
    return [
        'key' => $archive['key'], 'size' => $archive['size'],
        'sha256' => $archive['sha256'], 'etag' => $put['etag'],
        'driver' => (string)$c['backup_driver'],
        'files' => count($archive['manifest']['files']),
        'manifest' => $archive['manifest'],
    ];
}

function v5_backup_list(array $cfg, array $opts = []): array
{
    $c = v5_cfg($cfg);
    $driver = v5_backup_driver($c, $opts['transport'] ?? null, $opts['clock'] ?? null);
    $rows = $driver->list(v5_backup_prefix($c));
    return array_values(array_filter($rows,
        static fn($r) => str_ends_with((string)$r['key'], '.sdocbk')));
}

function v5_backup_download(string $key, array $cfg, array $opts = []): string
{
    $c = v5_cfg($cfg);
    $driver = v5_backup_driver($c, $opts['transport'] ?? null, $opts['clock'] ?? null);
    return $driver->get($key);
}

function v5_backup_delete(string $key, array $cfg, array $opts = []): void
{
    $c = v5_cfg($cfg);
    $driver = v5_backup_driver($c, $opts['transport'] ?? null, $opts['clock'] ?? null);
    $driver->delete($key);
    v5_audit('cloud_backup_deleted', $key);
}

/** Keep the newest $keep backups under the prefix, delete the rest.
 *  Only hankosign-backup-*.sdocbk keys are ever pruned. */
function v5_backup_prune(int $keep, array $cfg, array $opts = []): array
{
    if ($keep < 1) throw new V5BackupException('Refusing to prune to fewer than 1 backup.', 'config');
    $rows = array_values(array_filter(v5_backup_list($cfg, $opts),
        static fn($r) => preg_match('#(^|/)hankosign-backup-[^/]+\.sdocbk$#', (string)$r['key'])));
    usort($rows, static fn($a, $b) => strcmp((string)$b['key'], (string)$a['key'])); // timestamped keys sort newest-first
    $victims = array_slice($rows, $keep);
    $deleted = [];
    foreach ($victims as $row) {
        if (empty($opts['dry_run'])) v5_backup_delete((string)$row['key'], $cfg, $opts);
        $deleted[] = (string)$row['key'];
    }
    return ['kept' => min($keep, count($rows)), 'deleted' => $deleted,
            'dry_run' => !empty($opts['dry_run'])];
}

/**
 * Restore an archive (bytes, or ['key'=>...] to download first) into
 * $targetDir — a STAGING folder; the coordinator/operator then moves
 * app.sqlite + storage/ into place. Everything is decrypted and
 * hash-verified before any write. Options: dry_run (plan only, no
 * writes, target not created), overwrite (default false: existing
 * files are conflicts), allow_config (default false: an archive
 * containing config.php/secret-named files is rejected outright).
 */
function v5_backup_restore($source, string $targetDir, array $cfg, array $opts = []): array
{
    $c = v5_cfg($cfg);
    $bytes = is_array($source)
        ? v5_backup_download((string)($source['key'] ?? ''), $c, $opts)
        : (string)$source;
    $verified = v5_backup_verify_archive($bytes, $c);
    $files = $verified['files'];
    foreach (array_keys($files) as $name) {
        if (v5_backup_is_secret_name(basename($name)) && empty($opts['allow_config'])) {
            throw new V5BackupException("Archive contains $name (secret/config); refusing to restore it without allow_config. Nothing was written.", 'restore');
        }
    }
    $target = rtrim($targetDir, '/');
    if ($target === '' || $target === '/') {
        throw new V5BackupException('Restore target must be a staging folder, not the filesystem root.', 'restore');
    }
    $plan = []; $conflicts = [];
    foreach ($files as $name => $data) {
        $dest = $target . '/' . $name;
        $exists = file_exists($dest) || is_link($dest);
        $action = $exists ? (empty($opts['overwrite']) ? 'conflict' : 'overwrite') : 'create';
        if ($action === 'conflict') $conflicts[] = $name;
        $plan[] = ['name' => $name, 'bytes' => strlen($data),
                   'sha256' => hash('sha256', $data), 'action' => $action];
    }
    $result = [
        'dry_run' => !empty($opts['dry_run']),
        'target' => $target,
        'manifest' => $verified['manifest'],
        'plan' => $plan,
        'conflicts' => $conflicts,
        'written' => [],
    ];
    if (!empty($opts['dry_run'])) return $result;
    if ($conflicts) {
        throw new V5BackupException('Restore would overwrite existing files (' . implode(', ', array_slice($conflicts, 0, 10))
            . (count($conflicts) > 10 ? ', ...' : '') . '). Restore into an empty staging folder or pass overwrite. Nothing was written.', 'restore');
    }
    foreach ($files as $name => $data) {
        $dest = $target . '/' . $name;
        $dir = dirname($dest);
        if (!is_dir($dir) && !mkdir($dir, 0770, true) && !is_dir($dir)) {
            throw new V5BackupException("Cannot create restore folder for $name.", 'restore');
        }
        // Refuse to write through a symlinked directory inside target.
        $realTarget = realpath($target);
        $realDir = realpath($dir);
        if ($realTarget === false || $realDir === false
            || !str_starts_with($realDir, $realTarget)) {
            throw new V5BackupException("Restore path for $name escapes the target folder; refusing.", 'restore');
        }
        if (is_link($dest)) throw new V5BackupException("Restore destination for $name is a symlink; refusing.", 'restore');
        $tmp = $dir . '/.restore-' . bin2hex(random_bytes(6)) . '.tmp';
        if (file_put_contents($tmp, $data, LOCK_EX) !== strlen($data)) {
            @unlink($tmp);
            throw new V5BackupException("Failed writing $name during restore.", 'restore');
        }
        @chmod($tmp, 0600);
        if (!rename($tmp, $dest)) {
            @unlink($tmp);
            throw new V5BackupException("Failed placing $name during restore.", 'restore');
        }
        $result['written'][] = $name;
    }
    v5_audit('cloud_backup_restored', count($result['written']) . ' files to staging target');
    return $result;
}

/* ---------------- SMS / ID verification providers ---------------- */

interface V5SmsProvider
{
    /** Send one SMS. Returns ['provider_id'=>?string,'status'=>string].
     *  Throws V5VerificationException on provider/transport failure. */
    public function send(string $phoneE164, string $message): array;
}

/** Twilio-style Messages API: POST {base}/2010-04-01/Accounts/{sid}/
 *  Messages.json, form To/From/Body, HTTP Basic sid:auth_token.
 *  sms_api_base is configurable (Twilio-compatible gateways, tests). */
final class V5TwilioSmsProvider implements V5SmsProvider
{
    private array $cfg;
    /** @var callable */
    private $transport;

    public function __construct(array $cfg, ?callable $transport = null)
    {
        $this->cfg = v5_cfg($cfg);
        $this->transport = $transport ?? 'v5_http_transport';
    }

    public function send(string $phoneE164, string $message): array
    {
        $base = rtrim((string)$this->cfg['sms_api_base'], '/');
        if ($base === '') throw new V5VerificationException('sms_api_base is not set.', 'disabled');
        try {
            v5_url_guard($base, [], false, 'sms_api_base');
        } catch (V5BackupException $ex) {
            throw new V5VerificationException($ex->getMessage(), 'disabled');
        }
        $sid = (string)$this->cfg['sms_account_sid'];
        if (!preg_match('/^[A-Za-z0-9]{8,64}$/', $sid)) {
            throw new V5VerificationException('sms_account_sid is invalid.', 'disabled');
        }
        $url = $base . '/2010-04-01/Accounts/' . rawurlencode($sid) . '/Messages.json';
        $host = strtolower(trim((string)parse_url($base, PHP_URL_HOST), '[]'));
        try {
            v5_url_guard($url, [$host], false, 'SMS request URL');
        } catch (V5BackupException $ex) {
            throw new V5VerificationException($ex->getMessage(), 'disabled');
        }
        $res = ($this->transport)('POST', $url, [
            'Authorization' => 'Basic ' . base64_encode($sid . ':' . (string)$this->cfg['sms_auth_token']),
            'Content-Type' => 'application/x-www-form-urlencoded',
            'Accept' => 'application/json',
        ], [
            'body' => http_build_query([
                'To' => $phoneE164,
                'From' => (string)$this->cfg['sms_from'],
                'Body' => $message,
            ]),
            'timeout' => 15, 'max_bytes' => 262144,
        ]);
        $status = (int)($res['status'] ?? 0);
        $json = json_decode((string)($res['body'] ?? ''), true);
        if ($status < 200 || $status >= 300 || !is_array($json)) {
            $detail = is_array($json) && isset($json['message']) && is_scalar($json['message'])
                ? substr((string)$json['message'], 0, 160) : "HTTP $status";
            throw new V5VerificationException("SMS provider refused the message ($detail).", 'provider');
        }
        return [
            'provider_id' => isset($json['sid']) && is_scalar($json['sid']) ? (string)$json['sid'] : null,
            'status' => isset($json['status']) && is_scalar($json['status']) ? (string)$json['status'] : 'queued',
        ];
    }
}

/** Test/dev only: records messages instead of sending. Selected only
 *  by sms_provider='mock'; never enable in production (codes would be
 *  "sent" to nowhere and verification would be theatre). */
final class V5MockSmsProvider implements V5SmsProvider
{
    /** @var array<int,array{to:string,body:string}> */
    public array $sent = [];
    public function send(string $phoneE164, string $message): array
    {
        $this->sent[] = ['to' => $phoneE164, 'body' => $message];
        return ['provider_id' => 'mock-' . count($this->sent), 'status' => 'sent'];
    }
}

interface V5IdvProvider
{
    /** Create a hosted verification session. $input: reference (our
     *  session id), signer_name, signer_email, return_url, webhook_url.
     *  Returns ['provider_session_id'=>?string,'redirect_url'=>string,
     *  'expires_at'=>?int]. Throws on failure. */
    public function createSession(array $input): array;
}

/**
 * Generic hosted-IDV contract:
 *   POST {idv_api_base}/v1/verification-sessions
 *   Authorization: Bearer {idv_api_key}
 *   {reference, signer:{name,email}, return_url, webhook_url}
 *   -> 2xx {id, redirect_url (or url), expires_at (unix or ISO)}
 * Real providers (Persona, Stripe Identity, Onfido, Veriff) differ in
 * paths/fields; map them here or add a provider class. Webhook payload
 * contract is documented on idvWebhook().
 */
final class V5GenericIdvProvider implements V5IdvProvider
{
    private array $cfg;
    /** @var callable */
    private $transport;

    public function __construct(array $cfg, ?callable $transport = null)
    {
        $this->cfg = v5_cfg($cfg);
        $this->transport = $transport ?? 'v5_http_transport';
    }

    public function createSession(array $input): array
    {
        $base = rtrim((string)$this->cfg['idv_api_base'], '/');
        if ($base === '') throw new V5VerificationException('idv_api_base is not set.', 'disabled');
        $allowLoop = !empty($this->cfg['idv_allow_http_loopback']);
        try {
            v5_url_guard($base, [], $allowLoop, 'idv_api_base');
            $url = $base . '/v1/verification-sessions';
            $host = strtolower(trim((string)parse_url($base, PHP_URL_HOST), '[]'));
            v5_url_guard($url, [$host], $allowLoop, 'IDV request URL');
        } catch (V5BackupException $ex) {
            throw new V5VerificationException($ex->getMessage(), 'disabled');
        }
        $res = ($this->transport)('POST', $url, [
            'Authorization' => 'Bearer ' . (string)$this->cfg['idv_api_key'],
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ], [
            'body' => json_encode([
                'reference' => $input['reference'],
                'signer' => ['name' => $input['signer_name'], 'email' => $input['signer_email']],
                'return_url' => $input['return_url'],
                'webhook_url' => $input['webhook_url'],
            ], JSON_UNESCAPED_SLASHES),
            'timeout' => 15, 'max_bytes' => 262144,
        ]);
        $status = (int)($res['status'] ?? 0);
        $json = json_decode((string)($res['body'] ?? ''), true);
        if ($status < 200 || $status >= 300 || !is_array($json)) {
            throw new V5VerificationException("ID verification provider refused the session (HTTP $status).", 'provider');
        }
        $redirect = $json['redirect_url'] ?? $json['url'] ?? null;
        if (!is_string($redirect) || $redirect === '') {
            throw new V5VerificationException('ID verification provider returned no redirect URL; failing closed.', 'provider');
        }
        $expires = null;
        if (isset($json['expires_at'])) {
            $expires = is_numeric($json['expires_at'])
                ? (int)$json['expires_at']
                : (strtotime((string)$json['expires_at']) ?: null);
        }
        return [
            'provider_session_id' => isset($json['id']) && is_scalar($json['id']) ? (string)$json['id'] : null,
            'redirect_url' => $redirect,
            'expires_at' => $expires,
        ];
    }
}

/** Test/dev only mock IDV provider. */
final class V5MockIdvProvider implements V5IdvProvider
{
    public array $created = [];
    public function createSession(array $input): array
    {
        $this->created[] = $input;
        $sep = str_contains((string)$input['return_url'], '?') ? '&' : '?';
        return [
            'provider_session_id' => 'mock-idv-' . $input['reference'],
            'redirect_url' => 'https://idv.example.test/verify/' . rawurlencode((string)$input['reference'])
                . '?return=' . rawurlencode((string)$input['return_url'] . $sep . 'idv=' . $input['reference']),
            'expires_at' => null,
        ];
    }
}

/** DDL for the coordinator's init_schema (also run lazily by the
 *  service). Unix timestamps keep timezone bugs out of expiry logic. */
function v5_verification_ddl(bool $mysql): array
{
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    return [
        "CREATE TABLE IF NOT EXISTS v5_sms_otps (id $id, signer_key VARCHAR(191) NOT NULL,"
        . " phone_hash VARCHAR(64) NOT NULL, phone_masked VARCHAR(32) NOT NULL,"
        . " code_hash VARCHAR(64) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'pending',"
        . " attempts INT NOT NULL DEFAULT 0, max_attempts INT NOT NULL DEFAULT 5,"
        . " ip_hash VARCHAR(64) NULL, provider_id VARCHAR(128) NULL,"
        . " created_at INT NOT NULL, expires_at INT NOT NULL, verified_at INT NULL)$eng",
        "CREATE TABLE IF NOT EXISTS v5_idv_sessions (id VARCHAR(64) PRIMARY KEY,"
        . " signer_key VARCHAR(191) NOT NULL, provider VARCHAR(32) NOT NULL,"
        . " provider_session_id VARCHAR(191) NULL, status VARCHAR(16) NOT NULL DEFAULT 'pending',"
        . " signer_name VARCHAR(255) NULL, signer_email VARCHAR(255) NULL,"
        . " evidence_json TEXT NULL, created_at INT NOT NULL, expires_at INT NOT NULL,"
        . " updated_at INT NOT NULL, verified_at INT NULL)$eng",
    ];
}

final class V5VerificationService
{
    private array $cfg;
    private ?PDO $pdo;
    /** @var callable|null */
    private $transport;
    /** @var callable():int */
    private $clock;
    private ?V5SmsProvider $smsProvider;
    private ?V5IdvProvider $idvProvider;
    private bool $tablesReady = false;

    /**
     * $opts: transport, clock, sms_provider (object), idv_provider
     * (object), otp_code_generator (callable():string, tests only).
     * PDO defaults to lib.php db() when available.
     */
    public function __construct(array $cfg, ?PDO $pdo = null, array $opts = [])
    {
        $this->cfg = v5_cfg($cfg);
        $this->pdo = $pdo;
        $this->transport = $opts['transport'] ?? null;
        $this->clock = $opts['clock'] ?? static fn() => time();
        $this->smsProvider = $opts['sms_provider'] ?? null;
        $this->idvProvider = $opts['idv_provider'] ?? null;
        $this->codeGenerator = $opts['otp_code_generator'] ?? null;
    }
    /** @var callable|null */
    private $codeGenerator;

    private function db(): PDO
    {
        if ($this->pdo === null) {
            if (!function_exists('db')) {
                throw new V5VerificationException('No database available for verification state.', 'config');
            }
            $this->pdo = db();
        }
        if (!$this->tablesReady) {
            $mysql = $this->pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
            foreach (v5_verification_ddl($mysql) as $ddl) $this->pdo->exec($ddl);
            foreach ([
                'CREATE INDEX idx_v5_otp_signer ON v5_sms_otps (signer_key, created_at)',
                'CREATE INDEX idx_v5_otp_ip ON v5_sms_otps (ip_hash, created_at)',
                'CREATE INDEX idx_v5_idv_signer ON v5_idv_sessions (signer_key, created_at)',
                'CREATE INDEX idx_v5_idv_provider ON v5_idv_sessions (provider_session_id)',
            ] as $idx) {
                try { $this->pdo->exec($idx); } catch (Throwable $ex) { /* exists / no CREATE INDEX IF NOT EXISTS on MySQL */ }
            }
            $this->tablesReady = true;
        }
        return $this->pdo;
    }

    private function pepper(): string
    {
        $pepper = (string)($this->cfg['sms_code_pepper'] ?: ($this->cfg['cron_key'] ?? ''));
        if (strlen($pepper) < 16 || stripos($pepper, 'change_me') !== false) {
            throw new V5VerificationException('Set sms_code_pepper (or cron_key) to a long random secret before enabling SMS codes.', 'disabled');
        }
        return $pepper;
    }

    private function sms(): V5SmsProvider
    {
        $status = v5_feature_status($this->cfg)['sms'];
        if (!$status['enabled']) {
            throw new V5VerificationException('SMS verification is not configured: ' . $status['reason'] . '.', 'disabled');
        }
        if ($this->smsProvider === null) {
            $this->smsProvider = $this->cfg['sms_provider'] === 'mock'
                ? new V5MockSmsProvider()
                : new V5TwilioSmsProvider($this->cfg, $this->transport);
        }
        return $this->smsProvider;
    }

    private function idv(): V5IdvProvider
    {
        $status = v5_feature_status($this->cfg)['idv'];
        if (!$status['enabled']) {
            throw new V5VerificationException('ID verification is not configured: ' . $status['reason'] . '.', 'disabled');
        }
        if ($this->idvProvider === null) {
            $this->idvProvider = $this->cfg['idv_provider'] === 'mock'
                ? new V5MockIdvProvider()
                : new V5GenericIdvProvider($this->cfg, $this->transport);
        }
        return $this->idvProvider;
    }

    private static function signerKey(string $signerKey): string
    {
        $signerKey = trim($signerKey);
        if ($signerKey === '' || strlen($signerKey) > 191 || preg_match('/[\x00-\x1f\x7f]/', $signerKey)) {
            throw new V5VerificationException('Invalid signer key.', 'validation');
        }
        return $signerKey;
    }

    public static function normalizePhone(string $phone): string
    {
        $phone = preg_replace('/[\s\-()]/', '', trim($phone));
        if (!preg_match('/^\+[1-9]\d{7,14}$/', (string)$phone)) {
            throw new V5VerificationException('Phone number must be in international format, e.g. +61412345678.', 'validation');
        }
        return (string)$phone;
    }

    public static function maskPhone(string $phone): string
    {
        return strlen($phone) <= 4 ? '***' : str_repeat('*', strlen($phone) - 2) . substr($phone, -2);
    }

    private function codeHash(string $signerKey, string $phone, string $code): string
    {
        return hash_hmac('sha256', $signerKey . '|' . $phone . '|' . $code, $this->pepper());
    }

    /**
     * Send an SMS code to a signer. Rate-limited per signer, per phone
     * and per IP (hashed), with a resend cooldown; a new code
     * supersedes any pending one. Only the HMAC of the code is stored.
     * Returns ['status'=>'sent','phone_masked','expires_at'] — never
     * the code itself.
     */
    public function smsSend(string $signerKey, string $phone, string $ip = ''): array
    {
        $provider = $this->sms(); // fail closed before touching state
        $signerKey = self::signerKey($signerKey);
        $phone = self::normalizePhone($phone);
        $now = (int)($this->clock)();
        $pdo = $this->db();
        $phoneHash = hash_hmac('sha256', 'phone|' . $phone, $this->pepper());
        $ipHash = $ip !== '' ? hash_hmac('sha256', 'ip|' . $ip, $this->pepper()) : null;
        $since = $now - 3600;
        $count = function (string $where, array $params) use ($pdo, $since): int {
            $st = $pdo->prepare("SELECT COUNT(*) FROM v5_sms_otps WHERE $where AND created_at>?");
            $st->execute(array_merge($params, [$since]));
            return (int)$st->fetchColumn();
        };
        if ($count('signer_key=?', [$signerKey]) >= max(1, (int)$this->cfg['sms_rate_limit_per_hour'])
            || $count('phone_hash=?', [$phoneHash]) >= max(1, (int)$this->cfg['sms_rate_limit_phone_per_hour'])
            || ($ipHash !== null && $count('ip_hash=?', [$ipHash]) >= max(1, (int)$this->cfg['sms_rate_limit_ip_per_hour']))) {
            throw new V5VerificationException('Too many verification codes requested. Try again later.', 'rate_limited');
        }
        $cooldown = max(0, (int)$this->cfg['sms_resend_cooldown_seconds']);
        if ($cooldown > 0) {
            $st = $pdo->prepare('SELECT MAX(created_at) FROM v5_sms_otps WHERE signer_key=?');
            $st->execute([$signerKey]);
            $last = $st->fetchColumn();
            if ($last !== null && $last !== false && (int)$last > $now - $cooldown) {
                throw new V5VerificationException('Please wait before requesting another code.', 'rate_limited');
            }
        }
        $code = $this->codeGenerator !== null
            ? (string)($this->codeGenerator)()
            : str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        if (!preg_match('/^\d{6}$/', $code)) {
            throw new V5VerificationException('Code generator produced an invalid code.', 'config');
        }
        $ttl = max(60, min(3600, (int)$this->cfg['sms_otp_ttl_seconds']));
        $pdo->prepare("UPDATE v5_sms_otps SET status='superseded' WHERE signer_key=? AND status='pending'")
            ->execute([$signerKey]);
        $pdo->prepare('INSERT INTO v5_sms_otps (signer_key,phone_hash,phone_masked,code_hash,status,attempts,max_attempts,ip_hash,created_at,expires_at)'
            . ' VALUES (?,?,?,?,?,?,?,?,?,?)')
            ->execute([$signerKey, $phoneHash, self::maskPhone($phone),
                $this->codeHash($signerKey, $phone, $code), 'pending', 0,
                max(1, min(20, (int)$this->cfg['sms_otp_max_attempts'])), $ipHash, $now, $now + $ttl]);
        $otpId = (int)$pdo->lastInsertId();
        $appName = preg_replace('/[\r\n]+/', ' ', substr(function_exists('org_name')?org_name():'Document signing', 0, 40));
        $message = $appName . ' verification code: ' . $code
            . '. It expires in ' . max(1, (int)round($ttl / 60)) . ' minutes. Never share this code.';
        try {
            $sent = $provider->send($phone, $message);
        } catch (Throwable $ex) {
            // Keep the row (rate limits still count the attempt) but it
            // can never verify.
            $pdo->prepare("UPDATE v5_sms_otps SET status='send_failed' WHERE id=?")->execute([$otpId]);
            throw $ex instanceof V5VerificationException ? $ex
                : new V5VerificationException('SMS could not be sent.', 'provider');
        }
        if (!empty($sent['provider_id'])) {
            $pdo->prepare('UPDATE v5_sms_otps SET provider_id=? WHERE id=?')
                ->execute([substr((string)$sent['provider_id'], 0, 128), $otpId]);
        }
        v5_audit('sms_otp_sent', $signerKey . ' ' . self::maskPhone($phone));
        return ['status' => 'sent', 'phone_masked' => self::maskPhone($phone),
                'expires_at' => $now + $ttl, 'provider_status' => $sent['status'] ?? 'queued'];
    }

    /**
     * Verify a code. Returns ['ok'=>bool,'reason'=>string]; reasons:
     * verified|no_code|expired|locked|wrong_code. The coordinator
     * should show one generic message for every failure. Codes are
     * single-use; wrong guesses count toward lockout atomically.
     */
    public function smsVerify(string $signerKey, string $phone, string $code): array
    {
        $this->sms(); // disabled feature must not verify anything
        $signerKey = self::signerKey($signerKey);
        $phone = self::normalizePhone($phone);
        $code = preg_replace('/\s+/', '', trim($code));
        $now = (int)($this->clock)();
        $pdo = $this->db();
        $st = $pdo->prepare("SELECT * FROM v5_sms_otps WHERE signer_key=? AND status='pending' ORDER BY id DESC LIMIT 1");
        $st->execute([$signerKey]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if (!$row) return ['ok' => false, 'reason' => 'no_code'];
        if ((int)$row['expires_at'] <= $now) {
            $pdo->prepare("UPDATE v5_sms_otps SET status='expired' WHERE id=? AND status='pending'")
                ->execute([$row['id']]);
            return ['ok' => false, 'reason' => 'expired'];
        }
        if ((int)$row['attempts'] >= (int)$row['max_attempts']) {
            $pdo->prepare("UPDATE v5_sms_otps SET status='locked' WHERE id=? AND status='pending'")
                ->execute([$row['id']]);
            return ['ok' => false, 'reason' => 'locked'];
        }
        $expected = (string)$row['code_hash'];
        $given = preg_match('/^\d{6}$/', (string)$code)
            ? $this->codeHash($signerKey, $phone, (string)$code) : str_repeat('0', 64);
        if (!hash_equals($expected, $given)) {
            $pdo->prepare("UPDATE v5_sms_otps SET attempts=attempts+1 WHERE id=? AND status='pending'")
                ->execute([$row['id']]);
            $st = $pdo->prepare('SELECT attempts,max_attempts FROM v5_sms_otps WHERE id=?');
            $st->execute([$row['id']]);
            $fresh = $st->fetch(PDO::FETCH_ASSOC);
            if ($fresh && (int)$fresh['attempts'] >= (int)$fresh['max_attempts']) {
                $pdo->prepare("UPDATE v5_sms_otps SET status='locked' WHERE id=? AND status='pending'")
                    ->execute([$row['id']]);
                v5_audit('sms_otp_locked', $signerKey);
                return ['ok' => false, 'reason' => 'locked'];
            }
            return ['ok' => false, 'reason' => 'wrong_code'];
        }
        $claim = $pdo->prepare("UPDATE v5_sms_otps SET status='verified', verified_at=? WHERE id=? AND status='pending' AND expires_at>?");
        $claim->execute([$now, $row['id'], $now]);
        if ($claim->rowCount() < 1) return ['ok' => false, 'reason' => 'no_code']; // raced/replayed
        v5_audit('sms_otp_verified', $signerKey . ' ' . $row['phone_masked']);
        return ['ok' => true, 'reason' => 'verified', 'verified_at' => $now,
                'phone_masked' => $row['phone_masked']];
    }

    /* ---- ID verification sessions ---- */

    private function idvUrl(string $cfgKey, string $page): string
    {
        $url = trim((string)($this->cfg[$cfgKey] ?? ''));
        if ($url === '') {
            $appUrl = rtrim((string)($this->cfg['app_url'] ?? ''), '/');
            if ($appUrl === '' && function_exists('app_url')) $appUrl = app_url();
            if ($appUrl === '') {
                throw new V5VerificationException("Set $cfgKey or app_url before enabling ID verification.", 'disabled');
            }
            $url = $appUrl . '/index.php?page=' . $page;
        }
        try {
            v5_url_guard($url, [], !empty($this->cfg['idv_allow_http_loopback']), $cfgKey);
        } catch (V5BackupException $ex) {
            throw new V5VerificationException($ex->getMessage(), 'disabled');
        }
        return $url;
    }

    /**
     * Start an ID-verification session; redirect the signer to
     * redirect_url. The return URL alone proves nothing — only the
     * signed webhook (or a provider status poll the coordinator adds)
     * may move a session to verified.
     */
    public function idvCreate(string $signerKey, string $signerName, string $signerEmail): array
    {
        $provider = $this->idv();
        $signerKey = self::signerKey($signerKey);
        $signerName = trim($signerName);
        if (strlen($signerName) < 2 || strlen($signerName) > 255
            || !filter_var(trim($signerEmail), FILTER_VALIDATE_EMAIL)) {
            throw new V5VerificationException('Signer name/email is invalid.', 'validation');
        }
        $now = (int)($this->clock)();
        $ttl = max(300, min(86400, (int)$this->cfg['idv_session_ttl_seconds']));
        $sessionId = bin2hex(random_bytes(16));
        $created = $provider->createSession([
            'reference' => $sessionId,
            'signer_name' => $signerName,
            'signer_email' => trim($signerEmail),
            'return_url' => $this->idvUrl('idv_return_url', 'idv_return'),
            'webhook_url' => $this->idvUrl('idv_webhook_url', 'idv_webhook'),
        ]);
        $redirect = (string)($created['redirect_url'] ?? '');
        try {
            // Provider-supplied URL the browser will visit: https only
            // (loopback http in tests), no credentials, no metadata.
            v5_url_guard($redirect, [], !empty($this->cfg['idv_allow_http_loopback']), 'IDV redirect URL');
        } catch (V5BackupException $ex) {
            throw new V5VerificationException('ID verification provider returned an unsafe redirect URL; failing closed.', 'provider');
        }
        $expires = $created['expires_at'] ?? null;
        $expires = is_int($expires) && $expires > $now && $expires <= $now + 86400
            ? $expires : $now + $ttl;
        $this->db()->prepare('INSERT INTO v5_idv_sessions (id,signer_key,provider,provider_session_id,status,signer_name,signer_email,created_at,expires_at,updated_at)'
            . ' VALUES (?,?,?,?,?,?,?,?,?,?)')
            ->execute([$sessionId, $signerKey, (string)$this->cfg['idv_provider'],
                isset($created['provider_session_id']) ? substr((string)$created['provider_session_id'], 0, 191) : null,
                'pending', $signerName, trim($signerEmail), $now, $expires, $now]);
        v5_audit('idv_session_created', $signerKey . ' ' . $sessionId);
        return ['session_id' => $sessionId, 'redirect_url' => $redirect,
                'status' => 'pending', 'expires_at' => $expires];
    }

    /** Session status with lazy expiry. Null = unknown session. */
    public function idvStatus(string $sessionId): ?array
    {
        $this->idv();
        $pdo = $this->db();
        $st = $pdo->prepare('SELECT * FROM v5_idv_sessions WHERE id=?');
        $st->execute([$sessionId]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if (!$row) return null;
        $now = (int)($this->clock)();
        if ($row['status'] === 'pending' && (int)$row['expires_at'] <= $now) {
            $pdo->prepare("UPDATE v5_idv_sessions SET status='expired', updated_at=? WHERE id=? AND status='pending'")
                ->execute([$now, $sessionId]);
            $row['status'] = 'expired';
        }
        return [
            'session_id' => $row['id'], 'signer_key' => $row['signer_key'],
            'status' => $row['status'], 'provider' => $row['provider'],
            'expires_at' => (int)$row['expires_at'],
            'verified_at' => $row['verified_at'] !== null ? (int)$row['verified_at'] : null,
            'evidence' => $row['evidence_json'] ? json_decode((string)$row['evidence_json'], true) : null,
        ];
    }

    /** Signing gate: latest session for the signer is verified
     *  (optionally within $maxAgeSeconds). Fail closed otherwise. */
    public function idvIsVerified(string $signerKey, int $maxAgeSeconds = 0): bool
    {
        $this->idv();
        $signerKey = self::signerKey($signerKey);
        $st = $this->db()->prepare('SELECT status,verified_at FROM v5_idv_sessions WHERE signer_key=? ORDER BY created_at DESC, id DESC LIMIT 1');
        $st->execute([$signerKey]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if (!$row || $row['status'] !== 'verified') return false;
        if ($maxAgeSeconds > 0) {
            return $row['verified_at'] !== null
                && (int)$row['verified_at'] >= (int)($this->clock)() - $maxAgeSeconds;
        }
        return true;
    }

    /**
     * Signed webhook callback. Signature header formats accepted:
     *   "<hex>", "sha256=<hex>", or Stripe-style "t=<unix>,v1=<hex>"
     *   (signed payload "t.rawBody", 5-minute tolerance).
     * HMAC-SHA256 with idv_webhook_secret over the RAW body — the
     * coordinator must pass php://input verbatim, never re-encoded JSON.
     * Payload: {reference|session_id, provider_session_id|id, status,
     *           evidence:{...}} with status in verified|approved|passed|
     *           failed|declined|rejected|expired|pending|processing.
     * State machine: pending -> verified|failed|expired; terminal
     * states are immutable (duplicate = idempotent ok, conflicting
     * terminal = ok:false reason:conflict, no change). Unknown status,
     * bad signature, unknown session: throw, no state change.
     */
    public function idvWebhook(string $rawBody, string $signatureHeader): array
    {
        $this->idv();
        $secret = (string)$this->cfg['idv_webhook_secret'];
        if (strlen($secret) < 16) {
            throw new V5VerificationException('idv_webhook_secret is not configured.', 'disabled');
        }
        if (strlen($rawBody) > 262144) {
            throw new V5VerificationException('Webhook body too large.', 'validation');
        }
        $now = (int)($this->clock)();
        $given = trim($signatureHeader);
        $signedPayload = $rawBody;
        if (preg_match('/(?:^|,)\s*t=(\d+)/', $given, $tm)
            && preg_match('/(?:^|,)\s*v1=([0-9a-fA-F]{64})/', $given, $vm)) {
            if (abs($now - (int)$tm[1]) > 300) {
                throw new V5VerificationException('Webhook timestamp is outside the tolerance window.', 'bad_signature');
            }
            $signedPayload = $tm[1] . '.' . $rawBody;
            $given = $vm[1];
        } elseif (str_starts_with(strtolower($given), 'sha256=')) {
            $given = substr($given, 7);
        }
        $expected = hash_hmac('sha256', $signedPayload, $secret);
        if (!preg_match('/^[0-9a-fA-F]{64}$/', $given) || !hash_equals($expected, strtolower($given))) {
            throw new V5VerificationException('Webhook signature verification failed.', 'bad_signature');
        }
        $payload = json_decode($rawBody, true);
        if (!is_array($payload)) {
            throw new V5VerificationException('Webhook body is not JSON.', 'validation');
        }
        $statusRaw = strtolower(trim((string)($payload['status'] ?? '')));
        $status = [
            'verified' => 'verified', 'approved' => 'verified', 'passed' => 'verified',
            'failed' => 'failed', 'declined' => 'failed', 'rejected' => 'failed',
            'expired' => 'expired',
            'pending' => 'pending', 'processing' => 'pending', 'requires_input' => 'pending',
        ][$statusRaw] ?? null;
        if ($status === null) {
            throw new V5VerificationException("Unknown IDV status '$statusRaw'; failing closed.", 'unknown_status');
        }
        $pdo = $this->db();
        $row = null;
        foreach (['reference', 'session_id'] as $k) {
            if (!empty($payload[$k]) && is_scalar($payload[$k])) {
                $st = $pdo->prepare('SELECT * FROM v5_idv_sessions WHERE id=?');
                $st->execute([(string)$payload[$k]]);
                $row = $st->fetch(PDO::FETCH_ASSOC) ?: null;
                if ($row) break;
            }
        }
        if (!$row) {
            foreach (['provider_session_id', 'id'] as $k) {
                if (!empty($payload[$k]) && is_scalar($payload[$k])) {
                    $st = $pdo->prepare('SELECT * FROM v5_idv_sessions WHERE provider_session_id=? ORDER BY created_at DESC LIMIT 1');
                    $st->execute([(string)$payload[$k]]);
                    $row = $st->fetch(PDO::FETCH_ASSOC) ?: null;
                    if ($row) break;
                }
            }
        }
        if (!$row) {
            throw new V5VerificationException('Webhook references an unknown IDV session.', 'unknown_session');
        }
        $current = (string)$row['status'];
        if ($current === 'pending' && (int)$row['expires_at'] <= $now && $status !== 'expired') {
            $pdo->prepare("UPDATE v5_idv_sessions SET status='expired', updated_at=? WHERE id=? AND status='pending'")
                ->execute([$now, $row['id']]);
            v5_audit('idv_webhook_expired', $row['signer_key'] . ' ' . $row['id']);
            return ['ok' => false, 'reason' => 'expired', 'session_id' => $row['id'], 'status' => 'expired'];
        }
        if ($current !== 'pending') {
            if ($current === $status) {
                return ['ok' => true, 'reason' => 'duplicate', 'session_id' => $row['id'], 'status' => $current];
            }
            v5_audit('idv_webhook_conflict', $row['signer_key'] . ' ' . $row['id'] . " $current vs $status");
            return ['ok' => false, 'reason' => 'conflict', 'session_id' => $row['id'], 'status' => $current];
        }
        if ($status === 'pending') {
            return ['ok' => true, 'reason' => 'still_pending', 'session_id' => $row['id'], 'status' => 'pending'];
        }
        $evidence = self::sanitizeEvidence(is_array($payload['evidence'] ?? null) ? $payload['evidence'] : []);
        $claim = $pdo->prepare("UPDATE v5_idv_sessions SET status=?, evidence_json=?, verified_at=?, updated_at=? WHERE id=? AND status='pending'");
        $claim->execute([$status, $evidence ? json_encode($evidence, JSON_UNESCAPED_SLASHES) : null,
            $status === 'verified' ? $now : null, $now, $row['id']]);
        if ($claim->rowCount() < 1) { // raced with another webhook
            $fresh = $this->idvStatus((string)$row['id']);
            return ['ok' => ($fresh['status'] ?? null) === $status,
                    'reason' => ($fresh['status'] ?? null) === $status ? 'duplicate' : 'conflict',
                    'session_id' => $row['id'], 'status' => $fresh['status'] ?? $current];
        }
        v5_audit('idv_' . $status, $row['signer_key'] . ' ' . $row['id']);
        return ['ok' => true, 'reason' => $status, 'session_id' => $row['id'], 'status' => $status];
    }

    /** Whitelisted scalar evidence only — never document numbers,
     *  images, or full DOB from a provider payload. */
    private static function sanitizeEvidence(array $evidence): array
    {
        $out = [];
        foreach (['provider', 'reference', 'document_type', 'issuing_country',
                  'name_match', 'date_of_birth_match', 'method', 'assurance_level'] as $k) {
            if (!isset($evidence[$k])) continue;
            $v = $evidence[$k];
            if (is_bool($v)) $out[$k] = $v;
            elseif (is_scalar($v)) $out[$k] = substr((string)$v, 0, 255);
        }
        return $out;
    }

    /** Cron helper: expire stale pending rows. Returns counts. */
    public function pruneExpired(): array
    {
        $now = (int)($this->clock)();
        $pdo = $this->db();
        $a = $pdo->prepare("UPDATE v5_sms_otps SET status='expired' WHERE status='pending' AND expires_at<=?");
        $a->execute([$now]);
        $b = $pdo->prepare("UPDATE v5_idv_sessions SET status='expired', updated_at=? WHERE status='pending' AND expires_at<=?");
        $b->execute([$now, $now]);
        return ['sms_expired' => $a->rowCount(), 'idv_expired' => $b->rowCount()];
    }
}
