<?php
declare(strict_types=1);
/**
 * HankoSign shared-hosting PHP v6 — live-service connection testers + config
 * wizard fragment (admin page=service_tests).
 *
 * Every tester returns:
 *   ['ok'=>bool, 'service'=>string,
 *    'checks'=>[['name'=>string,'ok'=>bool,'detail'=>string], ...],
 *    'diagnosis'=>string]
 *
 * Rules honoured by all testers:
 *  - NO secret values in output. Details/diagnoses are scrubbed of every
 *    secret-looking config value (and its base64 form) before return.
 *  - Fail-closed: missing/invalid config is a failed check, never a pass.
 *  - Timeouts: cfg['service_test_timeout_seconds'] (default 10, clamp 1-30)
 *    is passed to every transport; real transports enforce it.
 *  - SSRF guards (same pattern as v5_url_guard()/webhook_url_allowed()):
 *    https only; http only to loopback when a loopback-test flag is set
 *    (backup_allow_http_loopback / idv_allow_http_loopback /
 *    service_test_allow_http_loopback); cloud-metadata hosts always
 *    blocked; private/reserved IP literals blocked, and — for real (not
 *    injected-mock) transports — hostnames resolving to private/reserved
 *    addresses blocked, unless cfg['service_test_allow_private_endpoints']
 *    is explicitly true (e.g. a LAN MinIO/Nextcloud the admin configured).
 *    Redirects are never followed by the built-in HTTP transport.
 *  - No side effects beyond a self-cleaning probe object
 *    (hankosign-test.txt PUT/GET/DELETE) and a dropped TEMPORARY table.
 *    SMTP sends only when $testTo is given AND $sendTest is explicitly
 *    true. SMS never sends. IDV never creates a session. TSA probing is
 *    reachability only (no timestamp is requested).
 *
 * Injectable transports (tests / coordinator):
 *  - MySQL  $pdoFactory: fn(string $dsn, string $user, string $pass,
 *           array $opts): object  (PDO or duck-typed query()/exec())
 *  - SMTP   $transport:  fn(array $cfg, int $timeout): object with
 *           read():string, write(string):void, startTls():bool, close():void
 *  - HTTP   $http/$fetcher: fn(string $method, string $url, array $headers,
 *           array $opts): array{status:int,headers:array,body:string}
 *           ($opts: body, timeout, max_bytes) — same shape as
 *           v5_http_transport(). TSA fetcher may also return bool.
 *
 * When v5_backup_sms.php is loaded, its V5S3Client (SigV4) /
 * V5WebDavClient / v5_http_transport() are reused; otherwise minimal
 * built-in equivalents below are used. This file has no load-time side
 * effects and does not require lib.php.
 */

/* ------------------------------------------------------------- helpers */

/** Secret-looking config values that must never appear in output. */
function v6st_secret_values(array $cfg): array
{
    $out = [];
    foreach ($cfg as $k => $v) {
        if (!is_string($v) || $v === '') continue;
        if (preg_match('/(pass|secret|token|api_key|access_key|private|pepper|credential|auth)/i', (string)$k)) {
            $out[] = $v;
            $out[] = base64_encode($v);
        }
    }
    // Basic-auth blobs built from user:pass pairs.
    foreach ([['webdav_user', 'webdav_pass'], ['sms_account_sid', 'sms_auth_token'],
              ['smtp_user', 'smtp_pass'], ['seal_tsa_user', 'seal_tsa_pass']] as [$u, $p]) {
        if (!empty($cfg[$u]) && !empty($cfg[$p])) {
            $out[] = base64_encode((string)$cfg[$u] . ':' . (string)$cfg[$p]);
        }
    }
    $out = array_values(array_unique(array_filter($out, static fn($s) => strlen($s) >= 4)));
    usort($out, static fn($a, $b) => strlen($b) <=> strlen($a));
    return $out;
}

/** Scrub secrets + credential-shaped fragments from any output string. */
function v6st_scrub(string $s, array $cfg): string
{
    foreach (v6st_secret_values($cfg) as $secret) {
        $s = str_replace($secret, '[masked]', $s);
    }
    $s = (string)preg_replace('/(Authorization\s*:\s*)(Basic|Bearer)\s+\S+/i', '$1$2 [masked]', $s);
    $s = (string)preg_replace('/(Signature=)[0-9a-f]{16,}/i', '$1[masked]', $s);
    $s = (string)preg_replace('/(api-key\s*[:=]\s*)\S+/i', '$1[masked]', $s);
    $s = (string)preg_replace('#(https?://)[^/@\s]+@#i', '$1[masked]@', $s);
    return substr($s, 0, 600);
}

function v6st_timeout(array $cfg): int
{
    return max(1, min(30, (int)($cfg['service_test_timeout_seconds'] ?? 10)));
}

function v6st_check(array &$checks, string $name, bool $ok, string $detail, array $cfg): bool
{
    $checks[] = ['name' => $name, 'ok' => $ok, 'detail' => v6st_scrub($detail, $cfg)];
    return $ok;
}

function v6st_result(string $service, array $checks, string $diagnosis, array $cfg): array
{
    $ok = $checks !== [];
    foreach ($checks as $c) {
        if (empty($c['ok'])) { $ok = false; break; }
    }
    return ['ok' => $ok, 'service' => $service, 'checks' => $checks,
            'diagnosis' => v6st_scrub($diagnosis, $cfg)];
}

function v6st_is_loopback_host(string $host): bool
{
    $host = strtolower(trim($host, '[]'));
    return $host === 'localhost' || $host === '::1' || str_starts_with($host, '127.');
}

function v6st_is_metadata_host(string $host): bool
{
    $host = strtolower(trim($host, '[]'));
    return in_array($host, ['169.254.169.254', '169.254.170.2', 'fd00:ec2::254',
        'metadata.google.internal', 'metadata.goog', 'instance-data'], true);
}

function v6st_allow_http_loopback(array $cfg): bool
{
    return !empty($cfg['service_test_allow_http_loopback'])
        || !empty($cfg['backup_allow_http_loopback'])
        || !empty($cfg['idv_allow_http_loopback']);
}

/**
 * SSRF guard for an outbound URL. Returns '' when allowed, else the reason.
 * $resolveDns=true for real transports (fail closed on unresolvable or
 * private-resolving hosts); false when a mock transport is injected, so
 * example.test hosts in tests are not DNS-checked (literal-IP, scheme and
 * metadata checks still apply).
 */
function v6st_url_guard(string $url, array $cfg, bool $resolveDns, string $what): string
{
    if ($url === '' || preg_match('/[\s\x00-\x1f\x7f]/', $url)) {
        return "$what is empty or contains invalid characters.";
    }
    $p = parse_url($url);
    $scheme = strtolower((string)($p['scheme'] ?? ''));
    $host = strtolower(trim((string)($p['host'] ?? ''), '[]'));
    if ($host === '' || isset($p['user']) || isset($p['pass']) || isset($p['fragment'])) {
        return "$what is malformed or carries credentials/fragment.";
    }
    if (v6st_is_metadata_host($host)) {
        return "$what points at a cloud metadata address; refusing.";
    }
    if ($scheme === 'http' && !(v6st_allow_http_loopback($cfg) && v6st_is_loopback_host($host))) {
        return "$what must be https (http only to loopback when a loopback-test flag is set).";
    }
    if (!in_array($scheme, ['http', 'https'], true)) {
        return "$what must be https.";
    }
    $allowPrivate = !empty($cfg['service_test_allow_private_endpoints']);
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        if (v6st_is_loopback_host($host)) {
            return v6st_allow_http_loopback($cfg) || $allowPrivate
                ? '' : "$what points at loopback; set a loopback-test flag only for local test servers.";
        }
        if (!filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
            && !$allowPrivate) {
            return "$what points at a private/reserved address; refusing (set service_test_allow_private_endpoints only for a trusted LAN endpoint you configured).";
        }
        return '';
    }
    if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
        if (v6st_is_loopback_host($host) && (v6st_allow_http_loopback($cfg) || $allowPrivate)) return '';
        return "$what points at a local/internal hostname; refusing.";
    }
    if ($resolveDns && !$allowPrivate) {
        $ips = gethostbynamel($host) ?: [];
        if (function_exists('dns_get_record')) {
            foreach ((array)@dns_get_record($host, DNS_AAAA) as $r) {
                if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
            }
        }
        if (!$ips) return "$what host does not resolve from this server; check DNS/endpoint.";
        foreach ($ips as $ip) {
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                return "$what host resolves to a private/reserved address; refusing.";
            }
        }
    }
    return '';
}

/** Built-in HTTP transport (streams, TLS verified, no redirects, capped). */
function v6st_http_transport(string $method, string $url, array $headers, array $opts = []): array
{
    if (function_exists('v5_http_transport')) {
        return v5_http_transport($method, $url, $headers, $opts);
    }
    $body = (string)($opts['body'] ?? '');
    $timeout = max(1, min(30, (int)($opts['timeout'] ?? 10)));
    $maxBytes = max(1024, (int)($opts['max_bytes'] ?? 262144));
    $lines = [];
    foreach ($headers as $k => $v) {
        if (preg_match('/[^A-Za-z0-9-]/', (string)$k) || preg_match('/[\r\n]/', (string)$v)) {
            throw new RuntimeException('Invalid request header.');
        }
        $lines[] = "$k: $v";
    }
    if ($body !== '' || in_array($method, ['PUT', 'POST'], true)) {
        $lines[] = 'Content-Length: ' . strlen($body);
    }
    $ctx = stream_context_create([
        'http' => ['method' => $method, 'header' => implode("\r\n", $lines) . "\r\n",
                   'content' => $body, 'timeout' => $timeout, 'ignore_errors' => true,
                   'follow_location' => 0, 'max_redirects' => 1, 'protocol_version' => 1.1],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'SNI_enabled' => true],
    ]);
    $fp = @fopen($url, 'rb', false, $ctx);
    if ($fp === false) {
        throw new RuntimeException('Could not reach the configured endpoint (DNS, TLS or connection failure).');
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
        $chunk = fread($fp, 65536);
        if ($chunk === false || $chunk === '') {
            if (stream_get_meta_data($fp)['timed_out'] ?? false) {
                fclose($fp);
                throw new RuntimeException('Endpoint timed out.');
            }
            break;
        }
        $data .= $chunk;
        if (strlen($data) > $maxBytes) {
            fclose($fp);
            throw new RuntimeException('Endpoint response exceeds the size cap; refusing.');
        }
    }
    fclose($fp);
    return ['status' => $status, 'headers' => $respHeaders, 'body' => $data];
}

function v6st_http_diagnosis(int $status, string $what): string
{
    if ($status === 401 || $status === 403) {
        return "$what rejected the credentials or permissions (HTTP $status). Check the key/user, its scope, and bucket/folder permissions.";
    }
    if ($status === 404) {
        return "$what returned HTTP 404. Check the endpoint, bucket/folder name and path.";
    }
    if ($status >= 300 && $status < 400) {
        return "$what redirected (HTTP $status); redirects are not followed. Check the endpoint URL (scheme, region, trailing path).";
    }
    if ($status >= 500) return "$what returned HTTP $status (provider/server error); retry later or check provider status.";
    if ($status === 0) return "$what gave no HTTP response (DNS, TLS, timeout or connection failure).";
    return "$what returned HTTP $status.";
}

function v6st_masked_set(array $cfg, string $key): string
{
    return trim((string)($cfg[$key] ?? '')) !== '' ? "$key is set (masked)" : "$key is not set";
}

/* ---------------------------------------------------------------- MySQL */

function v6_test_mysql(array $cfg, ?callable $pdoFactory = null): array
{
    $checks = [];
    $driver = strtolower(trim((string)($cfg['db_driver'] ?? 'sqlite')));
    v6st_check($checks, 'config', $driver === 'mysql'
        && trim((string)($cfg['db_host'] ?? '')) !== ''
        && trim((string)($cfg['db_name'] ?? '')) !== ''
        && trim((string)($cfg['db_user'] ?? '')) !== '',
        $driver !== 'mysql'
            ? "db_driver is '$driver'; set db_driver=mysql (plus db_host/db_name/db_user/db_pass) to test MySQL."
            : 'db_driver=mysql, host/database/user set; ' . v6st_masked_set($cfg, 'db_pass') . '.', $cfg);
    if (!$checks[0]['ok']) {
        return v6st_result('mysql', $checks, 'MySQL is not configured. In cPanel create the database and user, grant ALL PRIVILEGES on that database, then copy the exact prefixed names into config.php.', $cfg);
    }
    $host = (string)$cfg['db_host'];
    $port = '';
    if (preg_match('/^(.+):(\d+)$/', $host, $m) && !str_contains($host, '/')) {
        $host = $m[1]; $port = ';port=' . $m[2];
    }
    $dsn = str_starts_with($host, '/')
        ? "mysql:unix_socket=$host;dbname={$cfg['db_name']};charset=utf8mb4"
        : "mysql:host=$host$port;dbname={$cfg['db_name']};charset=utf8mb4";
    $opts = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
             PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
             PDO::ATTR_TIMEOUT => v6st_timeout($cfg)];
    if (defined('PDO::MYSQL_ATTR_FOUND_ROWS')) $opts[PDO::MYSQL_ATTR_FOUND_ROWS] = true;
    $factory = $pdoFactory ?? static fn(string $d, string $u, string $p, array $o) => new PDO($d, $u, $p, $o);
    try {
        $pdo = $factory($dsn, (string)$cfg['db_user'], (string)($cfg['db_pass'] ?? ''), $opts);
    } catch (Throwable $ex) {
        $msg = $ex->getMessage();
        v6st_check($checks, 'connect', false, 'Connection failed: ' . $msg, $cfg);
        $diagnosis = match (true) {
            (bool)preg_match('/1045|access denied/i', $msg) =>
                'Access denied: db_user/db_pass are wrong, or the user was not added to this database in cPanel (MySQL Databases > Add User To Database, ALL PRIVILEGES).',
            (bool)preg_match('/1049|unknown database/i', $msg) =>
                'Unknown database: db_name does not exist or lacks the cPanel account prefix (e.g. cpaneluser_hankosign).',
            (bool)preg_match('/2002|2003|2006|connection refused|no such file|timed out|getaddrinfo|name or service/i', $msg) =>
                'Host unreachable: try db_host=localhost (some hosts need 127.0.0.1), check the port/socket your host documents, and that MySQL is running.',
            default => 'Connection failed; compare db_host/db_name/db_user/db_pass with cPanel > MySQL Databases exactly.',
        };
        return v6st_result('mysql', $checks, $diagnosis, $cfg);
    }
    v6st_check($checks, 'connect', true, 'Connected to database ' . (string)$cfg['db_name'] . ' as ' . (string)$cfg['db_user'] . '.', $cfg);
    $scalar = static function (string $sql) use ($pdo) {
        $st = $pdo->query($sql);
        if (is_object($st) && method_exists($st, 'fetchColumn')) return $st->fetchColumn();
        if (is_array($st)) return $st[0] ?? null;
        return null;
    };
    try {
        $one = $scalar('SELECT 1');
        v6st_check($checks, 'select_1', (string)$one === '1', 'SELECT 1 returned ' . var_export($one, true) . '.', $cfg);
        $version = (string)($scalar('SELECT VERSION()') ?? '');
        v6st_check($checks, 'version', $version !== '', $version !== '' ? "Server version $version." : 'VERSION() returned nothing.', $cfg);
        $charset = (string)($scalar('SELECT @@character_set_database') ?? '');
        v6st_check($checks, 'charset', str_starts_with(strtolower($charset), 'utf8'),
            $charset !== '' ? "Database charset is $charset (utf8mb4 expected)." : 'Could not read database charset.', $cfg);
    } catch (Throwable $ex) {
        v6st_check($checks, 'queries', false, 'Probe query failed: ' . $ex->getMessage(), $cfg);
        return v6st_result('mysql', $checks, 'Connected but probe queries failed; the user may lack basic privileges on this database.', $cfg);
    }
    // CREATE permission probe: TEMPORARY table only, always dropped.
    $probe = 'hankosign_test_probe';
    try {
        $pdo->exec("CREATE TEMPORARY TABLE $probe (id INT PRIMARY KEY)");
        $pdo->exec("INSERT INTO $probe (id) VALUES (1)");
        v6st_check($checks, 'create_temp_table', true, 'Created, wrote and dropped a TEMPORARY probe table (CREATE TEMPORARY TABLES privilege present; app schema creation also needs CREATE/ALTER).', $cfg);
    } catch (Throwable $ex) {
        $msg = $ex->getMessage();
        v6st_check($checks, 'create_temp_table', false, 'TEMPORARY table probe failed: ' . $msg, $cfg);
        return v6st_result('mysql', $checks,
            preg_match('/1142|1227|denied|privilege/i', $msg)
                ? 'The DB user lacks CREATE privileges. In cPanel grant ALL PRIVILEGES on this database; the app creates/upgrades its tables automatically.'
                : 'TEMPORARY table probe failed; check the user privileges on this database.', $cfg);
    } finally {
        try { $pdo->exec("DROP TEMPORARY TABLE IF EXISTS $probe"); } catch (Throwable $ignored) {}
    }
    return v6st_result('mysql', $checks, 'MySQL is reachable and usable. Keep db_pass only in config.php (600, outside public_html if possible).', $cfg);
}

/* ----------------------------------------------------------------- SMTP */

/** Real SMTP socket transport (same dialogue shape as smtp_send()). */
final class V6SmtpSocketTransport
{
    /** @var resource|null */
    private $fp = null;
    public function __construct(array $cfg, int $timeout)
    {
        $host = (string)$cfg['smtp_host'];
        $port = (int)($cfg['smtp_port'] ?? 587);
        $remote = ((($cfg['smtp_secure'] ?? 'tls') === 'ssl') ? 'ssl://' : 'tcp://') . $host . ':' . $port;
        $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true,
                                                 'SNI_enabled' => true, 'peer_name' => $host]]);
        $fp = @stream_socket_client($remote, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $ctx);
        if (!$fp) throw new RuntimeException("Could not connect to SMTP host ($errstr).");
        $this->fp = $fp;
        stream_set_timeout($fp, $timeout);
    }
    public function read(): string
    {
        $s = '';
        while (($l = fgets($this->fp, 515)) !== false) {
            $s .= $l;
            if (isset($l[3]) && $l[3] === ' ') break;
        }
        return $s;
    }
    public function write(string $line): void { fwrite($this->fp, $line . "\r\n"); }
    public function startTls(): bool
    {
        return (bool)@stream_socket_enable_crypto($this->fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
    }
    public function close(): void
    {
        if ($this->fp) { @fclose($this->fp); $this->fp = null; }
    }
}

/**
 * Probe connect/EHLO/STARTTLS/AUTH. Sends a message ONLY when $testTo is a
 * valid address AND $sendTest is explicitly true.
 */
function v6_test_smtp(array $cfg, ?callable $transport = null, string $testTo = '', bool $sendTest = false): array
{
    $checks = [];
    $host = trim((string)($cfg['smtp_host'] ?? ''));
    $port = (int)($cfg['smtp_port'] ?? 587);
    $secure = strtolower(trim((string)($cfg['smtp_secure'] ?? 'tls')));
    $from = trim((string)($cfg['mail_from'] ?? ''));
    $configOk = $host !== '' && $port >= 1 && $port <= 65535
        && in_array($secure, ['tls', 'ssl', 'none'], true)
        && filter_var($from, FILTER_VALIDATE_EMAIL) !== false
        && !preg_match('/[\s\x00-\x1f\x7f]/', $host);
    v6st_check($checks, 'config', $configOk,
        $configOk
            ? "smtp_host=$host port=$port secure=$secure mail_from=$from; " . v6st_masked_set($cfg, 'smtp_pass') . '.'
            : 'Set smtp_host, smtp_port (587 tls / 465 ssl / 25 none), smtp_secure, smtp_user/smtp_pass and a valid mail_from on your domain.', $cfg);
    if (!$configOk) {
        return v6st_result('smtp', $checks, 'SMTP is not configured. Create a mailbox in cPanel > Email Accounts and use its full address as smtp_user/mail_from.', $cfg);
    }
    if ($secure === 'none' && trim((string)($cfg['smtp_user'] ?? '')) !== '') {
        v6st_check($checks, 'transport_security', false,
            'smtp_secure=none with AUTH would send the password in clear text; use tls (587) or ssl (465).', $cfg);
        return v6st_result('smtp', $checks, 'Refusing to AUTH over a plaintext connection. Switch to port 587 + tls or 465 + ssl.', $cfg);
    }
    $factory = $transport ?? static fn(array $c, int $t) => new V6SmtpSocketTransport($c, $t);
    $conn = null;
    $cmd = static function (string $line) use (&$conn): string {
        $conn->write($line);
        return (string)$conn->read();
    };
    $code = static fn(string $reply): string => substr(trim($reply), 0, 3);
    try {
        $conn = $factory($cfg, v6st_timeout($cfg));
        $greeting = (string)$conn->read();
        if (!v6st_check($checks, 'connect', $code($greeting) === '220',
                'Server greeting: ' . trim($greeting), $cfg)) {
            return v6st_result('smtp', $checks, 'SMTP host answered but not with a 220 greeting; check host/port (587 tls, 465 ssl).', $cfg);
        }
        $ehloHost = parse_url((string)($cfg['app_url'] ?? ''), PHP_URL_HOST) ?: 'localhost';
        $ehlo = $cmd('EHLO ' . $ehloHost);
        if (!v6st_check($checks, 'ehlo', $code($ehlo) === '250', 'EHLO reply: ' . trim(str_replace("\r\n", ' | ', $ehlo)), $cfg)) {
            return v6st_result('smtp', $checks, 'EHLO was refused; this may not be an SMTP submission server.', $cfg);
        }
        if ($secure === 'tls') {
            $start = $cmd('STARTTLS');
            $tlsOk = $code($start) === '220' && (bool)$conn->startTls();
            if (!v6st_check($checks, 'starttls', $tlsOk,
                    $code($start) !== '220' ? 'STARTTLS refused: ' . trim($start)
                        : ($tlsOk ? 'STARTTLS negotiated with certificate verification.' : 'TLS handshake/certificate verification failed.'), $cfg)) {
                return v6st_result('smtp', $checks, 'STARTTLS failed. Check port 587 + tls (not 465), the host name matches the certificate, and the host supports STARTTLS.', $cfg);
            }
            $ehlo2 = $cmd('EHLO ' . $ehloHost);
            v6st_check($checks, 'ehlo_after_tls', $code($ehlo2) === '250', 'EHLO after STARTTLS: ' . trim($ehlo2), $cfg);
        } elseif ($secure === 'ssl') {
            v6st_check($checks, 'implicit_tls', true, 'Implicit TLS (ssl) connection established with certificate verification.', $cfg);
        }
        if (trim((string)($cfg['smtp_user'] ?? '')) !== '') {
            $auth = $cmd('AUTH LOGIN');
            $authOk = $code($auth) === '334'
                && $code($cmd(base64_encode((string)$cfg['smtp_user']))) === '334'
                && $code($cmd(base64_encode((string)($cfg['smtp_pass'] ?? '')))) === '235';
            if (!v6st_check($checks, 'auth', $authOk,
                    $authOk ? 'AUTH LOGIN accepted (credentials masked).' : 'AUTH LOGIN rejected.', $cfg)) {
                return v6st_result('smtp', $checks, 'Authentication failed: smtp_user is usually the full mailbox address; reset the mailbox password in cPanel and update smtp_pass. Some hosts block AUTH from web servers or require an app password.', $cfg);
            }
        } else {
            v6st_check($checks, 'auth', true, 'No smtp_user set; unauthenticated relay assumed (only safe for a local host relay).', $cfg);
        }
        if ($testTo !== '' && $sendTest) {
            if (!filter_var($testTo, FILTER_VALIDATE_EMAIL)) {
                v6st_check($checks, 'send_test', false, 'Test recipient is not a valid email address; nothing sent.', $cfg);
            } else {
                $sent = $code($cmd('MAIL FROM: <' . $from . '>')) === '250'
                    && $code($cmd('RCPT TO: <' . $testTo . '>')) === '250'
                    && $code($cmd('DATA')) === '354';
                if ($sent) {
                    $conn->write("From: $from\r\nTo: $testTo\r\nSubject: HankoSign SMTP test\r\n"
                        . "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"
                        . "This is a HankoSign service-test message. No action needed.\r\n.");
                    $sent = $code((string)$conn->read()) === '250';
                }
                v6st_check($checks, 'send_test', $sent,
                    $sent ? "Test message accepted for $testTo." : 'Server refused the test message (MAIL/RCPT/DATA).', $cfg);
                if (!$sent) {
                    return v6st_result('smtp', $checks, 'Login works but sending was refused: mail_from must be a mailbox/alias on this account, and SPF/DKIM for the domain should be set in cPanel > Email Deliverability.', $cfg);
                }
            }
        } else {
            v6st_check($checks, 'send_test', true,
                'Not sent: sending needs a test recipient plus the explicit send flag.', $cfg);
        }
        try { $cmd('QUIT'); } catch (Throwable $ignored) {}
        return v6st_result('smtp', $checks, 'SMTP probe passed. Set SPF/DKIM (cPanel > Email Deliverability) so signing mail does not land in spam.', $cfg);
    } catch (Throwable $ex) {
        v6st_check($checks, 'connect', false, 'SMTP probe failed: ' . $ex->getMessage(), $cfg);
        return v6st_result('smtp', $checks, 'Could not reach the SMTP server: check smtp_host/port, that outbound ports 587/465 are not blocked by the host, and smtp_secure matches the port.', $cfg);
    } finally {
        if ($conn && method_exists($conn, 'close')) $conn->close();
    }
}


/* -------------------------------------------------------------- Brevo API */

/**
 * Brevo HTTP API status/send test. Account lookup (GET /v3/account) proves
 * the key works without sending; a message is sent only with a valid test
 * recipient AND explicit send flag. Key is masked in all output.
 */
function v6_test_brevo(array $cfg, ?callable $http = null, string $testTo = '', bool $sendTest = false): array
{
    $checks = [];
    $apiKey = trim((string)($cfg['brevo_api_key'] ?? ''));
    $from = trim((string)($cfg['mail_from'] ?? ''));
    $configOk = $apiKey !== '' && filter_var($from, FILTER_VALIDATE_EMAIL) !== false;
    v6st_check($checks, 'config', $configOk,
        $configOk
            ? "mail_from=$from; " . v6st_masked_set($cfg, 'brevo_api_key') . '; transport=Brevo HTTPS API (SMTP ignored while key is set).'
            : 'Set brevo_api_key (Brevo > Settings > SMTP & API > API keys, starts xkeysib-) and a valid mail_from verified sender in config.php.', $cfg);
    if (!$configOk) {
        return v6st_result('brevo', $checks, 'Brevo API is not configured. This is the recommended transport when hosting blocks outbound SMTP ports; otherwise SMTP/PHP mail() is used.', $cfg);
    }
    $transport = $http ?? static fn(string $m, string $u, array $h, array $o): array => v6st_http_transport($m, $u, $h, $o);
    $headers = ['accept' => 'application/json', 'api-key' => $apiKey, 'content-type' => 'application/json'];
    try {
        $res = $transport('GET', 'https://api.brevo.com/v3/account', $headers,
            ['body' => '', 'timeout' => v6st_timeout($cfg), 'max_bytes' => 262144]);
        $status = (int)($res['status'] ?? 0);
        $accountOk = $status >= 200 && $status < 300;
        v6st_check($checks, 'account', $accountOk,
            $accountOk ? "Brevo account lookup succeeded (HTTP $status); API key accepted."
                       : "Brevo account lookup failed (HTTP $status): " . substr((string)($res['body'] ?? ''), 0, 300), $cfg);
        if (!$accountOk) {
            return v6st_result('brevo', $checks,
                in_array($status, [401, 403], true)
                    ? 'Brevo rejected the API key. Create a fresh API key (not an SMTP key) in Brevo > Settings > SMTP & API > API keys and update brevo_api_key in config.php.'
                    : 'Brevo API account lookup failed. Check outbound HTTPS from the host and retry; SMTP settings are not used while brevo_api_key is set.', $cfg);
        }
        if ($testTo !== '' && $sendTest) {
            if (!filter_var($testTo, FILTER_VALIDATE_EMAIL)) {
                v6st_check($checks, 'send_test', false, 'Test recipient is not a valid email address; nothing sent.', $cfg);
                return v6st_result('brevo', $checks, 'Enter a valid test recipient to send a Brevo test email.', $cfg);
            }
            $payload = [
                'sender' => ['email' => $from],
                'to' => [['email' => $testTo]],
                'subject' => 'HankoSign Brevo API test',
                'textContent' => 'This is a HankoSign service-test message sent via the Brevo HTTP API. No action needed.',
            ];
            $senderName = trim((string)($cfg['mail_from_name'] ?? ''));
            if ($senderName !== '') $payload['sender']['name'] = $senderName;
            $res = $transport('POST', 'https://api.brevo.com/v3/smtp/email', $headers,
                ['body' => (string)json_encode($payload), 'timeout' => v6st_timeout($cfg), 'max_bytes' => 262144]);
            $status = (int)($res['status'] ?? 0);
            $sent = $status >= 200 && $status < 300;
            v6st_check($checks, 'send_test', $sent,
                $sent ? "Brevo accepted the test message for $testTo (HTTP $status)."
                      : "Brevo refused the test message (HTTP $status): " . substr((string)($res['body'] ?? ''), 0, 300), $cfg);
            if (!$sent) {
                return v6st_result('brevo', $checks, 'Brevo key works but sending was refused: mail_from must be a verified sender or on an authenticated domain (SPF/DKIM) in Brevo, and the account must have sending credit.', $cfg);
            }
        } else {
            v6st_check($checks, 'send_test', true,
                'Not sent: sending needs a test recipient plus the explicit send flag.', $cfg);
        }
        return v6st_result('brevo', $checks, 'Brevo HTTP API is ready. While brevo_api_key is set, HankoSign sends over HTTPS and ignores SMTP, so blocked SMTP ports do not matter.', $cfg);
    } catch (Throwable $ex) {
        v6st_check($checks, 'account', false, 'Brevo API probe failed: ' . $ex->getMessage(), $cfg);
        return v6st_result('brevo', $checks, 'Could not reach api.brevo.com over HTTPS. Check outbound HTTPS/DNS from the host; no SMTP fallback is attempted while brevo_api_key is set.', $cfg);
    }
}

/* ------------------------------------------------------------ S3/WebDAV */

/** Minimal SigV4 signer, used only when V5S3Client is not loaded. */
function v6st_s3_sign(array $cfg, string $method, string $key, string $body): array
{
    $endpoint = rtrim((string)$cfg['s3_endpoint'], '/');
    $p = parse_url($endpoint);
    $scheme = strtolower((string)$p['scheme']);
    $host = strtolower(trim((string)$p['host'], '[]'));
    $port = $p['port'] ?? null;
    $style = strtolower((string)($cfg['s3_style'] ?? 'auto'));
    $virtual = $style === 'virtual' || ($style === 'auto' && str_ends_with($host, '.amazonaws.com'));
    $hostHeader = ($virtual ? $cfg['s3_bucket'] . '.' . $host : $host)
        . ($port && $port !== ($scheme === 'https' ? 443 : 80) ? ':' . $port : '');
    $segments = [];
    if (!empty($p['path']) && trim((string)$p['path'], '/') !== '') {
        foreach (explode('/', trim((string)$p['path'], '/')) as $s) $segments[] = rawurlencode($s);
    }
    if (!$virtual) $segments[] = rawurlencode((string)$cfg['s3_bucket']);
    foreach (explode('/', $key) as $s) $segments[] = rawurlencode($s);
    $uri = '/' . implode('/', $segments);
    $now = time();
    $amzDate = gmdate('Ymd\THis\Z', $now);
    $dateStamp = gmdate('Ymd', $now);
    $payloadHash = hash('sha256', $body);
    $headers = ['host' => $hostHeader, 'x-amz-content-sha256' => $payloadHash, 'x-amz-date' => $amzDate];
    if (trim((string)($cfg['s3_session_token'] ?? '')) !== '') {
        $headers['x-amz-security-token'] = (string)$cfg['s3_session_token'];
    }
    ksort($headers);
    $canonicalHeaders = '';
    foreach ($headers as $k => $v) $canonicalHeaders .= "$k:$v\n";
    $signed = implode(';', array_keys($headers));
    $canonical = implode("\n", [strtoupper($method), $uri, '', $canonicalHeaders, $signed, $payloadHash]);
    $scope = "$dateStamp/{$cfg['s3_region']}/s3/aws4_request";
    $toSign = "AWS4-HMAC-SHA256\n$amzDate\n$scope\n" . hash('sha256', $canonical);
    $kDate = hash_hmac('sha256', $dateStamp, 'AWS4' . (string)$cfg['s3_secret_key'], true);
    $kRegion = hash_hmac('sha256', (string)$cfg['s3_region'], $kDate, true);
    $kService = hash_hmac('sha256', 's3', $kRegion, true);
    $kSigning = hash_hmac('sha256', 'aws4_request', $kService, true);
    $headers['authorization'] = 'AWS4-HMAC-SHA256 Credential=' . $cfg['s3_access_key'] . '/' . $scope
        . ', SignedHeaders=' . $signed . ', Signature=' . hash_hmac('sha256', $toSign, $kSigning);
    $out = [];
    foreach ($headers as $k => $v) $out[implode('-', array_map('ucfirst', explode('-', $k)))] = $v;
    return [$scheme . '://' . $hostHeader . $uri, $out];
}

function v6st_probe_key(array $cfg): string
{
    $prefix = trim((string)($cfg['backup_prefix'] ?? 'hankosign/'), '/');
    return ($prefix !== '' ? $prefix . '/' : '') . 'hankosign-test.txt';
}

/**
 * Shared HEAD/PUT/GET/DELETE probe. $request(method, body): array{status,body}
 * may throw on transport failure. A pre-existing probe object (HEAD 200) is
 * reported, overwritten with the probe token, then deleted.
 */
function v6st_object_probe(string $service, array $cfg, callable $request, string $what): array
{
    $checks = [];
    $token = 'hankosign-service-test ' . bin2hex(random_bytes(8)) . "\n";
    $status = static fn(array $r): int => (int)($r['status'] ?? 0);
    try {
        $head = $request('HEAD', '');
        $hs = $status($head);
        if (!v6st_check($checks, 'head', in_array($hs, [200, 404], true),
                $hs === 404 ? 'HEAD hankosign-test.txt: not present yet (expected).'
                    : ($hs === 200 ? 'HEAD hankosign-test.txt: a previous probe object exists; it will be replaced and deleted.'
                        : "HEAD failed (HTTP $hs)."), $cfg)) {
            return v6st_result($service, $checks, v6st_http_diagnosis($hs, $what), $cfg);
        }
        $put = $request('PUT', $token);
        if (!v6st_check($checks, 'put', $status($put) >= 200 && $status($put) < 300,
                'PUT hankosign-test.txt: HTTP ' . $status($put) . '.', $cfg)) {
            return v6st_result($service, $checks, v6st_http_diagnosis($status($put), $what)
                . ' The key/user needs write permission on this bucket/folder.', $cfg);
        }
        $get = $request('GET', '');
        $getOk = $status($get) >= 200 && $status($get) < 300
            && hash_equals($token, (string)($get['body'] ?? ''));
        if (!v6st_check($checks, 'get', $getOk,
                $getOk ? 'GET returned the exact probe bytes.' : 'GET failed or bytes differ (HTTP ' . $status($get) . ').', $cfg)) {
            try { $request('DELETE', ''); } catch (Throwable $ignored) {}
            return v6st_result($service, $checks, v6st_http_diagnosis($status($get), $what), $cfg);
        }
        $del = $request('DELETE', '');
        if (!v6st_check($checks, 'delete', in_array($status($del), [200, 202, 204, 404], true),
                'DELETE hankosign-test.txt: HTTP ' . $status($del) . '.', $cfg)) {
            return v6st_result($service, $checks, v6st_http_diagnosis($status($del), $what)
                . ' Delete permission is needed for backup pruning; remove hankosign-test.txt manually.', $cfg);
        }
        $after = $request('HEAD', '');
        v6st_check($checks, 'head_after_delete', $status($after) === 404,
            $status($after) === 404 ? 'Probe object is gone (HEAD 404).'
                : 'HEAD after DELETE returned HTTP ' . $status($after) . ' (eventual consistency or delete did not apply).', $cfg);
        return v6st_result($service, $checks,
            $checks[count($checks) - 1]['ok']
                ? "$what probe passed (HEAD/PUT/GET/DELETE on hankosign-test.txt, cleaned up)."
                : "$what write/read/delete worked but the object still appears present; re-run to confirm cleanup.", $cfg);
    } catch (Throwable $ex) {
        v6st_check($checks, 'request', false, 'Request failed: ' . $ex->getMessage(), $cfg);
        $msg = $ex->getMessage();
        $diagnosis = preg_match('/HTTP (401|403)/', $msg)
            ? v6st_http_diagnosis(403, $what)
            : (preg_match('/HTTP 404/', $msg) ? v6st_http_diagnosis(404, $what)
                : "$what could not be reached or refused the probe; check endpoint, credentials and permissions.");
        return v6st_result($service, $checks, $diagnosis, $cfg);
    }
}

function v6_test_s3(array $cfg, ?callable $http = null): array
{
    $checks = [];
    $endpoint = rtrim(trim((string)($cfg['s3_endpoint'] ?? '')), '/');
    $guard = $endpoint === '' ? 's3_endpoint is not set.' : v6st_url_guard($endpoint, $cfg, $http === null, 's3_endpoint');
    $configOk = $guard === ''
        && preg_match('/^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$/', (string)($cfg['s3_bucket'] ?? ''))
        && trim((string)($cfg['s3_access_key'] ?? '')) !== ''
        && trim((string)($cfg['s3_secret_key'] ?? '')) !== ''
        && preg_match('/^[a-z0-9\-]{1,32}$/', (string)($cfg['s3_region'] ?? 'us-east-1'));
    v6st_check($checks, 'config', (bool)$configOk,
        $configOk
            ? "endpoint=$endpoint bucket={$cfg['s3_bucket']} region=" . ($cfg['s3_region'] ?? 'us-east-1')
              . '; ' . v6st_masked_set($cfg, 's3_access_key') . ', ' . v6st_masked_set($cfg, 's3_secret_key') . '.'
            : ($guard !== '' ? $guard : 'Set s3_endpoint (https), s3_bucket, s3_region, s3_access_key and s3_secret_key.'), $cfg);
    if (!$configOk) {
        return v6st_result('s3', $checks, 'S3 backup is not configured. Create a private bucket plus a key limited to that bucket (Get/Put/Delete/List), then copy endpoint/region/keys into config.php.', $cfg);
    }
    $key = v6st_probe_key($cfg);
    $timeout = v6st_timeout($cfg);
    if (class_exists('V5S3Client')) {
        // Reuse the app SigV4 client; HEAD via its public sign() + transport.
        try {
            $client = new V5S3Client($cfg, $http);
        } catch (Throwable $ex) {
            v6st_check($checks, 'client', false, $ex->getMessage(), $cfg);
            return v6st_result('s3', $checks, 'S3 client rejected the config; check endpoint/style/bucket/region.', $cfg);
        }
        $transport = $http ?? 'v6st_http_transport';
        $request = static function (string $method, string $body) use ($client, $transport, $key, $timeout, $cfg): array {
            if ($method === 'HEAD') {
                [$url, $headers] = $client->sign('HEAD', $key, [], '');
                $guard = v6st_url_guard($url, $cfg, false, 'S3 request URL');
                if ($guard !== '') throw new RuntimeException($guard);
                return $transport('HEAD', $url, $headers, ['body' => '', 'timeout' => $timeout, 'max_bytes' => 65536]);
            }
            if ($method === 'PUT') { $r = $client->put($key, $body, 'text/plain'); return ['status' => (int)$r['status'], 'body' => '']; }
            if ($method === 'GET') return ['status' => 200, 'body' => $client->get($key)];
            $client->delete($key);
            return ['status' => 204, 'body' => ''];
        };
    } else {
        $transport = $http ?? 'v6st_http_transport';
        $request = static function (string $method, string $body) use ($cfg, $transport, $key, $timeout): array {
            [$url, $headers] = v6st_s3_sign($cfg, $method, $key, $body);
            $guard = v6st_url_guard($url, $cfg, false, 'S3 request URL');
            if ($guard !== '') throw new RuntimeException($guard);
            if ($method === 'PUT') $headers['Content-Type'] = 'text/plain';
            return $transport($method, $url, $headers,
                ['body' => $body, 'timeout' => $timeout, 'max_bytes' => 262144]);
        };
    }
    $result = v6st_object_probe('s3', $cfg, $request, 'S3 endpoint');
    $result['checks'] = array_merge($checks, $result['checks']);
    $result['ok'] = $result['ok'] && $checks[0]['ok'];
    return $result;
}

function v6_test_webdav(array $cfg, ?callable $http = null): array
{
    $checks = [];
    $base = rtrim(trim((string)($cfg['webdav_url'] ?? '')), '/');
    $guard = $base === '' ? 'webdav_url is not set.' : v6st_url_guard($base, $cfg, $http === null, 'webdav_url');
    $configOk = $guard === '' && trim((string)($cfg['webdav_user'] ?? '')) !== ''
        && trim((string)($cfg['webdav_pass'] ?? '')) !== '';
    v6st_check($checks, 'config', $configOk,
        $configOk
            ? "webdav_url=$base user=" . (string)$cfg['webdav_user'] . '; ' . v6st_masked_set($cfg, 'webdav_pass') . '.'
            : ($guard !== '' ? $guard : 'Set webdav_url (https folder URL), webdav_user and webdav_pass (app password preferred).'), $cfg);
    if (!$configOk) {
        return v6st_result('webdav', $checks, 'WebDAV backup is not configured. In Nextcloud/ownCloud create an app password and use the DAV folder URL for a dedicated HankoSign folder.', $cfg);
    }
    $key = v6st_probe_key($cfg);
    $timeout = v6st_timeout($cfg);
    $transport = $http ?? 'v6st_http_transport';
    $auth = 'Basic ' . base64_encode((string)$cfg['webdav_user'] . ':' . (string)$cfg['webdav_pass']);
    $urlFor = static fn(string $k): string => $base . '/' . implode('/', array_map('rawurlencode', explode('/', $k)));
    $raw = static function (string $method, string $body) use ($transport, $urlFor, $key, $auth, $timeout, $cfg): array {
        $url = $urlFor($key);
        $guard = v6st_url_guard($url, $cfg, false, 'WebDAV request URL');
        if ($guard !== '') throw new RuntimeException($guard);
        return $transport($method, $url,
            ['Authorization' => $auth, 'Content-Type' => 'text/plain'],
            ['body' => $body, 'timeout' => $timeout, 'max_bytes' => 262144]);
    };
    if (class_exists('V5WebDavClient')) {
        try {
            $client = new V5WebDavClient($cfg, $http);
        } catch (Throwable $ex) {
            v6st_check($checks, 'client', false, $ex->getMessage(), $cfg);
            return v6st_result('webdav', $checks, 'WebDAV client rejected the config; check webdav_url/user.', $cfg);
        }
        $request = static function (string $method, string $body) use ($client, $raw, $key): array {
            if ($method === 'HEAD') return $raw('HEAD', '');
            if ($method === 'PUT') { $r = $client->put($key, $body, 'text/plain'); return ['status' => (int)$r['status'], 'body' => '']; }
            if ($method === 'GET') return ['status' => 200, 'body' => $client->get($key)];
            $client->delete($key);
            return ['status' => 204, 'body' => ''];
        };
    } else {
        $request = $raw;
    }
    $result = v6st_object_probe('webdav', $cfg, $request, 'WebDAV endpoint');
    $result['checks'] = array_merge($checks, $result['checks']);
    $result['ok'] = $result['ok'] && $checks[0]['ok'];
    return $result;
}

/* ----------------------------------------------------------------- SAML */

function v6st_cert_pem_from_b64(string $b64): string
{
    $clean = preg_replace('/\s+/', '', trim($b64)) ?? '';
    if ($clean === '' || base64_decode($clean, true) === false) return '';
    return "-----BEGIN CERTIFICATE-----\n" . chunk_split($clean, 64, "\n") . "-----END CERTIFICATE-----\n";
}

function v6st_cert_fingerprint(string $pem): string
{
    if (preg_match('/-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s', $pem, $m)) {
        $der = base64_decode(preg_replace('/\s+/', '', $m[1]) ?? '', true);
        if ($der !== false && $der !== '') return hash('sha256', $der);
    }
    return '';
}

/** XXE-safe IdP metadata parse. Returns [entityId, ssoUrl, certPem] or throws. */
function v6st_parse_saml_metadata(string $xml): array
{
    if (strlen($xml) > 1048576) throw new RuntimeException('Metadata XML exceeds 1 MB; refusing.');
    if (preg_match('/<!DOCTYPE|<!ENTITY/i', $xml)) {
        throw new RuntimeException('Metadata XML contains DOCTYPE/ENTITY declarations; refusing (XXE protection).');
    }
    $prev = libxml_use_internal_errors(true);
    $doc = new DOMDocument();
    $loaded = $doc->loadXML($xml, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    if (!$loaded || !$doc->documentElement) throw new RuntimeException('Metadata XML does not parse.');
    $md = 'urn:oasis:names:tc:SAML:2.0:metadata';
    $ds = 'http://www.w3.org/2000/09/xmldsig#';
    $root = $doc->documentElement;
    $entity = null;
    if ($root->localName === 'EntityDescriptor') {
        $entity = $root;
    } else {
        foreach ($doc->getElementsByTagNameNS($md, 'EntityDescriptor') as $el) { $entity = $el; break; }
    }
    if (!$entity) throw new RuntimeException('No EntityDescriptor found in metadata.');
    $entityId = trim($entity->getAttribute('entityID'));
    $ssoUrl = ''; $ssoFallback = '';
    foreach ($entity->getElementsByTagNameNS($md, 'SingleSignOnService') as $el) {
        $loc = trim($el->getAttribute('Location'));
        if ($loc === '') continue;
        if (str_contains($el->getAttribute('Binding'), 'HTTP-Redirect')) { $ssoUrl = $loc; break; }
        if ($ssoFallback === '') $ssoFallback = $loc;
    }
    if ($ssoUrl === '') $ssoUrl = $ssoFallback;
    $certPem = '';
    foreach ($entity->getElementsByTagNameNS($md, 'KeyDescriptor') as $kd) {
        $use = strtolower(trim($kd->getAttribute('use')));
        if ($use !== '' && $use !== 'signing') continue;
        foreach ($kd->getElementsByTagNameNS($ds, 'X509Certificate') as $certEl) {
            $pem = v6st_cert_pem_from_b64($certEl->textContent);
            if ($pem !== '') { $certPem = $pem; break 2; }
        }
    }
    return [$entityId, $ssoUrl, $certPem];
}

function v6_test_saml(array $cfg, ?string $metadataXml = null): array
{
    $checks = [];
    $appUrl = rtrim(trim((string)($cfg['app_url'] ?? '')), '/');
    $acs = trim((string)($cfg['saml_sp_acs_url'] ?? ''));
    if ($acs === '' && $appUrl !== '') $acs = $appUrl . '/index.php?page=saml_acs';
    $spEntity = trim((string)($cfg['saml_sp_entity_id'] ?? ''));
    if ($spEntity === '') $spEntity = $appUrl;
    $cfgEntity = trim((string)($cfg['saml_idp_entity_id'] ?? ''));
    $cfgSso = trim((string)($cfg['saml_idp_sso_url'] ?? ''));
    $cfgCertPem = trim((string)($cfg['saml_idp_cert_pem'] ?? ''));
    if ($cfgCertPem === '' && trim((string)($cfg['saml_idp_cert_file'] ?? '')) !== '') {
        $f = (string)$cfg['saml_idp_cert_file'];
        $cfgCertPem = is_file($f) ? trim((string)@file_get_contents($f)) : '';
        if ($cfgCertPem === '') {
            v6st_check($checks, 'idp_cert_file', false, 'saml_idp_cert_file is set but not readable: ' . basename($f), $cfg);
        }
    }
    // Bare base64 cert in config (common IdP copy-paste) -> wrap as PEM.
    if ($cfgCertPem !== '' && !str_contains($cfgCertPem, 'BEGIN CERTIFICATE')) {
        $wrapped = v6st_cert_pem_from_b64($cfgCertPem);
        if ($wrapped !== '') $cfgCertPem = $wrapped;
    }

    $metaEntity = $metaSso = $metaCert = '';
    if ($metadataXml !== null && trim($metadataXml) !== '') {
        try {
            [$metaEntity, $metaSso, $metaCert] = v6st_parse_saml_metadata($metadataXml);
            v6st_check($checks, 'metadata_parse', $metaEntity !== '' && $metaSso !== '' && $metaCert !== '',
                'Metadata entityID=' . ($metaEntity ?: '(missing)')
                . ', SSO URL=' . ($metaSso ?: '(missing)')
                . ', signing cert ' . ($metaCert !== '' ? 'present (sha256 ' . substr(v6st_cert_fingerprint($metaCert), 0, 16) . '...)' : 'missing') . '.', $cfg);
        } catch (Throwable $ex) {
            v6st_check($checks, 'metadata_parse', false, $ex->getMessage(), $cfg);
            return v6st_result('saml', $checks, 'Paste the IdP metadata XML exactly as downloaded from the IdP (EntityDescriptor with IDPSSODescriptor).', $cfg);
        }
    } else {
        v6st_check($checks, 'metadata_parse', true,
            'No metadata XML supplied; validating config values only. Paste IdP metadata to cross-check them.', $cfg);
    }

    $entityOk = $cfgEntity !== '' && ($metaEntity === '' || hash_equals($metaEntity, $cfgEntity));
    v6st_check($checks, 'idp_entity_id', $entityOk,
        $cfgEntity === '' ? 'saml_idp_entity_id is not set' . ($metaEntity !== '' ? "; metadata says: $metaEntity" : '') . '.'
            : ($metaEntity !== '' && !hash_equals($metaEntity, $cfgEntity)
                ? "Config entityID ($cfgEntity) does not match metadata ($metaEntity)."
                : "IdP entityID: $cfgEntity"), $cfg);
    $ssoGuard = $cfgSso === '' ? 'saml_idp_sso_url is not set.' : v6st_url_guard($cfgSso, $cfg, false, 'saml_idp_sso_url');
    $ssoOk = $ssoGuard === '' && ($metaSso === '' || hash_equals($metaSso, $cfgSso));
    v6st_check($checks, 'idp_sso_url', $ssoOk,
        $ssoGuard !== '' ? $ssoGuard . ($metaSso !== '' ? " Metadata SSO URL: $metaSso" : '')
            : ($metaSso !== '' && !hash_equals($metaSso, $cfgSso)
                ? "Config SSO URL ($cfgSso) does not match metadata ($metaSso)."
                : "IdP SSO URL (https): $cfgSso"), $cfg);

    $certToCheck = $cfgCertPem !== '' ? $cfgCertPem : $metaCert;
    if ($certToCheck === '') {
        v6st_check($checks, 'idp_cert', false, 'No IdP signing certificate in config (saml_idp_cert_pem/file) or metadata.', $cfg);
    } else {
        $parsed = @openssl_x509_parse($certToCheck);
        if ($parsed === false) {
            v6st_check($checks, 'idp_cert', false, 'IdP certificate does not parse as X.509 PEM.', $cfg);
        } else {
            $now = time();
            $from = (int)($parsed['validFrom_time_t'] ?? 0);
            $to = (int)($parsed['validTo_time_t'] ?? 0);
            $valid = $from <= $now && $now < $to;
            $days = $to > $now ? (int)floor(($to - $now) / 86400) : 0;
            v6st_check($checks, 'idp_cert_expiry', $valid,
                $valid
                    ? 'IdP cert valid until ' . gmdate('Y-m-d', $to) . " UTC ($days days left"
                      . ($days < 30 ? ' — renew soon and re-import metadata' : '') . ').'
                    : 'IdP cert is ' . ($now >= $to ? 'EXPIRED on ' . gmdate('Y-m-d', $to) : 'not yet valid until ' . gmdate('Y-m-d', $from)) . ' UTC.', $cfg);
            if ($cfgCertPem !== '' && $metaCert !== '') {
                $same = hash_equals(v6st_cert_fingerprint($metaCert), v6st_cert_fingerprint($cfgCertPem));
                v6st_check($checks, 'idp_cert_match', $same,
                    $same ? 'Config cert matches metadata cert (sha256 ' . substr(v6st_cert_fingerprint($cfgCertPem), 0, 16) . '...).'
                          : 'Config cert does NOT match metadata cert — the IdP may have rotated keys; re-import the metadata cert.', $cfg);
            }
        }
    }
    $acsGuard = $acs === '' ? 'No ACS URL: set app_url or saml_sp_acs_url.'
        : v6st_url_guard($acs, $cfg, false, 'ACS URL');
    v6st_check($checks, 'sp_acs_url', $acsGuard === '',
        $acsGuard === '' ? "SP ACS URL (https): $acs — register this exact URL at the IdP."
                         : $acsGuard, $cfg);
    v6st_check($checks, 'sp_entity_id', $spEntity !== '',
        $spEntity !== '' ? "SP entityID: $spEntity — register this exact value at the IdP."
                         : 'Set saml_sp_entity_id or app_url.', $cfg);
    $requireAssertion = !array_key_exists('saml_require_assertion_signature', $cfg)
        || filter_var($cfg['saml_require_assertion_signature'], FILTER_VALIDATE_BOOLEAN);
    $requireResponse = !empty($cfg['saml_require_response_signature'])
        && filter_var($cfg['saml_require_response_signature'], FILTER_VALIDATE_BOOLEAN);
    v6st_check($checks, 'signature_policy', $requireAssertion || $requireResponse,
        ($requireAssertion || $requireResponse)
            ? 'Signed ' . ($requireAssertion ? 'assertion' : 'response') . ' required.'
            : 'Both saml_require_assertion_signature and saml_require_response_signature are off; unsigned SSO is refused.', $cfg);

    $allOk = true;
    foreach ($checks as $c) if (!$c['ok']) $allOk = false;
    return v6st_result('saml', $checks, $allOk
        ? 'SAML config is consistent. Register SP entityID + ACS URL at the IdP, keep saml_disable_password off until a real IdP login succeeds.'
        : 'Fix the failed SAML checks above: copy entityID/SSO URL/cert from IdP metadata exactly, and register the SP entityID/ACS URL at the IdP.', $cfg);
}

/* ------------------------------------------------------------------ SMS */

function v6_test_sms(array $cfg, ?callable $http = null): array
{
    $checks = [];
    $provider = strtolower(trim((string)($cfg['sms_provider'] ?? 'twilio')));
    $sid = trim((string)($cfg['sms_account_sid'] ?? ''));
    $from = trim((string)($cfg['sms_from'] ?? ''));
    $base = rtrim(trim((string)($cfg['sms_api_base'] ?? 'https://api.twilio.com')), '/');
    $pepperSet = trim((string)($cfg['sms_code_pepper'] ?? '')) !== ''
        || trim((string)($cfg['cron_key'] ?? '')) !== '';
    if ($provider === 'mock') {
        v6st_check($checks, 'config', true, 'sms_provider=mock (sandbox): codes are recorded, never sent. Never use mock in production.', $cfg);
        v6st_check($checks, 'account_lookup', true, 'Skipped in mock mode; no network call made.', $cfg);
        return v6st_result('sms', $checks, 'Mock SMS is fine for local testing only. For live codes set sms_provider=twilio with a real account.', $cfg);
    }
    $guard = v6st_url_guard($base, $cfg, $http === null, 'sms_api_base');
    $configOk = $provider === 'twilio' && $guard === ''
        && preg_match('/^[A-Za-z0-9]{8,64}$/', $sid)
        && trim((string)($cfg['sms_auth_token'] ?? '')) !== ''
        && (preg_match('/^\+[1-9]\d{6,14}$/', $from) || preg_match('/^[A-Za-z0-9]{3,11}$/', $from))
        && $pepperSet;
    v6st_check($checks, 'config', (bool)$configOk,
        $configOk
            ? "provider=twilio base=$base from=$from; " . v6st_masked_set($cfg, 'sms_account_sid')
              . ', ' . v6st_masked_set($cfg, 'sms_auth_token') . ', code pepper/cron_key set (masked).'
            : ($guard !== '' ? $guard
                : 'Set sms_provider=twilio, sms_account_sid, sms_auth_token, sms_from (E.164 +61... or sender ID), and sms_code_pepper or cron_key.'), $cfg);
    if (!$configOk) {
        return v6st_result('sms', $checks, 'SMS is not configured. Create a Twilio (or Twilio-compatible) account, buy/verify a sender number, then copy Account SID + Auth Token into config.php. This tester never sends an SMS.', $cfg);
    }
    // Account lookup only (GET). Never POST Messages.json from a tester.
    $url = $base . '/2010-04-01/Accounts/' . rawurlencode($sid) . '.json';
    $transport = $http ?? 'v6st_http_transport';
    try {
        $res = $transport('GET', $url, [
            'Authorization' => 'Basic ' . base64_encode($sid . ':' . (string)$cfg['sms_auth_token']),
            'Accept' => 'application/json',
        ], ['body' => '', 'timeout' => v6st_timeout($cfg), 'max_bytes' => 262144]);
    } catch (Throwable $ex) {
        v6st_check($checks, 'account_lookup', false, 'Account lookup failed: ' . $ex->getMessage(), $cfg);
        return v6st_result('sms', $checks, 'Could not reach the SMS provider API; check sms_api_base and outbound https from the host.', $cfg);
    }
    $status = (int)($res['status'] ?? 0);
    $json = json_decode((string)($res['body'] ?? ''), true);
    if ($status < 200 || $status >= 300 || !is_array($json)) {
        v6st_check($checks, 'account_lookup', false, "Account lookup returned HTTP $status.", $cfg);
        return v6st_result('sms', $checks,
            in_array($status, [401, 403], true)
                ? 'Provider rejected the credentials: check sms_account_sid/sms_auth_token (test credentials only work with test magic numbers and cannot send real SMS).'
                : v6st_http_diagnosis($status, 'SMS provider'), $cfg);
    }
    $returnedSid = isset($json['sid']) && is_scalar($json['sid']) ? (string)$json['sid'] : '';
    $acctStatus = isset($json['status']) && is_scalar($json['status']) ? (string)$json['status'] : 'unknown';
    v6st_check($checks, 'account_lookup', $returnedSid !== '' && hash_equals($sid, $returnedSid),
        $returnedSid !== '' && hash_equals($sid, $returnedSid)
            ? "Account lookup OK (status: $acctStatus, SID masked). No SMS was sent."
            : 'Account lookup answered but for a different account SID (masked).', $cfg);
    v6st_check($checks, 'sender', true,
        "sms_from=$from is not verified by lookup; confirm the number/sender ID belongs to this account (trial accounts can only message verified numbers).", $cfg);
    return v6st_result('sms', $checks,
        $checks[1]['ok']
            ? 'SMS credentials work. Live sending still needs account balance, a provisioned sender, and (AU) sender-ID/number compliance.'
            : 'SMS account lookup did not confirm this account; re-copy the SID/token pair.', $cfg);
}

/* ------------------------------------------------------------------ IDV */

function v6_test_idv(array $cfg, ?callable $http = null): array
{
    // $http is accepted for symmetry but deliberately never called: the
    // generic IDV contract has no read-only probe, and creating a real
    // verification session from a tester would be a side effect.
    $checks = [];
    $provider = strtolower(trim((string)($cfg['idv_provider'] ?? 'generic')));
    $secret = (string)($cfg['idv_webhook_secret'] ?? '');
    $appUrl = rtrim(trim((string)($cfg['app_url'] ?? '')), '/');
    $returnUrl = trim((string)($cfg['idv_return_url'] ?? ''));
    if ($returnUrl === '' && $appUrl !== '') $returnUrl = $appUrl . '/index.php?page=idv_return';
    $webhookUrl = trim((string)($cfg['idv_webhook_url'] ?? ''));
    if ($webhookUrl === '' && $appUrl !== '') $webhookUrl = $appUrl . '/index.php?page=idv_webhook';

    if ($provider === 'mock') {
        v6st_check($checks, 'config', strlen($secret) >= 16,
            strlen($secret) >= 16
                ? 'idv_provider=mock (sandbox) with webhook secret set (masked). Never use mock in production.'
                : 'idv_webhook_secret must be at least 16 characters even in mock mode.', $cfg);
    } else {
        $base = rtrim(trim((string)($cfg['idv_api_base'] ?? '')), '/');
        $guard = $base === '' ? 'idv_api_base is not set.' : v6st_url_guard($base, $cfg, false, 'idv_api_base');
        $configOk = $provider === 'generic' && $guard === ''
            && trim((string)($cfg['idv_api_key'] ?? '')) !== '' && strlen($secret) >= 16;
        v6st_check($checks, 'config', $configOk,
            $configOk
                ? "provider=generic base=$base; " . v6st_masked_set($cfg, 'idv_api_key')
                  . ', ' . v6st_masked_set($cfg, 'idv_webhook_secret') . ' (length ' . strlen($secret) . ').'
                : ($guard !== '' ? $guard
                    : 'Set idv_provider=generic, idv_api_base (https), idv_api_key, and idv_webhook_secret (32+ random chars recommended).'), $cfg);
    }
    $returnGuard = $returnUrl === '' ? 'No return URL: set app_url or idv_return_url.'
        : v6st_url_guard($returnUrl, $cfg, false, 'idv_return_url');
    v6st_check($checks, 'return_url', $returnGuard === '',
        $returnGuard === '' ? "Return URL (https): $returnUrl" : $returnGuard, $cfg);
    $webhookGuard = $webhookUrl === '' ? 'No webhook URL: set app_url or idv_webhook_url.'
        : v6st_url_guard($webhookUrl, $cfg, false, 'idv_webhook_url');
    v6st_check($checks, 'webhook_url', $webhookGuard === '',
        $webhookGuard === '' ? "Webhook URL (https): $webhookUrl — register this exact URL with the provider."
                             : $webhookGuard, $cfg);

    // Signed test-webhook self-check (same schemes idvWebhook accepts:
    // bare hex, sha256=<hex>, Stripe-style t=...,v1=<hex> over "t.body").
    if (strlen($secret) >= 16) {
        $body = json_encode(['reference' => 'hankosign-service-test', 'status' => 'pending'],
            JSON_UNESCAPED_SLASHES);
        $verify = static function (string $raw, string $header) use ($secret): bool {
            $given = trim($header);
            $payload = $raw;
            if (preg_match('/(?:^|,)\s*t=(\d+)/', $given, $tm)
                && preg_match('/(?:^|,)\s*v1=([0-9a-fA-F]{64})/', $given, $vm)) {
                if (abs(time() - (int)$tm[1]) > 300) return false;
                $payload = $tm[1] . '.' . $raw;
                $given = $vm[1];
            } elseif (str_starts_with(strtolower($given), 'sha256=')) {
                $given = substr($given, 7);
            }
            return preg_match('/^[0-9a-fA-F]{64}$/', $given) === 1
                && hash_equals(hash_hmac('sha256', $payload, $secret), strtolower($given));
        };
        $t = time();
        $selfOk = $verify($body, hash_hmac('sha256', $body, $secret))
            && $verify($body, 'sha256=' . hash_hmac('sha256', $body, $secret))
            && $verify($body, "t=$t,v1=" . hash_hmac('sha256', "$t.$body", $secret))
            && !$verify($body, hash_hmac('sha256', $body . 'tampered', $secret))
            && !$verify($body . ' ', hash_hmac('sha256', $body, $secret));
        v6st_check($checks, 'webhook_self_check', $selfOk,
            $selfOk ? 'Signed test webhook verifies (bare/sha256=/t+v1 forms); tampered body/signature rejected. No provider session was created.'
                    : 'Webhook HMAC self-check failed.', $cfg);
    } else {
        v6st_check($checks, 'webhook_self_check', false,
            'Skipped: idv_webhook_secret missing or under 16 characters.', $cfg);
    }
    $allOk = true;
    foreach ($checks as $c) if (!$c['ok']) $allOk = false;
    return v6st_result('idv', $checks, $allOk
        ? 'IDV config and webhook signing are consistent. Live verification still needs the provider account, its exact API mapping, and the webhook URL registered provider-side.'
        : 'Fix the failed IDV checks: provider API base/key, a 32+ char webhook secret shared with the provider, and https return/webhook URLs.', $cfg);
}

/* --------------------------------------------------------------- CA/TSA */

function v6st_dn_string(array $dn): string
{
    $parts = [];
    foreach (['CN', 'O', 'OU', 'C', 'emailAddress'] as $k) {
        if (!empty($dn[$k])) $parts[] = $k . '=' . (is_array($dn[$k]) ? implode(',', $dn[$k]) : $dn[$k]);
    }
    return $parts ? implode(', ', $parts) : '(no CN/O)';
}

function v6st_pem_blocks(string $pem): array
{
    preg_match_all('/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s', $pem, $m);
    return $m[0] ?? [];
}

/**
 * Seal cert/chain/key checks + TSA reachability. $fetcher:
 * fn(string $url, int $timeout): array{status:int,...}|bool
 * (reachability only — no RFC 3161 timestamp is requested).
 */
function v6_test_ca_tsa(array $cfg, ?callable $fetcher = null): array
{
    $checks = [];
    $mode = strtolower(trim((string)($cfg['seal_mode'] ?? '')));
    $certPem = trim((string)($cfg['seal_cert_pem'] ?? ''));
    $keyPem = trim((string)($cfg['seal_key_pem'] ?? ''));
    $chainPems = [];
    $keyPassword = trim((string)($cfg['seal_key_password'] ?? '')) !== ''
        ? (string)$cfg['seal_key_password'] : null;

    if ($mode === '' || $mode === 'off' || $mode === 'none') {
        v6st_check($checks, 'seal_mode', false,
            'seal_mode is off. Set seal_mode=self_signed (tamper-evidence only) or pem/pkcs12 with a CA document-signing certificate.', $cfg);
    } elseif ($mode === 'pkcs12') {
        $file = (string)($cfg['seal_pkcs12_file'] ?? '');
        $blob = $file !== '' && is_file($file) ? @file_get_contents($file) : false;
        if ($blob === false) {
            v6st_check($checks, 'pkcs12_file', false,
                'seal_pkcs12_file is not readable: ' . basename($file ?: '(not set)'), $cfg);
        } elseif (!@openssl_pkcs12_read($blob, $out, (string)($cfg['seal_pkcs12_password'] ?? ''))) {
            v6st_check($checks, 'pkcs12_file', false,
                'PKCS#12 could not be opened (wrong seal_pkcs12_password or corrupt file).', $cfg);
        } else {
            v6st_check($checks, 'pkcs12_file', true, 'PKCS#12 opened (password masked): ' . basename($file), $cfg);
            $certPem = (string)($out['cert'] ?? '');
            $keyPem = (string)($out['pkey'] ?? '');
            $keyPassword = null;
            foreach ((array)($out['extracerts'] ?? []) as $extra) $chainPems[] = (string)$extra;
        }
    } elseif (in_array($mode, ['pem', 'self_signed'], true)) {
        if ($certPem === '' && trim((string)($cfg['seal_cert_file'] ?? '')) !== '') {
            $f = (string)$cfg['seal_cert_file'];
            $certPem = is_file($f) ? trim((string)@file_get_contents($f)) : '';
            v6st_check($checks, 'cert_file', $certPem !== '',
                $certPem !== '' ? 'Seal cert file readable: ' . basename($f)
                    : 'seal_cert_file not readable: ' . basename($f)
                      . ($mode === 'self_signed' ? ' (self_signed mode generates it on first seal; run one seal first, or check the folder is writable).' : ''), $cfg);
        }
        if ($keyPem === '' && trim((string)($cfg['seal_key_file'] ?? '')) !== '') {
            $f = (string)$cfg['seal_key_file'];
            $keyPem = is_file($f) ? trim((string)@file_get_contents($f)) : '';
            $perms = is_file($f) ? @fileperms($f) : false;
            $permWarn = $perms !== false && ($perms & 0077) !== 0;
            v6st_check($checks, 'key_file', $keyPem !== '' && !$permWarn,
                $keyPem === '' ? 'seal_key_file not readable: ' . basename($f)
                    : ($permWarn ? 'Seal key file is group/world accessible (mode ' . decoct($perms & 0777) . '); chmod 0600 and keep it outside public_html.'
                                 : 'Seal key file readable with restrictive permissions: ' . basename($f)), $cfg);
        }
        if (trim((string)($cfg['seal_chain_file'] ?? '')) !== '') {
            $f = (string)$cfg['seal_chain_file'];
            $bundle = is_file($f) ? (string)@file_get_contents($f) : '';
            $chainPems = v6st_pem_blocks($bundle);
            v6st_check($checks, 'chain_file', $chainPems !== [],
                $chainPems !== [] ? 'Chain file has ' . count($chainPems) . ' certificate(s).'
                                  : 'seal_chain_file unreadable or has no certificates: ' . basename($f), $cfg);
        }
        if ($certPem === '' && trim((string)($cfg['seal_cert_file'] ?? '')) === '') {
            v6st_check($checks, 'cert_file', false, 'Set seal_cert_file (and seal_key_file) outside public_html.', $cfg);
        }
    } else {
        v6st_check($checks, 'seal_mode', false, "Unknown seal_mode '$mode' (use self_signed, pem or pkcs12).", $cfg);
    }

    // A cert bundle: first block is the signer, the rest joins the chain.
    $blocks = v6st_pem_blocks($certPem);
    if (count($blocks) > 1) {
        $chainPems = array_merge(array_slice($blocks, 1), $chainPems);
        $certPem = $blocks[0];
    }
    $selfSigned = null;
    if ($certPem !== '') {
        $parsed = @openssl_x509_parse($certPem);
        if ($parsed === false) {
            v6st_check($checks, 'cert_parse', false, 'Seal certificate does not parse as X.509 PEM.', $cfg);
        } else {
            $now = time();
            $from = (int)($parsed['validFrom_time_t'] ?? 0);
            $to = (int)($parsed['validTo_time_t'] ?? 0);
            $valid = $from <= $now && $now < $to;
            $days = $to > $now ? (int)floor(($to - $now) / 86400) : 0;
            v6st_check($checks, 'cert_parse', true,
                'Subject ' . v6st_dn_string((array)($parsed['subject'] ?? []))
                . '; issuer ' . v6st_dn_string((array)($parsed['issuer'] ?? [])) . '.', $cfg);
            v6st_check($checks, 'cert_expiry', $valid,
                $valid ? 'Seal cert valid until ' . gmdate('Y-m-d', $to) . " UTC ($days days left"
                         . ($days < 30 ? ' — renew/reissue soon' : '') . ').'
                       : 'Seal cert is ' . ($now >= $to ? 'EXPIRED on ' . gmdate('Y-m-d', $to)
                           : 'not yet valid until ' . gmdate('Y-m-d', $from)) . ' UTC.', $cfg);
            $pub = @openssl_pkey_get_public($certPem);
            $selfSigned = ($parsed['subject'] ?? null) === ($parsed['issuer'] ?? null)
                && $pub !== false && @openssl_x509_verify($certPem, $pub) === 1;
            v6st_check($checks, 'cert_issuer', true,
                $selfSigned
                    ? 'Self-signed seal: tamper-evidence only, NOT trusted in Adobe/validators. Trusted display needs a paid CA document-signing cert.'
                    : 'CA-issued seal certificate (issuer differs from subject). Adobe trust also needs the full chain + revocation (OCSP/CRL) evidence.', $cfg);
            if ($keyPem !== '') {
                $key = @openssl_pkey_get_private($keyPem, $keyPassword);
                if ($key === false) {
                    v6st_check($checks, 'key_match', false,
                        'Seal private key does not parse (wrong seal_key_password or corrupt key).', $cfg);
                } else {
                    $match = @openssl_x509_check_private_key($certPem, $key);
                    $details = openssl_pkey_get_details($key);
                    $bits = is_array($details) ? (int)($details['bits'] ?? 0) : 0;
                    v6st_check($checks, 'key_match', $match && ($bits === 0 || $bits >= 2048),
                        $match ? "Private key matches the certificate ($bits-bit)."
                               : 'Private key does NOT match the seal certificate.', $cfg);
                }
            } else {
                v6st_check($checks, 'key_match', false, 'No seal private key available to check against the certificate.', $cfg);
            }
        }
    }
    if ($chainPems !== []) {
        $chainOk = true;
        $detail = [];
        $prevIssuer = null;
        $certParsed = $certPem !== '' ? @openssl_x509_parse($certPem) : false;
        if (is_array($certParsed)) $prevIssuer = $certParsed['issuer'] ?? null;
        foreach ($chainPems as $i => $chainPem) {
            $cp = @openssl_x509_parse($chainPem);
            if ($cp === false) { $chainOk = false; $detail[] = 'chain[' . $i . '] does not parse'; continue; }
            if (time() >= (int)($cp['validTo_time_t'] ?? 0)) {
                $chainOk = false; $detail[] = 'chain[' . $i . '] expired ' . gmdate('Y-m-d', (int)$cp['validTo_time_t']);
            }
            if ($prevIssuer !== null && ($cp['subject'] ?? null) !== $prevIssuer) {
                $chainOk = false; $detail[] = 'chain[' . $i . '] subject does not match the previous issuer (incomplete/out-of-order chain)';
            }
            $prevIssuer = $cp['issuer'] ?? null;
        }
        v6st_check($checks, 'chain', $chainOk,
            $chainOk ? count($chainPems) . ' chain certificate(s) parse, in date, issuer-linked.'
                     : implode('; ', $detail) . '.', $cfg);
    } elseif ($selfSigned === false) {
        v6st_check($checks, 'chain', false,
            'CA-issued cert but no chain supplied (seal_chain_file / PKCS#12 extracerts); validators may show identity unknown.', $cfg);
    }

    // TSA reachability (optional unless seal_tsa_required).
    $tsaUrl = trim((string)($cfg['seal_tsa_url'] ?? ''));
    $tsaRequired = !empty($cfg['seal_tsa_required']);
    if ($tsaUrl === '') {
        v6st_check($checks, 'tsa', !$tsaRequired,
            $tsaRequired
                ? 'seal_tsa_required is on but seal_tsa_url is not set.'
                : 'No TSA configured (seal_tsa_url empty): seals get no RFC 3161 timestamp (no PAdES B-T/B-LTA).', $cfg);
    } else {
        $guard = v6st_url_guard($tsaUrl, $cfg, $fetcher === null, 'seal_tsa_url');
        if ($guard !== '') {
            v6st_check($checks, 'tsa', false, $guard, $cfg);
        } else {
            try {
                if ($fetcher !== null) {
                    $res = $fetcher($tsaUrl, v6st_timeout($cfg));
                    $reachable = is_bool($res) ? $res
                        : (is_array($res) && (int)($res['status'] ?? 0) > 0);
                    $status = is_array($res) ? (int)($res['status'] ?? 0) : 0;
                } else {
                    $headers = ['Accept' => 'application/timestamp-reply'];
                    if (trim((string)($cfg['seal_tsa_user'] ?? '')) !== '') {
                        $headers['Authorization'] = 'Basic ' . base64_encode(
                            (string)$cfg['seal_tsa_user'] . ':' . (string)($cfg['seal_tsa_pass'] ?? ''));
                    }
                    $res = v6st_http_transport('GET', $tsaUrl, $headers,
                        ['body' => '', 'timeout' => v6st_timeout($cfg), 'max_bytes' => 65536]);
                    $status = (int)($res['status'] ?? 0);
                    // Any HTTP answer proves reachability; TSAs commonly
                    // 400/405 a plain GET. No timestamp is requested here.
                    $reachable = $status > 0 && $status !== 401 && $status !== 403;
                }
                v6st_check($checks, 'tsa', $reachable,
                    $reachable
                        ? "TSA endpoint reachable (HTTP $status on a probe GET; no timestamp requested). Real B-T proof needs a seal run."
                        : "TSA endpoint answered HTTP $status" . (in_array($status, [401, 403], true)
                            ? ' — check seal_tsa_user/seal_tsa_pass with your TSA provider.' : '.'), $cfg);
            } catch (Throwable $ex) {
                v6st_check($checks, 'tsa', false, 'TSA probe failed: ' . $ex->getMessage(), $cfg);
            }
        }
    }
    $allOk = true;
    foreach ($checks as $c) if (!$c['ok']) $allOk = false;
    return v6st_result('ca_tsa', $checks, $allOk
        ? ($selfSigned
            ? 'Seal identity is usable but self-signed (tamper-evidence only). For Adobe-trusted seals buy a CA document-signing cert and a TSA account.'
            : 'Seal identity and TSA configuration look usable. Trust still depends on the CA chain/revocation evidence at validation time.')
        : 'Fix the failed seal/TSA checks: cert/key files outside public_html (key 0600), matching key, full chain, and a reachable TSA if timestamps are required.', $cfg);
}

/* ------------------------------------------------- registry + admin UI */

/** Service definitions: label, what the probe does, inputs Ankit supplies. */
function v6_service_test_definitions(): array
{
    return [
        'mysql' => ['label' => 'MySQL database',
            'probe' => 'Connect, SELECT 1, version/charset, TEMPORARY-table create probe (dropped).',
            'inputs' => ['db_driver=mysql', 'db_host (localhost or 127.0.0.1)', 'db_name (with cPanel prefix)',
                         'db_user (added to the database, ALL PRIVILEGES)', 'db_pass']],
        'smtp' => ['label' => 'SMTP email',
            'probe' => 'Connect/EHLO/STARTTLS/AUTH. Sends only with a test recipient + explicit send tick.',
            'inputs' => ['mail_from (mailbox on your domain)', 'smtp_host', 'smtp_port (587 tls / 465 ssl)',
                         'smtp_secure (tls|ssl)', 'smtp_user (full mailbox address)', 'smtp_pass',
                         'SPF/DKIM set in cPanel Email Deliverability']],
        'brevo' => ['label' => 'Brevo HTTP API email',
            'probe' => 'Account lookup proves the API key without sending. Sends only with a test recipient + explicit send tick. Recommended when hosting blocks outbound SMTP.',
            'inputs' => ['brevo_api_key (API key, not SMTP key)', 'mail_from (verified Brevo sender / authenticated domain)',
                         'Sender name in Settings (optional)', 'SPF/DKIM for the sending domain in Brevo']],
        's3' => ['label' => 'S3-compatible backup storage',
            'probe' => 'SigV4 HEAD/PUT/GET/DELETE of hankosign-test.txt under backup_prefix (cleaned up).',
            'inputs' => ['s3_endpoint (https)', 's3_bucket (private)', 's3_region', 's3_access_key',
                         's3_secret_key', 'backup_prefix', 'backup_encryption_key (for real backups)']],
        'webdav' => ['label' => 'WebDAV backup storage',
            'probe' => 'HEAD/PUT/GET/DELETE of hankosign-test.txt under backup_prefix (cleaned up).',
            'inputs' => ['webdav_url (https DAV folder URL)', 'webdav_user',
                         'webdav_pass (app password preferred)', 'backup_prefix',
                         'backup_encryption_key (for real backups)']],
        'saml' => ['label' => 'SAML 2.0 SSO',
            'probe' => 'Config vs pasted IdP metadata: entityID, SSO URL, signing cert expiry/match, ACS https. No login attempted.',
            'inputs' => ['IdP tenant (Entra/Okta/Google Workspace/...) with an SP registration',
                         'saml_idp_entity_id', 'saml_idp_sso_url', 'saml_idp_cert_pem or saml_idp_cert_file',
                         'app_url (or saml_sp_entity_id + saml_sp_acs_url) registered at the IdP',
                         'IdP metadata XML to paste for cross-check']],
        'sms' => ['label' => 'SMS one-time codes (Twilio-style)',
            'probe' => 'Config validation + account lookup GET. Never sends an SMS.',
            'inputs' => ['sms_provider=twilio', 'sms_account_sid', 'sms_auth_token',
                         'sms_from (provisioned E.164 number or sender ID)', 'sms_code_pepper or cron_key',
                         'account balance + verified recipients on trial accounts']],
        'idv' => ['label' => 'ID verification (generic provider)',
            'probe' => 'Config + https return/webhook URLs + signed test-webhook HMAC self-check. No session created.',
            'inputs' => ['IDV provider account', 'idv_api_base (https)', 'idv_api_key',
                         'idv_webhook_secret (32+ random chars, shared with provider)',
                         'app_url (or idv_return_url + idv_webhook_url registered provider-side)']],
        'ca_tsa' => ['label' => 'Seal certificate (CA) + TSA timestamp',
            'probe' => 'Cert parse/expiry/issuer, chain linkage, key match/permissions, TSA reachability GET (no timestamp requested).',
            'inputs' => ['seal_mode (self_signed|pem|pkcs12)',
                         'CA document-signing cert for trusted seals (paid, identity-vetted) or self-signed paths',
                         'seal_cert_file + seal_key_file (+ seal_chain_file) outside public_html, key 0600, or seal_pkcs12_file + password',
                         'seal_tsa_url (+ seal_tsa_user/seal_tsa_pass) from a TSA provider if B-T/B-LTA wanted']],
    ];
}

/** Dispatch one tester. $opts: pdo_factory, smtp_transport, test_to,
 *  send_test, http, metadata_xml, tsa_fetcher. */
function v6_service_tests_run(string $service, array $cfg, array $opts = []): array
{
    return match ($service) {
        'mysql' => v6_test_mysql($cfg, $opts['pdo_factory'] ?? null),
        'smtp' => v6_test_smtp($cfg, $opts['smtp_transport'] ?? null,
                      (string)($opts['test_to'] ?? ''), !empty($opts['send_test'])),
        'brevo' => v6_test_brevo($cfg, $opts['brevo_http'] ?? $opts['http'] ?? null,
                      (string)($opts['test_to'] ?? ''), !empty($opts['send_test'])),
        's3' => v6_test_s3($cfg, $opts['http'] ?? null),
        'webdav' => v6_test_webdav($cfg, $opts['http'] ?? null),
        'saml' => v6_test_saml($cfg, isset($opts['metadata_xml']) ? (string)$opts['metadata_xml'] : null),
        'sms' => v6_test_sms($cfg, $opts['http'] ?? null),
        'idv' => v6_test_idv($cfg, $opts['http'] ?? null),
        'ca_tsa' => v6_test_ca_tsa($cfg, $opts['tsa_fetcher'] ?? null),
        default => ['ok' => false, 'service' => $service, 'checks' => [],
                    'diagnosis' => 'Unknown service.'],
    };
}

function v6st_e($v): string
{
    return function_exists('e') ? e($v)
        : htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function v6st_csrf_field(): string
{
    if (function_exists('csrf_field')) return csrf_field();
    $token = (string)($_SESSION['csrf'] ?? '');
    return '<input type="hidden" name="csrf" value="' . v6st_e($token) . '">';
}

/**
 * Admin fragment for page=service_tests. $results: service => tester result.
 * Forms POST to index.php?page=service_tests&service=X with CSRF. Escaped,
 * no emojis, no secret values (results are already masked by the testers).
 */
function v6_service_tests_admin_html(array $results = []): string
{
    $html = '<section class="service-tests"><h1>Service connection tests</h1>'
        . '<p>Each test checks the live config in config.php and reports what to fix. '
        . 'Secrets are never shown. Email transports are set in config.php: brevo_api_key (HTTPS API, recommended if SMTP ports are blocked) takes precedence over SMTP. SMTP/Brevo send only if you enter a test recipient and tick the send box; '
        . 'SMS and IDV tests never send or create sessions.</p>';
    foreach (v6_service_test_definitions() as $service => $def) {
        $html .= '<article class="card service-test" id="service-' . v6st_e($service) . '">'
            . '<h2>' . v6st_e($def['label']) . '</h2>'
            . '<p>' . v6st_e($def['probe']) . '</p>'
            . '<h3>Inputs needed</h3><ul>';
        foreach ($def['inputs'] as $input) {
            $html .= '<li><code>' . v6st_e($input) . '</code></li>';
        }
        $html .= '</ul>'
            . '<form method="post" action="index.php?page=service_tests&amp;service=' . v6st_e($service) . '">'
            . v6st_csrf_field();
        if ($service === 'smtp' || $service === 'brevo') {
            $html .= '<label>Test recipient (optional) '
                . '<input type="email" name="test_to" autocomplete="off"></label> '
                . '<label><input type="checkbox" name="send_test" value="1"> '
                . 'Actually send one test email to that recipient</label> ';
        }
        if ($service === 'saml') {
            $html .= '<label>IdP metadata XML (optional, not stored) '
                . '<textarea name="metadata_xml" rows="4" cols="60"></textarea></label> ';
        }
        $html .= '<button type="submit">Run ' . v6st_e($def['label']) . ' test</button></form>';
        if (isset($results[$service]) && is_array($results[$service])) {
            $r = $results[$service];
            $html .= '<div class="service-result ' . (!empty($r['ok']) ? 'ok' : 'fail') . '">'
                . '<p><strong>' . (!empty($r['ok']) ? 'PASS' : 'FAIL') . '</strong> — '
                . v6st_e(v6st_scrub((string)($r['diagnosis'] ?? ''), [])) . '</p><ul>';
            foreach ((array)($r['checks'] ?? []) as $check) {
                $html .= '<li>' . (!empty($check['ok']) ? 'PASS' : 'FAIL') . ' — <strong>'
                    . v6st_e((string)($check['name'] ?? '')) . '</strong>: '
                    . v6st_e(v6st_scrub((string)($check['detail'] ?? ''), [])) . '</li>';
            }
            $html .= '</ul></div>';
        }
        $html .= '</article>';
    }
    return $html . '</section>';
}
