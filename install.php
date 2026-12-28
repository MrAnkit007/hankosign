<?php
declare(strict_types=1);
/**
 * HankoSign setup wizard. Single file, runs before config.php exists.
 * Steps: 1 requirements, 2 database, 3 site, 4 admin, 5 email/SMTP,
 * 6 extras, 7 review + install. Check-only mode: install.php?check=1
 * Security: CSRF on every POST, never overwrites config.php, passwords are
 * never echoed back or logged, installer locks once config.php exists
 * (unless a one-time install-token.txt is present and its token supplied),
 * and attempts are rate-limited per session. Delete this file after setup.
 */
session_name('hankosign_install');
session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
    'cookie_secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
]);
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

$ROOT = __DIR__;
$CONFIG = $ROOT . '/config.php';
$TOKEN_FILE = $ROOT . '/install-token.txt';

function inst_e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function inst_csrf(): string {
    if (empty($_SESSION['icsrf'])) $_SESSION['icsrf'] = bin2hex(random_bytes(32));
    return $_SESSION['icsrf'];
}
function inst_csrf_check(): void {
    $given = (string)($_POST['csrf'] ?? '');
    if ($given === '' || empty($_SESSION['icsrf']) || !hash_equals($_SESSION['icsrf'], $given)) {
        http_response_code(419); exit('Invalid CSRF token. Go back and retry.');
    }
}
function inst_rate_limit(string $bucket, int $max = 20, int $window = 900): bool {
    $now = time();
    $_SESSION['rl'][$bucket] = array_values(array_filter($_SESSION['rl'][$bucket] ?? [], fn($t) => $t > $now - $window));
    if (count($_SESSION['rl'][$bucket]) >= $max) return false;
    $_SESSION['rl'][$bucket][] = $now;
    return true;
}
function inst_ini_bytes(string $v): int {
    $v = trim($v); if ($v === '' || $v === '-1') return PHP_INT_MAX;
    $n = (int)$v; $u = strtolower(substr($v, -1));
    return $n * ($u === 'g' ? 1073741824 : ($u === 'm' ? 1048576 : ($u === 'k' ? 1024 : 1)));
}
function inst_fmt_bytes(int $b): string {
    if ($b >= PHP_INT_MAX / 2) return 'unlimited';
    if ($b >= 1048576) return round($b / 1048576, 1) . ' MB';
    if ($b >= 1024) return round($b / 1024, 1) . ' KB';
    return $b . ' B';
}
function inst_detected_app_url(): string {
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    $host = preg_replace('/[^A-Za-z0-9.\-:]/', '', (string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
    $dir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/install.php'))), '/');
    return ($https ? 'https' : 'http') . '://' . $host . $dir;
}
function inst_is_https(): bool {
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
        || ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443);
}

/** Full host requirements report. Each row: name, level, status, current, required, fix. */
function inst_requirements(string $root, ?array $dbCreds = null): array {
    $rows = [];
    $add = function (string $name, string $level, string $status, string $current, string $required, string $fix) use (&$rows) {
        $rows[] = compact('name', 'level', 'status', 'current', 'required', 'fix');
    };
    $cpanelExt = 'cPanel > Select PHP Version > Extensions: tick it, then Save. If it is not listed, ask your host to enable it.';
    $cpanelIni = 'cPanel > MultiPHP INI Editor: select your domain, raise the value, Apply. Or edit .user.ini in this folder.';

    $add('PHP version', 'Required', version_compare(PHP_VERSION, '8.1.0', '>=') ? 'Pass' : 'Fail',
        PHP_VERSION, '8.1 or newer',
        'cPanel > MultiPHP Manager: set this domain to PHP 8.1, 8.2 or 8.3.');
    $exts = [
        'pdo' => ['Required', 'Database access layer.'],
        'pdo_mysql' => ['Required for MySQL', 'Needed if you choose MySQL below; SQLite needs pdo_sqlite instead.'],
        'pdo_sqlite' => ['Required for SQLite', 'Needed if you choose SQLite below; MySQL needs pdo_mysql instead.'],
        'openssl' => ['Required', 'PDF seal, encryption, DKIM and SSO cryptography.'],
        'mbstring' => ['Required', 'Safe text handling for names and documents.'],
        'fileinfo' => ['Required', 'Upload type detection.'],
        'zip' => ['Required', 'Word .docx reading and backup archives.'],
        'gd' => ['Required', 'Signature images and thumbnail placeholders.'],
        'curl' => ['Optional', 'Webhooks, backup storage and provider calls fall back to streams without it.'],
        'json' => ['Required', 'API and settings encoding.'],
        'dom' => ['Required', 'Word .docx and SAML XML parsing.'],
        'xml' => ['Required', 'XML parsing for documents and SAML.'],
        'intl' => ['Optional', 'Better international text handling.'],
        'imagick' => ['Optional', 'Real PDF page thumbnails; without it a styled placeholder is shown.'],
    ];
    foreach ($exts as $ext => [$level, $why]) {
        $loaded = extension_loaded($ext);
        $required = str_starts_with($level, 'Required');
        $add("PHP extension: $ext", $level, $loaded ? 'Pass' : ($required ? 'Fail' : 'Warn'),
            $loaded ? 'loaded' : 'missing', $why, $cpanelExt);
    }
    $storage = $root . '/storage';
    $storageOk = is_dir($storage) ? is_writable($storage) : is_writable($root);
    $add('Storage folder writable', 'Required', $storageOk ? 'Pass' : 'Fail',
        $storageOk ? 'writable' : 'not writable', 'storage/ writable by PHP',
        'cPanel > File Manager: select storage, Permissions, set 755 (775 if your host runs PHP as another user).');
    $add('Install folder writable (for config.php)', 'Required', is_writable($root) ? 'Pass' : 'Fail',
        is_writable($root) ? 'writable' : 'not writable', 'this folder writable by PHP',
        'cPanel > File Manager: set this folder to 755. If the host still blocks writing, create config.php manually from config.sample.php.');
    $ht = is_file($root . '/.htaccess');
    $apache = stripos((string)($_SERVER['SERVER_SOFTWARE'] ?? ''), 'apache') !== false
        || stripos((string)($_SERVER['SERVER_SOFTWARE'] ?? ''), 'litespeed') !== false;
    $add('.htaccess protection', 'Optional', $ht && $apache ? 'Pass' : 'Warn',
        $ht ? ('.htaccess present, server: ' . (string)($_SERVER['SERVER_SOFTWARE'] ?? 'unknown')) : '.htaccess missing',
        'Apache or LiteSpeed honouring .htaccess',
        'On nginx .htaccess is ignored: you must move storage outside the web root in step 3. On Apache, keep the shipped .htaccess file.');
    $up = inst_ini_bytes((string)ini_get('upload_max_filesize'));
    $post = inst_ini_bytes((string)ini_get('post_max_size'));
    $add('upload_max_filesize', 'Required', $up >= 20 * 1048576 ? 'Pass' : ($up >= 2 * 1048576 ? 'Warn' : 'Fail'),
        inst_fmt_bytes($up), '20 MB recommended; smaller limits still install but cap PDF size', $cpanelIni);
    $add('post_max_size', 'Required', $post >= $up ? 'Pass' : 'Fail',
        inst_fmt_bytes($post), 'at least upload_max_filesize', $cpanelIni);
    $mem = inst_ini_bytes((string)ini_get('memory_limit'));
    $add('memory_limit', 'Required', $mem >= 256 * 1048576 ? 'Pass' : ($mem >= 128 * 1048576 ? 'Warn' : 'Fail'),
        inst_fmt_bytes($mem), '256 MB recommended, 128 MB minimum', $cpanelIni);
    $exec = (int)ini_get('max_execution_time');
    $add('max_execution_time', 'Optional', ($exec === 0 || $exec >= 60) ? 'Pass' : 'Warn',
        $exec === 0 ? 'unlimited' : $exec . 's', '60s or more for large PDFs and backups', $cpanelIni);
    $add('HTTPS', 'Required', inst_is_https() ? 'Pass' : 'Warn',
        inst_is_https() ? 'on' : 'off', 'HTTPS on',
        'cPanel > SSL/TLS Status: run AutoSSL for this domain, then open the installer over https://. Signing links must travel over HTTPS.');
    $add('PHP mail() function', 'Optional', function_exists('mail') ? 'Pass' : 'Warn',
        function_exists('mail') ? 'available' : 'disabled', 'mail() or an SMTP account',
        'If mail() is disabled, use SMTP in step 5 with a mailbox from cPanel > Email Accounts.');
    $add('Cron jobs', 'Optional', 'Warn', 'cannot be detected from PHP', 'a cron job every 15 minutes',
        'cPanel > Cron Jobs: add the command shown in step 6 after installing. Without cron, reminders and expiry only run when you trigger them.');
    $gs = trim((string)@shell_exec('command -v gs 2>/dev/null'));
    $add('Ghostscript (gs)', 'Optional', $gs !== '' ? 'Pass' : 'Warn',
        $gs !== '' ? $gs : 'not found', 'optional', 'Enables real PDF thumbnails. Most shared hosts do not offer it; placeholders are used instead.');
    $soffice = trim((string)@shell_exec('command -v soffice libreoffice 2>/dev/null | head -1'));
    $add('LibreOffice', 'Optional', $soffice !== '' ? 'Pass' : 'Warn',
        $soffice !== '' ? $soffice : 'not found', 'optional', 'Enables high-fidelity Word conversion. Without it the built-in PHP converter is used.');
    if ($dbCreds !== null && ($dbCreds['driver'] ?? '') === 'mysql') {
        try {
            $pdo = inst_mysql_pdo($dbCreds);
            $ver = (string)$pdo->query('SELECT VERSION()')->fetchColumn();
            $add('MySQL/MariaDB connection', 'Required', 'Pass', 'connected, server ' . $ver, 'MySQL 5.7+ or MariaDB 10.3+',
                'Create the database and user in cPanel > MySQL Databases and grant ALL PRIVILEGES.');
            if (preg_match('/(\d+)\.(\d+)/', $ver, $m)) {
                $okVer = stripos($ver, 'maria') !== false
                    ? ((int)$m[1] > 10 || ((int)$m[1] === 10 && (int)$m[2] >= 3))
                    : ((int)$m[1] > 5 || ((int)$m[1] === 5 && (int)$m[2] >= 7));
                if (!$okVer) $rows[count($rows) - 1]['status'] = 'Warn';
            }
        } catch (Throwable $ex) {
            $add('MySQL/MariaDB connection', 'Required', 'Fail', 'connection failed', 'reachable database with correct credentials',
                'Check host (usually localhost), database name and user (both usually prefixed with your cPanel username, e.g. cpaneluser_hankosign), and that the user was added to the database with ALL PRIVILEGES in cPanel > MySQL Databases.');
        }
    }
    return $rows;
}
function inst_requirements_blocked(array $rows): bool {
    foreach ($rows as $r) if ($r['status'] === 'Fail' && str_starts_with($r['level'], 'Required')) return true;
    return false;
}
function inst_mysql_pdo(array $d): PDO {
    $host = trim((string)($d['db_host'] ?? 'localhost'));
    $port = '';
    if (preg_match('/^(.+):(\d+)$/', $host, $m) && strpos($host, '/') === false) { $host = $m[1]; $port = ';port=' . $m[2]; }
    $dsn = (strpos($host, '/') === 0)
        ? "mysql:unix_socket=$host;dbname=" . ($d['db_name'] ?? '') . ';charset=utf8mb4'
        : "mysql:host=$host$port;dbname=" . ($d['db_name'] ?? '') . ';charset=utf8mb4';
    return new PDO($dsn, (string)($d['db_user'] ?? ''), (string)($d['db_pass'] ?? ''), [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 8,
    ]);
}
function inst_smtp_test(array $d, string $to): array {
    $from = trim((string)($d['mail_from'] ?? ''));
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) return [false, 'Enter a valid test recipient email.'];
    if (!filter_var($from, FILTER_VALIDATE_EMAIL)) return [false, 'Enter a valid From address on your own domain first.'];
    $subject = 'HankoSign test email';
    $body = "This is a test email from your HankoSign setup wizard.\nIf you received it, email sending works.";
    $host = trim((string)($d['smtp_host'] ?? ''));
    if ($host === '') {
        $ok = function_exists('mail') && @mail($to, $subject, $body, 'From: ' . $from . "\r\nContent-Type: text/plain; charset=UTF-8", '-f' . $from);
        return [$ok, $ok ? 'Test email sent with PHP mail(). Check the inbox and spam folder.'
                          : 'PHP mail() failed or is disabled. Use SMTP instead.'];
    }
    $port = (int)($d['smtp_port'] ?? 587);
    $secure = (string)($d['smtp_secure'] ?? 'tls');
    $remote = ($secure === 'ssl' ? 'ssl://' : 'tcp://') . $host . ':' . $port;
    $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'SNI_enabled' => true, 'peer_name' => $host]]);
    $fp = @stream_socket_client($remote, $errno, $errstr, 12, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) return [false, 'Could not connect to the SMTP server. Check host, port and security mode (587+tls, 465+ssl, 25+none).'];
    stream_set_timeout($fp, 12);
    $read = function () use ($fp) { $s = ''; while (($l = fgets($fp, 515)) !== false) { $s .= $l; if (isset($l[3]) && $l[3] === ' ') break; } return $s; };
    $cmd = function (string $s) use ($fp, $read) { fwrite($fp, $s . "\r\n"); return $read(); };
    $fail = function (string $msg) use ($fp) { fclose($fp); return [false, $msg]; };
    $read();
    $ehloHost = parse_url(inst_detected_app_url(), PHP_URL_HOST) ?: 'localhost';
    $cmd('EHLO ' . $ehloHost);
    if ($secure === 'tls') {
        if (strpos($cmd('STARTTLS'), '220') !== 0) return $fail('SMTP server refused STARTTLS. Try port 465 with ssl, or 25 with none.');
        if (!stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) return $fail('SMTP TLS handshake failed. Check port and security mode.');
        $cmd('EHLO ' . $ehloHost);
    }
    if (!empty($d['smtp_user'])) {
        if (strpos($cmd('AUTH LOGIN'), '334') !== 0) return $fail('SMTP server does not offer AUTH LOGIN.');
        if (strpos($cmd(base64_encode((string)$d['smtp_user'])), '334') !== 0) return $fail('SMTP username was rejected.');
        if (strpos($cmd(base64_encode((string)($d['smtp_pass'] ?? ''))), '235') !== 0) return $fail('SMTP login failed. Check the mailbox password (usually the full email address as username).');
    }
    if (strpos($cmd('MAIL FROM: <' . $from . '>'), '250') !== 0) return $fail('SMTP server rejected the From address. It usually must be a mailbox on your domain.');
    if (strpos($cmd('RCPT TO: <' . $to . '>'), '250') !== 0) return $fail('SMTP server rejected the recipient.');
    if (strpos($cmd('DATA'), '354') !== 0) return $fail('SMTP server refused the message data.');
    $msg = 'From: ' . $from . "\r\nTo: $to\r\nSubject: $subject\r\nDate: " . gmdate('D, d M Y H:i:s') . " +0000\r\n"
         . "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" . str_replace("\n", "\r\n", $body) . "\r\n.\r\n";
    fwrite($fp, $msg);
    $ok = strpos($read(), '250') === 0;
    $cmd('QUIT'); fclose($fp);
    return [$ok, $ok ? 'Test email sent by SMTP. Check the inbox and spam folder.' : 'SMTP server did not accept the test email.'];
}

/* ---------- state ---------- */
$d = $_SESSION['install'] ?? [];
$defaults = [
    'driver' => 'mysql', 'db_host' => 'localhost', 'db_name' => '', 'db_user' => '',
    'app_name' => 'HankoSign', 'org_name' => '', 'app_url' => inst_detected_app_url(),
    'storage_dir' => $ROOT . '/storage',
    'admin_name' => '', 'admin_email' => '',
    'mail_from' => '', 'smtp_host' => '', 'smtp_port' => '587', 'smtp_user' => '', 'smtp_secure' => 'tls',
    'seal' => '1',
];
$d = array_merge($defaults, is_array($d) ? $d : []);
$secrets = $_SESSION['install_secrets'] ?? [];
$notice = ''; $error = ''; $installed = false; $cronKey = '';

$locked = is_file($CONFIG);
$tokenOk = false;
if ($locked && is_file($TOKEN_FILE)) {
    $known = trim((string)file_get_contents($TOKEN_FILE));
    $given = (string)($_POST['install_token'] ?? $_SESSION['install_token'] ?? '');
    if ($known !== '' && $given !== '' && hash_equals($known, $given)) {
        $tokenOk = true; $_SESSION['install_token'] = $given;
    }
}
$checkOnly = isset($_GET['check']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    inst_csrf_check();
    $action = (string)($_POST['action'] ?? '');
    if ($action === 'self_delete') {
        if (!$locked && !$tokenOk) { $error = 'Self-delete is only available after installation.'; }
        elseif (!inst_rate_limit('delete', 5)) { $error = 'Too many attempts. Wait a few minutes.'; }
        elseif (@unlink(__FILE__)) {
            unset($_SESSION['install'], $_SESSION['install_secrets']);
            exit('<!doctype html><title>HankoSign</title><p>Installer deleted. <a href="index.php">Open HankoSign</a>.</p>');
        } else {
            $error = 'Could not delete install.php automatically. Delete it in cPanel > File Manager now.';
        }
    } elseif ($locked && !$tokenOk) {
        $error = 'Installer is locked because config.php already exists.';
    } else {
        // collect fields (passwords go to session only, never re-echoed)
        foreach (array_keys($defaults) as $k) {
            if (isset($_POST[$k])) $d[$k] = trim((string)$_POST[$k]);
        }
        $d['seal'] = isset($_POST['seal']) ? '1' : '0';
        foreach (['db_pass', 'admin_password', 'smtp_pass'] as $k) {
            if (isset($_POST[$k]) && (string)$_POST[$k] !== '') $secrets[$k] = (string)$_POST[$k];
        }
        $_SESSION['install'] = $d;
        $_SESSION['install_secrets'] = $secrets;

        if ($action === 'test_db') {
            if (!inst_rate_limit('db')) $error = 'Too many attempts. Wait a few minutes.';
            elseif ($d['driver'] === 'sqlite') $notice = 'SQLite needs no server or credentials. The database file will be created in the storage folder.';
            else {
                try {
                    $pdo = inst_mysql_pdo($d + ['db_pass' => $secrets['db_pass'] ?? '']);
                    $notice = 'Database connection works. Server version: ' . (string)$pdo->query('SELECT VERSION()')->fetchColumn();
                } catch (Throwable $ex) {
                    $error = 'Database connection failed. Check host (usually localhost), database name and user (usually prefixed with your cPanel username), password, and that the user was added to the database with ALL PRIVILEGES.';
                }
            }
        } elseif ($action === 'test_email') {
            if (!inst_rate_limit('mail', 10)) $error = 'Too many attempts. Wait a few minutes.';
            else {
                [$ok, $msg] = inst_smtp_test($d + ['smtp_pass' => $secrets['smtp_pass'] ?? ''], trim((string)($_POST['test_to'] ?? $d['admin_email'])));
                if ($ok) $notice = $msg; else $error = $msg;
            }
        } elseif ($action === 'install') {
            if (!inst_rate_limit('install', 10)) {
                $error = 'Too many attempts. Wait a few minutes.';
            } elseif ($locked) {
                $error = 'config.php already exists and will not be overwritten. To reinstall, back it up, delete config.php manually, then run the installer again.';
            } else {
                $rows = inst_requirements($ROOT, $d['driver'] === 'mysql' ? $d + ['db_pass' => $secrets['db_pass'] ?? ''] : null);
                $pass = (string)($secrets['admin_password'] ?? '');
                if (inst_requirements_blocked($rows)) {
                    $error = 'Required host checks are failing (see step 1). Fix them, then install.';
                } elseif (!filter_var($d['admin_email'], FILTER_VALIDATE_EMAIL)) {
                    $error = 'Enter a valid admin email.';
                } elseif (strlen($pass) < 10 || !preg_match('/[A-Za-z]/', $pass) || !preg_match('/[0-9]/', $pass)) {
                    $error = 'Admin password must be at least 10 characters and include letters and numbers.';
                } elseif ($d['driver'] === 'mysql' && ($d['db_name'] === '' || $d['db_user'] === '')) {
                    $error = 'Enter the MySQL database name and user, or choose SQLite.';
                } elseif ($d['app_url'] === '' || !preg_match('#^https?://#', $d['app_url'])) {
                    $error = 'Enter the site URL starting with https://';
                } else {
                    try {
                        if ($d['driver'] === 'mysql') inst_mysql_pdo($d + ['db_pass' => $secrets['db_pass'] ?? '']);
                        $storage = $d['storage_dir'] !== '' ? $d['storage_dir'] : $ROOT . '/storage';
                        if (!is_dir($storage) && !@mkdir($storage, 0770, true)) throw new RuntimeException('storage');
                        if (!is_writable($storage)) throw new RuntimeException('storage');
                        foreach (['.htaccess' => "Require all denied\nDeny from all\nOptions -Indexes\n", 'index.html' => ''] as $f => $c) {
                            if (!is_file($storage . '/' . $f)) @file_put_contents($storage . '/' . $f, $c);
                        }
                        $cronKey = bin2hex(random_bytes(32));
                        $key = fn() => base64_encode(random_bytes(32));
                        $cfg = [
                            'db_driver' => $d['driver'],
                            'db_host' => $d['db_host'], 'db_name' => $d['db_name'],
                            'db_user' => $d['db_user'], 'db_pass' => $secrets['db_pass'] ?? '',
                            'db_path' => rtrim($storage, '/') . '/app.sqlite',
                            'storage_dir' => $storage,
                            'app_name' => $d['app_name'] !== '' ? $d['app_name'] : 'HankoSign',
                            'app_url' => rtrim($d['app_url'], '/'),
                            'mail_from' => $d['mail_from'],
                            'smtp_host' => $d['smtp_host'], 'smtp_port' => (int)$d['smtp_port'],
                            'smtp_user' => $d['smtp_user'], 'smtp_pass' => $secrets['smtp_pass'] ?? '',
                            'smtp_secure' => in_array($d['smtp_secure'], ['tls', 'ssl', 'none'], true) ? $d['smtp_secure'] : 'tls',
                            'cron_key' => $cronKey,
                            'totp_encryption_key' => $key(),
                            'webhook_encryption_key' => $key(),
                            'dkim_encryption_key' => $key(),
                            'backup_encryption_key' => $key(),
                            'seal_mode' => $d['seal'] === '1' ? 'self_signed' : '',
                            'seal_cert_file' => $d['seal'] === '1' ? rtrim($storage, '/') . '/seal.crt' : '',
                            'seal_key_file' => $d['seal'] === '1' ? rtrim($storage, '/') . '/seal.key' : '',
                            'seal_cn' => ($d['org_name'] !== '' ? $d['org_name'] : 'HankoSign') . ' Seal',
                            'seal_org' => $d['org_name'] !== '' ? $d['org_name'] : 'HankoSign',
                            // Updates: GitHub Releases is the only update
                            // path, off until an admin enables it here.
                            // The legacy update feed stays off.
                            'github_update_enabled' => false,
                            'github_update_owner' => 'MrAnkit007',
                            'github_update_repo' => 'hankosign',
                            'update_feed_url' => '',
                        ];
                        $php = "<?php\n// HankoSign configuration, written by install.php. Keep permissions 600.\n// Never commit this file or share it: it contains database and mail secrets.\nreturn "
                             . var_export($cfg, true) . ";\n";
                        $fh = @fopen($CONFIG, 'x');
                        if (!$fh) throw new RuntimeException('config');
                        fwrite($fh, $php); fclose($fh); @chmod($CONFIG, 0600);
                        // create tables + admin through the app itself
                        require_once $ROOT . '/lib.php';
                        $pdo = db();
                        $count = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
                        if ($count === 0) {
                            $ins = $pdo->prepare("INSERT INTO users (email,pass_hash,created_at,role,name) VALUES (?,?,?,'admin',?)");
                            $ins->execute([strtolower($d['admin_email']), password_hash($pass, PASSWORD_DEFAULT),
                                           gmdate('Y-m-d H:i:s'), $d['admin_name']]);
                        }
                        if ($d['org_name'] !== '') set_setting('org_name', $d['org_name']);
                        // Safe defaults for a new install, seeded only
                        // when the setting is absent so a reinstall over
                        // an existing database never overwrites a value
                        // an admin already chose: keep completed
                        // documents forever, 8-hour session timeout, and
                        // update auto-apply off (never silent-apply).
                        foreach (['retention_days' => '0',
                                  'session_timeout_minutes' => '480',
                                  'github_auto_apply' => '0'] as $k => $v) {
                            if (setting($k, '') === '') set_setting($k, $v);
                        }
                        $installed = true; $locked = true;
                        unset($_SESSION['install_secrets']);
                        $notice = 'HankoSign is installed. Delete install.php now, then log in.';
                    } catch (Throwable $ex) {
                        if (is_file($CONFIG) && !$installed) @unlink($CONFIG);
                        $error = $ex->getMessage() === 'storage'
                            ? 'The storage folder could not be created or is not writable. Fix its permissions (755) and retry.'
                            : ($ex->getMessage() === 'config'
                                ? 'config.php could not be written. Check folder permissions (755) and retry.'
                                : 'Installation failed. Check the database details in step 2 and the host report in step 1, then retry.');
                    }
                }
            }
        }
    }
}

$rows = inst_requirements($ROOT, (!$checkOnly && $d['driver'] === 'mysql' && $d['db_name'] !== '')
    ? $d + ['db_pass' => $secrets['db_pass'] ?? ''] : null);
$blocked = inst_requirements_blocked($rows);
$statusBadge = ['Pass' => 'badge-pass', 'Warn' => 'badge-warn', 'Fail' => 'badge-fail'];
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HankoSign setup</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 512 512%27%3E%3Crect x=%2736%27 y=%2736%27 width=%27440%27 height=%27440%27 rx=%27110%27 fill=%27%23C82027%27/%3E%3Cg fill=%27none%27 stroke=%27white%27 stroke-linecap=%27round%27%3E%3Cpath d=%27M170 140 V372%27 stroke-width=%2748%27/%3E%3Cpath d=%27M342 140 V372%27 stroke-width=%2748%27/%3E%3Cpath d=%27M170 278 C240 314 312 300 394 202%27 stroke-width=%2742%27/%3E%3C/g%3E%3C/svg%3E">
<script>try{var t=localStorage.getItem("sd-theme");if(t)document.documentElement.dataset.theme=t;}catch(e){}</script>
<style>
/* Same design system as theme.css, trimmed inline: the installer must stay
   standalone before theme.css exists on the host. Vermillion seal accent,
   cool blue-gray neutrals on white (Stripe-reference restyle, 13 Dec 2026),
   4px grid, radius 6/8, one primary action. */
:root{color-scheme:light;--brand:#c82027;--brand-hover:#a81b21;--on-brand:#fff;
--page:#f6f8fa;--paper:#ffffff;--surface:#f4f7fa;--fg:#333f52;--heading:#16283f;
--secondary:#50617a;--link:#4a5fc1;
--border:#dfe6ee;--border-strong:#b9c6d4;--border-hover:#95a4ba;--hover:#f4f7fa;
--danger:#9c1c1c;--danger-soft:#fbeae9;--success:#14663f;--success-soft:#e2f0e6;
--warning:#7a4a00;--warning-soft:#f7ecd4;--focus:0 0 0 3px rgba(74,95,193,.30);
--ease:cubic-bezier(.22,1,.36,1);--motion-rise:240ms var(--ease);--motion-morph:160ms var(--ease)}
:root[data-theme="dark"]{color-scheme:dark;--brand-hover:#d92b32;--page:#0e141d;--paper:#151e2a;
--surface:#1b2736;--fg:#dbe4ef;--heading:#f2f6fb;--secondary:#a7b4c4;--link:#93a5e8;
--border:rgba(214,226,240,.14);
--border-strong:rgba(214,226,240,.34);--border-hover:rgba(214,226,240,.5);
--hover:rgba(214,226,240,.06);
--danger:#ff9d94;--danger-soft:#3a1714;--success:#7fd6a8;--success-soft:#12291d;
--warning:#f2c36b;--warning-soft:#33270f;--focus:0 0 0 3px rgba(147,165,232,.45)}
@media (prefers-color-scheme:dark){:root:not([data-theme]){color-scheme:dark;--brand-hover:#d92b32;
--page:#0e141d;--paper:#151e2a;--surface:#1b2736;--fg:#dbe4ef;--heading:#f2f6fb;
--secondary:#a7b4c4;--link:#93a5e8;
--border:rgba(214,226,240,.14);--border-strong:rgba(214,226,240,.34);
--border-hover:rgba(214,226,240,.5);--hover:rgba(214,226,240,.06);
--danger:#ff9d94;--danger-soft:#3a1714;--success:#7fd6a8;--success-soft:#12291d;
--warning:#f2c36b;--warning-soft:#33270f;--focus:0 0 0 3px rgba(147,165,232,.45)}}
*{box-sizing:border-box}
body{font:400 16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;background:var(--page);color:var(--fg)}
main{max-width:880px;margin:0 auto;padding:24px 16px 96px;animation:rise var(--motion-rise)}
@keyframes rise{from{opacity:0;transform:translateY(8px)}}
.brand{display:flex;align-items:center;gap:12px}
.card{background:var(--paper);border:1px solid var(--border);border-radius:8px;padding:24px;margin:16px 0;box-shadow:0 1px 2px rgba(22,40,63,.06)}
h1{font-size:30px;line-height:1.2;font-weight:600;letter-spacing:-.01em;color:var(--heading);margin:8px 0 4px}
h2{margin:0 0 12px;font-size:20px;font-weight:600;letter-spacing:-.01em;color:var(--heading)} .muted{color:var(--secondary);font-size:14px}
a{color:var(--link)}
label{display:block;margin:16px 0 4px;font-weight:500;color:var(--heading);font-size:14px}
input,select{width:100%;min-height:44px;padding:8px 12px;border:1px solid var(--border-strong);
border-radius:6px;box-sizing:border-box;background:var(--paper);color:var(--heading);font:inherit;
box-shadow:0 1px 2px rgba(22,40,63,.04)}
input:hover,select:hover{border-color:var(--border-hover)}
input:focus,select:focus{outline:none;border-color:var(--link);box-shadow:var(--focus)}
input[type="checkbox"]{width:20px;height:20px;min-height:0;accent-color:var(--brand);vertical-align:-4px}
button{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:44px;
background:var(--brand);color:var(--on-brand);border:1px solid transparent;border-radius:6px;
box-shadow:0 1px 2px rgba(22,40,63,.16);padding:8px 16px;font:500 16px system-ui,sans-serif;cursor:pointer;margin:16px 8px 0 0;
transition:background var(--motion-morph),transform 80ms var(--ease)}
button:hover{background:var(--brand-hover)} button:active{transform:scale(.98)}
button:disabled{opacity:.5;cursor:not-allowed}
button.secondary{background:var(--paper);color:var(--heading);border-color:var(--border-strong);box-shadow:0 1px 2px rgba(22,40,63,.06)}
button.secondary:hover{background:var(--surface);border-color:var(--border-hover)}
button.danger{background:var(--paper);color:var(--danger);border-color:var(--border-strong)}
button.danger:hover{background:var(--danger-soft)}
button.is-loading{opacity:.75;cursor:progress}
button.is-loading::after{content:"";width:16px;height:16px;border-radius:50%;
border:2px solid currentColor;border-top-color:transparent;animation:spin 700ms linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
:focus-visible{outline:none;box-shadow:var(--focus);border-radius:6px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:12px 16px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--secondary);background:var(--surface)}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:8px;background:var(--paper)}
.badge{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:2px 10px;
font-weight:500;font-size:13px;white-space:nowrap;background:var(--surface);color:var(--secondary)}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.badge-pass{background:var(--success-soft);color:var(--success)}
.badge-warn{background:var(--warning-soft);color:var(--warning)}
.badge-fail{background:var(--danger-soft);color:var(--danger)}
.ok{background:var(--success-soft);color:var(--success);border:1px solid var(--border);
border-radius:6px;padding:12px 16px;margin:16px 0}
.err{background:var(--danger-soft);color:var(--danger);border:1px solid var(--border);
border-radius:6px;padding:12px 16px;margin:16px 0}
code{background:var(--surface);padding:2px 6px;border-radius:4px;word-break:break-all;
font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em}
.steps{display:flex;flex-wrap:wrap;gap:8px 20px;list-style:none;padding:0;margin:20px 0 4px;
color:var(--secondary);font-weight:500;font-size:14px}
.steps li{display:flex;align-items:center;gap:8px}
.steps .n{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;
border-radius:50%;background:var(--surface);color:var(--secondary);font-size:13px}
.steps li[aria-current="step"]{color:var(--heading)}
.steps li[aria-current="step"] .n{background:var(--brand);color:var(--on-brand)}
.steps li.done{color:var(--success)} .steps li.done .n{background:var(--success-soft);color:var(--success)}
.install-bar{position:sticky;bottom:0;z-index:15;display:flex;flex-wrap:wrap;gap:8px;align-items:center;
margin:16px -16px -96px;padding:12px 16px calc(12px + env(safe-area-inset-bottom));
background:var(--page);border-top:1px solid var(--border)}
.install-bar button{margin:0;flex:1;min-height:52px}
.install-bar .muted{flex-basis:100%;margin:0}
.skip{position:absolute;left:16px;top:-48px;z-index:50;background:var(--paper);color:var(--fg);
padding:8px 16px;border:1px solid var(--border-strong);border-radius:6px}
.skip:focus{top:8px}
input:disabled,select:disabled{background:var(--surface);color:var(--secondary);cursor:not-allowed}
input[type="file"]::file-selector-button{font:500 14px system-ui,sans-serif;background:var(--paper);
color:var(--heading);border:1px solid var(--border-strong);border-radius:6px;padding:4px 12px;
margin-right:12px;cursor:pointer}
select{appearance:none;padding-right:36px;
background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='%2350617a' stroke-width='2' stroke-linecap='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E");
background-repeat:no-repeat;background-position:right 12px center}
.card label:first-of-type{margin-top:8px}
.hint{color:var(--secondary);font-size:14px;margin:2px 0 8px}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
.ok,.err{border-left-width:3px}
.table-wrap table{min-width:36rem}
@media (max-width:48rem){.grid-2{grid-template-columns:1fr}main{padding:16px 12px 96px}
.card{padding:16px}.install-bar{margin-inline:-12px;padding-inline:12px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{transition:none!important;animation:none!important}}
</style></head><body><a class="skip" href="#main">Skip to content</a><main id="main">
<div class="brand"><svg width="40" height="40" viewBox="0 0 512 512" aria-hidden="true"><rect x="36" y="36" width="440" height="440" rx="110" fill="#c82027"/><g fill="none" stroke="#fff" stroke-linecap="round"><path d="M170 140 V372" stroke-width="48"/><path d="M342 140 V372" stroke-width="48"/><path d="M170 278 C240 314 312 300 394 202" stroke-width="42"/></g></svg><h1>HankoSign setup</h1></div>
<p class="muted">Self-hosted e-signing for normal shared hosting. No VPS, no Node, no Postgres.</p>
<ol class="steps"><li aria-current="step"><span class="n">1</span>Host check</li><li><span class="n">2</span>Database</li><li><span class="n">3</span>Site</li><li><span class="n">4</span>Admin</li><li><span class="n">5</span>Email</li><li><span class="n">6</span>Extras</li><li><span class="n">7</span>Install</li></ol>
<?php if ($notice): ?><div class="ok"><?= inst_e($notice) ?></div><?php endif; ?>
<?php if ($error): ?><div class="err"><?= inst_e($error) ?></div><?php endif; ?>

<?php if ($locked && !$tokenOk && !$installed && !$checkOnly): ?>
<div class="card"><h2>Installer locked</h2>
<p>HankoSign is already installed (<code>config.php</code> exists), so the installer will not run again and will never overwrite your configuration.</p>
<p><strong>Delete <code>install.php</code> now</strong> in cPanel &gt; File Manager. Leaving it on a live site is a security risk.</p>
<p>To reinstall from scratch: back up <code>config.php</code> and your database, delete <code>config.php</code>, then open this page again. For a one-time unlock without deleting config, place a file named <code>install-token.txt</code> next to <code>install.php</code> containing a long random token, then enter it below. Delete the token file afterwards.</p>
<form method="post"><input type="hidden" name="csrf" value="<?= inst_e(inst_csrf()) ?>">
<label>Install token<input name="install_token" type="password" autocomplete="off"></label>
<button>Unlock installer</button></form>
<form method="post"><input type="hidden" name="csrf" value="<?= inst_e(inst_csrf()) ?>">
<button class="danger" name="action" value="self_delete">Delete install.php now</button></form>
<p><a href="index.php">Open HankoSign</a></p></div>
<?php else: ?>

<div class="card"><h2>Step 1: Host requirements</h2>
<p class="muted">Checked before anything is installed. Required failures block installation; warnings let you proceed. To test a host without installing, open <code>install.php?check=1</code>.</p>
<div class="table-wrap"><table><tr><th scope="col">Check</th><th scope="col">Level</th><th scope="col">Status</th><th scope="col">Current</th><th scope="col">Required</th><th scope="col">How to fix</th></tr>
<?php foreach ($rows as $r): ?>
<tr><td><?= inst_e($r['name']) ?></td><td><?= inst_e($r['level']) ?></td>
<td><span class="badge <?= inst_e($statusBadge[$r['status']]) ?>"><?= inst_e($r['status']) ?></span></td>
<td><?= inst_e($r['current']) ?></td><td><?= inst_e($r['required']) ?></td><td><?= inst_e($r['fix']) ?></td></tr>
<?php endforeach; ?></table></div>
<?php if ($blocked): ?><p class="err">Required checks are failing. Fix them above, then reload this page.</p>
<?php else: ?><p class="ok">This host can run HankoSign<?= in_array('Warn', array_column($rows, 'status'), true) ? ' (with the warnings above)' : '' ?>.</p><?php endif; ?>
</div>

<?php if ($checkOnly): ?>
<div class="card"><h2>Check-only mode</h2>
<p>Nothing was installed and no files were written. When the report looks good, open <a href="install.php">install.php</a> to set up HankoSign, and delete the installer afterwards.</p></div>
<?php elseif ($installed): ?>
<div class="card"><h2>Installed</h2>
<p>Admin account created for <strong><?= inst_e($d['admin_email']) ?></strong>. Tables, storage protection, encryption keys and the cron key are set.</p>
<p><strong>Delete <code>install.php</code> now.</strong></p>
<form method="post"><input type="hidden" name="csrf" value="<?= inst_e(inst_csrf()) ?>">
<button class="danger" name="action" value="self_delete">Delete install.php now</button></form>
<p>Add this cron job in cPanel &gt; Cron Jobs, every 15 minutes (adjust the PHP path and folder to your host):</p>
<p><code>/usr/local/bin/ea-php83 <?= inst_e($ROOT) ?>/cron.php '<?= inst_e($cronKey) ?>'</code></p>
<p><a href="index.php">Log in to HankoSign</a></p></div>
<?php else: ?>
<form method="post" autocomplete="off">
<input type="hidden" name="csrf" value="<?= inst_e(inst_csrf()) ?>">

<div class="card"><h2>Step 2: Database</h2>
<label>Database type
<select name="driver">
<option value="mysql"<?= $d['driver'] === 'mysql' ? ' selected' : '' ?>>MySQL / MariaDB (recommended on shared hosting)</option>
<option value="sqlite"<?= $d['driver'] === 'sqlite' ? ' selected' : '' ?>>SQLite (zero-config, single file)</option>
</select></label>
<label>MySQL host<input name="db_host" value="<?= inst_e($d['db_host']) ?>"></label>
<label>Database name<input name="db_name" value="<?= inst_e($d['db_name']) ?>" placeholder="cpaneluser_hankosign"></label>
<label>Database user<input name="db_user" value="<?= inst_e($d['db_user']) ?>" placeholder="cpaneluser_hankosign"></label>
<label>Database password<input name="db_pass" type="password" placeholder="<?= isset($secrets['db_pass']) ? 'saved, leave blank to keep' : '' ?>"></label>
<p class="muted">Create the database and user first in cPanel &gt; MySQL Databases, and add the user to the database with ALL PRIVILEGES. Tables are created automatically.</p>
<button class="secondary" name="action" value="test_db">Test database connection</button></div>

<div class="card"><h2>Step 3: Site</h2>
<label>App name<input name="app_name" value="<?= inst_e($d['app_name']) ?>"></label>
<label>Organisation name<input name="org_name" value="<?= inst_e($d['org_name']) ?>" placeholder="Acme Pty Ltd"></label>
<label>Site URL<input name="app_url" value="<?= inst_e($d['app_url']) ?>"></label>
<label>Storage folder<input name="storage_dir" value="<?= inst_e($d['storage_dir']) ?>"></label>
<p class="muted">Best: a folder outside <code>public_html</code>. Inside the web root it is protected by .htaccess on Apache and LiteSpeed; on nginx it must be outside.</p></div>

<div class="card"><h2>Step 4: Admin console account</h2>
<label>Your name<input name="admin_name" value="<?= inst_e($d['admin_name']) ?>"></label>
<label>Admin email<input name="admin_email" type="email" value="<?= inst_e($d['admin_email']) ?>"></label>
<label>Admin password (10+ characters, letters and numbers)<input name="admin_password" type="password" minlength="10" placeholder="<?= isset($secrets['admin_password']) ? 'saved, leave blank to keep' : '' ?>"></label></div>

<div class="card"><h2>Step 5: Email / SMTP</h2>
<label>From address (on your own domain)<input name="mail_from" type="email" value="<?= inst_e($d['mail_from']) ?>" placeholder="sign@example.com"></label>
<label>SMTP host (blank = PHP mail())<input name="smtp_host" value="<?= inst_e($d['smtp_host']) ?>" placeholder="mail.example.com"></label>
<label>SMTP port<input name="smtp_port" value="<?= inst_e($d['smtp_port']) ?>"></label>
<label>SMTP username<input name="smtp_user" value="<?= inst_e($d['smtp_user']) ?>"></label>
<label>SMTP password<input name="smtp_pass" type="password" placeholder="<?= isset($secrets['smtp_pass']) ? 'saved, leave blank to keep' : '' ?>"></label>
<label>SMTP security
<select name="smtp_secure">
<?php foreach (['tls' => 'TLS (port 587)', 'ssl' => 'SSL (port 465)', 'none' => 'None (port 25)'] as $v => $label): ?>
<option value="<?= inst_e($v) ?>"<?= $d['smtp_secure'] === $v ? ' selected' : '' ?>><?= inst_e($label) ?></option>
<?php endforeach; ?></select></label>
<label>Send test email to<input name="test_to" type="email" value="<?= inst_e($d['admin_email']) ?>"></label>
<button class="secondary" name="action" value="test_email">Send test email</button>
<p class="muted">You can skip email for now: signing links can be copied manually. One-time codes and reminders need working email. Set up SPF and DKIM in cPanel &gt; Email Deliverability so mail does not land in spam.</p></div>

<div class="card"><h2>Step 6: Extras</h2>
<label><input type="checkbox" name="seal" value="1"<?= $d['seal'] === '1' ? ' checked' : '' ?>> Enable self-signed PDF seal (tamper-evidence; trusted display needs a CA certificate)</label>
<p class="muted">A cron key and encryption keys for two-factor secrets, webhook secrets, DKIM and backups are generated automatically and written only to <code>config.php</code> (permissions 600). After installing you will be shown the exact cPanel cron command.</p></div>

<div class="card"><h2>Step 7: Review and install</h2>
<ul>
<li>Database: <?= inst_e($d['driver'] === 'mysql' ? 'MySQL ' . $d['db_name'] . ' on ' . $d['db_host'] : 'SQLite file in storage') ?></li>
<li>Site: <?= inst_e($d['app_url']) ?></li>
<li>Admin: <?= inst_e($d['admin_email'] !== '' ? $d['admin_email'] : '(not set yet)') ?></li>
<li>Email: <?= inst_e($d['mail_from'] !== '' ? $d['mail_from'] . ($d['smtp_host'] !== '' ? ' via SMTP ' . $d['smtp_host'] : ' via PHP mail()') : 'not configured, copyable links') ?></li>
<li>PDF seal: <?= $d['seal'] === '1' ? 'self-signed, on' : 'off' ?></li>
</ul>
<p class="muted">Installing writes <code>config.php</code> (never overwriting an existing one), creates the tables and admin account, and protects the storage folder. Then delete <code>install.php</code>.</p>
<div class="install-bar"><button name="action" value="install"<?= $blocked ? ' disabled' : '' ?>>Install HankoSign</button>
<?php if ($blocked): ?><p class="muted">Fix the required host checks in step 1 first.</p><?php endif; ?></div>
</div>
</form>
<?php endif; ?>
<?php endif; ?>
</main><script>document.addEventListener("submit",function(ev){var f=ev.target;if(!f||f.dataset.loading)return;var btn=ev.submitter||f.querySelector("button");setTimeout(function(){if(ev.defaultPrevented)return;f.dataset.loading="1";if(btn){btn.classList.add("is-loading");btn.setAttribute("aria-busy","true");}},0);},true);</script></body></html>
