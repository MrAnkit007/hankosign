<?php
declare(strict_types=1);
require_once __DIR__ . '/v5_guards_totp.php'; // state guards + TOTP replay/encryption (v5)
require_once __DIR__ . '/v5_docs.php'; // thumbnails, multi-doc, Word .docx (v5)
require_once __DIR__ . '/v6_sessions_secrets.php'; // session registry + webhook-secret encryption (v6)
require_once __DIR__ . '/v6_dkim.php'; // sending domains + DKIM (v6)
require_once __DIR__ . '/v6_sbom_update.php'; // SBOM + signed update check (v6)
// HankoSign shared-hosting PHP port v6. Independent PHP port informed by the
// Independent implementation; see NOTICE.md for credits.
// Not affiliated with DocuSign.
// No Node/Postgres/daemon required: PHP 8.1+, PDO MySQL or SQLite.

function cfg(): array {
    static $c = null;
    if ($c === null) {
        $defaults = [
            'db_driver' => 'sqlite', // sqlite|mysql
            'db_path' => __DIR__ . '/storage/app.sqlite',
            'db_host' => 'localhost', 'db_name' => '', 'db_user' => '', 'db_pass' => '',
            'storage_dir' => __DIR__ . '/storage',
            'app_name' => 'HankoSign (shared hosting)',
            'app_url' => '', // e.g. https://example.com/sign  (no trailing slash); auto-detected if empty
            'mail_from' => '', // empty = do not send, show copyable link
            'smtp_host' => '', 'smtp_port' => 587, 'smtp_user' => '', 'smtp_pass' => '', 'smtp_secure' => 'tls',
            'cron_key' => '',
            'max_upload_mb' => 20,
            'token_days' => 14,

            // v5: TOTP encryption (key outside public_html; env override supported)
            'totp_encryption_key' => '', 'totp_encryption_key_previous' => '',
            // v6: webhook-secret encryption, session registry, DKIM, SBOM/update, service tests
            'webhook_encryption_key' => '', 'webhook_encryption_key_previous' => '',
            'session_registry_enforce' => true, 'session_registry_ttl_seconds' => 2592000,
            'dkim_enabled' => true, 'dkim_encryption_key' => '', 'dkim_encryption_key_previous' => '',
            'dkim_allow_plaintext_key' => false, 'dkim_spf_include' => '', 'dkim_dmarc_rua' => '',
            'app_version' => '6.0.0', 'update_feed_url' => '', 'update_public_key_pem' => '',
            'update_public_key_file' => '', 'update_allow_http_loopback' => false,
            'service_test_timeout_seconds' => 10, 'service_test_allow_http_loopback' => false,
            'service_test_allow_private_endpoints' => false, 'seal_cert_pem' => '', 'seal_key_pem' => '',
            'force_secure_cookie' => false, 'trust_proxy_https' => false,
            // v5: PAdES B-LT/B-LTA (needs seal_mode + TSA for B-T/B-LTA; trust external)
            'seal_pades_lt' => false, 'seal_ocsp_url' => '', 'seal_crl_url' => '',
            'seal_ocsp_file' => '', 'seal_crl_file' => '', 'seal_revocation_required' => true,
            'seal_archive_timestamp' => false, 'seal_allowed_revocation_hosts' => '',
            // v5: SAML SSO (IdP registration required; code creates no IdP)
            'saml_idp_entity_id' => '', 'saml_idp_sso_url' => '', 'saml_idp_cert_pem' => '', 'saml_idp_cert_file' => '',
            'saml_sp_entity_id' => '', 'saml_sp_acs_url' => '', 'saml_name_id_format' => '',
            'saml_require_assertion_signature' => true, 'saml_require_response_signature' => false,
            'saml_allow_idp_initiated' => false, 'saml_allowed_domains' => '', 'saml_clock_skew' => 180,
            'saml_sp_private_key_file' => '', 'saml_sp_private_key_passphrase' => '', 'saml_sp_cert_file' => '',
            'saml_sign_authn_request' => '', 'saml_disable_password' => false,
            // v5: cloud backup (S3-compatible/WebDAV; paid storage account needed live)
            'backup_enabled' => false, 'backup_driver' => 's3', 'backup_prefix' => 'hankosign/',
            'backup_encryption_key' => '', 'backup_include_config' => false, 'backup_max_bytes' => 209715200,
            'backup_max_files' => 10000, 'backup_timeout_seconds' => 120, 'backup_allow_http_loopback' => false,
            'backup_interval_days' => 0, 'backup_keep' => 8,
            's3_endpoint' => '', 's3_region' => 'us-east-1', 's3_bucket' => '', 's3_access_key' => '',
            's3_secret_key' => '', 's3_session_token' => '', 's3_style' => 'auto',
            'webdav_url' => '', 'webdav_user' => '', 'webdav_pass' => '',
            // v5: SMS OTP / ID verification (provider accounts needed live; mock = test only)
            'sms_enabled' => false, 'sms_provider' => 'twilio', 'sms_api_base' => 'https://api.twilio.com',
            'sms_account_sid' => '', 'sms_auth_token' => '', 'sms_from' => '', 'sms_code_pepper' => '',
            'sms_otp_ttl_seconds' => 600, 'sms_otp_max_attempts' => 5, 'sms_rate_limit_per_hour' => 5,
            'sms_rate_limit_phone_per_hour' => 5, 'sms_rate_limit_ip_per_hour' => 20, 'sms_resend_cooldown_seconds' => 60,
            'require_sms' => false,
            'idv_enabled' => false, 'idv_provider' => 'generic', 'idv_api_base' => '', 'idv_api_key' => '',
            'idv_webhook_secret' => '', 'idv_return_url' => '', 'idv_webhook_url' => '',
            'idv_session_ttl_seconds' => 1800, 'idv_allow_http_loopback' => false, 'require_idv' => false,
            'soffice_binary' => '', 'gs_binary' => '',
            'mail_log_file' => '', // TEST/DEBUG ONLY: append outgoing mail here instead of sending. Leave empty in production.
        ];
        $file = __DIR__ . '/config.php';
        $user = is_file($file) ? require $file : [];
        $c = array_merge($defaults, is_array($user) ? $user : []);
        // Normalise: a typo'd/cased driver must not silently fall back to a
        // different database, and relative paths must not depend on the CWD
        // (web SAPI and cron CLI usually differ).
        $c['db_driver'] = strtolower(trim((string)$c['db_driver']));
        if (!in_array($c['db_driver'], ['sqlite','mysql'], true)) $c['db_driver'] = 'sqlite';
        foreach (['db_path','storage_dir'] as $k) {
            $v = (string)$c[$k];
            if ($v !== '' && $v[0] !== '/' && !preg_match('#^[A-Za-z]:[\\\\/]#', $v)) $c[$k] = __DIR__ . '/' . $v;
        }
        if (empty($user['db_path']) && !empty($user['storage_dir'])) $c['db_path'] = rtrim((string)$c['storage_dir'],'/') . '/app.sqlite';
        $c['token_days'] = max(1, min(90, (int)$c['token_days']));
        $c['max_upload_mb'] = max(1, min(200, (int)$c['max_upload_mb']));
    }
    return $c;
}
/** Truncate to a VARCHAR limit (chars) so MySQL strict mode cannot 500 where SQLite silently accepted. */
function trunc(string $v, int $max): string {
    return function_exists('mb_substr') ? mb_substr($v, 0, $max, 'UTF-8') : substr($v, 0, $max);
}
/** Safe path inside storage: DB/config values must never traverse out (../, absolute, NUL). */
function storage_path(string $name): string {
    return storage_dir() . '/' . basename(str_replace('\\', '/', $name));
}
function storage_dir(): string {
    $d = rtrim((string)cfg()['storage_dir'], '/');
    if (!is_dir($d)) @mkdir($d, 0770, true); // not world-readable: signed PDFs + SQLite DB live here
    // If storage sits inside the web root (custom dir, or nginx ignoring the
    // shipped .htaccess), at least deny Apache + stop directory listing.
    if (is_dir($d) && is_writable($d)) {
        if (!is_file($d . '/.htaccess')) @file_put_contents($d . '/.htaccess', "Require all denied\nDeny from all\nOptions -Indexes\n");
        if (!is_file($d . '/index.html')) @file_put_contents($d . '/index.html', '');
    }
    return $d;
}
function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    $c = cfg();
    $opts = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
             PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC];
    if ($c['db_driver'] === 'mysql') {
        $host = (string)$c['db_host']; $port = '';
        if (preg_match('/^(.+):(\d+)$/', $host, $m) && strpos($host, '/') === false) { $host = $m[1]; $port = ';port=' . $m[2]; }
        $dsn = (strpos($host, '/') === 0)
            ? "mysql:unix_socket=$host;dbname={$c['db_name']};charset=utf8mb4"
            : "mysql:host=$host$port;dbname={$c['db_name']};charset=utf8mb4";
        // Real prepares (no client-side interpolation) and FOUND_ROWS so
        // rowCount() means "matched" like SQLite, not MySQL's default
        // "changed" -- CAS updates that set the same value otherwise
        // report 0 and look like a lost race.
        $opts[PDO::ATTR_EMULATE_PREPARES] = false;
        if (defined('PDO::MYSQL_ATTR_FOUND_ROWS')) $opts[PDO::MYSQL_ATTR_FOUND_ROWS] = true;
        $pdo = new PDO($dsn, $c['db_user'], $c['db_pass'], $opts);
    } else {
        storage_dir();
        $pdo = new PDO('sqlite:' . $c['db_path'], null, null, $opts);
        $pdo->exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;');
        if (is_file($c['db_path'])) @chmod($c['db_path'], 0600); // pass hashes + TOTP secrets: not other-tenant readable
    }
    init_schema($pdo, $c['db_driver'] === 'mysql');
    return $pdo;
}
function init_schema(PDO $pdo, bool $mysql): void {
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    // Only issue DDL for what is actually missing. Running ~45 CREATE/ALTER
    // statements on every request is slow, needs CREATE/ALTER privileges
    // forever on shared hosting, and (with errors swallowed) hid real
    // migration failures behind later "no such column" fatals.
    $haveTables = []; $haveCols = []; $haveIdx = []; $introspectOk = true;
    try {
        if ($mysql) {
            foreach ($pdo->query('SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()') as $r) $haveTables[strtolower($r['TABLE_NAME'])] = true;
            foreach ($pdo->query('SELECT TABLE_NAME,COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()') as $r) $haveCols[strtolower($r['TABLE_NAME'])][strtolower($r['COLUMN_NAME'])] = true;
            foreach ($pdo->query('SELECT DISTINCT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()') as $r) $haveIdx[strtolower($r['INDEX_NAME'])] = true;
        } else {
            foreach ($pdo->query("SELECT name FROM sqlite_master WHERE type='table'") as $r) $haveTables[strtolower($r['name'])] = true;
            foreach ($pdo->query("SELECT name FROM sqlite_master WHERE type='index'") as $r) $haveIdx[strtolower($r['name'])] = true;
        }
    } catch (Throwable $ex) { $haveTables = []; $introspectOk = false; }
    $mk = function (string $table, string $ddl) use ($pdo, $haveTables): void {
        if (!isset($haveTables[strtolower($table)])) $pdo->exec($ddl);
    };
    $mk('users', "CREATE TABLE IF NOT EXISTS users (id $id, email VARCHAR(255)" . ($mysql ? ' COLLATE utf8mb4_unicode_ci' : ' COLLATE NOCASE') . " UNIQUE NOT NULL, pass_hash VARCHAR(255) NOT NULL, created_at VARCHAR(32) NOT NULL)$eng");
    $mk('envelopes', "CREATE TABLE IF NOT EXISTS envelopes (id $id, title VARCHAR(255) NOT NULL, original_name VARCHAR(255) NOT NULL, stored_name VARCHAR(255) NOT NULL, sha256 VARCHAR(64) NOT NULL, status VARCHAR(32) NOT NULL DEFAULT 'sent', created_by INT NOT NULL, created_at VARCHAR(32) NOT NULL, expires_at VARCHAR(32) NULL, signed_name VARCHAR(255) NULL, signed_sha256 VARCHAR(64) NULL, cert_name VARCHAR(255) NULL, cert_sha256 VARCHAR(64) NULL)$eng");
    $mk('signers', "CREATE TABLE IF NOT EXISTS signers (id $id, envelope_id INT NOT NULL, name VARCHAR(255) NOT NULL, email VARCHAR(255) NOT NULL, ord INT NOT NULL, status VARCHAR(32) NOT NULL DEFAULT 'pending', token_hash VARCHAR(64) NULL, token_expires VARCHAR(32) NULL, signed_at VARCHAR(32) NULL, ip VARCHAR(64) NULL, ua VARCHAR(512) NULL, sig_type VARCHAR(16) NULL, sig_text VARCHAR(255) NULL, sig_file VARCHAR(255) NULL)$eng");
    $mk('fields', "CREATE TABLE IF NOT EXISTS fields (id $id, envelope_id INT NOT NULL, signer_id INT NOT NULL, type VARCHAR(32) NOT NULL, label VARCHAR(255) NOT NULL, page INT NOT NULL DEFAULT 1, x DOUBLE NOT NULL DEFAULT 10, y DOUBLE NOT NULL DEFAULT 80, value TEXT NULL)$eng");
    $mk('audit', "CREATE TABLE IF NOT EXISTS audit (id $id, envelope_id INT NOT NULL, event VARCHAR(64) NOT NULL, detail TEXT NULL, ip VARCHAR(64) NULL, ua VARCHAR(512) NULL, created_at VARCHAR(32) NOT NULL, prev_hash VARCHAR(64) NOT NULL, hash VARCHAR(64) NOT NULL)$eng");
    // v2 tables
    $mk('settings', "CREATE TABLE IF NOT EXISTS settings (k VARCHAR(128) PRIMARY KEY, v TEXT NULL)$eng");
    $mk('templates', "CREATE TABLE IF NOT EXISTS templates (id $id, name VARCHAR(255) NOT NULL, created_by INT NOT NULL, original_name VARCHAR(255) NOT NULL, stored_name VARCHAR(255) NOT NULL, sha256 VARCHAR(64) NOT NULL, roles_json TEXT NOT NULL, fields_json TEXT NOT NULL, created_at VARCHAR(32) NOT NULL)$eng");
    $mk('copy_recipients', "CREATE TABLE IF NOT EXISTS copy_recipients (id $id, envelope_id INT NOT NULL, name VARCHAR(255) NOT NULL, email VARCHAR(255) NOT NULL, token_hash VARCHAR(64) NULL, notified_at VARCHAR(32) NULL)$eng");
    $mk('api_keys', "CREATE TABLE IF NOT EXISTS api_keys (id $id, user_id INT NOT NULL, name VARCHAR(128) NOT NULL, prefix VARCHAR(32) NOT NULL, key_hash VARCHAR(64) NOT NULL, webhook_url VARCHAR(1024) NULL, webhook_secret VARCHAR(1024) NULL, created_at VARCHAR(32) NOT NULL, last_used_at VARCHAR(32) NULL)$eng");
    $mk('teams', "CREATE TABLE IF NOT EXISTS teams (id $id, name VARCHAR(255) NOT NULL, created_at VARCHAR(32) NOT NULL)$eng");
    $mk('team_members', "CREATE TABLE IF NOT EXISTS team_members (team_id INT NOT NULL, user_id INT NOT NULL, PRIMARY KEY(team_id,user_id))$eng");
    $mk('webhook_deliveries', "CREATE TABLE IF NOT EXISTS webhook_deliveries (id $id, envelope_id INT NULL, url VARCHAR(1024) NOT NULL, event VARCHAR(128) NOT NULL, payload TEXT NOT NULL, secret VARCHAR(1024) NULL, status VARCHAR(32) NOT NULL DEFAULT 'pending', attempts INT NOT NULL DEFAULT 0, last_error TEXT NULL, next_retry_at VARCHAR(32) NULL, created_at VARCHAR(32) NOT NULL, delivered_at VARCHAR(32) NULL)$eng");
    $mk('download_tokens', "CREATE TABLE IF NOT EXISTS download_tokens (id $id, envelope_id INT NOT NULL, email VARCHAR(255) NULL, token_hash VARCHAR(64) NOT NULL, expires_at VARCHAR(32) NOT NULL, renewals INT NOT NULL DEFAULT 0, created_at VARCHAR(32) NOT NULL)$eng");
    $mk('provider_sessions', "CREATE TABLE IF NOT EXISTS provider_sessions (id VARCHAR(64) PRIMARY KEY, envelope_id INT NULL, signer_id INT NULL, signer_name VARCHAR(255) NULL, signer_email VARCHAR(255) NULL, state VARCHAR(32) NOT NULL, provider VARCHAR(64) NULL, content_digest VARCHAR(128) NULL, evidence TEXT NULL, secret_data TEXT NULL, expires_at INT NULL, created_at VARCHAR(32) NULL)$eng");
    $mk('system_audit', "CREATE TABLE IF NOT EXISTS system_audit (id $id, actor VARCHAR(255) NULL, event VARCHAR(128) NOT NULL, detail TEXT NULL, ip VARCHAR(64) NULL, created_at VARCHAR(32) NOT NULL)$eng");
    $mk('pending_uploads', "CREATE TABLE IF NOT EXISTS pending_uploads (id $id, user_id INT NOT NULL, stored_name VARCHAR(255) NOT NULL, original_name VARCHAR(255) NOT NULL, sha256 VARCHAR(64) NOT NULL, created_at VARCHAR(32) NOT NULL)$eng");
    // v2 columns (added if missing, so a v1 database upgrades in place)
    $cols = [
        'users' => ['role'=>"VARCHAR(32) NOT NULL DEFAULT 'member'", 'name'=>"VARCHAR(255) NULL", 'disabled'=>"INT NOT NULL DEFAULT 0", 'totp_secret'=>"VARCHAR(255) NULL", 'totp_enabled'=>"INT NOT NULL DEFAULT 0", 'saved_sig_text'=>"VARCHAR(255) NULL", 'saved_sig_file'=>"VARCHAR(255) NULL", 'closure_requested_at'=>"VARCHAR(32) NULL", 'identity_confirmed'=>"INT NOT NULL DEFAULT 0", 'failed_logins'=>"INT NOT NULL DEFAULT 0", 'locked_until'=>"VARCHAR(32) NULL", 'oidc_issuer'=>"VARCHAR(255) NULL", 'oidc_sub'=>"VARCHAR(255) NULL", 'saml_idp_entity_id'=>"VARCHAR(512) NULL", 'saml_name_id'=>"VARCHAR(512) NULL"],
        'envelopes' => ['team_id'=>'INT NULL','deleted_at'=>'VARCHAR(32) NULL','delete_after'=>'VARCHAR(32) NULL','completed_at'=>'VARCHAR(32) NULL','deadline_days'=>'INT NOT NULL DEFAULT 30','reminder_days'=>'INT NOT NULL DEFAULT 0','require_otp'=>'INT NOT NULL DEFAULT 0','template_id'=>'INT NULL','webhook_url'=>'VARCHAR(1024) NULL','webhook_secret'=>'VARCHAR(1024) NULL'],
        'signers' => ['phone'=>"VARCHAR(32) NULL",'kind'=>"VARCHAR(32) NOT NULL DEFAULT 'signer'",'viewed_at'=>'VARCHAR(32) NULL','consent_at'=>'VARCHAR(32) NULL','meaning'=>'VARCHAR(64) NULL','role_label'=>'VARCHAR(255) NULL','decline_reason'=>'TEXT NULL','access_code_hash'=>'VARCHAR(64) NULL','otp_hash'=>'VARCHAR(64) NULL','otp_expires'=>'VARCHAR(32) NULL','last_reminded_at'=>'VARCHAR(32) NULL'],
        'templates' => ['team_id'=>'INT NULL'],
        'copy_recipients' => ['token_expires'=>'VARCHAR(32) NULL'],
        'provider_sessions' => ['completed_at'=>'INT NULL'],
        'fields' => ['required'=>'INT NOT NULL DEFAULT 1','options'=>'TEXT NULL'],
    ];
    foreach ($cols as $table=>$defs) {
        $existing = $haveCols[strtolower($table)] ?? null;
        if ($existing === null && !$mysql) { // sqlite: pragma per table (table name is from the fixed list above)
            $existing = [];
            foreach ($pdo->query("PRAGMA table_info($table)") as $r) $existing[strtolower($r['name'])] = true;
        }
        foreach ($defs as $col=>$def) {
            if ($existing !== null && isset($existing[strtolower($col)])) continue;
            try { $pdo->exec("ALTER TABLE $table ADD COLUMN $col $def"); }
            catch (Throwable $ex) {
                // Duplicate-column is fine only when introspection failed and
                // we could not know; any other migration failure must surface
                // now, not as a mystery missing-column fatal on a later page.
                if ($introspectOk && $existing !== null) throw $ex;
                if (!preg_match('/duplicate column|already exists/i', $ex->getMessage())) throw $ex;
            }
        }
    }
    // Lookup indexes (token hashes, envelope children, queues). MySQL has no
    // CREATE INDEX IF NOT EXISTS, hence the existence check above.
    $indexes = [
        'idx_envelopes_creator' => 'envelopes (created_by)',
        'idx_envelopes_status' => 'envelopes (status)',
        'idx_envelopes_team' => 'envelopes (team_id)',
        'idx_signers_envelope' => 'signers (envelope_id, ord)',
        'idx_signers_token' => 'signers (token_hash)',
        'idx_fields_envelope' => 'fields (envelope_id)',
        'idx_audit_envelope' => 'audit (envelope_id, id)',
        'idx_copy_token' => 'copy_recipients (token_hash)',
        'idx_api_keys_hash' => 'api_keys (key_hash)',
        'idx_download_token' => 'download_tokens (token_hash)',
        'idx_webhook_due' => 'webhook_deliveries (status, next_retry_at)',
        'idx_provider_signer' => 'provider_sessions (signer_id, state)',
        'idx_team_members_user' => 'team_members (user_id)',
    ];
    foreach ($indexes as $name=>$on) {
        if (!isset($haveIdx[$name])) {
            // An index is an optimisation, never a reason to 500 the request
            // (duplicate index / older schema without the column).
            try { $pdo->exec("CREATE INDEX $name ON $on"); } catch (Throwable $ex) { error_log('HankoSign index '.$name.': '.$ex->getMessage()); }
        }
    }
    // v5 schema: TOTP replay store, envelope documents + fields.doc_index,
    // SAML assertion replay, SMS/IDV tables. All idempotent.
    v5_totp_ensure_schema($pdo);
    v6_sessions_ensure_schema($pdo);
    v6_dkim_ensure_schema($pdo);
    v5doc_ensure_schema($pdo, $mysql);
    $pdo->exec("CREATE TABLE IF NOT EXISTS saml_assertion_replay (assertion_key VARCHAR(64) PRIMARY KEY, idp_entity_id VARCHAR(512) NOT NULL, expires_at INT NOT NULL, created_at INT NOT NULL)" . ($mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : ''));
    require_once __DIR__ . '/v5_backup_sms.php';
    foreach (v5_verification_ddl($mysql) as $ddl) $pdo->exec($ddl);
}
function setting(string $k, string $default=''): string {
    try { $st=db()->prepare('SELECT v FROM settings WHERE k=?'); $st->execute([$k]); $r=$st->fetch(); return ($r && $r['v'] !== null) ? (string)$r['v'] : $default; }
    catch (Throwable $ex) { return $default; }
}
function set_setting(string $k, string $v): void {
    $k = trunc($k, 128);
    $driver = cfg()['db_driver'];
    if ($driver==='mysql') db()->prepare('INSERT INTO settings (k,v) VALUES (?,?) ON DUPLICATE KEY UPDATE v=VALUES(v)')->execute([$k,$v]);
    else db()->prepare('INSERT INTO settings (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v')->execute([$k,$v]);
}
function org_name(): string { return setting('org_name', (string)cfg()['app_name']); }
function brand_color(): string { $c=setting('brand_color','#c82027'); return preg_match('/^#[0-9a-fA-F]{6}$/',$c)?$c:'#c82027'; }

function now(): string { return gmdate('Y-m-d H:i:s'); }
function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } // SUBSTITUTE: invalid UTF-8 must not blank the value
function ip(): string { return substr((string)($_SERVER['REMOTE_ADDR'] ?? 'cli'), 0, 64); }
function ua(): string { return substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 512); }
function app_url(): string {
    $u = rtrim((string)cfg()['app_url'], '/');
    if ($u !== '') return $u;
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    // HTTP_HOST is attacker-controlled: an unvalidated value poisons every
    // signing/reset link mailed from this request (host-header injection).
    // Accept only a plain hostname[:port] / [ipv6][:port]; else localhost.
    // Operators should still set app_url in config.php.
    $host = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
    if (!preg_match('/^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:\d{1,5})?$/', $host)) $host = 'localhost';
    $dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/index.php')), '/');
    if ($dir === '.' || strpos($dir, '..') !== false) $dir = '';
    return ($https ? 'https' : 'http') . '://' . $host . $dir;
}
function audit_hash(string $prev, $envId, $event, $detail, $ip, $ua, $ts): string {
    // JSON array, not implode('|'): a '|' inside detail/ip/ua must not let
    // field boundaries shift to forge a colliding preimage.
    return hash('sha256', json_encode([(string)$prev, (int)$envId, (string)$event, (string)$detail, (string)$ip, (string)$ua, (string)$ts], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}
function audit(int $envId, string $event, string $detail = ''): void {
    $pdo = db();
    $event = trunc($event, 64);
    // Read-prev-then-insert forks the chain under concurrency (two rows,
    // same prev_hash, chain broken forever). Serialise per envelope:
    // BEGIN IMMEDIATE on SQLite, envelope-row FOR UPDATE on MySQL. If the
    // caller already holds a transaction, join it (their lock is ours).
    $ownTx = !$pdo->inTransaction();
    $mysql = cfg()['db_driver'] === 'mysql';
    if ($ownTx) { if ($mysql) $pdo->beginTransaction(); else $pdo->exec('BEGIN IMMEDIATE'); }
    try {
        if ($mysql) { $lk = $pdo->prepare('SELECT id FROM envelopes WHERE id=? FOR UPDATE'); $lk->execute([$envId]); $lk->fetch(); }
        $st = $pdo->prepare('SELECT hash FROM audit WHERE envelope_id=? ORDER BY id DESC LIMIT 1');
        $st->execute([$envId]);
        $prev = ($r = $st->fetch()) ? $r['hash'] : str_repeat('0', 64);
        $ts = now();
        $hash = audit_hash($prev, $envId, $event, $detail, ip(), ua(), $ts);
        $pdo->prepare('INSERT INTO audit (envelope_id,event,detail,ip,ua,created_at,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$envId, $event, $detail, ip(), ua(), $ts, $prev, $hash]);
        if ($ownTx) { if ($mysql) $pdo->commit(); else $pdo->exec('COMMIT'); }
    } catch (Throwable $ex) {
        if ($ownTx) { try { if ($mysql) $pdo->rollBack(); else $pdo->exec('ROLLBACK'); } catch (Throwable $ignored) {} }
        throw $ex;
    }
}
function audit_chain_ok(int $envId): bool {
    $st = db()->prepare('SELECT * FROM audit WHERE envelope_id=? ORDER BY id ASC');
    $st->execute([$envId]);
    $prev = str_repeat('0', 64);
    foreach ($st as $r) {
        if ($r['prev_hash'] !== $prev) return false;
        $h = audit_hash($r['prev_hash'], $r['envelope_id'], $r['event'], $r['detail'] ?? '', $r['ip'] ?? '', $r['ua'] ?? '', $r['created_at']);
        $legacy = hash('sha256', implode('|', [$r['prev_hash'], $r['envelope_id'], $r['event'], $r['detail'] ?? '', $r['ip'] ?? '', $r['ua'] ?? '', $r['created_at']]));
        if (!hash_equals($h, $r['hash']) && !hash_equals($legacy, $r['hash'])) return false;
        $prev = $r['hash'];
    }
    return true;
}
function csrf_token(): string {
    // Rotate when the authenticated identity changes (login/logout/setup):
    // callers regenerate the session id but nothing rotated this token, so a
    // pre-login (possibly fixated) token stayed valid after login.
    $uid = $_SESSION['uid'] ?? null;
    if (empty($_SESSION['csrf']) || (($_SESSION['csrf_uid'] ?? null) !== $uid)) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
        $_SESSION['csrf_uid'] = $uid;
    }
    return $_SESSION['csrf'];
}
function csrf_rotate(): void { unset($_SESSION['csrf'], $_SESSION['csrf_uid']); csrf_token(); }
function csrf_field(): string { return '<input type="hidden" name="csrf" value="' . e(csrf_token()) . '">'; }
function csrf_check(): void {
    $known = (string)($_SESSION['csrf'] ?? '');
    $given = (string)($_POST['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
    // hash_equals('','') is true: with no token in the session (fresh/
    // fixated session, form never rendered) an omitted field used to PASS,
    // e.g. login/setup CSRF. Both sides must be non-empty.
    if ($known === '' || $given === '' || !hash_equals($known, $given)) {
        http_response_code(419); exit('Invalid CSRF token. Go back and retry.');
    }
}
function flash(string $msg): void { if (!isset($_SESSION['flash']) || !is_array($_SESSION['flash'])) $_SESSION['flash'] = []; $_SESSION['flash'][] = $msg; }
function take_flashes(): array { $f = $_SESSION['flash'] ?? []; unset($_SESSION['flash']); return is_array($f) ? $f : [(string)$f]; }
function mail_header_safe(string $v): string { return trim(str_replace(["\r", "\n", "\0"], ' ', $v)); }
function send_mail(string $to, string $subject, string $body): bool {
    $c = cfg();
    // Subject carries the envelope title and $to a signer-supplied address:
    // CR/LF in either is header injection (mail()) / SMTP command injection.
    $to = mail_header_safe($to); $subject = mail_header_safe($subject);
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) return false;
    if (!empty($c['mail_log_file'])) {
        @file_put_contents($c['mail_log_file'], "TO: $to\nSUBJECT: $subject\n$body\n---\n", FILE_APPEND | LOCK_EX);
        return true;
    }
    if (empty($c['mail_from']) || !filter_var(mail_header_safe((string)$c['mail_from']), FILTER_VALIDATE_EMAIL)) return false;
    if (!empty($c['smtp_host'])) return smtp_send($to, $subject, $body);
    $from = mail_header_safe((string)$c['mail_from']);
    $encSubject = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($subject, 'UTF-8') : $subject;
    $date = gmdate('D, d M Y H:i:s') . ' +0000';
    $crlfBody = str_replace("\n", "\r\n", str_replace("\r", "\n", str_replace("\r\n", "\n", $body)));
    $hdrs = ['From'=>$from, 'To'=>$to, 'Subject'=>$encSubject, 'Date'=>$date,
             'MIME-Version'=>'1.0', 'Content-Type'=>'text/plain; charset=UTF-8'];
    $dkim = v6_dkim_sign_outgoing(db(), $hdrs, $crlfBody);
    $headers = ($dkim !== null ? 'DKIM-Signature: ' . $dkim . "\r\n" : '')
        . 'From: ' . $from . "\r\nDate: $date\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n";
    return @mail($to, $encSubject, $crlfBody, $headers, '-f' . $from);
}
function smtp_send(string $to, string $subject, string $body): bool {
    $c = cfg();
    $host = $c['smtp_host']; $port = (int)$c['smtp_port'];
    $to = mail_header_safe($to); $subject = mail_header_safe($subject);
    $from = mail_header_safe((string)$c['mail_from']);
    if (!filter_var($to, FILTER_VALIDATE_EMAIL) || !filter_var($from, FILTER_VALIDATE_EMAIL)) return false;
    $remote = (($c['smtp_secure'] === 'ssl') ? 'ssl://' : 'tcp://') . $host . ':' . $port;
    $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'SNI_enabled' => true, 'peer_name' => $host]]);
    $fp = @stream_socket_client($remote, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) return false;
    stream_set_timeout($fp, 15);
    $read = function () use ($fp) { $s=''; while (($l=fgets($fp,515))!==false){ $s.=$l; if (isset($l[3]) && $l[3]===' ') break; } return $s; };
    $cmd = function (string $s) use ($fp,$read) { fwrite($fp,$s."\r\n"); return $read(); };
    $read();
    $ehlo = $cmd('EHLO ' . (parse_url(app_url(), PHP_URL_HOST) ?: 'localhost'));
    if ($c['smtp_secure'] === 'tls') {
        if (strpos($cmd('STARTTLS'),'220')!==0) { fclose($fp); return false; }
        if (!stream_socket_enable_crypto($fp,true,STREAM_CRYPTO_METHOD_TLS_CLIENT)) { fclose($fp); return false; }
        $cmd('EHLO ' . (parse_url(app_url(), PHP_URL_HOST) ?: 'localhost'));
    }
    if (!empty($c['smtp_user'])) {
        if (strpos($cmd('AUTH LOGIN'),'334')!==0) { fclose($fp); return false; }
        if (strpos($cmd(base64_encode((string)$c['smtp_user'])),'334')!==0) { fclose($fp); return false; }
        if (strpos($cmd(base64_encode((string)$c['smtp_pass'])),'235')!==0) { fclose($fp); return false; }
    }
    if (strpos($cmd('MAIL FROM: <'.$from.'>'),'250')!==0) { fclose($fp); return false; }
    if (strpos($cmd('RCPT TO: <'.$to.'>'),'250')!==0) { fclose($fp); return false; }
    if (strpos($cmd('DATA'),'354')!==0) { fclose($fp); return false; }
    $encSubject = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($subject, 'UTF-8') : $subject;
    // Normalise to CRLF (bare LF is rejected/mangled by strict servers) and
    // dot-stuff every leading dot, including one at the very start of body.
    $norm = str_replace("\r", "\n", str_replace("\r\n", "\n", $body));
    $stuffed = preg_replace('/^\./m', '..', $norm);
    $date = gmdate('D, d M Y H:i:s') . ' +0000';
    $hdrs = ['From'=>$from, 'To'=>$to, 'Subject'=>$encSubject, 'Date'=>$date,
             'MIME-Version'=>'1.0', 'Content-Type'=>'text/plain; charset=UTF-8'];
    $dkim = v6_dkim_sign_outgoing(db(), $hdrs, str_replace("\n", "\r\n", $norm));
    $msg = ($dkim !== null ? 'DKIM-Signature: ' . $dkim . "\r\n" : '')
         . 'From: '.$from."\r\nTo: $to\r\nSubject: $encSubject\r\nDate: $date\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"
         . str_replace("\n", "\r\n", $stuffed) . "\r\n.\r\n";
    fwrite($fp,$msg); $ok = strpos($read(),'250')===0;
    $cmd('QUIT'); fclose($fp);
    return $ok;
}

/* ---------- Minimal PDF writer (fallback + certificate) ---------- */
/** Structural PDF check beyond the %PDF- header: EOF marker, page tree,
 *  xref/startxref, encrypted refusal, page-count cap. Returns '' or error. */
function pdf_structure_error(string $path): string {
    $size = filesize($path);
    if ($size === false || $size < 100) return 'That file is not a valid PDF (too small or corrupt).';
    $head = (string)file_get_contents($path, false, null, 0, 1024);
    if (!str_starts_with($head, '%PDF-')) return 'That file is not a PDF.';
    $tail = (string)file_get_contents($path, false, null, max(0, $size - 2048));
    if (!str_contains($tail, '%%EOF')) return 'That PDF appears corrupt or truncated (no end-of-file marker).';
    // Scan in chunks for structural markers without loading huge files whole.
    $found = ['pages' => false, 'xref' => false, 'encrypt' => false, 'count' => 0];
    $fh = fopen($path, 'rb'); if (!$fh) return 'Could not read the uploaded PDF.';
    $carry = '';
    while (!feof($fh)) {
        $chunk = $carry . (string)fread($fh, 262144);
        if (preg_match('#/Type\s*/Pages\b#', $chunk)) $found['pages'] = true;
        if (str_contains($chunk, 'startxref') || preg_match('#\bxref\b#', $chunk)) $found['xref'] = true;
        if (preg_match('#/Encrypt\b#', $chunk)) $found['encrypt'] = true;
        if (preg_match_all('#/Count\s+(\d+)#', $chunk, $m)) $found['count'] = max($found['count'], max(array_map('intval', $m[1])));
        $carry = substr($chunk, -64);
    }
    fclose($fh);
    if ($found['encrypt']) return 'Encrypted/password-protected PDFs cannot be signed here. Remove the password and upload again.';
    if (!$found['pages'] || !$found['xref']) return 'That PDF appears corrupt (missing page structure).';
    if ($found['count'] > 1000) return 'That PDF has too many pages (max 1000).';
    return '';
}
function pdf_escape(string $s): string {
    // WinAnsi (the declared encoding), not '?': accented signer names/titles
    // must survive on the certificate. Unrepresentable chars become '?'.
    if (function_exists('mb_convert_encoding')) $s = mb_convert_encoding($s, 'Windows-1252', 'UTF-8');
    $s = preg_replace('/[^\x20-\x7E\xA0-\xFF]/','?', $s);
    return str_replace(['\\','(',')'],['\\\\','\\(','\\)'], $s);
}
function pdf_text(string $s): string { // for FPDF Cell(), which expects single-byte text
    return function_exists('mb_convert_encoding') ? mb_convert_encoding($s, 'Windows-1252', 'UTF-8') : $s;
}
/** Build a simple multi-page text PDF. $pages = array of array of [text,size,bold] lines. */
function make_text_pdf(array $pages): string {
    if (!$pages) $pages = [[['', 11, false]]]; // zero-page PDF is invalid
    $objects = []; // 1 catalog 2 pages 3 font 4 font-bold, then per page: page+content
    $pageIds = [];
    $next = 5;
    foreach ($pages as $lines) { $pageIds[] = $next; $next += 2; }
    $kids = implode(' ', array_map(fn($i)=>"$i 0 R",$pageIds));
    $objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
    $objects[2] = "<< /Type /Pages /Kids [$kids] /Count ".count($pages)." >>";
    $objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
    $objects[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>";
    $id = 5;
    foreach ($pages as $lines) {
        $content = "BT 50 790 Td 14 TL\n";
        foreach ($lines as $ln) {
            [$text,$size,$bold] = [$ln[0], $ln[1] ?? 11, $ln[2] ?? false];
            // wrap at ~95 chars
            foreach (explode("\n", wordwrap((string)$text, 95, "\n", true)) as $part) {
                $content .= '/F'.($bold?2:1).' '.$size.' Tf ('.pdf_escape($part).") Tj T*\n";
            }
        }
        $content .= "ET\n";
        $objects[$id] = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ".($id+1)." 0 R >>";
        $objects[$id+1] = "<< /Length ".strlen($content)." >>\nstream\n".$content."endstream";
        $id += 2;
    }
    ksort($objects);
    $out = "%PDF-1.4\n"; $offsets = [];
    foreach ($objects as $n=>$body) { $offsets[$n]=strlen($out); $out .= "$n 0 obj\n$body\nendobj\n"; }
    $xref = strlen($out); $count = max(array_keys($objects))+1;
    $out .= "xref\n0 $count\n0000000000 65535 f \n";
    for ($i=1;$i<$count;$i++) $out .= sprintf("%010d 00000 n \n",$offsets[$i]);
    $out .= "trailer\n<< /Size $count /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n";
    return $out;
}

/* ---------- Signed PDF: FPDI stamp if vendored, else fallback summary ---------- */
function generate_signed_pdf(array $env, array $signers, array $fields): array {
    $src = storage_path((string)$env['stored_name']);
    $destName = 'signed-' . $env['id'] . '-' . bin2hex(random_bytes(6)) . '.pdf';
    $dest = storage_dir() . '/' . $destName;
    $fpdi = __DIR__ . '/vendor/fpdi/autoload.php';
    $fpdf = __DIR__ . '/vendor/fpdf/fpdf.php';
    if (is_file($fpdi) && is_file($fpdf)) {
        try {
            require_once $fpdf; require_once $fpdi;
            $pdf = new \setasign\Fpdi\Fpdi();
            $pageCount = $pdf->setSourceFile($src);
            $byPage = [];
            foreach ($fields as $f) $byPage[(int)$f['page']][] = $f;
            $signerById = []; foreach ($signers as $s) $signerById[$s['id']] = $s;
            for ($p=1;$p<=$pageCount;$p++) {
                $tpl = $pdf->importPage($p);
                $size = $pdf->getTemplateSize($tpl);
                $pdf->AddPage($size['orientation'], [$size['width'],$size['height']]);
                $pdf->useTemplate($tpl);
                foreach ($byPage[$p] ?? [] as $f) {
                    $x = $f['x']/100*$size['width']; $y = $f['y']/100*$size['height'];
                    $s = $signerById[$f['signer_id']] ?? null;
                    if ($f['type']==='signature' && $s) {
                        if (!empty($s['sig_file']) && is_file(storage_path((string)$s['sig_file']))) {
                            $pdf->Image(storage_path((string)$s['sig_file']), $x, $y, 45, 0, 'PNG');
                        } else {
                            $pdf->SetFont('Times','I',16); $pdf->SetXY($x,$y);
                            $pdf->Cell(60,8, pdf_text((string)($s['sig_text'] ?: $s['name'])));
                        }
                        $pdf->SetFont('Helvetica','',7); $pdf->SetXY($x,$y+14);
                        $pdf->Cell(70,4,pdf_text('Signed by '.$s['name'].' '.$s['signed_at'].' UTC'));
                    } else {
                        $val = (string)($f['value'] ?? '');
                        if ($f['type']==='checkbox') $val = ($val==='1'||strtolower($val)==='yes') ? '[x] '.$f['label'] : '[ ] '.$f['label'];
                        if ($f['type']==='initials') { $pdf->SetFont('Times','I',14); }
                        else $pdf->SetFont('Helvetica','',11);
                        $pdf->SetXY($x,$y);
                        $pdf->Cell(80,6,pdf_text($val));
                    }
                }
            }
            // Audit appendix page
            $pdf->AddPage(); $pdf->SetFont('Helvetica','B',14);
            $pdf->Cell(0,10,'Signature audit appendix',0,1);
            $pdf->SetFont('Helvetica','',10);
            foreach (audit_lines($env,$signers) as $ln) $pdf->MultiCell(0,6,pdf_text($ln));
            // Fields placed beyond the document's page count were silently
            // dropped from the signed copy; record them in the appendix.
            foreach ($fields as $f) if ((int)$f['page'] > $pageCount)
                $pdf->MultiCell(0,6,pdf_text('Field on missing page '.(int)$f['page'].': '.$f['label'].' = '.(string)($f['value'] ?? '')));
            $pdf->Output('F',$dest);
            return [$destName, 'fpdi-stamped'];
        } catch (Throwable $ex) {
            // fall through to fallback; reason recorded in audit by caller via return mode
            error_log('HankoSign FPDI stamp failed: '.$ex->getMessage());
            $mode = 'fallback-summary (FPDI failed)'; // exception text leaks filesystem paths into audit/cert
        }
    } else {
        $mode = 'fallback-summary (FPDI not vendored)';
    }
    $lines = [[ 'Signed document: '.$env['title'], 16, true],['',11,false],
        ['Original file: '.$env['original_name'],11,false],
        ['Original SHA-256: '.$env['sha256'],9,false],
        ['Note: this fallback PDF summarises the signing; the original PDF is retained',10,false],
        ['by the sender and its hash above binds this summary to it. Install the',10,false],
        ['bundled FPDI vendor folder for signatures stamped onto the original pages.',10,false],['',11,false]];
    foreach ($signers as $s) {
        $lines[] = ['Signer: '.$s['name'].' <'.$s['email'].'>',12,true];
        $lines[] = ['Signature: '.($s['sig_text'] ?: '(drawn signature on file)'),11,false];
        $lines[] = ['Signed at: '.$s['signed_at'].' UTC from IP '.$s['ip'],10,false];
    }
    foreach ($fields as $f) if ($f['type']!=='signature')
        $lines[] = [$f['label'].': '.($f['value'] ?? ''),11,false];
    file_put_contents($dest, make_text_pdf(array_chunk($lines, 45))); // was one page: overflow lines fell off
    return [$destName, $mode];
}
function audit_lines(array $env, array $signers): array {
    $lines = ['Envelope #'.$env['id'].': '.$env['title'],
        'Original: '.$env['original_name'].'  SHA-256 '.$env['sha256'],
        'Created: '.$env['created_at'].' UTC',''];
    foreach ($signers as $s) {
        $lines[] = 'Signer (group '.$s['ord'].($s['role_label']?', '.$s['role_label']:'').'): '.$s['name'].' <'.$s['email'].'>';
        $lines[] = '  Status: '.$s['status'].'  Signed: '.($s['signed_at'] ?? '-').' UTC'.(!empty($s['meaning'])?'  Meaning: '.$s['meaning']:'');
        $lines[] = '  IP: '.($s['ip'] ?? '-').'  Browser: '.substr((string)($s['ua']??''),0,90);
    }
    $lines[]=''; $lines[]='Audit trail (hash-chained):';
    $st = db()->prepare('SELECT * FROM audit WHERE envelope_id=? ORDER BY id ASC');
    $st->execute([$env['id']]);
    foreach ($st as $r) $lines[] = $r['created_at'].' UTC  '.$r['event'].'  '.$r['detail'].'  ['.substr($r['hash'],0,16).'...]';
    $lines[]=''; $lines[]='This certificate records a simple electronic signature process.';
    $lines[]='It is not a qualified/PAdES trusted seal and is not legal advice.';
    return $lines;
}
function generate_cert_pdf(array $env, array $signers): string {
    $name = 'certificate-' . $env['id'] . '-' . bin2hex(random_bytes(6)) . '.pdf';
    $lines = [['Audit certificate',16,true],['',11,false]];
    foreach (audit_lines($env,$signers) as $ln) $lines[] = [$ln,10,false];
    // chunk into pages of 45 lines
    $pages = array_chunk($lines,45);
    file_put_contents(storage_path($name), make_text_pdf($pages));
    return $name;
}
function issue_token(int $signerId): string {
    $token = bin2hex(random_bytes(32));
    $exp = gmdate('Y-m-d H:i:s', time() + (int)cfg()['token_days']*86400);
    db()->prepare('UPDATE signers SET token_hash=?, token_expires=? WHERE id=?')
        ->execute([hash('sha256',$token), $exp, $signerId]);
    return $token;
}
function sign_link(string $token): string { return app_url() . '/index.php?page=sign&token=' . $token; }
function notify_signer(array $env, array $signer, string $token): bool {
    $link = sign_link($token);
    $sent = send_mail($signer['email'], 'Please sign: '.$env['title'],
        "Hello {$signer['name']},\n\nYou have been asked to sign \"{$env['title']}\".\nOpen this link (no account needed):\n$link\n\nIt expires in ".cfg()['token_days']." days.\n");
    audit((int)$env['id'], $sent ? 'invite_emailed' : 'invite_link_created', $signer['email']);
    return $sent;
}

/* ---------- v2: envelope creation / flow ---------- */
const FIELD_TYPES = ['signature','initials','date','name','text','number','checkbox','dropdown','radio'];
function create_envelope_record(int $ownerId, string $title, string $stored, string $original, array $signers, array $fields, array $opts=[]): int {
    $g = v5_guard_mutation('envelope', !empty($opts['draft']) ? 'create_draft' : 'create_sent', ['status'=>'','allow_php_legacy'=>true]);
    if (!$g['ok']) throw new InvalidArgumentException($g['message']);
    $stored = basename(str_replace('\\', '/', $stored));
    $path = storage_path($stored);
    if (!is_file($path)) throw new InvalidArgumentException('Stored document not found.');
    if (!$signers) throw new InvalidArgumentException('At least one signer is required.');
    if (count($signers) > 100) throw new InvalidArgumentException('Too many signers (max 100).');
    foreach ($signers as $sg) {
        if (empty($sg['name']) || empty($sg['email']) || !filter_var(trim((string)$sg['email']), FILTER_VALIDATE_EMAIL))
            throw new InvalidArgumentException('Each signer needs a name and a valid email.');
    }
    foreach ($fields as $f) {
        $idx = (int)($f['signer'] ?? 1);
        // Was silently clamped: a field meant for signer 3 landed on the
        // last signer. Misattributed fields are a legal-integrity bug.
        if ($idx < 1 || $idx > count($signers)) throw new InvalidArgumentException('Field references signer '.$idx.' who does not exist.');
    }
    $sha = hash_file('sha256', $path);
    $deadline = max(3, min(90, (int)($opts['deadline_days'] ?? 30)));
    $status = !empty($opts['draft']) ? 'draft' : 'sent';
    $pdo = db();
    $ownTx = !$pdo->inTransaction();
    if ($ownTx) $pdo->beginTransaction();
    try {
        $pdo->prepare('INSERT INTO envelopes (title,original_name,stored_name,sha256,status,created_by,created_at,expires_at,deadline_days,reminder_days,require_otp,template_id,webhook_url,webhook_secret,team_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([trunc($title,255),trunc(basename(str_replace('\\','/',$original)),255),$stored,$sha,$status,$ownerId,now(),gmdate('Y-m-d H:i:s',time()+$deadline*86400),$deadline,max(0,min(30,(int)($opts['reminder_days']??0))),!empty($opts['require_otp'])?1:0,
                !empty($opts['template_id'])?(int)$opts['template_id']:null,
                !empty($opts['webhook_url'])?trunc((string)$opts['webhook_url'],1024):null,
                !empty($opts['webhook_secret'])?v6_secret_store_value((string)$opts['webhook_secret']):null,
                !empty($opts['team_id'])?(int)$opts['team_id']:null]);
        $envId = (int)$pdo->lastInsertId();
        audit($envId,'created',trunc($title,255).' sha256='.$sha.($status==='draft'?' (draft)':''));
        $ids=[];
        foreach ($signers as $i=>$sg) {
            $pdo->prepare('INSERT INTO signers (envelope_id,name,email,ord,role_label,access_code_hash,kind) VALUES (?,?,?,?,?,?,?)')
                ->execute([$envId,trunc(trim((string)$sg['name']),255),trunc(trim((string)$sg['email']),255),max(1,min(100,(int)($sg['group']??($i+1)))),
                    !empty($sg['role'])?trunc((string)$sg['role'],255):null,
                    !empty($sg['access_code'])?hash('sha256',(string)$sg['access_code']):null, in_array($sg['kind']??'signer',['signer','approver'],true)?($sg['kind']??'signer'):'signer']);
            if (!empty($sg['phone'])) $pdo->prepare('UPDATE signers SET phone=? WHERE id=?')->execute([trunc((string)$sg['phone'],32),(int)$pdo->lastInsertId()]);
            $ids[]=(int)$pdo->lastInsertId();
        }
        foreach ($fields as $f) {
            $idx=(int)($f['signer']??1)-1;
            $type=in_array($f['type']??'',FIELD_TYPES,true)?$f['type']:'text';
            $pdo->prepare('INSERT INTO fields (envelope_id,signer_id,type,label,page,x,y,required,options,doc_index) VALUES (?,?,?,?,?,?,?,?,?,?)')
                ->execute([$envId,$ids[$idx],$type,trunc((string)($f['label']??$type),255),max(1,min(1000,(int)($f['page']??1))),
                    max(0,min(95,(float)($f['x']??10))),max(0,min(95,(float)($f['y']??80))),
                    isset($f['required'])?(int)(bool)$f['required']:1,isset($f['options'])?trunc((string)$f['options'],2000):null,
                    max(0,min(9,(int)($f['doc_index']??0)))]);
        }
        $docs = $opts['documents'] ?? [['stored_name'=>$stored,'original_name'=>$original,'sha256'=>$sha,'source_kind'=>'pdf']];
        foreach (v5doc_normalise_documents($docs) as $doc) v5doc_add_document($pdo, $envId, $doc);
        if (count($docs) > 1) audit($envId,'documents_manifest', json_encode(v5doc_manifest($docs,['envelope_id'=>$envId,'title'=>$title])));
        foreach (($opts['copy_recipients']??[]) as $cr) {
            if (empty($cr['name']) || empty($cr['email']) || !filter_var(trim((string)$cr['email']), FILTER_VALIDATE_EMAIL)) continue;
            $pdo->prepare('INSERT INTO copy_recipients (envelope_id,name,email) VALUES (?,?,?)')
                ->execute([$envId,trunc(trim((string)$cr['name']),255),trunc(trim((string)$cr['email']),255)]);
        }
        if ($ownTx) $pdo->commit();
    } catch (Throwable $ex) {
        if ($ownTx && $pdo->inTransaction()) $pdo->rollBack();
        throw $ex;
    }
    return $envId;
}
function get_envelope(int $id): ?array { $st=db()->prepare('SELECT * FROM envelopes WHERE id=?'); $st->execute([$id]); $r=$st->fetch(); return $r?:null; }
function get_signers(int $envId): array { $st=db()->prepare('SELECT * FROM signers WHERE envelope_id=? ORDER BY ord,id'); $st->execute([$envId]); return $st->fetchAll(); }
function active_group(int $envId): ?int {
    $st=db()->prepare("SELECT MIN(ord) m FROM signers WHERE envelope_id=? AND status='pending'"); $st->execute([$envId]);
    $m=$st->fetch()['m']; return $m===null?null:(int)$m;
}
function waiting_on(int $envId): array {
    $g=active_group($envId); if($g===null) return [];
    $st=db()->prepare("SELECT * FROM signers WHERE envelope_id=? AND status='pending' AND ord=? ORDER BY id"); $st->execute([$envId,$g]); return $st->fetchAll();
}
/** Issue tokens to everyone in the active group who has none / $force all. Returns [email=>link]. */
function activate_group(int $envId, bool $force=false): array {
    $env=get_envelope($envId); if(!$env || $env['status']!=='sent') return [];
    $links=[];
    foreach (waiting_on($envId) as $s) {
        if (!$force && !empty($s['token_hash']) && ($s['token_expires'] ?? '') >= now()) continue;
        // Claim atomically: two concurrent activations used to issue two
        // tokens, the second silently killing the link just emailed.
        $t=bin2hex(random_bytes(32));
        $exp=gmdate('Y-m-d H:i:s', time() + (int)cfg()['token_days']*86400);
        if ($force) {
            $st=db()->prepare('UPDATE signers SET token_hash=?, token_expires=? WHERE id=? AND status=\'pending\' AND (token_hash IS NULL OR token_hash=?)');
            $st->execute([hash('sha256',$t),$exp,$s['id'],$s['token_hash']]);
        } else {
            $st=db()->prepare('UPDATE signers SET token_hash=?, token_expires=? WHERE id=? AND status=\'pending\' AND (token_hash IS NULL OR token_expires IS NULL OR token_expires<?)');
            $st->execute([hash('sha256',$t),$exp,$s['id'],now()]);
        }
        if ($st->rowCount() < 1) continue; // another request won; its link stands
        notify_signer($env,$s,$t);
        $links[$s['email']]=sign_link($t);
    }
    return $links;
}
function system_audit(string $event, string $detail='', ?string $actor=null): void {
    try { db()->prepare('INSERT INTO system_audit (actor,event,detail,ip,created_at) VALUES (?,?,?,?,?)')->execute([$actor!==null?trunc($actor,255):null,trunc($event,128),$detail,ip(),now()]); } catch(Throwable $ex) { error_log('HankoSign system_audit: '.$ex->getMessage()); }
}
/** SSRF guard: http(s) only, no private/reserved targets unless the app
 *  itself runs on localhost (dev/tests) or allow_private_webhooks is set.
 *  DNS-rebinding TOCTOU remains (documented); redirects are not followed. */
function webhook_url_allowed(string $url): bool {
    $parts = parse_url($url);
    if (!$parts || !in_array(strtolower((string)($parts['scheme'] ?? '')), ['http','https'], true) || empty($parts['host'])) return false;
    if (!empty(cfg()['allow_private_webhooks'])) return true;
    $appHost = strtolower((string)(parse_url(app_url(), PHP_URL_HOST) ?: ''));
    if (in_array($appHost, ['localhost','127.0.0.1','::1','[::1]'], true)) return true;
    $host = trim(strtolower((string)$parts['host']), '[]');
    if ($host === 'localhost' || substr($host, -6) === '.local' || substr($host, -9) === '.internal') return false;
    $ips = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : (gethostbynamel($host) ?: []);
    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) $ips = [$host];
    if (!$ips) return false; // unresolvable here = do not let the fetcher guess
    foreach ($ips as $ipAddr) {
        if (!filter_var($ipAddr, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return false;
    }
    return true;
}
function webhook_attempt(int $deliveryId): bool {
    $st0=db()->prepare('SELECT status,attempts FROM webhook_deliveries WHERE id=?'); $st0->execute([$deliveryId]); $d0=$st0->fetch();
    if ($d0) { $g=v5_guard_mutation('webhook_delivery', $d0['status']==='pending'?'attempt':'resend', ['status'=>$d0['status'],'attempts'=>(int)$d0['attempts'],'allow_php_legacy'=>true]);
        if (!$g['ok']) { error_log('HankoSign webhook guard: '.$g['code']); return false; } }
    $st=db()->prepare('SELECT * FROM webhook_deliveries WHERE id=?'); $st->execute([$deliveryId]); $d=$st->fetch();
    if(!$d) return false;
    // Claim this attempt (CAS on status+attempts): concurrent cron + manual
    // resend used to double-POST and lose the attempt count. Manual resend
    // of a delivered/failed row stays allowed (existing UI behaviour).
    $attempts=((int)$d['attempts'] >= 5 && ($d['status'] ?? '') !== 'pending') ? 1 : (int)$d['attempts']+1;
    $claim=db()->prepare("UPDATE webhook_deliveries SET attempts=?, status='pending', next_retry_at=? WHERE id=? AND status=? AND attempts=?");
    $claim->execute([$attempts, gmdate('Y-m-d H:i:s', time()+300), $deliveryId, $d['status'], (int)$d['attempts']]);
    if ($claim->rowCount() < 1) return false;
    $ok=false; $code=0;
    if (!webhook_url_allowed((string)$d['url'])) {
        $code=0; $err='blocked: webhook URL is not a public http(s) URL';
    } else {
        $signSecret = v6_webhook_secret_for_signing($d['secret'] ?? null);
        if (!empty($d['secret']) && $signSecret === null) {
            $code=0; $err='webhook secret cannot be decrypted; check webhook_encryption_key';
            $status=$attempts>=5?'failed':'pending';
            $next=$status==='pending'?gmdate('Y-m-d H:i:s',time()+min(3600,60*(2**$attempts))):null;
            db()->prepare('UPDATE webhook_deliveries SET status=?,next_retry_at=?,last_error=? WHERE id=?')->execute([$status,$next,$err,$deliveryId]);
            if(!empty($d['envelope_id'])) audit((int)$d['envelope_id'],'webhook_failed',trunc($d['event'].' '.$d['url'].' attempt '.$attempts,500));
            return false;
        }
        $headers="Content-Type: application/json\r\n";
        if($signSecret !== null && $signSecret !== '') $headers.='X-Signature: sha256='.hash_hmac('sha256',$d['payload'],$signSecret)."\r\n";
        $ctx=stream_context_create(['http'=>['method'=>'POST','header'=>$headers,'content'=>$d['payload'],'timeout'=>5,'ignore_errors'=>true,'follow_location'=>0,'max_redirects'=>1],
            'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true]]);
        $res=@file_get_contents($d['url'],false,$ctx,0,65536); // cap: a hostile endpoint must not OOM us
        foreach(($http_response_header??[]) as $h) if(preg_match('#^HTTP/\S+ (\d+)#',$h,$m)) $code=(int)$m[1];
        $ok=$res!==false && $code>=200 && $code<300;
        $err='HTTP '.$code;
    }
    if($ok) db()->prepare("UPDATE webhook_deliveries SET status='delivered',delivered_at=?,next_retry_at=NULL,last_error=NULL WHERE id=? AND status='pending'")->execute([now(),$deliveryId]);
    else {
        $status=$attempts>=5?'failed':'pending';
        $next=$status==='pending'?gmdate('Y-m-d H:i:s',time()+min(3600,60*(2**$attempts))):null;
        db()->prepare('UPDATE webhook_deliveries SET status=?,next_retry_at=?,last_error=? WHERE id=?')->execute([$status,$next,$err,$deliveryId]);
    }
    if(!empty($d['envelope_id'])) audit((int)$d['envelope_id'],$ok?'webhook_sent':'webhook_failed',trunc($d['event'].' '.$d['url'].' attempt '.$attempts,500));
    return $ok;
}
function webhook_notify(array $env, string $event): void {
    $url=$env['webhook_url'] ?? null; $secret=$env['webhook_secret'] ?? null;
    if (!$url) { $url=setting('webhook_url'); $secret=setting('webhook_secret'); }
    if (!$url) return;
    $payload=json_encode(['event'=>trunc($event,128),'envelope_id'=>(int)$env['id'],'title'=>$env['title'],'status'=>$env['status'],'signed_sha256'=>$env['signed_sha256']??null,'at'=>now()], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    db()->prepare('INSERT INTO webhook_deliveries (envelope_id,url,event,payload,secret,status,created_at) VALUES (?,?,?,?,?,?,?)')
        ->execute([(int)$env['id'],trunc((string)$url,1024),trunc($event,128),$payload,$secret?v6_secret_store_value((string)$secret):null,'pending',now()]);
    webhook_attempt((int)db()->lastInsertId());
}
function issue_download_token(int $envId, ?string $email=null): string {
    $env0=get_envelope($envId);
    $g=v5_guard_mutation('download_token','issue',['envelope_status'=>$env0['status']??'','allow_php_legacy'=>true]);
    if (!$g['ok']) throw new RuntimeException($g['message']);
    $tok=bin2hex(random_bytes(32));
    db()->prepare('INSERT INTO download_tokens (envelope_id,email,token_hash,expires_at,created_at) VALUES (?,?,?,?,?)')
        ->execute([$envId,$email!==null?trunc($email,255):null,hash('sha256',$tok),gmdate('Y-m-d H:i:s',time()+14*86400),now()]);
    return $tok;
}
function totp_code(string $secretB32, ?int $time=null): string {
    $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bits='';
    foreach(str_split(strtoupper(rtrim($secretB32,'='))) as $ch){ $v=strpos($alphabet,$ch); if($v===false) continue; $bits.=str_pad(decbin($v),5,'0',STR_PAD_LEFT); }
    $key=''; foreach(str_split($bits,8) as $b) if(strlen($b)===8) $key.=chr(bindec($b));
    $counter=pack('N*',0).pack('N*',intdiv($time??time(),30));
    $hash=hash_hmac('sha1',$counter,$key,true); $off=ord($hash[19])&0x0f;
    $code=((ord($hash[$off])&0x7f)<<24)|((ord($hash[$off+1])&0xff)<<16)|((ord($hash[$off+2])&0xff)<<8)|(ord($hash[$off+3])&0xff);
    return str_pad((string)($code%1000000),6,'0',STR_PAD_LEFT);
}
function totp_verify(string $secret, string $code): bool {
    $code = str_replace([' ', '-'], '', trim($code));
    if (!preg_match('/^\d{6}$/', $code) || $secret === '') return false;
    // NOTE: replay within the validity window is not prevented here; that
    // needs a used-counter column checked by the login flow (see report).
    foreach([-30,0,30] as $d) if(hash_equals(totp_code($secret,time()+$d),$code)) return true;
    return false;
}
/** v5: verify + consume (replay-proof), decrypt secret at rest, migrate plaintext opportunistically. */
function totp_verify_user(array $user, string $code): bool {
    try {
        $r = v5_totp_verify_and_consume(db(), (int)$user['id'], (string)($user['totp_secret'] ?? ''), $code);
    } catch (Throwable $ex) { error_log('HankoSign TOTP: '.$ex->getMessage()); return false; }
    if (!empty($r['ok']) && !empty(cfg()['totp_encryption_key']) && !str_starts_with((string)$user['totp_secret'],'enc:v1:')) {
        try { v5_totp_migrate_secrets(db()); } catch (Throwable $ex) { error_log('HankoSign TOTP migrate: '.$ex->getMessage()); }
    }
    return !empty($r['ok']);
}
function user_teams(int $uid): array {
    $st=db()->prepare('SELECT t.* FROM teams t JOIN team_members tm ON tm.team_id=t.id WHERE tm.user_id=? ORDER BY t.name'); $st->execute([$uid]); return $st->fetchAll();
}
function envelope_state_guard(array $env, array $allowed, string $action): ?string {
    return in_array($env['status'],$allowed,true)?null:('Cannot '.$action.' an envelope that is '.$env['status'].'.');
}
/** If all signers signed, generate signed+cert, notify copy recipients, webhook. Returns true if completed now. */
function maybe_complete(int $envId): bool {
    $env=get_envelope($envId); if(!$env || $env['status']!=='sent') return false;
    $st=db()->prepare("SELECT COUNT(*) total, SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) pending, SUM(CASE WHEN status='signed' THEN 1 ELSE 0 END) signed FROM signers WHERE envelope_id=?");
    $st->execute([$envId]); $counts=$st->fetch();
    if ((int)$counts['pending']>0) { activate_group($envId); return false; }
    // No signers, or a declined signer while the envelope is still 'sent'
    // (race with decline), must never "complete" as if everyone signed.
    if ((int)$counts['total']===0 || (int)$counts['signed'] !== (int)$counts['total']) return false;
    // Claim completion (CAS on completed_at, stale claim >10min reclaimable):
    // two concurrent last-signers used to both generate PDFs, overwrite
    // copy-recipient tokens and double-fire webhooks/audit rows.
    $claim=db()->prepare("UPDATE envelopes SET completed_at=? WHERE id=? AND status='sent' AND (completed_at IS NULL OR completed_at<?)");
    $claim->execute([now(), $envId, gmdate('Y-m-d H:i:s', time()-600)]);
    if ($claim->rowCount() < 1) return false;
    $signers=get_signers($envId);
    $g=v5_guard_mutation('envelope','complete',['status'=>$env['status'],'signers'=>$signers]);
    if (!$g['ok']) { error_log('HankoSign complete guard: '.$g['code'].' '.$g['message']); return false; }
    $st=db()->prepare('SELECT * FROM fields WHERE envelope_id=? ORDER BY id'); $st->execute([$envId]); $fields=$st->fetchAll();
    $docs=v5doc_list_documents(db(),$envId);
    if (count($docs)>1) {
        [$signedName,$mode,$manifest]=v5doc_generate_signed_multi($env,$signers,$fields,$docs);
        audit($envId,'documents_manifest',implode("\n",v5doc_manifest_lines($manifest)));
    } else {
        [$signedName,$mode]=generate_signed_pdf($env,$signers,$fields);
    }
    audit($envId,'completed','signed PDF generated ('.$mode.')');
    if(!empty(cfg()['seal_mode'])){
        try{
            require_once __DIR__.'/seal.php';
            $identity=hankosign_seal_identity_from_config(cfg());
            if($identity){
                $sealPath=storage_path($signedName);
                $res=hankosign_seal_pdf_file($sealPath,$sealPath.'.sealed',$identity,[
                    'name'=>org_name(),'reason'=>'Envelope completed: '.$env['title'],
                    'timestamp_url'=>(string)(cfg()['seal_tsa_url']??cfg()['seal_timestamp_url']??''),
                    'timestamp_username'=>(string)(cfg()['seal_tsa_user']??''),
                    'timestamp_password'=>(string)(cfg()['seal_tsa_pass']??''),
                    'timestamp_required'=>!empty(cfg()['seal_tsa_required'])]);
                rename($sealPath.'.sealed',$sealPath);
                audit($envId,'pades_sealed',json_encode($res));
                if (!empty(cfg()['seal_pades_lt'])) {
                    require_once __DIR__.'/v5_pades_lt.php';
                    $ltOpts=['identity'=>$identity,'require_revocation'=>!empty(cfg()['seal_revocation_required']),
                        'archive_timestamp'=>!empty(cfg()['seal_archive_timestamp']),
                        'timestamp_url'=>(string)(cfg()['seal_tsa_url']??''),'timestamp_username'=>(string)(cfg()['seal_tsa_user']??''),
                        'timestamp_password'=>(string)(cfg()['seal_tsa_pass']??'')];
                    if (!empty(cfg()['seal_ocsp_url'])) $ltOpts['ocsp_url']=(string)cfg()['seal_ocsp_url'];
                    if (!empty(cfg()['seal_crl_url'])) $ltOpts['crl_url']=(string)cfg()['seal_crl_url'];
                    if (!empty(cfg()['seal_ocsp_file'])) $ltOpts['ocsp_files']=[(string)cfg()['seal_ocsp_file']];
                    if (!empty(cfg()['seal_crl_file'])) $ltOpts['crl_files']=[(string)cfg()['seal_crl_file']];
                    if (!empty(cfg()['seal_allowed_revocation_hosts'])) $ltOpts['allowed_revocation_hosts']=array_filter(array_map('trim',explode(',',(string)cfg()['seal_allowed_revocation_hosts'])));
                    $lt=hankosign_pades_lt_upgrade_file($sealPath,$sealPath.'.lt',$ltOpts);
                    rename($sealPath.'.lt',$sealPath);
                    $lv=hankosign_pades_lt_verify_file($sealPath);
                    audit($envId,'pades_lt',json_encode(['level'=>$lv['level']??null,'dss'=>$lv['dss']??null,'valid'=>$lv['valid']??null]));
                }
            }
        }catch(Throwable $ex){ error_log('HankoSign seal failed: '.$ex->getMessage()); audit($envId,'pades_seal_failed','seal failed (see server log)'); }
    }
    $certName=generate_cert_pdf($env,$signers);
    db()->prepare("UPDATE envelopes SET status='completed', completed_at=?, signed_name=?, signed_sha256=?, cert_name=?, cert_sha256=? WHERE id=? AND status='sent'")
        ->execute([now(),$signedName,hash_file('sha256',storage_path($signedName)),$certName,hash_file('sha256',storage_path($certName)),$envId]);
    // copy recipients get a download token link
    $st=db()->prepare('SELECT * FROM copy_recipients WHERE envelope_id=?'); $st->execute([$envId]);
    foreach ($st->fetchAll() as $cr) {
        $tok=bin2hex(random_bytes(32));
        db()->prepare('UPDATE copy_recipients SET token_hash=?, token_expires=?, notified_at=? WHERE id=?')->execute([hash('sha256',$tok),gmdate('Y-m-d H:i:s',time()+14*86400),now(),$cr['id']]); // NOTE: copy_download must enforce token_expires (cross-file)
        $link=app_url().'/index.php?page=copy_download&token='.$tok;
        $sent=send_mail($cr['email'],'Completed copy: '.$env['title'],"Hello {$cr['name']},\n\n\"{$env['title']}\" has been completed. Download the signed copy and audit certificate:\n$link\n");
        audit($envId,$sent?'copy_emailed':'copy_link_created',$cr['email']);
        $_SESSION['copy_links'][$envId][$cr['email']]=$link;
    }
    require_once __DIR__.'/email_templates.php';
    $creatorSt=db()->prepare('SELECT name,email FROM users WHERE id=?'); $creatorSt->execute([$env['created_by']]); $creator=$creatorSt->fetch();
    if($creator){ $tpl=email_tpl_completion_sender(['title'=>$env['title'],'sender_name'=>$creator['name']?:'there','product'=>org_name(),'envelope_url'=>app_url().'/index.php?page=envelope&id='.$envId]);
        send_mail($creator['email'],$tpl['subject'],$tpl['body']); }
    webhook_notify(get_envelope($envId),'envelope.completed');
    return true;
}

function provider_store(): object {
    require_once __DIR__.'/provider.php';
    return new class implements ProviderSessionStore {
        public function put(array $s): void {
            // Upsert (InMemory/File stores overwrite): a retried put() used
            // to throw a duplicate-key PDOException. MySQL/SQLite variants.
            $vals=[trunc((string)$s['id'],64),isset($s['envelope_id'])?(int)$s['envelope_id']:null,isset($s['signer_id'])?(int)$s['signer_id']:null,
                isset($s['signer_name'])?trunc((string)$s['signer_name'],255):null,isset($s['signer_email'])?trunc((string)$s['signer_email'],255):null,
                trunc((string)$s['state'],32),isset($s['provider'])?trunc((string)$s['provider'],64):null,
                isset($s['content_digest'])?trunc((string)$s['content_digest'],128):null,
                json_encode($s['evidence']??null,JSON_INVALID_UTF8_SUBSTITUTE),json_encode($s['secret_data']??null,JSON_INVALID_UTF8_SUBSTITUTE),
                isset($s['expires_at'])?(int)$s['expires_at']:null,now()];
            if (cfg()['db_driver']==='mysql') {
                db()->prepare('INSERT INTO provider_sessions (id,envelope_id,signer_id,signer_name,signer_email,state,provider,content_digest,evidence,secret_data,expires_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE envelope_id=VALUES(envelope_id),signer_id=VALUES(signer_id),signer_name=VALUES(signer_name),signer_email=VALUES(signer_email),state=VALUES(state),provider=VALUES(provider),content_digest=VALUES(content_digest),evidence=VALUES(evidence),secret_data=VALUES(secret_data),expires_at=VALUES(expires_at)')->execute($vals);
            } else {
                db()->prepare('INSERT INTO provider_sessions (id,envelope_id,signer_id,signer_name,signer_email,state,provider,content_digest,evidence,secret_data,expires_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET envelope_id=excluded.envelope_id,signer_id=excluded.signer_id,signer_name=excluded.signer_name,signer_email=excluded.signer_email,state=excluded.state,provider=excluded.provider,content_digest=excluded.content_digest,evidence=excluded.evidence,secret_data=excluded.secret_data,expires_at=excluded.expires_at')->execute($vals);
            }
        }
        public function get(string $id): ?array {
            $st=db()->prepare('SELECT * FROM provider_sessions WHERE id=?'); $st->execute([$id]); $r=$st->fetch();
            if(!$r) return null;
            $r['evidence']=json_decode((string)$r['evidence'],true); $r['secret_data']=json_decode((string)$r['secret_data'],true);
            $r['expires_at']=isset($r['expires_at'])&&$r['expires_at']!==null?(int)$r['expires_at']:null;
            return $r;
        }
        public function transition(string $id,string $from,string $to,array $patch=[]): bool {
            $sql='UPDATE provider_sessions SET state=?'; $args=[$to];
            if(array_key_exists('secret_data',$patch)){$sql.=', secret_data=?';$args[]=json_encode($patch['secret_data'],JSON_INVALID_UTF8_SUBSTITUTE);}
            if(array_key_exists('evidence',$patch)){$sql.=', evidence=?';$args[]=json_encode($patch['evidence'],JSON_INVALID_UTF8_SUBSTITUTE);}
            if(array_key_exists('completed_at',$patch)){$sql.=', completed_at=?';$args[]=$patch['completed_at']!==null?(int)$patch['completed_at']:null;} // was silently dropped
            $sql.=' WHERE id=? AND state=?'; $args[]=$id; $args[]=$from;
            $st=db()->prepare($sql); $st->execute($args); return $st->rowCount()>0;
        }
        public function failPendingForSigner(string $signerId,string $exceptId): int {
            $st=db()->prepare("UPDATE provider_sessions SET state='failed', secret_data=? WHERE signer_id=? AND state='pending' AND id<>?");
            $st->execute([json_encode([]),(int)$signerId,$exceptId]); return $st->rowCount(); // clear secrets like the in-memory store
        }
    };
}
function provider_client(object $store): object {
    require_once __DIR__.'/provider.php';
    $c=cfg();
    $sessionSecret=(string)($c['provider_session_secret']??($c['cron_key']??''));
    if ($sessionSecret==='' || $sessionSecret==='CHANGE_ME_LONG_RANDOM') {
        // Was the known constant 'change-me' (cron_key defaults to ''), so
        // anyone could forge provider session state. Persist a random one.
        $sessionSecret=setting('provider_session_secret');
        if ($sessionSecret==='') { $sessionSecret=bin2hex(random_bytes(32)); set_setting('provider_session_secret',$sessionSecret); }
    }
    return new SigningProvider(['enabled'=>!empty($c['provider']),'provider'=>$c['provider']??null,'app_url'=>app_url(),
        'session_secret'=>$sessionSecret,
        'eideasy'=>['api_url'=>$c['provider_api_url']??'https://id.eideasy.com','client_id'=>$c['provider_client_id']??'','secret'=>$c['provider_api_key']??''],
        'csc'=>['api_url'=>$c['provider_api_url']??'','client_id'=>$c['provider_client_id']??'','client_secret'=>$c['provider_api_key']??'']], $store);
}

function parse_signers(string $text): array {
    $out=[]; $seq=0;
    foreach (array_filter(array_map('trim',explode("\n",$text))) as $ln) {
        $seq++;
        if (strpos($ln,'|')!==false) {
            $p=array_map('trim',explode('|',$ln));
            // group | name | email | role | access_code
            if (count($p)>=3 && is_numeric($p[0])) $out[]=['group'=>(int)$p[0],'name'=>$p[1],'email'=>$p[2],'role'=>$p[3]??null,'access_code'=>$p[4]??null,'kind'=>trim($p[5]??'signer')?:'signer'];
            elseif (count($p)>=2) $out[]=['group'=>$seq,'name'=>$p[0],'email'=>$p[1],'role'=>$p[2]??null,'access_code'=>$p[3]??null];
        } else {
            $p=array_map('trim',explode(',',$ln,2));
            if (count($p)>=2) $out[]=['group'=>$seq,'name'=>$p[0],'email'=>$p[1],'role'=>null,'access_code'=>null];
        }
    }
    return $out;
}
function parse_fields(string $text): array {
    $out=[];
    foreach (array_filter(array_map('trim',explode("\n",$text))) as $ln) {
        if (strpos($ln,';')!==false) {
            $p=array_map('trim',explode(';',$ln));
            if (count($p)<6) continue;
            $out[]=['signer'=>(int)$p[0],'type'=>$p[1],'label'=>$p[2],'page'=>(int)$p[3],'x'=>(float)$p[4],'y'=>(float)$p[5],
                    'required'=>isset($p[6])?($p[6]==='1'||strtolower($p[6])==='yes'||strtolower($p[6])==='required'):true,
                    'options'=>$p[7]??null,'doc_index'=>isset($p[8])&&$p[8]!==''?max(0,(int)$p[8]-1):0];
        } else {
            $p=array_map('trim',explode(',',$ln));
            if (count($p)<6) continue;
            $out[]=['signer'=>(int)$p[0],'type'=>$p[1],'label'=>$p[2],'page'=>(int)$p[3],'x'=>(float)$p[4],'y'=>(float)$p[5],'required'=>true,'options'=>null,'doc_index'=>0];
        }
    }
    return $out;
}
function parse_copy_recipients(string $text): array {
    $out=[];
    foreach (array_filter(array_map('trim',explode("\n",$text))) as $ln) {
        $p=array_map('trim',explode('|',$ln));
        if (count($p)<2) $p=array_map('trim',explode(',',$ln,2));
        if (count($p)>=2 && filter_var($p[1],FILTER_VALIDATE_EMAIL)) $out[]=['name'=>$p[0],'email'=>$p[1]];
    }
    return $out;
}

// v6: register the current PHP session in the revocation registry (call AFTER session_regenerate_id(true)).
function v6_register_current_session(int $uid): void {
    try { $_SESSION['last_activity']=time(); v6_session_register(db(), $uid, session_id(), ip(), ua(), v6_session_default_ttl()); }
    catch (Throwable $ex) { error_log('HankoSign session register: '.$ex->getMessage()); }
}
