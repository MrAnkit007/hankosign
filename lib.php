<?php
declare(strict_types=1);
require_once __DIR__ . '/v5_guards_totp.php'; // state guards + TOTP replay/encryption (v5)
require_once __DIR__ . '/state_machines.php'; // transition executor + maps (docs/STATE-MACHINES.md)
require_once __DIR__ . '/v5_docs.php'; // thumbnails, multi-doc, Word .docx (v5)
require_once __DIR__ . '/v6_sessions_secrets.php'; // session registry + webhook-secret encryption (v6)
require_once __DIR__ . '/v6_dkim.php'; // sending domains + DKIM (v6)
require_once __DIR__ . '/v6_sbom_update.php'; // SBOM + signed update check (v6)
require_once __DIR__ . '/github_update.php'; // GitHub Releases auto-update (docs/AUTO-UPDATE.md)
// HankoSign shared-hosting PHP port v6. Independent PHP port informed by the
// Independent implementation; see NOTICE.md for credits.
// Not affiliated with DocuSign.
// No Node/Postgres/daemon required: PHP 8.1+, PDO MySQL or SQLite.

/** Cache-busted static asset URL: theme.css/assets are served with long
 *  Cache-Control, so the URL must change when the file does or browsers
 *  keep rendering the previous deploy (13 Dec 2026 live defect: stale
 *  theme.css stacked the workflow cards and clipped the header). */
function asset_url(string $path): string {
    $f = __DIR__ . '/' . ltrim($path, '/');
    $v = is_file($f) ? (string)filemtime($f) : '0';
    return $path . '?v=' . $v;
}

function cfg(): array {
    static $c = null;
    if ($c === null) {
        $defaults = [
            'db_driver' => 'sqlite', // sqlite|mysql
            'db_path' => __DIR__ . '/storage/app.sqlite',
            'db_host' => 'localhost', 'db_name' => '', 'db_user' => '', 'db_pass' => '',
            'storage_dir' => __DIR__ . '/storage',
            'app_name' => 'Document signing',
            'app_url' => '', // e.g. https://example.com/sign  (no trailing slash); auto-detected if empty
            'mail_from' => '', // empty = do not send, show copyable link
            'smtp_host' => '', 'smtp_port' => 587, 'smtp_user' => '', 'smtp_pass' => '', 'smtp_secure' => 'tls',
            'brevo_api_key' => '', // Brevo HTTP API key (xkeysib-...); when set, HTTPS API is used instead of SMTP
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
            'app_version' => '6.1.0', 'update_feed_url' => '', 'update_public_key_pem' => '',
            'update_public_key_file' => '', 'update_allow_http_loopback' => false,
            // GitHub Releases auto-update (docs/AUTO-UPDATE.md). Off by
            // default: no GitHub contact until enabled in config.php.
            'github_update_enabled' => false,
            'github_update_owner' => 'MrAnkit007', 'github_update_repo' => 'hankosign',
            'github_update_token' => '', 'github_update_webhook_secret' => '',
            'github_update_allow_prerelease' => false, 'github_update_max_zip_mb' => 64,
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
    $mk('self_fills', "CREATE TABLE IF NOT EXISTS self_fills (id $id, user_id INT NOT NULL, name VARCHAR(255) NOT NULL, original_name VARCHAR(255) NOT NULL, stored_name VARCHAR(255) NOT NULL, stamped_name VARCHAR(255) NULL, doc_hash VARCHAR(64) NOT NULL, stamped_hash VARCHAR(64) NULL, pages INT NOT NULL DEFAULT 1, items_count INT NOT NULL DEFAULT 0, items_json TEXT NULL, page_sizes TEXT NULL, created_at VARCHAR(32) NOT NULL)$eng");
    $mk('pending_uploads', "CREATE TABLE IF NOT EXISTS pending_uploads (id $id, user_id INT NOT NULL, stored_name VARCHAR(255) NOT NULL, original_name VARCHAR(255) NOT NULL, sha256 VARCHAR(64) NOT NULL, created_at VARCHAR(32) NOT NULL)$eng");
    // v2 columns (added if missing, so a v1 database upgrades in place)
    $cols = [
        'users' => ['role'=>"VARCHAR(32) NOT NULL DEFAULT 'member'", 'name'=>"VARCHAR(255) NULL", 'disabled'=>"INT NOT NULL DEFAULT 0", 'totp_secret'=>"VARCHAR(255) NULL", 'totp_enabled'=>"INT NOT NULL DEFAULT 0", 'saved_sig_text'=>"VARCHAR(255) NULL", 'saved_sig_file'=>"VARCHAR(255) NULL", 'saved_sig_style'=>"VARCHAR(32) NULL", 'closure_requested_at'=>"VARCHAR(32) NULL", 'identity_confirmed'=>"INT NOT NULL DEFAULT 0", 'failed_logins'=>"INT NOT NULL DEFAULT 0", 'locked_until'=>"VARCHAR(32) NULL", 'oidc_issuer'=>"VARCHAR(255) NULL", 'oidc_sub'=>"VARCHAR(255) NULL", 'saml_idp_entity_id'=>"VARCHAR(512) NULL", 'saml_name_id'=>"VARCHAR(512) NULL", 'details_enc'=>"TEXT NULL", 'details_sync'=>"INT NOT NULL DEFAULT 0", 'details_updated_at'=>"VARCHAR(32) NULL"],
        'envelopes' => ['team_id'=>'INT NULL','deleted_at'=>'VARCHAR(32) NULL','delete_after'=>'VARCHAR(32) NULL','completed_at'=>'VARCHAR(32) NULL','deadline_days'=>'INT NOT NULL DEFAULT 30','reminder_days'=>'INT NOT NULL DEFAULT 0','require_otp'=>'INT NOT NULL DEFAULT 0','template_id'=>'INT NULL','webhook_url'=>'VARCHAR(1024) NULL','webhook_secret'=>'VARCHAR(1024) NULL','email_subject'=>'VARCHAR(255) NULL','email_message'=>'TEXT NULL','allow_delegate'=>'INT NOT NULL DEFAULT 1','token_days'=>'INT NULL','attach_signed_pdf'=>'INT NOT NULL DEFAULT 0','source'=>'VARCHAR(64) NULL'],
        'signers' => ['phone'=>"VARCHAR(32) NULL",'kind'=>"VARCHAR(32) NOT NULL DEFAULT 'signer'",'viewed_at'=>'VARCHAR(32) NULL','consent_at'=>'VARCHAR(32) NULL','meaning'=>'VARCHAR(64) NULL','role_label'=>'VARCHAR(255) NULL','decline_reason'=>'TEXT NULL','access_code_hash'=>'VARCHAR(64) NULL','otp_hash'=>'VARCHAR(64) NULL','otp_expires'=>'VARCHAR(32) NULL','last_reminded_at'=>'VARCHAR(32) NULL','sig_style'=>'VARCHAR(32) NULL','consent_version'=>'VARCHAR(32) NULL','initials_text'=>'VARCHAR(64) NULL','initials_file'=>'VARCHAR(255) NULL','initials_style'=>'VARCHAR(32) NULL','delegated_from'=>'VARCHAR(512) NULL','source'=>'VARCHAR(64) NULL','in_person_host'=>'VARCHAR(255) NULL'],
        'templates' => ['team_id'=>'INT NULL','documents_json'=>'TEXT NULL'],
        'copy_recipients' => ['token_expires'=>'VARCHAR(32) NULL'],
        'provider_sessions' => ['completed_at'=>'INT NULL'],
        'fields' => ['required'=>'INT NOT NULL DEFAULT 1','options'=>'TEXT NULL','w'=>'DOUBLE NULL','h'=>'DOUBLE NULL','default_value'=>'TEXT NULL','formula'=>'TEXT NULL','conditional'=>'TEXT NULL','font_size'=>'DOUBLE NULL'],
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
function org_name(): string { $o=trim(setting('org_name')); if($o!=='') return $o; $a=trim((string)(cfg()['app_name']??'')); return ($a!==''&&stripos($a,'hankosign')===false)?$a:'Document signing'; }
function brand_color(): string { $c=setting('brand_color','#c82027'); return preg_match('/^#[0-9a-fA-F]{6}$/',$c)?$c:'#c82027'; }
function brand_accent(): string { $c=setting('brand_accent'); return preg_match('/^#[0-9a-fA-F]{6}$/',$c)?$c:brand_color(); }

function now(): string { return gmdate('Y-m-d H:i:s'); }
/** Normalise a signer-entered date to Australian DD/MM/YYYY for display
 *  and stamping. Accepts DD/MM/YYYY and ISO YYYY-MM-DD; null if invalid. */
function au_date_normalize(string $val): ?string {
    $val=trim($val);
    if(preg_match('/^(\d{2})\/(\d{2})\/(\d{4})$/',$val,$m)){
        return checkdate((int)$m[2],(int)$m[1],(int)$m[3]) ? $val : null;
    }
    if(preg_match('/^(\d{4})-(\d{2})-(\d{2})$/',$val,$m)){
        return checkdate((int)$m[2],(int)$m[3],(int)$m[1]) ? $m[3].'/'.$m[2].'/'.$m[1] : null;
    }
    return null;
}
function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } // SUBSTITUTE: invalid UTF-8 must not blank the value
/** Scalar-safe request value: hostile array/object input becomes ''. */
function input_string($v): string { return is_scalar($v) ? (string)$v : ''; }
/** Masked link with Copy/Open actions. The full URL is only in the
 *  button data / anchor href, never printed as visible text, so a
 *  screenshot of the page does not hand out a live signing token. */
function masked_link_html(string $label, string $link): string {
    $host = parse_url($link, PHP_URL_HOST) ?: '';
    $shown = ($host !== '' ? $host : 'link') . '/... (hidden)';
    return '<span class="sd-masked-link"><span class="sd-masked-link-label">' . e($label) . '</span> '
      . '<code aria-label="Link hidden for safety">' . e($shown) . '</code> '
      . '<button type="button" class="btn-secondary btn-sm" data-copy-link="' . e($link) . '" '
      . 'onclick="navigator.clipboard&&navigator.clipboard.writeText(this.dataset.copyLink);this.textContent=\'Copied\';">Copy link</button> '
      . '<a class="btn-secondary btn-sm" href="' . e($link) . '" target="_blank" rel="noopener">Open link</a></span>';
}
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
/**
 * Send mail. Transport: Brevo HTTP API if brevo_api_key set, else SMTP if
 * smtp_host set, else PHP mail(). $opts: 'html', 'reply_to', 'cc', 'bcc',
 * 'attachments',
 * 'from_name' => display name for the From header (e.g. the sender, as the
 * large platforms show "Sender Name via Product"). Plain-text part is always
 * sent; HTML is multipart/alternative with the same content.
 */
function mail_mime_body(string $body, ?string $html, array $attachments = []): array {
    $attachments = array_values(array_filter($attachments, fn($a) => is_array($a) && isset($a['bytes']) && is_string($a['bytes']) && $a['bytes'] !== ''));
    if ($attachments) {
        [$altType, $altPayload] = mail_mime_body($body, $html);
        $boundary = '=_hankosign_mixed_' . bin2hex(random_bytes(12));
        $payload = "This is a multi-part message in MIME format.\n\n"
            . "--$boundary\nContent-Type: $altType\n\n$altPayload\n";
        foreach ($attachments as $a) {
            $name = mail_header_safe(basename((string)($a['name'] ?? 'attachment.pdf')));
            $mime = preg_match('#^[a-z0-9.+-]+/[a-z0-9.+-]+$#i', (string)($a['mime'] ?? '')) ? $a['mime'] : 'application/octet-stream';
            $payload .= "--$boundary\nContent-Type: $mime; name=\"$name\"\n"
                . "Content-Disposition: attachment; filename=\"$name\"\n"
                . "Content-Transfer-Encoding: base64\n\n"
                . chunk_split(base64_encode($a['bytes']), 76, "\n") . "\n";
        }
        $payload .= "--$boundary--\n";
        return ['multipart/mixed; boundary="' . $boundary . '"', $payload];
    }
    // Returns [content-type, payload with LF line endings].
    $norm = str_replace("\r", "\n", str_replace("\r\n", "\n", $body));
    if ($html === null || trim($html) === '') return ['text/plain; charset=UTF-8', $norm];
    $boundary = '=_hankosign_' . bin2hex(random_bytes(12));
    $htmlNorm = str_replace("\r", "\n", str_replace("\r\n", "\n", $html));
    // Quoted-printable keeps every line under the RFC 5322 998-octet cap
    // (the HTML part would otherwise be one multi-KB line).
    $qp = static fn(string $s): string => str_replace("\r\n", "\n", quoted_printable_encode(rtrim($s, "\n")));
    $payload = "This is a multi-part message in MIME format.\n\n"
        . "--$boundary\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: quoted-printable\n\n"
        . $qp($norm) . "\n\n"
        . "--$boundary\nContent-Type: text/html; charset=UTF-8\nContent-Transfer-Encoding: quoted-printable\n\n"
        . $qp($htmlNorm) . "\n\n--$boundary--\n";
    return ['multipart/alternative; boundary="' . $boundary . '"', $payload];
}
function mail_from_header(string $from, array $opts): string {
    $name = trim((string)($opts['from_name'] ?? ''));
    $name = mail_header_safe($name);
    if ($name === '') return $from;
    if (mb_strlen($name, 'UTF-8') > 60) $name = rtrim(mb_substr($name, 0, 60, 'UTF-8'));
    $enc = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($name, 'UTF-8') : $name;
    // Quote only when the encoded form is plain ASCII with specials.
    if ($enc === $name && preg_match('/["(),:;<>@\[\\\\\]]/', $name)) $enc = '"' . str_replace('"', '', $name) . '"';
    return $enc . ' <' . $from . '>';
}

/** Normalise cc/bcc/reply recipient input for Brevo. Null = invalid entry. */
function brevo_recipients($value): ?array {
    if ($value === null || $value === '' || $value === []) return [];
    if (is_string($value)) $value = preg_split('/[;,]/', $value) ?: [];
    if (!is_array($value)) return null;
    // A single ['email'=>..., 'name'=>...] recipient.
    if (isset($value['email'])) $value = [$value];
    $out = []; $seen = [];
    foreach ($value as $item) {
        $email = ''; $name = '';
        if (is_string($item)) $email = mail_header_safe($item);
        elseif (is_array($item)) {
            $email = mail_header_safe((string)($item['email'] ?? ''));
            $name = mail_header_safe((string)($item['name'] ?? ''));
        } else return null;
        if ($email === '') continue;
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) return null;
        $key = strtolower($email);
        if (isset($seen[$key])) continue;
        $seen[$key] = true;
        $row = ['email' => $email];
        if ($name !== '') $row['name'] = mb_substr($name, 0, 70, 'UTF-8');
        $out[] = $row;
    }
    return $out;
}
function brevo_attachments(array $attachments): ?array {
    $out = [];
    foreach ($attachments as $a) {
        if (!is_array($a)) return null;
        $bytes = $a['bytes'] ?? $a['content'] ?? null;
        if ($bytes === null && !empty($a['path']) && is_string($a['path'])) $bytes = @file_get_contents($a['path']);
        if (!is_string($bytes) || $bytes === '') return null;
        $name = mail_header_safe(basename((string)($a['filename'] ?? $a['name'] ?? 'attachment.pdf')));
        if ($name === '') $name = 'attachment.pdf';
        $out[] = ['name' => $name, 'content' => base64_encode($bytes)];
    }
    return $out;
}
/** Build Brevo transactional-email payload; null on invalid input. */
function brevo_payload(array $c, string $to, string $subject, string $body, array $opts = []): ?array {
    $from = mail_header_safe((string)($c['mail_from'] ?? ''));
    $to = mail_header_safe($to); $subject = mail_header_safe($subject);
    if (!filter_var($from, FILTER_VALIDATE_EMAIL) || !filter_var($to, FILTER_VALIDATE_EMAIL)) return null;
    $cc = brevo_recipients($opts['cc'] ?? null);
    $bcc = brevo_recipients($opts['bcc'] ?? null);
    if ($cc === null || $bcc === null) return null;
    $attachments = brevo_attachments(is_array($opts['attachments'] ?? null) ? $opts['attachments'] : []);
    if ($attachments === null) return null;
    $senderName = mail_header_safe((string)($opts['from_name'] ?? $c['mail_from_name'] ?? ''));
    if ($senderName === '' && function_exists('setting')) {
        try { $senderName = mail_header_safe(setting('sender_name')); } catch (Throwable $ex) { $senderName = ''; }
    }
    $payload = [
        'sender' => ['email' => $from],
        'to' => [['email' => $to]],
        'subject' => $subject,
        'textContent' => $body,
    ];
    if ($senderName !== '') $payload['sender']['name'] = mb_substr($senderName, 0, 70, 'UTF-8');
    if (!empty($opts['to_name'])) $payload['to'][0]['name'] = mb_substr(mail_header_safe((string)$opts['to_name']), 0, 70, 'UTF-8');
    if ($cc) $payload['cc'] = $cc;
    if ($bcc) $payload['bcc'] = $bcc;
    $html = isset($opts['html']) && is_string($opts['html']) && trim($opts['html']) !== '' ? $opts['html'] : null;
    if ($html !== null) $payload['htmlContent'] = $html;
    $replyTo = isset($opts['reply_to']) ? mail_header_safe((string)$opts['reply_to']) : '';
    if ($replyTo !== '' && filter_var($replyTo, FILTER_VALIDATE_EMAIL)) {
        $payload['replyTo'] = ['email' => $replyTo];
        if (!empty($opts['reply_to_name'])) $payload['replyTo']['name'] = mb_substr(mail_header_safe((string)$opts['reply_to_name']), 0, 70, 'UTF-8');
    }
    if ($attachments) $payload['attachment'] = $attachments;
    return $payload;
}
function brevo_error_detail(string $detail, string $apiKey): string {
    if ($apiKey !== '') $detail = str_replace([$apiKey, base64_encode($apiKey)], '[masked]', $detail);
    $detail = (string)preg_replace('/(api-key\s*[:=]\s*)\S+/i', '$1[masked]', $detail);
    $detail = trim((string)preg_replace('/\s+/', ' ', $detail));
    return mb_substr($detail, 0, 500, 'UTF-8');
}
/** HTTPS POST transport. Returns [status, body]; never follows redirects. */
function brevo_http_post(string $url, array $headers, string $body, int $timeout = 20): array {
    $timeout = max(1, min(60, $timeout));
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $lines = [];
        foreach ($headers as $k => $v) $lines[] = $k . ': ' . $v;
        curl_setopt_array($ch, [
            CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $lines,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $timeout,
            CURLOPT_CONNECTTIMEOUT => min(10, $timeout), CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $resp = curl_exec($ch);
        if ($resp === false) { $err = curl_error($ch); curl_close($ch); throw new RuntimeException('Brevo API request failed: ' . $err); }
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE); curl_close($ch);
        return [$status, (string)$resp];
    }
    $lines = [];
    foreach ($headers as $k => $v) {
        if (preg_match('/[^A-Za-z0-9-]/', (string)$k) || preg_match('/[\r\n]/', (string)$v)) throw new RuntimeException('Invalid Brevo API header.');
        $lines[] = "$k: $v";
    }
    $lines[] = 'Content-Length: ' . strlen($body);
    $ctx = stream_context_create([
        'http' => ['method' => 'POST', 'header' => implode("\r\n", $lines) . "\r\n", 'content' => $body,
                   'timeout' => $timeout, 'ignore_errors' => true, 'follow_location' => 0, 'max_redirects' => 1],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'SNI_enabled' => true],
    ]);
    $fp = @fopen($url, 'rb', false, $ctx);
    if ($fp === false) throw new RuntimeException('Brevo API request failed: could not connect over HTTPS.');
    stream_set_timeout($fp, $timeout);
    $meta = stream_get_meta_data($fp); $status = 0;
    foreach (($meta['wrapper_data'] ?? []) as $h) if (preg_match('#^HTTP/\S+ (\d+)#', (string)$h, $m)) $status = (int)$m[1];
    $resp = stream_get_contents($fp); fclose($fp);
    return [$status, (string)$resp];
}
/**
 * Send via Brevo HTTP API (for hosts blocking outbound SMTP).
 * $opts as send_mail() plus cc/bcc/to_name. Internal test hook:
 * '_brevo_transport' callable(method,url,headers,opts): [status,body]
 * or ['status'=>int,'body'=>string]. API key is never logged.
 */
function brevo_send(string $to, string $subject, string $body, array $opts = []): bool {
    $c = cfg();
    $apiKey = trim((string)($c['brevo_api_key'] ?? ''));
    if ($apiKey === '') return false;
    $payload = brevo_payload($c, $to, $subject, $body, $opts);
    if ($payload === null) { error_log('HankoSign Brevo API mail failed: invalid sender/recipient/attachment input.'); return false; }
    $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($json === false) { error_log('HankoSign Brevo API mail failed: could not encode payload.'); return false; }
    $url = 'https://api.brevo.com/v3/smtp/email';
    $headers = ['accept' => 'application/json', 'api-key' => $apiKey, 'content-type' => 'application/json'];
    try {
        $transport = $opts['_brevo_transport'] ?? null;
        if (is_callable($transport)) {
            $res = $transport('POST', $url, $headers, ['body' => $json, 'timeout' => 20]);
            if (is_array($res) && array_key_exists('status', $res)) [$status, $resp] = [(int)$res['status'], (string)($res['body'] ?? '')];
            elseif (is_array($res) && isset($res[0])) [$status, $resp] = [(int)$res[0], (string)($res[1] ?? '')];
            else throw new RuntimeException('Brevo API transport returned an invalid response.');
        } else {
            [$status, $resp] = brevo_http_post($url, $headers, $json, 20);
        }
    } catch (Throwable $ex) {
        error_log('HankoSign Brevo API mail failed: ' . brevo_error_detail($ex->getMessage(), $apiKey));
        return false;
    }
    if ($status >= 200 && $status < 300) return true;
    $detail = '';
    $decoded = json_decode($resp, true);
    if (is_array($decoded)) $detail = trim((string)($decoded['code'] ?? '') . ' ' . (string)($decoded['message'] ?? ''));
    if ($detail === '') $detail = $resp;
    error_log('HankoSign Brevo API mail failed: HTTP ' . $status . ' ' . brevo_error_detail($detail, $apiKey));
    return false;
}
function send_mail(string $to, string $subject, string $body, array $opts = []): bool {
    $c = cfg();
    // Subject carries the envelope title and $to a signer-supplied address:
    // CR/LF in either is header injection (mail()) / SMTP command injection.
    $to = mail_header_safe($to); $subject = mail_header_safe($subject);
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) return false;
    $html = isset($opts['html']) && is_string($opts['html']) && trim($opts['html']) !== '' ? $opts['html'] : null;
    $replyTo = isset($opts['reply_to']) && filter_var(mail_header_safe((string)$opts['reply_to']), FILTER_VALIDATE_EMAIL)
        ? mail_header_safe((string)$opts['reply_to']) : null;
    if (!empty($c['mail_log_file'])) {
        $attNote = '';
        foreach (($opts['attachments'] ?? []) as $a) if (is_array($a) && isset($a['bytes']))
            $attNote .= 'ATTACHMENT: ' . basename((string)($a['name'] ?? 'file')) . ' (' . strlen((string)$a['bytes']) . " bytes)\n";
        @file_put_contents($c['mail_log_file'], "TO: $to\nSUBJECT: $subject\n$body\n"
            . ($html !== null ? "HTML-BODY:\n$html\n" : '') . $attNote . "---\n", FILE_APPEND | LOCK_EX);
        return true;
    }
    if (empty($c['mail_from']) || !filter_var(mail_header_safe((string)$c['mail_from']), FILTER_VALIDATE_EMAIL)) return false;
    if (!empty($c['brevo_api_key'])) return brevo_send($to, $subject, $body, $opts);
    if (!empty($c['smtp_host'])) return smtp_send($to, $subject, $body, $opts);
    $from = mail_header_safe((string)$c['mail_from']);
    $fromHeader = mail_from_header($from, $opts);
    $encSubject = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($subject, 'UTF-8') : $subject;
    $date = gmdate('D, d M Y H:i:s') . ' +0000';
    [$contentType, $payload] = mail_mime_body($body, $html, is_array($opts['attachments'] ?? null) ? $opts['attachments'] : []);
    $crlfBody = str_replace("\n", "\r\n", $payload);
    $hdrs = ['From'=>$fromHeader, 'To'=>$to, 'Subject'=>$encSubject, 'Date'=>$date,
             'MIME-Version'=>'1.0', 'Content-Type'=>$contentType];
    if ($replyTo !== null) $hdrs['Reply-To'] = $replyTo;
    $dkim = v6_dkim_sign_outgoing(db(), $hdrs, $crlfBody);
    $headers = ($dkim !== null ? 'DKIM-Signature: ' . $dkim . "\r\n" : '')
        . 'From: ' . $fromHeader . "\r\n"
        . ($replyTo !== null ? 'Reply-To: ' . $replyTo . "\r\n" : '')
        . "Date: $date\r\nMIME-Version: 1.0\r\nContent-Type: $contentType\r\n";
    return @mail($to, $encSubject, $crlfBody, $headers, '-f' . $from);
}
function smtp_send(string $to, string $subject, string $body, array $opts = []): bool {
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
    $html = isset($opts['html']) && is_string($opts['html']) && trim($opts['html']) !== '' ? $opts['html'] : null;
    $replyTo = isset($opts['reply_to']) && filter_var(mail_header_safe((string)$opts['reply_to']), FILTER_VALIDATE_EMAIL)
        ? mail_header_safe((string)$opts['reply_to']) : null;
    $fromHeader = mail_from_header($from, $opts);
    [$contentType, $payload] = mail_mime_body($body, $html, is_array($opts['attachments'] ?? null) ? $opts['attachments'] : []);
    // Dot-stuff every leading dot, including one at the very start of body.
    $stuffed = preg_replace('/^\./m', '..', $payload);
    $date = gmdate('D, d M Y H:i:s') . ' +0000';
    $hdrs = ['From'=>$fromHeader, 'To'=>$to, 'Subject'=>$encSubject, 'Date'=>$date,
             'MIME-Version'=>'1.0', 'Content-Type'=>$contentType];
    if ($replyTo !== null) $hdrs['Reply-To'] = $replyTo;
    $dkim = v6_dkim_sign_outgoing(db(), $hdrs, str_replace("\n", "\r\n", $payload));
    $msg = ($dkim !== null ? 'DKIM-Signature: ' . $dkim . "\r\n" : '')
         . 'From: '.$fromHeader."\r\nTo: $to\r\n"
         . ($replyTo !== null ? 'Reply-To: '.$replyTo."\r\n" : '')
         . "Subject: $encSubject\r\nDate: $date\r\nMIME-Version: 1.0\r\nContent-Type: $contentType\r\n\r\n"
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
                    [$fw,$fh]=field_size($f);
                    $s = $signerById[$f['signer_id']] ?? null;
                    v5doc_stamp_field($pdf,$f,$s,$x,$y,$fw/100*$size['width'],$fh/100*$size['height'],$size['height'],storage_dir());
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
        $lines[] = ['Signature: '.(($s['sig_type'] ?? '')==='none' ? '(optional signature field left blank)' : ($s['sig_text'] ?: '(drawn signature on file)')),11,false];
        $signedTs=!empty($s['signed_at'])?strtotime((string)$s['signed_at'].' UTC'):false;
        $lines[] = ['Signed at: '.($signedTs!==false?gmdate('d/m/Y H:i',$signedTs):(string)($s['signed_at']??'')).' UTC from IP '.$s['ip'],10,false];
    }
    foreach ($fields as $f) if ($f['type']!=='signature'){
        $fv=(string)($f['value'] ?? '');
        if($f['type']==='date'){ $nd=au_date_normalize($fv); if($nd!==null) $fv=$nd; }
        $lines[] = [$f['label'].': '.$fv,11,false];
    }
    file_put_contents($dest, make_text_pdf(array_chunk($lines, 45))); // was one page: overflow lines fell off
    return [$destName, $mode];
}
function audit_lines(array $env, array $signers): array {
    require_once __DIR__ . '/seal.php'; // hankosign_audit_detail_display()
    $lines = ['Issued by '.org_name(),'Envelope #'.$env['id'].': '.$env['title'],
        'Original: '.$env['original_name'].'  SHA-256 '.$env['sha256'],
        'Created: '.$env['created_at'].' UTC',''];
    foreach ($signers as $s) {
        $lines[] = 'Signer (group '.$s['ord'].($s['role_label']?', '.$s['role_label']:'').'): '.$s['name'].' <'.$s['email'].'>';
        $lines[] = '  Status: '.$s['status'].'  Signed: '.($s['signed_at'] ?? '-').' UTC'.(!empty($s['meaning'])?'  Meaning: '.$s['meaning']:'')
            .(!empty($s['consent_version'])?'  Consent disclosure version: '.$s['consent_version']:'')
            .(!empty($s['delegated_from'])?'  Delegated from: '.$s['delegated_from']:'');
        $lines[] = '  IP: '.($s['ip'] ?? '-');
        $lines[] = '  Browser: '.(trim((string)($s['ua']??''))!=='' ? hankosign_audit_detail_display('browser',(string)$s['ua']) : '-');
    }
    try {
        $stA = db()->prepare('SELECT a.original_name,a.sha256,a.size_bytes,s.name AS signer_name FROM signer_attachments a JOIN signers s ON s.id=a.signer_id WHERE a.envelope_id=? ORDER BY a.id');
        $stA->execute([$env['id']]); $atts = $stA->fetchAll();
        if ($atts) { $lines[]=''; $lines[]='Signer attachments (stored with envelope; not virus-scanned by this service):';
            foreach ($atts as $a) $lines[] = '  '.$a['original_name'].' from '.$a['signer_name'].' ('.(int)$a['size_bytes'].' bytes) SHA-256 '.$a['sha256']; }
    } catch (Throwable $ex) { /* table arrives with Phase 3 schema */ }
    $lines[]=''; $lines[]='Audit trail (hash-chained):';
    $st = db()->prepare('SELECT * FROM audit WHERE envelope_id=? ORDER BY id ASC');
    $st->execute([$env['id']]);
    foreach ($st as $r) $lines[] = $r['created_at'].' UTC  '.$r['event'].'  '.hankosign_audit_detail_display((string)$r['event'],(string)($r['detail']??'')).'  ['.substr($r['hash'],0,16).'...]';
    $lines[]=''; $lines[]='This certificate records a simple electronic signature process.';
    $lines[]='It is not a qualified/PAdES trusted seal and is not legal advice.';
    return $lines;
}
function generate_cert_pdf(array $env, array $signers): string {
    $name = 'certificate-' . $env['id'] . '-' . bin2hex(random_bytes(6)) . '.pdf';
    $lines = [[org_name(),13,true],['Audit certificate',16,true],['',11,false]];
    foreach (audit_lines($env,$signers) as $ln) $lines[] = [$ln,10,false];
    // chunk into pages of 45 lines
    $pages = array_chunk($lines,45);
    file_put_contents(storage_path($name), make_text_pdf($pages));
    return $name;
}
/**
 * Signing-link lifetime (days) for a new envelope. An explicit request
 * is clamped to 1..90 and floored at the signing deadline, so a link
 * can never die before the envelope it belongs to (the pre-6.1.11 bug:
 * a fixed 14-day token on a 30-day envelope). With no request the
 * default is max(configured token_days, deadline_days) -- the config
 * default is 14, so max(14, deadline_days) out of the box, while a
 * site that configured a longer token lifetime keeps it.
 */
function resolve_envelope_token_days($requested, int $deadlineDays): int {
    $deadlineDays = max(3, min(90, $deadlineDays));
    if ($requested === null || $requested === '' || !is_numeric($requested))
        return max(1, min(90, max((int)cfg()['token_days'], $deadlineDays)));
    return max($deadlineDays, min(90, (int)$requested));
}
/** Effective signing-link lifetime for an existing envelope row.
 *  Rows created before the token_days column existed (NULL) get the
 *  same default a new envelope would, so their reissued links also
 *  outlive the deadline instead of dying at the old fixed 14 days. */
function envelope_token_days(array $env): int {
    $stored = $env['token_days'] ?? null;
    if ($stored !== null && (int)$stored > 0) return max(1, min(90, (int)$stored));
    return resolve_envelope_token_days(null, (int)($env['deadline_days'] ?? 30));
}
function issue_token(int $signerId): string {
    $token = bin2hex(random_bytes(32));
    // Per-envelope lifetime (see resolve_envelope_token_days); the
    // global config is only the floor/default for legacy rows.
    $days = (int)cfg()['token_days'];
    try {
        $st = db()->prepare('SELECT e.* FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE s.id=?');
        $st->execute([$signerId]);
        $envRow = $st->fetch();
        if ($envRow) $days = envelope_token_days($envRow);
    } catch (Throwable $ex) { /* fall back to the configured lifetime */ }
    $exp = gmdate('Y-m-d H:i:s', time() + $days*86400);
    // Token rotation is the signer pending/notified/viewed -> notified
    // transition; a signed/declined signer must never get a fresh link.
    // (Envelope status is the caller's check: correction on a draft also
    // rotates the token so the old link dies.)
    $r = sm_signer_transition(db(), $signerId, 'notified', 'system', '',
        ['action'=>'issue_token','audit_event'=>false,'require_envelope_status'=>false,
         'extra_set'=>['token_hash'=>hash('sha256',$token),'token_expires'=>$exp]]);
    if (!$r['ok']) throw new RuntimeException($r['message']);
    return $token;
}
function sign_link(string $token): string { return app_url() . '/index.php?page=sign&token=' . $token; }
/** Display date for emails, e.g. "20 December 2026". Input is a UTC datetime. */
function email_display_date(?string $utc): string {
    if (!$utc) return '';
    $t = strtotime($utc . ' UTC');
    return $t === false ? '' : gmdate('j F Y', $t);
}
/** Sender (envelope creator) name/email for signer-facing email. */
function envelope_sender(array $env): array {
    try {
        $st = db()->prepare('SELECT name,email FROM users WHERE id=?');
        $st->execute([(int)($env['created_by'] ?? 0)]);
        $r = $st->fetch();
        if ($r) return ['name' => trim((string)($r['name'] ?? '')) ?: org_name(), 'email' => (string)($r['email'] ?? '')];
    } catch (Throwable $ex) { /* fall through */ }
    return ['name' => org_name(), 'email' => ''];
}
/**
 * Email a signer their signing link using the rich templates.
 * $kind: 'invite' | 'reminder' | 'new_link'. Reminders read as reminders;
 * a fresh link after an email correction reads as an invitation.
 */
function notify_signer(array $env, array $signer, string $token, string $kind = 'invite', bool $automatic = false): bool {
    require_once __DIR__ . '/email_templates.php';
    $link = sign_link($token);
    $sender = envelope_sender($env);
    // Shared-address prefix: another signer on this envelope uses the
    // same email address, so the subject names whose link this is.
    $shared = false;
    try {
        $st = db()->prepare('SELECT COUNT(*) c FROM signers WHERE envelope_id=? AND lower(email)=lower(?)');
        $st->execute([(int)$env['id'], (string)$signer['email']]);
        $shared = (int)$st->fetch()['c'] > 1;
    } catch (Throwable $ex) { /* prefix is cosmetic */ }
    $in = [
        'signer_name' => $signer['name'], 'sender_name' => $sender['name'],
        'title' => $env['title'], 'signing_url' => $link,
        'role' => (($signer['kind'] ?? 'signer') === 'approver') ? 'approver' : 'signer',
        'expires_on' => email_display_date($env['expires_at'] ?? null),
        'link_days' => envelope_token_days($env),
        'shared_address' => $shared,
        'access_code_required' => !empty($signer['access_code_hash']),
        'subject' => $env['email_subject'] ?? '',
        'message' => $env['email_message'] ?? '',
        'product' => org_name(), 'brand_color' => brand_color(),
        'automatic' => $automatic,
    ];
    $tpl = $kind === 'reminder' ? email_tpl_reminder($in) : email_tpl_signing_invitation($in);
    $sent = send_mail($signer['email'], $tpl['subject'], $tpl['body'], [
        'html' => $tpl['html'] ?? null,
        'reply_to' => $sender['email'] !== '' ? $sender['email'] : null,
        'from_name' => $sender['name'] . ' via ' . org_name(),
    ]);
    audit((int)$env['id'], $sent ? 'invite_emailed' : 'invite_link_created', $signer['email']);
    return $sent;
}

/* ---------- v2: envelope creation / flow ---------- */
const FIELD_TYPES = ['signature','initials','date','name','text','number','checkbox','dropdown','radio','attachment','formula','comb','photo'];
/* Phase 2 field geometry: w/h are percent of page width/height. Defaults
   reproduce the pre-Phase-2 fixed stamp boxes (signature image max
   45x13mm, initials 25x9mm, text ~80mm wide on A4) so old envelopes and
   old field lines stamp at the size they always did. */
const FIELD_DEFAULT_SIZE = [
    'signature'=>[22.0,5.0],'initials'=>[12.0,3.2],'date'=>[18.0,2.4],
    'name'=>[24.0,2.4],'text'=>[24.0,2.4],'number'=>[18.0,2.4],
    'checkbox'=>[24.0,2.4],'dropdown'=>[24.0,2.4],'radio'=>[24.0,4.0],'attachment'=>[28.0,3.2],'formula'=>[18.0,2.4],'comb'=>[40.0,3.2],'photo'=>[14.0,18.0],
];
function field_size(array $f): array {
    $d = FIELD_DEFAULT_SIZE[$f['type'] ?? 'text'] ?? [24.0,2.4];
    $w = isset($f['w']) && is_numeric($f['w']) && (float)$f['w'] > 0 ? (float)$f['w'] : $d[0];
    $h = isset($f['h']) && is_numeric($f['h']) && (float)$f['h'] > 0 ? (float)$f['h'] : $d[1];
    return [round(max(2.0,min(100.0,$w)),2), round(max(1.0,min(60.0,$h)),2)];
}
/** Per-field font size in points (8-24), or null for automatic sizing. */
function field_font_size($v): ?float {
    if ($v === null || $v === '' || !is_numeric($v)) return null;
    $f = (float)$v;
    if ($f <= 0) return null;
    return round(max(8.0, min(24.0, $f)), 1);
}
/** Validate editor-submitted fields. Returns [fields, error]. Signer is
    1-based index into $signerCount; geometry must stay on the page. */
function validate_editor_fields($raw, int $signerCount, int $docCount): array {
    if (!is_array($raw)) return [[],'Fields must be a list.'];
    if (count($raw) > 300) return [[],'Too many fields (300 max).'];
    $out = [];
    foreach ($raw as $f) {
        if (!is_array($f)) return [[],'Each field must be an object.'];
        $type = (string)($f['type'] ?? '');
        if (!in_array($type, FIELD_TYPES, true)) return [[],'Unknown field type: '.$type];
        $signer = (int)($f['signer'] ?? 0);
        if ($signer < 1 || $signer > $signerCount) return [[],'A field points at a signer who does not exist.'];
        $label = trim(str_replace([';',"\r","\n"],' ',(string)($f['label'] ?? '')));
        if ($label === '') return [[],'Every field needs a label.'];
        $page = (int)($f['page'] ?? 1);
        if ($page < 1 || $page > 500) return [[],'Field page must be between 1 and 500.'];
        $doc = (int)($f['doc_index'] ?? ($f['doc'] ?? 0));
        if ($doc < 0 || $doc >= max(1,$docCount)) return [[],'Field "'.$label.'" points at a document that is not in this envelope.'];
        foreach (['x','y','w','h'] as $k) if (isset($f[$k]) && !is_numeric($f[$k])) return [[],'Field geometry must be numeric.'];
        [$w,$h] = field_size(['type'=>$type,'w'=>$f['w'] ?? null,'h'=>$f['h'] ?? null]);
        $x = round(max(0.0,min(100.0-$w,(float)($f['x'] ?? 10))),2);
        $y = round(max(0.0,min(100.0-$h,(float)($f['y'] ?? 80))),2);
        $options = isset($f['options']) ? trunc(trim(str_replace([';',"\r","\n"],' ',(string)$f['options'])),2000) : null;
        if ($options === '') $options = null;
        if ($type === 'comb' && $options !== null) {
            // Phase 5: comb geometry as JSON {"cells":[{"x":frac,"w":frac,"brk":bool}]}
            $cj = json_decode($options, true);
            if (!is_array($cj) || empty($cj['cells']) || !is_array($cj['cells']) || count($cj['cells']) > 100)
                return [[],'Comb field "'.trunc($label,80).'" has invalid box geometry.'];
            $cells = [];
            foreach ($cj['cells'] as $c) {
                if (!is_array($c) || !is_numeric($c['x'] ?? null) || !is_numeric($c['w'] ?? null))
                    return [[],'Comb field "'.trunc($label,80).'" has invalid box geometry.'];
                $cx=(float)$c['x']; $cw=(float)$c['w'];
                if ($cx>1.5 || $cw>1.5) { $cx/=100; $cw/=100; } // percent form from self-fill convert
                $cells[] = ['x'=>round(max(0.0,min(1.0,$cx)),4),'w'=>round(max(0.005,min(1.0,$cw)),4),'brk'=>!empty($c['brk'])];
            }
            $options = json_encode(['cells'=>$cells]);
        }
        $default = isset($f['default']) ? trunc(trim(str_replace([';',"\r","\n"],' ',(string)$f['default'])),2000) : null;
        if ($default === '') $default = null;
        $formula = isset($f['formula']) ? trunc(trim(str_replace(["\r","\n"],' ',(string)$f['formula'])),500) : null;
        if ($formula === '') $formula = null;
        if ($type === 'formula' && $formula === null) return [[],'Formula field "'.$label.'" needs a formula, e.g. [Qty] * [Price].'];
        $conditional = isset($f['conditional']) ? trunc(trim((string)$f['conditional']),1000) : null;
        if ($conditional === '') $conditional = null;
        $out[] = ['signer'=>$signer,'type'=>$type,'label'=>trunc($label,255),'page'=>$page,
                  'x'=>$x,'y'=>$y,'w'=>$w,'h'=>$h,'required'=>!empty($f['required']),
                  'options'=>$options,'doc_index'=>$doc,'default'=>$default,'formula'=>$formula,'conditional'=>$conditional,
                  'font_size'=>field_font_size($f['font_size'] ?? ($f['fontSize'] ?? null))];
    }
    // Phase 4: semantic check so a broken formula/conditional is caught
    // at prepare time, not by the signer. Labels are the reference keys.
    if (function_exists('p4_formula_validate')) {
        $labels = array_map(fn($f) => $f['label'], $out);
        foreach ($out as $f) {
            if ($f['type'] === 'formula') {
                $v = p4_formula_validate((string)$f['formula'], $labels);
                if (empty($v['ok'])) return [[],'Formula field "'.$f['label'].'": '.($v['error'] ?? 'invalid formula.')];
                foreach (($v['refs'] ?? []) as $ref)
                    if (strcasecmp($ref, $f['label']) === 0)
                        return [[],'Formula field "'.$f['label'].'" cannot refer to itself.'];
            }
            if (!empty($f['conditional'])) {
                $v = p4_conditional_validate((string)$f['conditional'], $labels);
                if (empty($v['ok'])) return [[],'Field "'.$f['label'].'" visibility rule: '.($v['error'] ?? 'invalid rule.')];
            }
        }
    }
    return [$out,''];
}
/** Field-lines text format (Advanced import/export). Trailing columns
    doc#; w; h; default were added in Phase 2; older lines without them
    parse with per-type default sizes, so round-trips are faithful. */
function format_field_lines(array $fields): string {
    $lines = [];
    foreach ($fields as $f) {
        [$w,$h] = field_size($f);
        $num = fn($v) => rtrim(rtrim(number_format((float)$v,2,'.',''),'0'),'.');
        $lines[] = (int)($f['signer'] ?? 1).'; '.$f['type'].'; '
            .str_replace([';',"\r","\n"],' ',(string)$f['label']).'; '.(int)$f['page'].'; '
            .$num($f['x']).'; '.$num($f['y']).'; '.(!empty($f['required'])?'1':'0').'; '
            .str_replace([';',"\r","\n"],' ',(string)($f['options'] ?? '')).'; '
            .((int)($f['doc_index'] ?? 0)+1).'; '.$num($w).'; '.$num($h).'; '
            .str_replace([';',"\r","\n"],' ',(string)($f['default'] ?? $f['default_value'] ?? ''))
            .'; '.str_replace([';',"\r","\n"],' ',(string)($f['formula'] ?? ''))
            .'; '.str_replace([';',"\r","\n"],' ',(string)($f['conditional'] ?? ''))
            .'; '.(field_font_size($f['font_size'] ?? null) !== null ? $num(field_font_size($f['font_size'])) : '');
    }
    return $lines ? implode("\n",$lines)."\n" : '';
}
/** Structured recipient rows submitted as JSON (scalar POST field, since
    array POST values are rejected at the front door). Null = not given. */
function parse_signers_json($json): ?array {
    if (!is_string($json) || trim($json) === '') return null;
    $rows = json_decode($json, true);
    if (!is_array($rows)) return null;
    $out = [];
    foreach ($rows as $r) {
        if (!is_array($r)) continue;
        $name = trim((string)($r['name'] ?? '')); $email = trim((string)($r['email'] ?? ''));
        if ($name === '' && $email === '') continue;
        $out[] = ['group'=>max(1,min(100,(int)($r['group'] ?? 1))),'name'=>$name,'email'=>$email,
                  'role'=>trim((string)($r['role'] ?? '')) ?: null,
                  'access_code'=>trim((string)($r['access_code'] ?? '')) ?: null,
                  'kind'=>in_array($r['kind'] ?? 'signer',['signer','approver'],true)?$r['kind']:'signer'];
    }
    return $out;
}
/** Contacts for recipient typeahead, derived only from this sender's own
    past envelopes (signers + copy recipients). No external service. */
function contacts_search(int $uid, string $q, int $limit = 8): array {
    $q = trim($q);
    if (mb_strlen($q) < 2) return [];
    $like = '%'.str_replace(['\\','%','_'],['\\\\','\\%','\\_'],$q).'%';
    $sql = "SELECT MAX(name) AS name, MAX(email) AS email, MAX(created_at) AS last_used, COUNT(*) AS uses FROM (
              SELECT s.name AS name, s.email AS email, e.created_at AS created_at
                FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE e.created_by=?
              UNION ALL
              SELECT c.name, c.email, e.created_at
                FROM copy_recipients c JOIN envelopes e ON e.id=c.envelope_id WHERE e.created_by=?
            ) WHERE (lower(name) LIKE lower(?) ESCAPE '\\' OR lower(email) LIKE lower(?) ESCAPE '\\')
            GROUP BY lower(email) ORDER BY uses DESC, last_used DESC LIMIT ".max(1,min(20,$limit));
    $st = db()->prepare($sql); $st->execute([$uid,$uid,$like,$like]);
    return array_map(fn($r)=>['name'=>$r['name'],'email'=>$r['email'],'uses'=>(int)$r['uses']], $st->fetchAll());
}
/** Documents held by a template (Phase 2: all of them). Legacy templates
    without documents_json hold the single stored_name document. */
function template_documents(array $tpl): array {
    $docs = json_decode((string)($tpl['documents_json'] ?? ''), true);
    if (is_array($docs) && $docs) {
        $out = [];
        foreach (array_values($docs) as $i=>$d) {
            if (!is_array($d) || empty($d['stored_name'])) continue;
            $out[] = ['doc_index'=>(int)($d['doc_index'] ?? $i),
                      'original_name'=>(string)($d['original_name'] ?? $tpl['original_name']),
                      'stored_name'=>basename((string)$d['stored_name']),
                      'sha256'=>(string)($d['sha256'] ?? $tpl['sha256']),
                      'page_count'=>(int)($d['page_count'] ?? 0),
                      'source_kind'=>(string)($d['source_kind'] ?? 'pdf')];
        }
        if ($out) return $out;
    }
    return [['doc_index'=>0,'original_name'=>(string)$tpl['original_name'],
             'stored_name'=>basename((string)$tpl['stored_name']),
             'sha256'=>(string)$tpl['sha256'],'page_count'=>0,'source_kind'=>'pdf']];
}
/** Copy every template document into fresh envelope files.
    Returns documents list for create_envelope_record, or null if a file
    is missing (copies made so far are removed). */
function copy_template_documents(array $tpl): ?array {
    $out = [];
    foreach (template_documents($tpl) as $d) {
        $src = storage_dir().'/'.$d['stored_name'];
        if (!is_file($src)) { foreach ($out as $o) @unlink(storage_dir().'/'.$o['stored_name']); return null; }
        $stored = 'doc-'.bin2hex(random_bytes(10)).'.pdf';
        if (!copy($src, storage_dir().'/'.$stored)) { foreach ($out as $o) @unlink(storage_dir().'/'.$o['stored_name']); return null; }
        $out[] = ['doc_index'=>count($out),'original_name'=>$d['original_name'],'stored_name'=>$stored,
                  'sha256'=>$d['sha256'],'page_count'=>$d['page_count'],'source_kind'=>$d['source_kind']];
    }
    return $out ?: null;
}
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
    $tokenDays = resolve_envelope_token_days($opts['token_days'] ?? null, $deadline);
    $allowDelegate = array_key_exists('allow_delegate',$opts)&&empty($opts['allow_delegate'])?0:1;
    $status = !empty($opts['draft']) ? 'draft' : 'sent';
    $pdo = db();
    $ownTx = !$pdo->inTransaction();
    if ($ownTx) $pdo->beginTransaction();
    try {
        $pdo->prepare('INSERT INTO envelopes (title,original_name,stored_name,sha256,status,created_by,created_at,expires_at,deadline_days,reminder_days,require_otp,template_id,webhook_url,webhook_secret,team_id,email_subject,email_message,allow_delegate,token_days) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([trunc($title,255),trunc(basename(str_replace('\\','/',$original)),255),$stored,$sha,$status,$ownerId,now(),gmdate('Y-m-d H:i:s',time()+$deadline*86400),$deadline,max(0,min(30,(int)($opts['reminder_days']??0))),!empty($opts['require_otp'])?1:0,
                !empty($opts['template_id'])?(int)$opts['template_id']:null,
                !empty($opts['webhook_url'])?trunc((string)$opts['webhook_url'],1024):null,
                !empty($opts['webhook_secret'])?v6_secret_store_value((string)$opts['webhook_secret']):null,
                !empty($opts['team_id'])?(int)$opts['team_id']:null,
                trim(input_string($opts['email_subject'] ?? ''))!==''?trunc(trim(input_string($opts['email_subject'])),255):null,
                trim(input_string($opts['email_message'] ?? ''))!==''?trunc(trim(input_string($opts['email_message'])),5000):null,
                $allowDelegate,$tokenDays]);
        $envId = (int)$pdo->lastInsertId();
        if (!empty($opts['attach_signed_pdf']) || !empty($opts['source'])) {
            try { $pdo->prepare('UPDATE envelopes SET attach_signed_pdf=?, source=? WHERE id=?')
                ->execute([!empty($opts['attach_signed_pdf'])?1:0, isset($opts['source'])?trunc((string)$opts['source'],64):null, $envId]); }
            catch (Throwable $ex) { /* pre-Phase-3 schema */ }
        }
        audit($envId,'created',trunc($title,255).' sha256='.$sha.($status==='draft'?' (draft)':'')
            .' deadline_days='.$deadline.' token_days='.$tokenDays.' allow_delegate='.$allowDelegate);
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
            [$fw,$fh]=field_size($f);
            $pdo->prepare('INSERT INTO fields (envelope_id,signer_id,type,label,page,x,y,required,options,doc_index,w,h,default_value,formula,conditional,font_size) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$envId,$ids[$idx],$type,trunc((string)($f['label']??$type),255),max(1,min(1000,(int)($f['page']??1))),
                    max(0,min(98,(float)($f['x']??10))),max(0,min(98,(float)($f['y']??80))),
                    isset($f['required'])?(int)(bool)$f['required']:1,isset($f['options'])?trunc((string)$f['options'],2000):null,
                    max(0,min(9,(int)($f['doc_index']??0))),$fw,$fh,
                    isset($f['default'])&&trim((string)$f['default'])!==''?trunc(trim((string)$f['default']),2000):null,
                    isset($f['formula'])&&trim((string)$f['formula'])!==''?trunc(trim((string)$f['formula']),500):null,
                    isset($f['conditional'])&&trim((string)$f['conditional'])!==''?trunc(trim((string)$f['conditional']),1000):null,
                    field_font_size($f['font_size'] ?? null)]);
        }
        $docs = $opts['documents'] ?? [['stored_name'=>$stored,'original_name'=>$original,'sha256'=>$sha,'source_kind'=>'pdf']];
        foreach (v5doc_normalise_documents($docs) as $doc) v5doc_add_document($pdo, $envId, $doc);
        if (count($docs) > 1) audit($envId,'documents_manifest', implode("\n",v5doc_manifest_lines(v5doc_manifest($docs,['envelope_id'=>$envId,'title'=>$title]))));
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
    if ($status === 'sent' && !$pdo->inTransaction()) {
        $fresh = get_envelope($envId);
        if ($fresh) webhook_notify($fresh, 'envelope.sent');
    }
    return $envId;
}
/**
 * Pre-send guardrails (Phase 0 item 7). $signers: rows/arrays with
 * name + kind; $fields: arrays with 'signer' (1-based index) or
 * 'signer_id' matching $signers order, plus type/doc_index.
 * Returns ['errors'=>[...], 'warnings'=>[...]] — errors block sending.
 */
function envelope_send_problems(array $signers, array $fields, int $docCount = 1): array {
    $errors = []; $warnings = [];
    $sigCount = []; $fieldCount = [];
    $indexById = [];
    foreach ($signers as $i => $sg) if (isset($sg['id'])) $indexById[(int)$sg['id']] = $i + 1;
    foreach ($fields as $f) {
        $idx = isset($f['signer']) ? (int)$f['signer'] : ($indexById[(int)($f['signer_id'] ?? 0)] ?? 0);
        if ($idx < 1 || $idx > count($signers)) {
            $errors[] = 'Field "' . ($f['label'] ?? $f['type'] ?? 'field') . '" points at a signer who does not exist.';
            continue;
        }
        $fieldCount[$idx] = ($fieldCount[$idx] ?? 0) + 1;
        if (($f['type'] ?? '') === 'signature') $sigCount[$idx] = ($sigCount[$idx] ?? 0) + 1;
        if ((int)($f['doc_index'] ?? 0) < 0 || (int)($f['doc_index'] ?? 0) >= max(1, $docCount))
            $errors[] = 'Field "' . ($f['label'] ?? $f['type'] ?? 'field') . '" points at document '
                . ((int)($f['doc_index'] ?? 0) + 1) . ', but this envelope has ' . max(1, $docCount) . ' document(s).';
    }
    foreach ($signers as $i => $sg) {
        $idx = $i + 1;
        $kind = ($sg['kind'] ?? 'signer') === 'approver' ? 'approver' : 'signer';
        if ($kind === 'signer' && empty($sigCount[$idx]))
            $errors[] = ($sg['name'] ?? ('Signer ' . $idx)) . ' has no signature field. Add one in Prepare before sending.';
        if ($kind === 'approver' && !empty($fieldCount[$idx]))
            $warnings[] = ($sg['name'] ?? ('Approver ' . $idx)) . ' is an approver but has ' . $fieldCount[$idx]
                . ' field(s). Approvers approve or decline; their fields will not be completed.';
    }
    if (!$signers) $errors[] = 'Add at least one signer before sending.';
    if (!$fields) $errors[] = 'Place at least one field before sending.';
    return ['errors' => $errors, 'warnings' => $warnings];
}

/* ---------- Signature styles / upload validation (Phase 0 items 4-5) ---------- */
/** Typed-signature styles. Fonts are OFL, bundled in fonts/ (see NOTICE.md). */
const SIG_STYLES = [
    'caveat' => ['label' => 'Caveat', 'family' => 'HankoCaveat', 'ttf' => 'caveat.ttf'],
    'dancing' => ['label' => 'Dancing Script', 'family' => 'HankoDancing', 'ttf' => 'dancing-script.ttf'],
    'great-vibes' => ['label' => 'Great Vibes', 'family' => 'HankoGreatVibes', 'ttf' => 'great-vibes.ttf'],
    'sacramento' => ['label' => 'Sacramento', 'family' => 'HankoSacramento', 'ttf' => 'sacramento.ttf'],
];
function sig_style_valid(?string $style): ?string {
    return $style !== null && isset(SIG_STYLES[$style]) ? $style : null;
}
/* ---------- Versioned electronic-records consent (Phase 1 item 5) ---------- */
/** Bump the version whenever the disclosure wording below changes. The
 *  version the signer actually saw is stored on the signer row and in
 *  the hash-chained audit event, so old consents stay provable. */
const CONSENT_VERSION = '2026-12-13.1';
function consent_disclosure_lines(): array {
    return [
        'You are signing electronically. Your electronic signature has the same intent as a handwritten signature for this document.',
        'By signing, you agree to use electronic records and signatures for this document, and you confirm you have reviewed the document shown above, including every field you completed.',
        'A record of this signing (your name, email, the time, your IP address and browser, and this consent) is kept in a tamper-evident audit trail and included with the completed copy.',
        'You will receive a copy of the completed document by email when everyone has signed. You can keep that copy for your records.',
        'If you do not agree, do not sign: decline instead, or assign this document to someone else if it was sent to you by mistake.',
    ];
}
/**
 * Validate signature image bytes (drawn, uploaded or saved). Returns
 * [pngBytes|null, error]. Re-encodes through GD when available, which
 * normalises interlaced/16-bit/JPEG inputs and strips metadata; without
 * GD only plain 8-bit non-interlaced PNGs FPDF can stamp are accepted.
 * Output is always PNG (both stamp paths hardcode PNG).
 */
function sig_image_normalise(string $raw): array {
    if (strlen($raw) >= 2000000) return [null, 'That signature image is too large (2 MB max).'];
    $info = @getimagesizefromstring($raw);
    if ($info === false || !in_array($info[2], [IMAGETYPE_PNG, IMAGETYPE_JPEG], true))
        return [null, 'Upload a PNG or JPEG image of your signature.'];
    if (strlen($raw) <= 100) return [null, 'That signature image is too small or empty.'];
    [$w, $h] = [(int)$info[0], (int)$info[1]];
    if ($w < 10 || $h < 10 || $w > 4000 || $h > 4000 || $w * $h > 8000000)
        return [null, 'That signature image has unusual dimensions. Use an image up to 4000 x 4000 pixels.'];
    if (function_exists('imagecreatefromstring')) {
        $im = @imagecreatefromstring($raw);
        if ($im === false) return [null, 'That signature image could not be read. Try a different PNG or JPEG.'];
        // Downscale very wide images; stamp width is fixed at 45mm.
        if ($w > 1400) {
            $nw = 1400; $nh = max(1, (int)round($h * $nw / $w));
            $scaled = imagecreatetruecolor($nw, $nh);
            imagealphablending($scaled, false); imagesavealpha($scaled, true);
            $clear = imagecolorallocatealpha($scaled, 0, 0, 0, 127);
            imagefilledrectangle($scaled, 0, 0, $nw, $nh, $clear);
            imagecopyresampled($scaled, $im, 0, 0, 0, 0, $nw, $nh, $w, $h);
            imagedestroy($im); $im = $scaled;
        } else {
            imagealphablending($im, false); imagesavealpha($im, true);
        }
        ob_start(); $ok = imagepng($im); $png = (string)ob_get_clean(); imagedestroy($im);
        if (!$ok || strlen($png) <= 100) return [null, 'That signature image could not be processed.'];
        return [$png, ''];
    }
    // No GD: accept only PNGs FPDF can stamp (8-bit, non-interlaced).
    if ($info[2] !== IMAGETYPE_PNG) return [null, 'Upload a PNG image of your signature.'];
    $bitDepth = ord($raw[24] ?? "\0"); $interlace = ord($raw[28] ?? "\0");
    if ($bitDepth !== 8 || $interlace !== 0)
        return [null, 'That PNG format cannot be stamped. Re-export it as a standard 8-bit PNG.'];
    return [$raw, ''];
}
/**
 * Render a typed signature in a script style to PNG bytes via GD + the
 * bundled OFL font, so the stamped PDF shows the chosen style exactly
 * as previewed. Returns null when GD/font unavailable (caller falls
 * back to the Times Italic stamp).
 */
function sig_typed_render_png(string $text, string $style): ?string {
    $style = sig_style_valid($style);
    if ($style === null || trim($text) === '' || !function_exists('imagettftext')) return null;
    $font = __DIR__ . '/fonts/' . SIG_STYLES[$style]['ttf'];
    if (!is_file($font)) return null;
    $size = 64;
    $box = @imagettfbbox($size, 0, $font, $text);
    if ($box === false) return null;
    $w = max(50, (int)($box[2] - $box[0]) + 40);
    $h = max(40, (int)($box[1] - $box[7]) + 40);
    if ($w > 2000 || $h > 600) return null;
    $im = imagecreatetruecolor($w, $h);
    imagealphablending($im, false); imagesavealpha($im, true);
    $clear = imagecolorallocatealpha($im, 0, 0, 0, 127);
    imagefilledrectangle($im, 0, 0, $w, $h, $clear);
    $ink = imagecolorallocate($im, 20, 24, 40);
    $x = 20 - (int)$box[0]; $y = 20 - (int)$box[7];
    if (@imagettftext($im, $size, 0, $x, $y, $ink, $font, $text) === false) { imagedestroy($im); return null; }
    ob_start(); $ok = imagepng($im); $png = (string)ob_get_clean(); imagedestroy($im);
    return $ok && strlen($png) > 100 ? $png : null;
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
function activate_group(int $envId, bool $force=false, string $kind='invite', bool $automatic=false): array {
    $env=get_envelope($envId); if(!$env || $env['status']!=='sent') return [];
    $links=[];
    foreach (waiting_on($envId) as $s) {
        if (!$force && !empty($s['token_hash']) && ($s['token_expires'] ?? '') >= now()) continue;
        // Claim atomically: two concurrent activations used to issue two
        // tokens, the second silently killing the link just emailed.
        $t=bin2hex(random_bytes(32));
        $exp=gmdate('Y-m-d H:i:s', time() + envelope_token_days($env)*86400);
        // pending -> notified, conditional on the token state we read.
        $r = sm_signer_transition(db(), (int)$s['id'], 'notified', 'system', '',
            ['action'=>'activate_group','audit_event'=>false,
             'extra_set'=>['token_hash'=>hash('sha256',$t),'token_expires'=>$exp],
             'where_sql'=>$force ? '(token_hash IS NULL OR token_hash=?)'
                                 : '(token_hash IS NULL OR token_expires IS NULL OR token_expires<?)',
             'where_params'=>$force ? [$s['token_hash']] : [now()]]);
        if (!$r['ok']) continue; // another request won; its link stands
        notify_signer($env,$s,$t,$kind,$automatic);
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
/** Webhook URL safe for audit logs/certificates: scheme + host only.
 *  Paths/queries can carry receiver secrets and must not be copied into
 *  the per-envelope audit trail (which is printed on certificates). */
function webhook_url_label(string $url): string {
    $parts = parse_url($url);
    if (!$parts || empty($parts['host'])) return '(invalid webhook url)';
    return strtolower((string)($parts['scheme'] ?? 'https')) . '://' . $parts['host']
        . (isset($parts['port']) ? ':' . (int)$parts['port'] : '');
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
    // pending/retrying -> pending (attempt claim), or delivered/failed/dead
    // -> pending (manual resend); CAS on attempts as before.
    $claim=sm_webhook_transition(db(), $deliveryId, 'pending', 'system', '',
        ['action'=>'webhook_attempt_claim',
         'extra_set'=>['attempts'=>$attempts,'next_retry_at'=>gmdate('Y-m-d H:i:s', time()+300)],
         'where_sql'=>'attempts=?','where_params'=>[(int)$d['attempts']]]);
    if (!$claim['ok']) return false;
    $ok=false; $code=0;
    if (!webhook_url_allowed((string)$d['url'])) {
        $code=0; $err='blocked: webhook URL is not a public http(s) URL';
    } else {
        $signSecret = v6_webhook_secret_for_signing($d['secret'] ?? null);
        if (!empty($d['secret']) && $signSecret === null) {
            $code=0; $err='webhook secret cannot be decrypted; check webhook_encryption_key';
            $next=$attempts<5?gmdate('Y-m-d H:i:s',time()+min(3600,60*(2**$attempts))):null;
            sm_webhook_transition(db(), $deliveryId, $attempts>=5?'dead':'retrying', 'system', '',
                ['action'=>'webhook_attempt_failed',
                 'extra_set'=>['next_retry_at'=>$next,'last_error'=>$err]]);
            if(!empty($d['envelope_id'])) audit((int)$d['envelope_id'],'webhook_failed',trunc($d['event'].' to '.webhook_url_label((string)$d['url']).' attempt '.$attempts,500));
            return false;
        }
        $headers="Content-Type: application/json\r\n";
        $payloadArr=json_decode((string)$d['payload'],true);
        if(is_array($payloadArr) && !empty($payloadArr['event_id']) && is_string($payloadArr['event_id']))
            $headers.='X-Webhook-Event-Id: '.preg_replace('/[^A-Za-z0-9._-]/','',$payloadArr['event_id'])."\r\n";
        $headers.='X-Webhook-Event: '.preg_replace('/[^A-Za-z0-9._-]/','',(string)$d['event'])."\r\n";
        if($signSecret !== null && $signSecret !== '') $headers.='X-Signature: sha256='.hash_hmac('sha256',$d['payload'],$signSecret)."\r\n";
        $ctx=stream_context_create(['http'=>['method'=>'POST','header'=>$headers,'content'=>$d['payload'],'timeout'=>5,'ignore_errors'=>true,'follow_location'=>0,'max_redirects'=>1],
            'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true]]);
        $res=@file_get_contents($d['url'],false,$ctx,0,65536); // cap: a hostile endpoint must not OOM us
        foreach(($http_response_header??[]) as $h) if(preg_match('#^HTTP/\S+ (\d+)#',$h,$m)) $code=(int)$m[1];
        $ok=$res!==false && $code>=200 && $code<300;
        $err='HTTP '.$code;
    }
    if($ok) sm_webhook_transition(db(), $deliveryId, 'delivered', 'system', '',
        ['action'=>'webhook_delivered',
         'extra_set'=>['delivered_at'=>now(),'next_retry_at'=>null,'last_error'=>null]]);
    else {
        $next=$attempts<5?gmdate('Y-m-d H:i:s',time()+min(3600,60*(2**$attempts))):null;
        // retrying (pending + backoff) until the attempt cap, then dead
        // (persisted as failed; see state_machines.php header).
        sm_webhook_transition(db(), $deliveryId, $attempts>=5?'dead':'retrying', 'system', '',
            ['action'=>'webhook_attempt_failed',
             'extra_set'=>['next_retry_at'=>$next,'last_error'=>$err]]);
    }
    if(!empty($d['envelope_id'])) audit((int)$d['envelope_id'],$ok?'webhook_sent':'webhook_failed',trunc($d['event'].' to '.webhook_url_label((string)$d['url']).' attempt '.$attempts,500));
    return $ok;
}
function webhook_notify(array $env, string $event): void {
    $url=$env['webhook_url'] ?? null; $secret=$env['webhook_secret'] ?? null;
    if (!$url) { $url=setting('webhook_url'); $secret=setting('webhook_secret'); }
    if (!$url) return;
    $payload=json_encode(['event_id'=>'evt_'.bin2hex(random_bytes(16)),'event'=>trunc($event,128),'envelope_id'=>(int)$env['id'],'title'=>$env['title'],'status'=>$env['status'],'signed_sha256'=>$env['signed_sha256']??null,'at'=>now()], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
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
                audit($envId,'pades_sealed',hankosign_seal_audit_summary($res));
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
                    audit($envId,'pades_lt',hankosign_pades_lt_audit_summary($lv));
                }
            }
        }catch(Throwable $ex){ error_log('HankoSign seal failed: '.$ex->getMessage()); audit($envId,'pades_seal_failed','seal failed (see server log)'); }
    }
    $certName=generate_cert_pdf($env,$signers);
    // sent -> completed (audit 'completed' was already written above,
    // before the signed PDF existed; keep that order/count).
    $done=sm_envelope_transition(db(), $envId, 'completed', 'system', '',
        ['action'=>'complete','audit_event'=>false,'signers'=>$signers,
         'extra_set'=>['completed_at'=>now(),'signed_name'=>$signedName,
                       'signed_sha256'=>hash_file('sha256',storage_path($signedName)),
                       'cert_name'=>$certName,
                       'cert_sha256'=>hash_file('sha256',storage_path($certName))]]);
    if (!$done['ok']) { error_log('HankoSign complete transition: '.$done['code'].' '.$done['message']); return false; }
    require_once __DIR__.'/email_templates.php';
    $sender=envelope_sender($env);
    // Every signer gets the completed copy (peers email all parties; the
    // signer previously had to revisit the invite link). Download tokens
    // are per-signer, 14 days, renewable from the expired-link page.
    $attachDecision = function_exists('p3_completion_attachment_decision')
        ? p3_completion_attachment_decision(array_merge($env,['signed_name'=>$signedName,'cert_name'=>$certName]),
            ['attach_pdf'=>!empty($env['attach_signed_pdf'])])
        : ['attach'=>false,'attachments'=>[]];
    $emailAttachments = !empty($attachDecision['attach']) ? ($attachDecision['attachments'] ?? []) : [];
    if (!empty($env['attach_signed_pdf']))
        audit($envId,'completion_attachment', $emailAttachments ? 'signed PDF attached to completion emails' : 'link-only ('.($attachDecision['reason']??'too large').')');
    foreach ($signers as $sg) {
        try { $dtok=issue_download_token($envId,(string)$sg['email']); }
        catch (Throwable $ex) { error_log('HankoSign completion token: '.$ex->getMessage()); continue; }
        $tpl=email_tpl_completion_signer(['signer_name'=>$sg['name'],'sender_name'=>$sender['name'],'title'=>$env['title'],
            'signed_url'=>app_url().'/index.php?page=download_token&kind=signed&token='.$dtok,
            'certificate_url'=>app_url().'/index.php?page=download_token&kind=cert&token='.$dtok,
            'ttl_days'=>14,'attached'=>!empty($emailAttachments),'product'=>org_name(),'brand_color'=>brand_color()]);
        $sent=p3_send_mail_with_attachments($sg['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null,
            'reply_to'=>$sender['email']!==''?$sender['email']:null,
            'attachments'=>$emailAttachments,
            'from_name'=>$sender['name'].' via '.org_name()]);
        audit($envId,$sent?'completion_emailed':'completion_link_created',$sg['email']);
    }
    // copy recipients get a download token link
    $st=db()->prepare('SELECT * FROM copy_recipients WHERE envelope_id=?'); $st->execute([$envId]);
    foreach ($st->fetchAll() as $cr) {
        $tok=bin2hex(random_bytes(32));
        // Copy recipient pending -> notified (never a signing state).
        sm_copy_recipient_transition(db(), (int)$cr['id'], 'notified', 'system', '',
            ['extra_set'=>['token_hash'=>hash('sha256',$tok),
                           'token_expires'=>gmdate('Y-m-d H:i:s',time()+14*86400),
                           'notified_at'=>now()]]);
        $link=app_url().'/index.php?page=copy_download&token='.$tok;
        $tpl=email_tpl_completion_signer(['signer_name'=>$cr['name'],'sender_name'=>$sender['name'],'title'=>$env['title'],
            'signed_url'=>$link,'certificate_url'=>app_url().'/index.php?page=copy_download&kind=cert&token='.$tok,
            'ttl_days'=>14,'copy_only'=>true,'product'=>org_name(),'brand_color'=>brand_color()]);
        $sent=send_mail($cr['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null,
            'reply_to'=>$sender['email']!==''?$sender['email']:null,
            'from_name'=>$sender['name'].' via '.org_name()]);
        audit($envId,$sent?'copy_emailed':'copy_link_created',$cr['email']);
        $_SESSION['copy_links'][$envId][$cr['email']]=$link;
    }
    $creatorSt=db()->prepare('SELECT name,email FROM users WHERE id=?'); $creatorSt->execute([$env['created_by']]); $creator=$creatorSt->fetch();
    if($creator){ $tpl=email_tpl_completion_sender(['title'=>$env['title'],'sender_name'=>$creator['name']?:'there','product'=>org_name(),'brand_color'=>brand_color(),'envelope_url'=>app_url().'/index.php?page=envelope&id='.$envId]);
        send_mail($creator['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null]); }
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
            [$fw,$fh]=field_size(['type'=>$p[1],'w'=>isset($p[9])&&$p[9]!==''?(float)$p[9]:null,'h'=>isset($p[10])&&$p[10]!==''?(float)$p[10]:null]);
            $out[]=['signer'=>(int)$p[0],'type'=>$p[1],'label'=>$p[2],'page'=>(int)$p[3],'x'=>(float)$p[4],'y'=>(float)$p[5],
                    'required'=>isset($p[6])?($p[6]==='1'||strtolower($p[6])==='yes'||strtolower($p[6])==='required'):true,
                    'options'=>($p[7]??'')!==''?$p[7]:null,'doc_index'=>isset($p[8])&&$p[8]!==''?max(0,(int)$p[8]-1):0,
                    'w'=>$fw,'h'=>$fh,'default'=>($p[11]??'')!==''?$p[11]:null,'formula'=>($p[12]??'')!==''?$p[12]:null,'conditional'=>($p[13]??'')!==''?$p[13]:null,'font_size'=>field_font_size($p[14]??null)];
        } else {
            $p=array_map('trim',explode(',',$ln));
            if (count($p)<6) continue;
            [$fw,$fh]=field_size(['type'=>$p[1]]);
            $out[]=['signer'=>(int)$p[0],'type'=>$p[1],'label'=>$p[2],'page'=>(int)$p[3],'x'=>(float)$p[4],'y'=>(float)$p[5],'required'=>true,'options'=>null,'doc_index'=>0,'w'=>$fw,'h'=>$fh,'default'=>null,'formula'=>null,'conditional'=>null,'font_size'=>null];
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

function saved_signature_style_cards(array $u): string {
    $current = sig_style_valid($u['saved_sig_style'] ?? null) ?? 'caveat';
    $name = trim((string)($u['saved_sig_text'] ?? '')) ?: (string)($u['name'] ?? '');
    $out = '';
    foreach (SIG_STYLES as $key => $st) {
        $out .= '<label class="sd-sig-style"><input type="radio" name="saved_sig_style" value="' . e($key) . '"'
            . ($key === $current ? ' checked' : '') . '>'
            . '<span class="sd-sig-preview" data-sig-preview style="font-family:' . e($st['family']) . '">' . e($name) . '</span>'
            . '<span class="sd-sig-style-name">' . e($st['label']) . '</span></label>';
    }
    return $out;
}

function saved_signature_preview_html(array $u): string {
    if (!empty($u['saved_sig_file']) && is_file(storage_dir() . '/' . basename((string)$u['saved_sig_file']))) {
        $raw = (string)file_get_contents(storage_dir() . '/' . basename((string)$u['saved_sig_file']));
        if (strlen($raw) <= 600000) {
            $mime = str_starts_with($raw, "\x89PNG") ? 'image/png' : 'image/jpeg';
            return '<p>Current saved signature:<br><img class="sd-sig-preview-img" alt="Your saved signature" src="data:'
                . $mime . ';base64,' . base64_encode($raw) . '"></p>';
        }
    }
    if (trim((string)($u['saved_sig_text'] ?? '')) !== '') {
        $fam = SIG_STYLES[sig_style_valid($u['saved_sig_style'] ?? null) ?? 'caveat']['family'];
        return '<p>Current saved signature:<br><span class="sd-sig-preview" style="font-family:' . e($fam)
            . ';font-size:34px">' . e($u['saved_sig_text']) . '</span></p>';
    }
    return '<p class="muted">No saved signature yet.</p>';
}

/** Stamp box for a signature image: max 45x13mm, aspect preserved, so a
 *  tall upload cannot cover the "Signed by" caption 14mm below. */
function sig_stamp_dims(string $path): array {
    $info = @getimagesize($path);
    if (!$info || empty($info[0]) || empty($info[1])) return [45.0, 0.0];
    $w = 45.0; $h = 45.0 * $info[1] / $info[0];
    if ($h > 13.0) { $w = 13.0 * $info[0] / $info[1]; $h = 13.0; }
    return [$w, $h];
}
