<?php
// Copy this file to config.php and edit. Keep config.php out of any public
// repo, set its permissions to 600 (640 if your host's PHP user needs group
// read), and change EVERY placeholder below (CHANGE_ME, cpaneluser, ...).
// Zero-config trial option: no config.php at all — the app then uses
// SQLite in storage/ with no email sending and cron disabled. Do not run
// production that way: set app_url, cron_key and mail_from explicitly.
return [
    // ---- Database -------------------------------------------------------
    // 'mysql' (recommended on shared hosting) or 'sqlite' (zero-config).
    // The DB user needs SELECT/INSERT/UPDATE/DELETE plus CREATE and ALTER:
    // tables/columns are created and upgraded automatically on first use.
    'db_driver' => 'mysql',
    'db_host' => 'localhost', // some hosts need '127.0.0.1' instead
    'db_name' => 'cpaneluser_hankosign',
    'db_user' => 'cpaneluser_hankosign',
    'db_pass' => 'CHANGE_ME',
    // SQLite only. IMPORTANT: this path is independent of storage_dir —
    // if you move storage_dir outside public_html, move db_path too, or
    // the database stays in the web root relying on .htaccess denial.
    // e.g. '/home/cpaneluser/hankosign-storage/app.sqlite'
    'db_path' => __DIR__ . '/storage/app.sqlite',

    // ---- Files / site ---------------------------------------------------
    // Best: a folder OUTSIDE public_html, e.g. '/home/cpaneluser/hankosign-storage'
    // (create it first, permissions 755, writable by PHP). If left inside
    // the web root, storage/.htaccess + the root .htaccess deny web access
    // on Apache — but nginx ignores .htaccess, so there it MUST be outside.
    'storage_dir' => __DIR__ . '/storage',
    'app_name' => 'Document signing',
    // Public base URL, no trailing slash, e.g. 'https://example.com/sign'.
    // Set this in production: signing/download links in emails are built
    // from it. Empty = auto-detect from the request Host header, which is
    // convenient for trials but lets a forged Host header poison emailed
    // links, and breaks links generated from cron.
    'app_url' => '',

    // ---- Email ----------------------------------------------------------
    // Leave mail_from empty to send nothing (copyable signing links are
    // shown instead). Otherwise use an address on YOUR domain, e.g.
    // 'sign@example.com', with SPF/DKIM set up for that domain, or mail
    // will land in spam. One-time codes and reminders need working email.
    'mail_from' => '',
    // Optional SMTP (leave smtp_host empty to use PHP mail()). Typical
    // combos: port 587 + 'tls', port 465 + 'ssl', port 25 + 'none'.
    'smtp_host' => '', // e.g. mail.example.com
    'smtp_port' => 587,
    'smtp_user' => '', // usually the full mailbox address
    'smtp_pass' => '',
    'smtp_secure' => 'tls', // tls | ssl | none
    // Brevo HTTP API (recommended when hosting blocks outbound SMTP ports).
    // Create an API key (starts xkeysib-) in Brevo > Settings > SMTP & API >
    // API keys. When set, mail is sent over HTTPS via api.brevo.com and
    // SMTP settings above are ignored; leave empty to use SMTP/PHP mail().
    // mail_from must be a verified Brevo sender / authenticated domain.
    // With Brevo, authentication is handled by your Brevo-authenticated
    // domain (DKIM/SPF/DMARC set up in Brevo), so the in-app Sending
    // domains (DKIM) page is optional and is not used for Brevo mail; it
    // only signs mail sent through SMTP or PHP mail().
    'brevo_api_key' => '',

    // ---- Cron / limits --------------------------------------------------
    // Long random secret (32+ chars). Required for cron.php (empty = cron
    // always 403) and also used as the HMAC secret for provider-signing
    // sessions, so set it even if you think you do not need cron. Prefer
    // CLI cron so the key never appears in a URL/access log.
    'cron_key' => 'CHANGE_ME_LONG_RANDOM',
    // App-level PDF size cap. PHP's own upload_max_filesize/post_max_size
    // must be HIGHER than this or uploads fail before the app sees them
    // (set them in .user.ini / MultiPHP INI Editor; see README-INSTALL.md).
    'max_upload_mb' => 20,
    'token_days' => 14, // default signing-link lifetime in days; per envelope it is
                        // max(this, deadline_days) unless the create call sets token_days,
                        // so a link never expires before the envelope deadline
    'api_rate_limit_per_10min' => 600, // API requests per key per 10 minutes
    // TEST/DEBUG ONLY: append outgoing mail to this file instead of
    // sending. Leave empty in production — one-time codes and signing
    // links would be readable in the file. If you must use it, put the
    // file outside public_html.
    'mail_log_file' => '',

    // ---- PAdES seal (optional, off by default) --------------------------
    // '' = off | 'self_signed' | 'pkcs12' | 'pem'.
    // Self-signed = tamper-evidence only, NOT trusted in Adobe. Trusted
    // display needs a paid, identity-vetted CA document-signing cert
    // (PKCS#12) stored OUTSIDE public_html. A private key on shared
    // hosting has no HSM custody: anyone with file access can use it.
    'seal_mode' => '',
    // 'pem' mode: cert + key (+ optional chain) PEM files.
    // 'self_signed' mode: BOTH paths are required; the key/cert are
    // generated there on first use, so the folder must be writable by PHP
    // and should be outside public_html. Reusing the same files keeps the
    // same seal identity across envelopes.
    'seal_cert_file' => '',   // e.g. '/home/cpaneluser/hankosign-seal.crt'
    'seal_key_file' => '',    // e.g. '/home/cpaneluser/hankosign-seal.key'
    'seal_chain_file' => '',
    'seal_key_password' => '', // if the PEM key is encrypted
    // 'pkcs12' mode: CA-issued .p12 outside public_html + its password.
    'seal_pkcs12_file' => '',
    'seal_pkcs12_password' => '',
    // Self-signed certificate identity (ignored in pkcs12/pem modes).
    'seal_cn' => '', // blank = organisation name + Seal
    'seal_org' => '', // blank = organisation name
    'seal_country' => 'AU', // 2-letter country code
    'seal_email' => '',
    'seal_days' => 1095,        // self-signed cert validity in days
    'seal_key_type' => 'rsa',   // rsa | ec
    'seal_key_bits' => 2048,    // RSA key size (ignored for ec)
    // RFC 3161 timestamp authority for PAdES B-T (optional).
    'seal_tsa_url' => '',
    'seal_tsa_user' => '',
    'seal_tsa_pass' => '',
    'seal_tsa_required' => false, // true = fail sealing if TSA is unreachable

    // ---- SSO / OIDC (optional) ------------------------------------------
    // Needs an IdP tenant (Google/Entra/Okta/generic OIDC); code alone
    // creates no identity provider. Register this exact redirect URI at
    // the IdP: https://example.com/sign/index.php?page=oidc_callback
    // (your app_url + /index.php?page=oidc_callback).
    'oidc_issuer' => '',      // e.g. https://accounts.google.com
    'oidc_client_id' => '',
    'oidc_client_secret' => '',
    'oidc_allowed_domains' => '', // comma list, empty = any verified email
    // true = SSO-only login. Only enable AFTER SSO login is tested
    // working, or you lock everyone out (recovery: edit this file back).
    'oidc_disable_password' => false,

    // ---- Qualified/provider signing (optional, OFF by default) ----------
    // QES needs a QTSP account, a qualified cert in the signer's name and
    // identity proofing; code alone cannot create qualified status.
    // 'mock' completes the flow locally for testing only — never in prod.
    'provider' => '',         // '' | 'mock' | 'eideasy' | 'csc'
    'provider_client_id' => '', // eID Easy / CSC client (service) ID
    'provider_api_key' => '',   // eID Easy secret / CSC client secret
    'provider_session_secret' => '', // empty = random secret generated + stored
    'allow_private_webhooks' => false, // true only for trusted LAN webhook targets (SSRF risk)
    'provider_api_url' => '',   // empty = provider default (eID Easy);
                                // CSC: your QTSP's CSC API base URL

    // ---- v5: TOTP encryption at rest ------------------------------------
    // 32 random bytes base64: php -r "echo base64_encode(random_bytes(32)),PHP_EOL;"
    // Keep config.php 600/outside public_html; back this key up separately
    // from database backups. Losing it = admin must reset each user's 2FA.
    // Env HANKOSIGN_TOTP_ENCRYPTION_KEY overrides (key fully outside web root).
    'totp_encryption_key' => '',
    'totp_encryption_key_previous' => '', // only during key rotation

    // ---- v5: PAdES B-LT / B-LTA (needs seal_mode; B-T needs seal_tsa_url)
    // Evidence structure only: Adobe trust still needs a paid CA cert chain,
    // OCSP/CRL from that CA and a TSA. Self-signed stays identity-unknown.
    'seal_pades_lt' => false,
    'seal_ocsp_url' => '', // https responder URL or 'auto' (cert AIA)
    'seal_crl_url' => '',  // https CRL URL or 'auto' (cert CDP)
    'seal_ocsp_file' => '', 'seal_crl_file' => '', // supplied evidence files
    'seal_revocation_required' => true,
    'seal_archive_timestamp' => false, // B-LTA DocTimeStamp via seal_tsa_url
    'seal_allowed_revocation_hosts' => '', // comma list pin, optional

    // ---- v5: SAML 2.0 SSO (register SP at your IdP first) ---------------
    // entityID default app_url; ACS default app_url/index.php?page=saml_acs;
    // metadata at index.php?page=saml_metadata. Paste IdP cert (file preferred).
    'saml_idp_entity_id' => '', 'saml_idp_sso_url' => '',
    'saml_idp_cert_pem' => '', 'saml_idp_cert_file' => '',
    'saml_sp_entity_id' => '', 'saml_sp_acs_url' => '', 'saml_name_id_format' => '',
    'saml_require_assertion_signature' => true,
    'saml_require_response_signature' => false,
    'saml_allow_idp_initiated' => false,
    'saml_allowed_domains' => '', 'saml_clock_skew' => 180,
    'saml_sp_private_key_file' => '', 'saml_sp_private_key_passphrase' => '',
    'saml_sp_cert_file' => '', 'saml_sign_authn_request' => '',
    'saml_disable_password' => false, // only after a real IdP login works

    // ---- v5: cloud backup (S3-compatible or WebDAV, encrypted) ----------
    // Needs a storage account/bucket + keys. Key loss = backup loss; store
    // backup_encryption_key in a password manager, not only on this server.
    'backup_enabled' => false, 'backup_driver' => 's3', // s3|webdav
    'backup_prefix' => 'hankosign/', 'backup_encryption_key' => '', // base64:...
    'backup_include_config' => false, 'backup_max_bytes' => 209715200,
    'backup_interval_days' => 0, 'backup_keep' => 8, // cron schedule/retention
    's3_endpoint' => '', 's3_region' => 'us-east-1', 's3_bucket' => '',
    's3_access_key' => '', 's3_secret_key' => '', 's3_session_token' => '',
    's3_style' => 'auto',
    'webdav_url' => '', 'webdav_user' => '', 'webdav_pass' => '',

    // ---- v5: SMS OTP / ID verification (provider accounts, paid) --------
    // mock providers are TEST ONLY, never production.
    'sms_enabled' => false, 'require_sms' => false,
    'sms_provider' => 'twilio', 'sms_api_base' => 'https://api.twilio.com',
    'sms_account_sid' => '', 'sms_auth_token' => '', 'sms_from' => '',
    'sms_code_pepper' => '', // empty = cron_key
    'idv_enabled' => false, 'require_idv' => false,
    'idv_provider' => 'generic', 'idv_api_base' => '', 'idv_api_key' => '',
    'idv_webhook_secret' => '', 'idv_return_url' => '', 'idv_webhook_url' => '',

    // ---- v6: webhook secrets, sessions, DKIM, SBOM/update, service tests --
    // Encryption keys: base64 of 32 random bytes, config 600/outside web root,
    // backed up separately from DB backups. Env overrides exist per key.
    'webhook_encryption_key' => '', 'webhook_encryption_key_previous' => '',
    'session_registry_enforce' => true, // false = grace period after upgrade
    'session_registry_ttl_seconds' => 2592000, // absolute 30-day cap
    'dkim_enabled' => true, 'dkim_encryption_key' => '',
    'dkim_encryption_key_previous' => '', 'dkim_allow_plaintext_key' => false,
    'dkim_spf_include' => '', 'dkim_dmarc_rua' => '',
    'app_version' => '6.1.2',
    // Legacy update feed: superseded by GitHub Releases below. Leave ''
    // (off, no phone-home); only set it if you already run a signed feed.
    'update_feed_url' => '',
    'update_public_key_pem' => '', 'update_public_key_file' => '',
    'update_allow_http_loopback' => false, // TEST ONLY
    // GitHub Releases auto-update (docs/AUTO-UPDATE.md), the only update
    // path. Off by default; the default source is MrAnkit007/hankosign.
    // Admin-triggered check + one-click update in Settings; daily cron
    // check emails admins; auto-apply is a separate admin toggle, off by
    // default and off whenever the setting has never been saved.
    // Related Settings defaults seeded by the installer (database
    // settings, not config keys): retention_days 0 = keep completed
    // documents forever, session_timeout_minutes 480 = 8 hours.
    'github_update_enabled' => false,
    'github_update_owner' => 'MrAnkit007', 'github_update_repo' => 'hankosign',
    'github_update_token' => '', // private repos only; keep config.php 600
    'github_update_webhook_secret' => '', // '' = webhook endpoint disabled
    'github_update_allow_prerelease' => false,
    'github_update_max_zip_mb' => 64,
    'service_test_timeout_seconds' => 10,
    'service_test_allow_http_loopback' => false,
    'service_test_allow_private_endpoints' => false, // trusted LAN only
    'seal_cert_pem' => '', 'seal_key_pem' => '',
    'force_secure_cookie' => false, // true behind TLS-terminating proxy
    'trust_proxy_https' => false, // only if proxy strips client X-Forwarded-Proto
];
