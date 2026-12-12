# HankoSign v6 — live shared-hosting test checklist (Ankit, real cPanel)

One page. Do on a throwaway subdomain + fresh MySQL DB first. Tick, note
host/PHP version/MySQL version, screenshot failures. Nothing here was
live-tested yet: local QA used PHP 8.3 + SQLite + `php -S` (ignores
`.htaccess`), so Apache/MySQL/SMTP behaviour below is the real proof.

## 0. Before upload
- [ ] PHP 8.1+ selected (MultiPHP); extensions: pdo_mysql, openssl,
      mbstring, gd, curl, fileinfo, zip (note any missing + installer error text)
- [ ] `upload_max_filesize`/`post_max_size` ≥ 25M/27M (.user.ini or MultiPHP INI);
      `display_errors=Off` confirmed (break a page, no stack trace shown)
- [ ] HTTPS cert active; `app_url` in config.php = exact https URL, no trailing slash
- [ ] config.php from config.sample.php: every CHANGE_ME replaced, perms 600,
      `cron_key` 32+ random chars, `mail_log_file` EMPTY, `provider` not `mock`

## 1. MySQL install
- [ ] DB + user created (cPanel prefix names), user has SELECT/INSERT/UPDATE/
      DELETE/CREATE/ALTER/INDEX on that DB only
- [ ] First page load creates all tables (phpMyAdmin: users, envelopes,
      signers, fields, audit, settings, templates, api_keys, teams, …);
      reload = no error, no duplicate-table noise in error log
- [ ] Setup admin, log out/in, create envelope, sign it (below), check rows +
      audit chain in phpMyAdmin; special chars in title/name (é, ', emoji) survive
- [ ] If `db_host=localhost` fails, try `127.0.0.1` (socket vs TCP) and note which worked

## 2. .htaccess / exposure (MOST IMPORTANT — local php -S served these!)
Each must return 403 or 404 in a private browser window, NOT content:
- [ ] `/storage/` `/storage/app.sqlite` (if SQLite) `/config.php` `/lib.php`
      `/seal.php` `/vendor/` `/.htaccess` `/.user.ini` `/README-INSTALL.md`
- [ ] If any returns 200: STOP. Move `storage_dir`+`db_path` outside
      public_html, check AllowOverride/mod_rewrite with host; nginx ignores
      .htaccess entirely — storage MUST be outside web root there
- [ ] Response headers present: X-Content-Type-Options, Referrer-Policy;
      session cookie HttpOnly + SameSite + Secure (over HTTPS)

## 3. Email / SMTP
- [ ] `mail_from` on your domain; SPF + DKIM + DMARC set in cPanel Email Deliverability
- [ ] Try PHP mail() first (smtp_host empty): invite arrives, not spam, link correct
- [ ] Then SMTP (587/tls or 465/ssl, full mailbox user): invite, OTP/access-code,
      reminder, completed-copy all arrive; wrong SMTP password = visible failure, not silent
- [ ] Check a Gmail + an Outlook inbox; signing link opens on phone, no account needed

## 4. Full signing loop (phone + desktop)
- [ ] Upload PDF (also try 20MB+, corrupt, encrypted, .pdf.php — all refused cleanly)
- [ ] Send to 2 signers (sequential), access code on one; wrong code refused
- [ ] Signer draws signature on phone, completes; second signer then invited
- [ ] Signed PDF + certificate download; verify page says genuine; edit a byte
      in a copy -> verify says tampered
- [ ] Decline path, void path, expired-token page all readable, no PHP errors

## 5. Cron
- [ ] cPanel cron (CLI preferred): `php /home/USER/public_html/cron.php` every
      15–60 min, or URL cron with key; run twice = no duplicate reminders
- [ ] Reminder + expiry actually fire (short deadline test envelope);
      cron.php without/wrong key = 403

## 6. Optional integrations (only if configuring; each needs its own account)
- [ ] OIDC SSO: redirect URI registered exactly (`app_url/index.php?page=oidc_callback`),
      test login BEFORE `oidc_disable_password=true`; allowed-domains enforced
- [ ] SAML: IdP entity/SSO URL/cert in config, SP entity/ACS URL match IdP
      registration, signed-assertion requirement on, test login + bad-signature refusal.
      NOTE: check config.sample.php actually documents the saml_* keys in your zip
- [ ] S3 backup/storage: bucket private (no public read), keys least-privilege,
      backup runs + restore into a scratch install works; same config.sample check
- [ ] SMS OTP: provider keys set, test code arrives, wrong/expired code refused,
      rate limit after repeated tries; same config.sample check
- [ ] Provider/QES + seal: only with real QTSP/CA cert; self-signed = tamper-evidence
      only, Adobe will not trust it — confirm that is acceptable before relying on it

## 7. Wrap-up
- [ ] Full backup (DB export + storage folder) downloaded; restore tested once
- [ ] Error log reviewed after all above: no fatals, no leaked paths/secrets
- [ ] Record: host, PHP/MySQL versions, mail route that worked, any 200s in §2


## 8. v6 additions (run in this order on the real host)
Inputs you must supply (secrets into host config.php, perms 600, NEVER chat/git):
- [ ] Encryption keys generated + backed up separately: `webhook_encryption_key`,
      `dkim_encryption_key` (or reuse TOTP key); then Settings ->
      "Encrypt existing webhook secrets at rest", check counts, failed=0
- [ ] Sessions: log in on phone + desktop, Profile lists both; revoke phone
      from desktop, phone is signed out on next tap; People -> revoke all works
- [ ] Service tests page (admin): run each tester BEFORE relying on it —
      MySQL (cPanel DB/user, ALL PRIVILEGES, prefixed names), SMTP (mailbox
      host/port/secure/user/pass + explicit test send), S3 (private bucket,
      scoped key, endpoint/region) / WebDAV (DAV URL + app password),
      SAML (paste IdP metadata; entityID/SSO/cert must match config),
      SMS (Twilio SID/token/sender — tester never sends), IDV (provider
      base/key + webhook secret registered provider-side), CA/TSA (cert
      chain or PKCS#12, key 0600 outside public_html, TSA URL/account).
      Screenshot any FAIL diagnosis; do not paste secrets anywhere.
- [ ] Sending domains: add mail_from domain, publish DKIM/SPF/DMARC TXT
      exactly as shown, wait for DNS, Verify -> verified; send test mail to
      Gmail, check Authentication-Results: dkim=pass, spf=pass, dmarc=pass
- [ ] SBOM: Settings download CycloneDX + SPDX, confirm no config/secrets inside
- [ ] Updates: leave `update_feed_url` empty unless you have a signed feed +
      public key; if set, Check shows verified version only, download manually
- [ ] Headers on live host: CSP present on pages, no X-Powered-By,
      theme.css has nosniff; exposure URLs in section 2 all 403/404
