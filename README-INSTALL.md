# Installing HankoSign

Easiest: upload the files, open `install.php` in your browser, and follow the setup wizard (host requirements, database, site, admin account, email/SMTP test, extras, install). To test a host first without installing, open `install.php?check=1`. Delete `install.php` after setup. The manual method below remains supported.

# HankoSign on normal shared web hosting (PHP port v6)

An independent PHP port informed by the MIT-licensed HankoSign source
(see NOTICE.md for credits). Runs on ordinary
cPanel-style shared hosting: **PHP + MySQL/SQLite + Apache, no Node, no
Postgres, no daemon.** Upload the files and go.

v3 adds over v2: dashboard search/status filter/cards with waiting-on,
prepare step (multi-page PDF preview, click/drag-to-place fields), review
step, edit-signers for drafts, approver role, teams, templates delete +
send-to-many, static legal/contact pages, landing page, optional public
sign-up, profile + saved signature, two-step verification (TOTP), login
lockout + session timeout, Part 11 mode (below), download tokens with
renewal, webhook deliveries log/resend/test ping/rotate secret with
cron retries (up to 5, backoff), signer-data export (CSV/JSON) + erasure,
admin audit log + audit CSV export, email test send, retention setting +
scheduled deletion with grace/cancel, expanded API v1 (me, list, events,
files, remind, void, send, templates, template envelope, uploads,
webhook deliveries, delete, openapi.json), dark/light theme toggle,
inline SVG icons, and server-side state-machine guards (illegal
transitions such as voiding a completed envelope are rejected).

Core from v2: signing-order groups (parallel within, sequential between),
all 9 field types with validation, templates with roles, decline/void/
copy/correct-email/reminders/deadlines, copy recipients, access code +
emailed one-time code, branding, member accounts, hashed API keys,
HMAC webhooks, hash-chained audit, audit certificate, verify page.
Signers sign without an account (typed/drawn) unless Part 11 mode is on.

## Requirements

- PHP **8.1+** (8.2/8.3 fine; set it in cPanel **MultiPHP Manager**).
  Extensions: `pdo_mysql` (or `pdo_sqlite` for the trial), `openssl`,
  `mbstring`, `fileinfo`, `zlib`; `gd` recommended (signature/logo image
  handling in the bundled PDF library); `curl` optional but recommended
  (SSO/OIDC, provider signing and the seal timestamp use it when present,
  PHP streams otherwise — either way outbound HTTPS must be allowed, and
  webhooks need `allow_url_fopen`).
- Apache 2.4 (2.2 also works) or LiteSpeed with `.htaccess` allowed
  (`AllowOverride` not `None`). **nginx ignores `.htaccess`** — on nginx
  you must keep `storage_dir` (and the SQLite `db_path`, seal keys and
  `config.php` secrets) outside the web root and add server-level deny
  rules for every `.php` file except `index.php`/`api.php`/`cron.php`.
- HTTPS strongly recommended (cPanel **SSL/TLS Status** / AutoSSL):
  signing links and one-time codes travel by email.
- Writable `storage/` folder. Permissions: folders 755 (775 only if your
  host's PHP user requires group write), files 644, `config.php` 600.
  Never 777.
- Optional: MySQL database, SMTP mailbox, cPanel Cron Jobs.

### PHP settings (`.user.ini`)

Most shared hosts run PHP-FPM/CGI, where `php_flag` in `.htaccess` causes
a 500 error (the shipped `.htaccess` guards it to mod_php only). Set PHP
options in cPanel **MultiPHP INI Editor**, or a `.user.ini` file next to
`index.php`:

```ini
display_errors = Off
log_errors = On
upload_max_filesize = 25M
post_max_size = 27M
memory_limit = 256M
max_execution_time = 120
```

`upload_max_filesize`/`post_max_size` must exceed `max_upload_mb` in
`config.php` (default 20) or PDF uploads fail before the app sees them —
many hosts default to 2M/8M. Note `.user.ini` changes can take a few
minutes to apply (PHP-FPM `user_ini.cache_ttl`).

## Install

1. cPanel -> **MySQL Databases**: create database + user and add the user
   to the database. ALL PRIVILEGES is easiest; the minimum is
   SELECT/INSERT/UPDATE/DELETE/CREATE/ALTER (tables and upgrade columns
   are created automatically — without CREATE/ALTER, first run and
   upgrades fail). Note the prefixed names cPanel gives you
   (`cpaneluser_hankosign` style) for `config.php`.
2. Upload the v6 zip into e.g. `public_html/sign/` and Extract. You
   should see `index.php`, `api.php`, `cron.php`, `lib.php`,
   `v3_pages.php`, `api_gaps.php`, `guards.php`, `email_templates.php`,
   `seal.php`, `oidc.php`, `provider.php`, `icons.php`, `theme.css`,
   `fonts/` (bundled signature fonts — required for typed-signature
   styles), `assets/` (bundled PDF.js document renderer, signing script,
   field editor and recipient rows — required, no CDN is used),
   `brand/` (logo and touch-icon assets), `vendor/`, `storage/`, `config.sample.php`, `README-INSTALL.md`,
   `NOTICE.md` — and the hidden `.htaccess` plus `storage/.htaccess`
   (cPanel File Manager: Settings -> **Show Hidden Files**; if the
   `.htaccess` files did not extract, re-upload them — they are what
   keeps `config.php`, the libraries and `storage/` off the web).
3. Copy `config.sample.php` to `config.php` (permissions 600); edit DB
   details, `app_url` (your real `https://...` URL, no trailing slash),
   `mail_from`, and a long random `cron_key` — change every placeholder.
   Best: `storage_dir` outside `public_html` (create the folder first);
   for SQLite move `db_path` with it.
4. **Verify the deny rules** in a private/incognito window — each of
   these must return **403 Forbidden**, not a page or a download:
   `.../sign/storage/`, `.../sign/config.php`, `.../sign/lib.php`,
   `.../sign/vendor/`. If any loads, `.htaccess` is not being honoured:
   stop, move storage outside the web root, and ask the host about
   `AllowOverride` (or add the nginx rules above).
5. Visit the site -> **First-time setup** -> create admin.
6. Settings: organisation, branding, retention, sign-up, Part 11, email
   test. People: add members, roles, disable, confirm identity (Part 11).
7. Test: create an envelope, sign it, download signed PDF + certificate,
   check both on **Verify**.
8. Set up cron (below) and send yourself a test email before real use.

Zero-config trial: skip MySQL/config; SQLite at `storage/app.sqlite`, no
email sending, cron disabled. Fine for a look around, not for production.
Upgrading from v1/v2/v3: back up DB + storage first, replace the PHP
files, `theme.css`, `fonts/`, `assets/`, `brand/`, `.htaccess` and `vendor/`, keep your `config.php`
(check `config.sample.php` for new keys) and `storage/`; new
tables/columns are added automatically.

## Email, cron, API

- `mail_from` empty: no email, copyable links shown. Set `mail_from` (an
  address on your own domain, with SPF/DKIM in cPanel **Email
  Deliverability**) for PHP `mail()`, or `smtp_*` for SMTP
  (587+`tls` / 465+`ssl` / 25+`none`). OTP/reminders need working email;
  use the Settings email test before relying on it.
- Cron: **hourly** is recommended (webhook retries and reminders are
  time-sensitive; daily also works, just slower). cPanel -> **Cron Jobs**
  -> Once Per Hour, command (adjust user/path/PHP version):

  ```
  /usr/local/bin/ea-php83 /home/cpaneluser/public_html/sign/cron.php 'YOUR_CRON_KEY'
  ```

  (`/usr/local/bin/php` also works on many hosts.) It prints one summary
  line, e.g. `expired=0 reminded=1 webhook_retried=0 ...` — run it once
  by hand / via "Run Now" to confirm. Jobs: expiry, reminders, webhook
  retries, scheduled deletions, retention deletion (blocked in Part 11
  mode: retention lock). Empty `cron_key` in config = cron always 403.
  A URL cron (`https://.../sign/cron.php?key=...`) also works but puts
  the key in access logs; prefer CLI, and if you use CLI only you can
  uncomment the cron deny block in `.htaccess`.
- API: keys under **API keys** (shown once, hashed at rest).
  `GET api.php?action=openapi` documents the surface. Bearer or
  `X-Api-Key` auth. Webhooks: Settings or **Webhooks** page (endpoint,
  secret rotation, test ping, deliveries, resend); `X-Signature:
  sha256=HMAC` over the JSON body.

## Formats

- Signers: `group | Name | email | role | access code | kind` per line
  (kind = signer or approver; access code/kind optional).
- Fields: `signer#; type; label; page; x%; y%; required 1/0; options`.
  Or use the Prepare step to click/drag fields on the PDF preview.
- Copy recipients: `Name | email` per line.
- Templates: save from an envelope; reuse or send-to-many
  (`Title | Name | Email` rows for the first role).

## PAdES seal, SSO, qualified signatures, Part 11 — honest framing

These are not "impossible to port"; the **code** ports, the **trust/legal
status** comes from outside parties:

- **PAdES seal**: if enabled in config (`seal_mode` = `self_signed`, `pkcs12` or `pem`), the completed
  PDF gets a cryptographic PDF signature (PAdES-B-B style; B-T with a
  configured RFC 3161 timestamp URL, `seal_tsa_url`). With the
  built-in self-signed certificate this proves tamper-evidence only —
  Adobe and other readers will not show it as trusted. Trusted display
  requires a paid, identity-vetted document-signing certificate chaining
  to a trusted root (e.g. Adobe AATL), supplied as a PKCS#12 file
  (`seal_pkcs12_file`, `seal_pkcs12_password`) stored **outside** `public_html`.
  A private key on shared hosting has no HSM custody; anyone with
  hosting/file access can use it.
- **SSO (OIDC)**: generic OpenID Connect login (Google/Entra/Okta/any
  OIDC issuer) via `oidc_*` config: issuer + client ID/secret + redirect
  URI registered at your identity provider; accounts link by verified
  email; password login can be disabled (`oidc_disable_password`).
  Code alone creates no identity provider; you need an IdP tenant.
  SAML is not included (needs xmlsec tooling not reliably available on
  shared hosting).
- **Qualified signatures (QES/eIDAS)**: provider integration hooks
  (`provider_*` config) are off by default. Qualified status is legal,
  not technical: it requires a Qualified Trust Service Provider, a
  qualified certificate in the signer's name, a QSCD/HSM and identity
  proofing, paid per signature. No code on shared hosting can
  self-create QES.
- **Part 11 mode**: software features are included (own
  identity-confirmed accounts, password re-entry at signing, signature
  meaning in the audit record, audit CSV export, retention lock,
  session timeout/lockout). Full 21 CFR Part 11 compliance is
  organisational validation, SOPs, training and certification by the
  deploying organisation — software alone does not make an install
  compliant (the original HankoSign says the same).

## Known limits

- Simple electronic signature record by default; not legal advice; not
  for wills, court matters, or regulated use without your own validation.
- Free FPDI cannot import some PDFs (compressed xref/object streams,
  encrypted); fallback signed summary records the original hash.
- No multi-document/Word envelopes, automatic cloud backups, SMS/ID
  verification. Reminder/correct-email issues a fresh link; old link dies.
- `mail_log_file` config is test/debug only. Leave empty in production.
- Back up database **and** storage together.

## Troubleshooting

- **500 error on every page right after upload**: usually `.htaccess`
  (host disallows a directive / `AllowOverride` too restrictive) or the
  wrong PHP version. Check cPanel **Errors** / `error_log` in the install
  folder. Temporarily rename `.htaccess` to confirm — but do not leave it
  renamed: `config.php` and `storage/` would be web-readable. Ask the
  host to allow `.htaccess` overrides instead. (Older versions shipped an
  unguarded `php_flag` line that 500s on PHP-FPM/CGI; v4 guards it.)
- **Blank page**: `display_errors` is off (correct for production) — read
  `error_log`. Common causes: missing PHP extension, DB credentials,
  unwritable `storage/`.
- **"PDF is too large" / upload silently fails** for files under
  `max_upload_mb`: raise `upload_max_filesize`/`post_max_size` in
  `.user.ini` (above), then wait a few minutes for FPM to pick it up.
- **Database connection error**: check the cPanel-prefixed DB/user names,
  that the user was added to the database with privileges, and try
  `db_host` = `127.0.0.1` if `localhost` fails (socket vs TCP).
- **Emails not arriving / in spam**: `mail_from` must be on your domain
  with SPF/DKIM (cPanel **Email Deliverability**); prefer SMTP with a
  real mailbox over PHP `mail()`; check the Settings email test.
- **Cron prints `Forbidden`**: `cron_key` in the command does not match
  `config.php` (or is empty). Quote the key in the cron command.
- **Signing links point at the wrong domain**: set `app_url` in
  `config.php` to the real public URL (auto-detection trusts the Host
  header and does not work from cron).
- **SSO redirect error**: the redirect URI registered at the IdP must
  match exactly: `<app_url>/index.php?page=oidc_callback`.
- **Seal not applied**: check the envelope audit trail for
  `pades_seal_failed`; in `self_signed` mode both `seal_cert_file` and
  `seal_key_file` paths are required and their folder must be writable.
- **SQLite "readonly"/locked errors**: `storage/` (and the DB file) must
  be writable by PHP; for anything beyond a trial, switch to MySQL.

## Security notes

Prepared statements, CSRF tokens, `password_hash`, hashed expiring
tokens, upload checks, random stored filenames, output escaping,
access-code/OTP hashed at rest, TOTP 2FA, login lockout. The shipped
`.htaccess` denies every non-entry-point PHP file, `storage/`, `vendor/`,
dotfiles and sensitive extensions (SQLite/log/key/backup files), disables
directory listing, and sets `nosniff` / `no-referrer` / HSTS-on-HTTPS /
no-store-on-PHP headers where `mod_headers` is available. Framing/CSP
headers are intentionally not blanket-set there (embed signing is framed
by allow-listed origins; the UI uses inline script/style). Keep
`config.php` (600) and any seal PKCS#12 private, outside `public_html`
if possible, use HTTPS (a commented force-HTTPS block is in `.htaccess`
once a certificate is installed), and back up database + storage
together — there is no automatic cloud backup.


## v5 additions

- State-transition guards wired into web/API/cron mutation paths; TOTP
  codes are single-use (replay store) and secrets can be encrypted at rest
  with `totp_encryption_key` (existing plaintext secrets migrate on use/cron
  once a key is set).
- Multi-document envelopes (up to 10 PDFs/.docx), fields carry a document
  number, signed output merges all documents with a per-document SHA-256
  manifest in the audit trail/certificate. Word `.docx` converts via
  LibreOffice when the host provides it, else a pure-PHP converter with
  basic formatting; legacy `.doc` is rejected with a clear message.
- Server thumbnails on the envelope page (Imagick/Ghostscript when present,
  styled placeholder otherwise), served only to users who can access the
  envelope.
- SAML 2.0 SSO (pure PHP, no xmlsec) alongside OIDC; register the SP
  metadata (`index.php?page=saml_metadata`) at your IdP. Encrypted
  assertions and Single Logout are not supported.
- PAdES B-LT/B-LTA evidence (DSS + archive timestamp) when
  `seal_pades_lt` is on; trust still depends on your CA/OCSP/CRL/TSA.
- Encrypted cloud backup/restore to S3-compatible storage or WebDAV from
  the Backup page or cron (`backup_interval_days`); restore always goes to
  a staging folder with hash verification and a dry-run option.
- Optional SMS one-time codes and ID-verification gate before signing
  (`require_sms` / `require_idv`); both need paid provider accounts.


## v6 additions

- **Sessions**: every login is registered (hashed session id only); Profile
  lists your sessions and can revoke one or all others; People (admin) can
  revoke all sessions per user. Upgrading signs existing sessions out once
  unless `session_registry_enforce` is set false for a grace period.
- **Webhook secrets encrypted at rest** when `webhook_encryption_key` (or the
  TOTP key) is set; Settings has a one-click migration for existing secrets.
  Secrets are shown once at creation/rotation, never again.
- **Sending domains (DKIM)**: admin page generates the keypair (private key
  encrypted at rest), shows DKIM/SPF/DMARC DNS records to publish, verifies
  DNS, then signs outgoing mail (SMTP path preferred; host `mail()` footers
  can break signatures).
- **SBOM + updates**: Settings downloads a CycloneDX/SPDX SBOM. Update
  checking is OFF unless `update_feed_url` + a public key are configured;
  only signature-verified manifests offer a download, and code is never
  auto-applied — you download, verify SHA-256, and upload manually.
- **Service tests**: admin page probes MySQL, SMTP, S3, WebDAV, SAML
  metadata, SMS, IDV and CA/TSA config with pass/fail diagnosis before you
  rely on them. Each live service still needs its own real account/keys.
