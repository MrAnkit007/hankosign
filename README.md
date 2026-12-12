<div align="center">

<img src="docs/logo.svg" alt="HankoSign logo" width="120" height="120">

# HankoSign

**DocuSign-style e-signing on the cheapest shared hosting — no VPS, no Node, no Postgres, no monthly per-seat fees.**

Self-hosted electronic signatures that run anywhere PHP runs: upload the files to cPanel, create a database, and start sending documents for signing.

[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green.svg)](LICENSE)
[![PHP 8.1+](https://img.shields.io/badge/PHP-8.1%2B-777bb4.svg)](https://www.php.net/)
[![Shared hosting](https://img.shields.io/badge/hosting-shared%20%2F%20cPanel-orange.svg)](#quick-start-under-5-minutes)
[![No Node](https://img.shields.io/badge/Node-not%20required-lightgrey.svg)](#why-hankosign)
[![Tests 385/385](https://img.shields.io/badge/tests-385%2F385%20passing-brightgreen.svg)](#testing)

</div>

> A *hanko* is the personal seal stamp used in Japan in place of a handwritten signature. HankoSign is that stamp, for the web.

## Why HankoSign

Most self-hosted e-signature tools need a VPS, Docker, Node.js and Postgres. Most businesses already pay for shared hosting that runs none of that. HankoSign is built for the hosting you already have: plain PHP and MySQL (or zero-config SQLite), upload-and-go, with the signing workflow people expect from the big SaaS tools.

|  | HankoSign | DocuSign-style SaaS | Node self-hosted tools |
|---|---|---|---|
| Hosting needed | Shared hosting / cPanel, PHP 8.1+ | None, vendor cloud | VPS or Docker, Node + Postgres |
| Cost | Your existing hosting, no per-seat fee | Per user, per month | Server rental + your time |
| Database | MySQL or SQLite | Vendor managed | Postgres |
| Signers | Unlimited, no signer account needed | Plan limits | Varies |
| Your documents | Stay on your server | Vendor cloud | Your server |
| Setup | Upload files, edit one config | Sign up | Deploy and maintain a stack |

## Features

### Signing workflow
- Envelopes with sequential and parallel signing order, approvers and copy recipients
- 9 field types: signature, initials, date, name, text, number, checkbox, dropdown, radio
- Required and optional fields with validation, drawn or typed signatures
- Templates with roles, send-to-many, copy to draft, correct signer email
- Decline with reason, void, deadlines, manual and automatic reminders
- Signer access codes and emailed one-time codes, consent recording
- Multi-document envelopes (up to 10 documents) and Word .docx envelopes
- No account needed for signers; mobile-friendly signing pages, dark and light mode

### Trust and evidence
- Hash-chained audit trail and audit certificate PDF for every envelope
- PAdES-style PDF seal: B-B, B-T with RFC 3161 timestamp, B-LT/B-LTA evidence embedding
- Public verify page: check a signed PDF by hash or upload, tampering is detected
- Part 11 mode: identity-confirmed accounts, password re-entry at signing, meaning of signature, audit export, retention lock
- Qualified-signature (QES) provider interface, config-gated, for QTSP-backed signing

### Accounts and security
- Member accounts with per-user isolation, teams, admin sees all
- TOTP two-factor authentication with replay protection, encrypted secrets at rest
- SSO via OIDC (Google, Entra, Okta, generic) and SAML, password login can be disabled
- Session listing and revocation, login lockout, CSRF, rate limits, security headers
- Signer-data export and erasure, retention and scheduled deletion

### Integrations and operations
- REST API with hashed, scoped keys, idempotency keys and an OpenAPI description
- HMAC-signed webhooks with delivery log, retries, resend and secret rotation
- Branding with logo, sending-domain DKIM signing with DNS record helper
- Encrypted backup and restore to S3-compatible storage or WebDAV
- SMS one-time-code and ID-verification provider interfaces, config-gated
- SBOM export (CycloneDX and SPDX) and signed-manifest update checking, off by default
- Service connection tests for MySQL, SMTP, S3, WebDAV, SAML, SMS, IDV and CA/timestamp
- Cron jobs for reminders, expiry, webhook retries, retention and backups

## Screenshots

![HankoSign landing page](docs/screenshots/landing.png)

![HankoSign dashboard](docs/screenshots/dashboard.png)

![Signing a document](docs/screenshots/sign.png)

![Setup wizard host requirements report](docs/screenshots/installer.png)

## Host requirements

Check any host before committing: upload the files and open `install.php?check=1` for a full pass/warn/fail report with exact cPanel fix instructions. Nothing is installed in check mode.

| Requirement | Needed |
|---|---|
| PHP | 8.1 or newer |
| PHP extensions | pdo, pdo_mysql (MySQL) or pdo_sqlite (SQLite), openssl, mbstring, fileinfo, zip, gd, json, dom, xml |
| Database | MySQL 5.7+ / MariaDB 10.3+, or SQLite zero-config |
| Hosting | Shared hosting / cPanel with Apache or LiteSpeed, writable storage folder |
| Upload limits | upload_max_filesize 20 MB recommended, post_max_size at least as large, memory_limit 256 MB recommended |
| HTTPS | Required for live use (free via cPanel AutoSSL) |
| Email | PHP mail() or an SMTP mailbox on your domain |
| Cron | A cron job every 15 minutes for reminders, expiry and backups |
| Optional | curl, intl, imagick or Ghostscript (PDF thumbnails), LibreOffice (Word fidelity) |

Missing extensions or low limits are usually fixable in cPanel under **Select PHP Version** and **MultiPHP INI Editor**; the installer report tells you exactly where.

## Quick start (under 5 minutes)

1. Download this repository as a ZIP, or clone it, and upload the contents to a folder in your hosting account, for example `public_html/sign/`.
2. Open `https://your-domain/sign/install.php` in your browser.
3. Follow the setup wizard: host requirements report, database (MySQL details from cPanel, or zero-config SQLite, with a connection test), site name and URL, admin console account, email/SMTP with a send-test button, and extras. Cron and encryption keys are generated for you.
4. Click **Install**. The wizard writes `config.php` (permissions 600), creates the tables and admin account, and shows your exact cPanel cron command.
5. Delete `install.php` (the wizard offers a self-delete button), add the cron job, then log in and send your first envelope.

No manual config editing needed. Manual installation from `config.sample.php` is still supported and documented in [README-INSTALL.md](README-INSTALL.md), along with storage outside `public_html`, upload limits, SMTP, SSO and seal certificates. A pre-launch checklist for real hosting is in [docs/LIVE-TEST-CHECKLIST.md](docs/LIVE-TEST-CHECKLIST.md).

### Cron

Add a cPanel cron job every 15 minutes, using your host's PHP path:

```text
/usr/local/bin/ea-php83 /home/cpaneluser/public_html/sign/cron.php 'YOUR_CRON_KEY'
```

Cron sends reminders, expires envelopes, retries webhooks, prunes thumbnails and sessions, applies retention and runs scheduled backups.

## How it works

```mermaid
flowchart LR
    A[Sender uploads PDF or Word doc] --> B[Place fields, add signers]
    B --> C[Signing links by email]
    C --> D[Signer opens link, no account]
    D --> E[Consent, access code or OTP if set]
    E --> F[Sign fields, drawn or typed]
    F --> G[Next signer group notified]
    G --> C
    F --> H[All signed: seal PDF, audit certificate]
    H --> I[Everyone gets signed copy]
    H --> J[Public verify page]
```

Everything runs in request/response PHP: no daemon, no queue worker, no build step. State lives in MySQL or SQLite, files in a protected storage folder, and cron handles anything time-based.

## Configuration

All configuration is in `config.php`, copied from `config.sample.php` and commented inline. The essentials:

| Key | Purpose |
|---|---|
| `db_driver`, `db_host`, `db_name`, `db_user`, `db_pass` | MySQL connection, or `sqlite` with `db_path` |
| `storage_dir` | Uploaded and signed files; best outside `public_html` |
| `app_url` | Public base URL used in emailed signing links |
| `mail_from`, `smtp_*` | PHP `mail()` or SMTP sending |
| `cron_key` | Long random secret required by `cron.php` |

Optional blocks cover the PDF seal certificate and timestamp service, OIDC and SAML SSO, backup storage, SMS and ID-verification providers, and update checking. Every external service is off until you configure it.

## Security

- Keep `config.php` out of version control, permissions 600, and change every placeholder secret.
- Serve over HTTPS only; signing links and one-time codes travel by email.
- Prefer storage outside `public_html`; on nginx this is mandatory because `.htaccess` is ignored.
- Back up the database and storage folder together; test a restore before you need it.
- Found a vulnerability? Please report it privately first, see [SECURITY.md](SECURITY.md).

## Honest limits

- This records simple electronic signatures and is **not legal advice**. Whether a signature is enforceable for your document and jurisdiction is your call to verify.
- The default PDF seal is self-signed: it proves tamper-evidence, not trusted identity. Adobe-trusted display needs a paid, identity-vetted document-signing certificate, and qualified signatures (QES/eIDAS) need a Qualified Trust Service Provider account. Full FDA 21 CFR Part 11 compliance is organisational validation, SOPs and training, not software alone.
- Live services need your own accounts: SMTP or DKIM-verified domain, SSO identity provider, cloud backup storage, SMS and ID-verification providers, certificate authority and timestamp service. Connection testers and mock-tested flows are built in; live proof happens on your hosting.
- Word conversion without LibreOffice on the host is a pure-PHP converter: content and basic formatting carry over, complex layouts will not be pixel-identical.
- Feature parity with large SaaS platforms is broad but not identical; the file-by-file mapping in [docs/MAPPING.md](docs/MAPPING.md) names what is mapped, partial or not portable.

## Testing

The end-to-end suite in [tests/test-e2e.py](tests/test-e2e.py) drives a real PHP server and SQLite database through the full signing loop and the security edge cases: **385/385 checks passing**, locally and on a fresh cloud VM. It covers illegal state transitions, member isolation, token and OTP abuse, hostile PDFs, seal verification and tamper rejection, mock SSO, SAML, backup, SMS and ID-verification providers. See [docs/REPORT.md](docs/REPORT.md) and [docs/QA-PLAYBOOK.md](docs/QA-PLAYBOOK.md).

## FAQ

**Do signers need an account?**
No. They open the emailed link, pass any access code or one-time code you set, consent, and sign.

**Does it really run on cheap shared hosting?**
Yes. PHP 8.1+ and MySQL or SQLite, no Node, no Postgres, no daemon, no build step. If your host runs WordPress, it can run HankoSign.

**Can I use my own domain and branding?**
Yes, install it on your domain or subdomain, set your organisation name and logo, and sign outgoing mail with DKIM from your domain.

**Is there an API?**
Yes, a REST API with scoped keys and idempotency, plus HMAC-signed webhooks for envelope events.

**What does it cost?**
The software is MIT licensed and free. You pay only for hosting you likely already have, plus any optional external services you choose to connect.

## Roadmap

- Live-hosting verification guide with community-tested host notes
- Nonce-based Content Security Policy to remove inline script and style
- More field types and prepare-canvas polish
- Additional qualified-signature and ID-verification provider adapters

## Contributing

Issues and pull requests are welcome. Please include your PHP version, hosting type and steps to reproduce for bugs, and run the end-to-end suite before submitting changes. Never commit `config.php`, keys or real signed documents.

## Support

If HankoSign saves you a per-seat subscription, star the repository so other shared-hosting users can find it, and share it with anyone paying monthly just to collect signatures.

## Licence

MIT, see [LICENSE](LICENSE). Bundled libraries keep their own licences: FPDF and FPDI, see [NOTICE.md](NOTICE.md).

## Credits

HankoSign is an independent PHP implementation for shared hosting, informed by the source code and feature set of [SignuDoc](https://github.com/NYLLON-SOFTWARE/SignuDoc) by Nyllon Software, MIT licensed. It is not affiliated with or endorsed by that project, or by DocuSign, Inc. PDF generation uses [FPDF](http://www.fpdf.org/) and [FPDI](https://www.setasign.com/products/fpdi/about/) by Setasign.

---

*Keywords: self-hosted DocuSign alternative, PHP e-signature, electronic signature software, shared hosting, cPanel, document signing, PDF signing, PAdES, open source e-sign.*
