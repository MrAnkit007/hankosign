# HankoSign shared-hosting port v6 — report

Date: 12 Dec 2026. User: "Fix the remaining bits" (the v5 remaining list:
SBOM/update checking, sending-domain/DKIM UI, session listing/revocation,
webhook secrets at rest, ZAP, live services needing real accounts).
Method: 5-worker agent swarm (disjoint new modules) + coordinator wiring
into lib/index/v3_pages/api_gaps/api/cron/.htaccess/.user.ini/config/README,
integration tests, ZAP baseline on Colab. v1–v5 untouched. No paid
services, no account creation, no public deploy, no GitHub push, no
contacting anyone. Dev tools are not in the zip.

## Test evidence

- `test-e2e-v6.py`: **375/375 locally and 375/375 on a fresh Colab VM**
  (`colab_test_v6.py`, `colab-test-v6.log`, COLAB V6 TEST DONE PASS),
  PHP built-in server + SQLite, zero PHP warnings/fatals in server log.
- Standalone v6 module suites (also run inside the e2e): SBOM/update 40,
  DKIM 107, sessions/secrets 87, service tests 89 — 323 checks, 0 failed.
  Plus the v5 suites (458) still green inside the e2e.
- `php -l` clean on all app PHP incl. vendor. Zip secret scan: 0 hits.
- Package: `hankosign-shared-hosting-v6.zip`, 445 KB, 100 files,
  no config/secrets/storage data/keys/dev tools.

## Each remaining bit: fixed / partial / external

1. **SBOM — FIXED.** `v6_sbom_update.php`: CycloneDX 1.5 + SPDX 2.3 JSON
   generated from the installed tree (app + vendor file hashes, licences
   detected, composer.lock parsed when present), admin download in
   Settings (`?page=sbom_download&format=cyclonedx|spdx`, admin-only).
   Never includes config.php/.env/keys/storage. Licence detection is
   pattern best-effort (NOASSERTION needs human review); code files only,
   not PHP extensions/OS/DB.
2. **Update checking — FIXED, off by default.** No phone-home:
   `update_feed_url` empty = disabled, fetcher never called (tested).
   When configured, admin-triggered check fetches a JSON manifest and
   verifies its signature (Ed25519 via libsodium or bundled pure-PHP
   RFC 8032 verifier — PHP openssl_verify cannot do Ed25519; RSA/EC via
   openssl) against the configured public key. Tampered/unsigned/
   wrong-key/no-key manifests are `untrusted` and offer no download.
   SSRF-guarded (https, private-IP/redirect checks). Code is never
   auto-downloaded or applied: admin downloads, verifies SHA-256,
   uploads manually. A real signed feed still needs a publisher keypair
   and hosting — that part is external by design.
3. **Sending-domain/DKIM UI — FIXED as code, DNS live-untested.**
   `v6_dkim.php` + admin `?page=sending_domains`: add domain, RSA-2048
   keypair generated, private key AES-256-GCM encrypted at rest (add is
   refused with no encryption key unless plaintext is explicitly opted
   in and flagged), DKIM/SPF/DMARC DNS records shown with copy buttons,
   Verify checks live DNS (`dns_get_record`; mock-resolver tested),
   status pending/verified/failed/disabled. Verified domains sign
   outgoing mail in both SMTP and mail() paths (relaxed/relaxed,
   rsa-sha256, fail-open so signing-link mail is never blocked).
   Sign/verify roundtrip + tamper tests pass; no external DKIM verifier
   was available, and receiver Authentication-Results need the live
   checklist. SPF check is basic; one selector per domain; RSA only.
4. **Session listing/revocation — FIXED.** `user_sessions` registry
   (SHA-256 of session id only, truncated IP/UA, 30-day absolute cap).
   Every login path registers after `session_regenerate_id` (setup,
   password, TOTP completion, signup, OIDC, SAML, password change);
   `current_user()` enforces revocation/expiry on the next request.
   Profile lists own sessions, revoke one / all others; People (admin)
   revokes all per user; disable + admin 2FA reset revoke too; logout
   revokes; cron prunes. IDOR-tested in e2e (member cannot revoke an
   admin session; revoked session rejected next request; current
   session survives revoke-others). Upgrade note: existing sessions are
   signed out once unless `session_registry_enforce=false` grace period.
   Revocation is next-request effective, not instant push. MySQL DDL
   follows app patterns, untested live.
5. **Webhook secrets at rest — FIXED (when key configured).**
   AES-256-GCM (`webhook_encryption_key`, TOTP-key fallback, previous-key
   rotation, distinct AAD) on every write point: envelopes, api_keys,
   webhook_deliveries, settings secret, gap endpoints secret/prev_secret.
   Columns widened to VARCHAR(1024); signing decrypts at attempt time
   and fails the delivery closed if undecryptable (never signs with
   ciphertext, never sends unsigned). Settings has a one-click
   idempotent migration for existing plaintext. Secrets shown once at
   creation/rotation, never rendered after; API-key row no longer
   carries the stored secret internally in plaintext form. No key
   configured = legacy plaintext (existing installs keep working) —
   set the key, then run the migration.
6. **ZAP — RAN FOR REAL on Colab.** Sandbox still blocked (daemon up,
   Java outbound intercepted, 0 URLs — no sandbox claim). On a fresh
   Colab VM (PHP 8.3.6, OpenJDK 17, ZAP 2.16.1, seeded admin,
   unauthenticated spider + passive baseline, 11 URLs): first run
   38 alerts, 0 High, 15 Medium — all "CSP Header Not Set".
   Fixes applied: CSP + Permissions-Policy + COOP + no-referrer from
   PHP layout, `default-src 'none'` on api.php/cron.php, expose_php
   Off in .user.ini/.htaccess, theme.css nosniff/referrer in .htaccess,
   trusted-proxy/force-secure-cookie options. Re-run after fixes:
   50 alerts, 0 High; CSP-missing gone from all HTML pages (remaining
   3 are cron.php 403 path — since fixed by moving headers before the
   key check — and robots.txt/sitemap.xml 404s from the test server,
   not app pages). New Mediums are CSP `unsafe-inline` for script/style
   (12+12): the UI's inline script/style needs a nonce refactor to
   remove; that is the honest remaining ZAP item. Low: X-Powered-By
   from the test PHP (expose_php fix ships in .user.ini/.htaccess;
   php -S ignores both), theme.css nosniff (static file; .htaccess
   covers Apache), ZAP-out-of-date noise. Info: session/auth
   identification, csrf-param false positives. Expanded DAST probes
   (localhost, seeded): 157 total, 126 PASS / 21 FAIL / 10 INFO before
   fixes, no XSS/SQLi/auth/IDOR/CSRF/redirect/upload/traversal failure;
   FAILs were the header/exposure items above (exposure under php -S
   is the known .htaccess-ignored case — must 403 on Apache, checklist).
   Authenticated surface is covered by probes + e2e, not by ZAP spider.
   Logs: `swarm-v6/zap/logs/` (colab-zap.log, colab-zap-v6-fixed.log,
   zap-alerts-colab.json, dast-probes.log/json), report
   `swarm-v6/zap/zap-report.md`.
7. **Live services — readiness FIXED, live proof external.**
   No accounts were created and no money spent. Instead
   `v6_service_tests.php` + admin `?page=service_tests`: connection
   testers with pass/fail checks + diagnosis for MySQL (connect,
   version/charset, temp-table probe), SMTP (EHLO/STARTTLS/AUTH,
   optional explicit test send), S3 and WebDAV (PUT/GET/DELETE probe
   object), SAML (XXE-safe metadata parse, cert expiry, config match),
   SMS (account lookup, never sends), IDV (config + signed-webhook
   self-check), CA/TSA (cert/chain/key/PKCS#12 parse, self-signed vs
   CA diagnosis, TSA reachability). Secrets masked in all output,
   SSRF-guarded, fail-closed, every tester mock-tested pass+fail.
   `LIVE-TEST-CHECKLIST.md` now lists the exact inputs Ankit must supply
   per service (secrets into host config.php 600 only, never chat/git)
   and the order to run the testers on the real host. Live cPanel,
   MySQL, SMTP, SAML IdP, cloud, SMS, IDV, CA/TSA remain untested
   without those accounts — first live run is the real test.

## Mapping update

v6 closed the last eight named Missing rows to Partial (SBOM, update
route/panel/software-update/release-sbom, sending-domain,
session-choices, session-controls): **Mapped 15 (2.9%), Partial 450
(86.7%), Missing 1 (0.2%), Not-portable 53 (10.2%)**; mapped-or-partial
465/519 (89.6%). "Partial" still means behaviour present but simplified
— not pixel/API identical, not a 100% Vercel clone.

## Honest remaining

- CSP `unsafe-inline` (inline script/style) until a nonce refactor.
- Live everything in item 7, plus live DNS/DKIM receiver results,
  live update feed, MySQL DDL paths — all need the real host/accounts.
- DKIM: RSA-2048, relaxed/relaxed, one selector/domain, basic SPF.
- Session revocation next-request; 30-day absolute re-login cap.
- Encryption at rest protects DB-only leaks; key + DB = plaintext.
