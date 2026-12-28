# GitHub auto-update

HankoSign can update itself from **GitHub Releases** of one configured
repository (default `MrAnkit007/hankosign`). It never pulls a branch and
never downloads code from any other host.

Default posture: **off** until enabled in `config.php`; when on, an admin
checks and installs from Settings with one click. A daily cron check
emails admins about new versions. Nothing is installed silently unless
an admin explicitly turns on auto-apply. Auto-apply is off by default,
off on new installs, and off whenever the setting has never been saved;
only an admin saving it on in Settings enables it.

This is the only update path. The older signed update feed
(`update_feed_url` in `config.php`, `v6_update_check()` in
`v6_sbom_update.php`) is legacy and superseded: leave `update_feed_url`
empty, and Settings shows one GitHub updates section, not a second
legacy-feed section. The legacy code remains only for installs that
already configured a feed, and because the GitHub updater reuses its
signature verifier.

## How an update flows

1. **Check** — `GET api.github.com/repos/<owner>/<repo>/releases/latest`
   (drafts and prereleases are excluded by GitHub; prereleases only if
   `github_update_allow_prerelease` is set). The tag must be `vX.Y.Z`
   and newer than the installed `VERSION` file.
2. **Assets** — the release must contain `hankosign-<version>.zip` and a
   checksum asset (`SHA256SUMS`). No checksum asset = no update, ever.
   Asset URLs must belong to the configured repo's releases (or its API
   asset endpoints for private repos).
3. **Verify** — the zip's SHA-256 must match `SHA256SUMS`. If
   `update_public_key_pem`/`update_public_key_file` is configured, a
   detached signature asset (`SHA256SUMS.sig`, base64 over the exact
   checksum-file bytes) must also verify (Ed25519/RSA/EC, same verifier
   as the signed update feed). Any mismatch aborts before extraction.
4. **Stage** — the zip is validated (no path traversal, absolute paths,
   symlinks, oversized payloads) and extracted to
   `storage/update/staging/`. `config.php`, `.env*`, `storage/` and
   `uploads/` entries are dropped even if present in the zip. Staged
   PHP files are syntax-checked; the staged `VERSION` must match the tag.
5. **Backup** — current code (not config/data) is zipped to
   `storage/update/backups/`, last 3 kept.
6. **Swap** — staged files are copied over the live tree
   (write-then-rename per file). Permissions are fixed: files 644,
   directories 755, `config.php` 600, `storage/` 700.
7. **Migrate + health check** — schema migrations are the existing
   idempotent `init_schema()`; a release may also ship `migrations.php`
   defining `hankosign_update_migrate(PDO)` for data migrations. Then a
   health check runs (required files, VERSION match, PHP syntax, DB
   reachable). **Any failure rolls back** from the backup, including
   deleting files the update added.
8. **Audit** — every step is written to the admin audit log
   (`github_update_*` events) and to `storage/update/state.json`.

## Setup

In `config.php` (keep it `600`, outside git):

```php
'github_update_enabled' => true,
'github_update_owner' => 'MrAnkit007',
'github_update_repo' => 'hankosign',
// Private repo only: fine-grained token with read-only Contents access
// to this one repo. Sent only to api.github.com, never across redirects.
'github_update_token' => '',
// Optional webhook secret (see below). '' disables the endpoint.
'github_update_webhook_secret' => '',
'github_update_allow_prerelease' => false,
'github_update_max_zip_mb' => 64,
// Optional but recommended: pin the release signing key. When set,
// unsigned releases are refused.
'update_public_key_file' => '/path/outside/webroot/update-public.pem',
```

Requirements: PHP zip extension, writable app directory and `storage/`,
outbound HTTPS to `api.github.com` / `github.com` /
`objects.githubusercontent.com`. The existing 15-minute cron already
drives the daily check (it self-limits to once per ~20 hours).

Admin controls (Settings → GitHub updates): **Check for updates**,
**Back up and update now** (requires re-entering the admin password),
and the **auto-apply** toggle. Checks/applies are rate-limited
(10 checks/hour, 5 applies/hour per install) and admin-only with CSRF.

## Webhook (optional)

GitHub repo → Settings → Webhooks → Add webhook:

- Payload URL: `https://your-site/github_webhook.php`
- Content type: `application/json`
- Secret: the same value as `github_update_webhook_secret`
- Events: **Releases** only

The endpoint verifies `X-Hub-Signature-256` (HMAC-SHA256, constant-time
compare) and the repository name, then only **marks** the update
available in Settings. It never downloads or applies code — a leaked
webhook secret can at most make Settings show a false "update
available" banner, which the next real check clears.

## Publishing a release

```bash
php scripts/build-release.php 6.1.0            # dist/hankosign-6.1.0.zip + dist/SHA256SUMS
php scripts/build-release.php 6.1.0 ~/keys/update-signing.pem   # + SHA256SUMS.sig
git add -A && git commit -m "Release 6.1.0"
git tag v6.1.0 && git push origin main v6.1.0
```

Then create the GitHub release from tag `v6.1.0` and attach
`dist/hankosign-6.1.0.zip`, `dist/SHA256SUMS` (and `dist/SHA256SUMS.sig`
if signed). The build script stamps the `VERSION` file and excludes
`config.php`, `.env*`, `storage/`, `uploads/`, `tests/`, `dist/` and
key/database files from the zip.

Signing key: generate once, keep the private key **offline / outside
the repo and web root**, put only the public key in config:

```bash
openssl genpkey -algorithm ED25519 -out update-signing.pem
openssl pkey -in update-signing.pem -pubout -out update-public.pem
```

## Threat model

| Threat | Mitigation |
| --- | --- |
| Compromised/mistyped download URL, MITM | HTTPS + TLS verification; host allowlist (GitHub only); asset URLs must match the configured repo |
| Tampered zip on the release | SHA-256 must match `SHA256SUMS`; optional pinned-key signature over the checksum file |
| Compromised GitHub account pushes a release | Signature pinning (above) is the defence — keep the signing key off GitHub. Without it, trust = GitHub account security (use 2FA) |
| Malicious zip entries (`../`, symlinks, `config.php`, `storage/…`) | Entry validation aborts on traversal/symlinks; protected paths are dropped, never overwritten |
| Hijacked admin session installs code | Update requires admin role + CSRF + password re-entry; rate limits; full audit log |
| Webhook forgery | HMAC secret, repo check; webhook can only mark, never apply |
| Token leakage | Token sent only to `api.github.com`, stripped on redirect; stored only in `config.php` (600) |
| Broken release takes the site down | Pre-update code backup (last 3), staged syntax check, health check, automatic rollback |
| Downgrade / replay of an old release | Only strictly newer semver tags are offered or applied |
| Zip bomb / disk fill | Compressed + uncompressed size caps, entry-count cap |
| Silent change | Off by default; auto-apply off by default; admins emailed; every step audited |

Residual risks: a release that passes checksum/signature is trusted code
by design — review releases before publishing. Rollback restores code,
not database changes; keep migrations backward-compatible. Shared
hosting without outbound HTTPS or the zip extension cannot use this;
manual upload still works.

## Manual recovery

Backups live in `storage/update/backups/backup-<version>-<time>.zip`.
To restore by hand: extract over the app directory (it contains code
only), then set files 644 / dirs 755 / `config.php` 600 / `storage` 700.
`config.php` and `storage/` are never touched by updates or rollbacks.
