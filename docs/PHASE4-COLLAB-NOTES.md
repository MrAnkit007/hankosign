# Phase 4 collaboration — integration notes

Date: 13 December 2026. Companion to `phase4_collab.php`: signer/sender
comments, phone-pad signature capture (QR/link, no SMS), signature ID
cards, interim certificate lines, and written help topics.

**Status: helper module only. Nothing is wired in.** No existing file
was edited, nothing deployed or pushed. Every function is prefixed
`p4_`. Unlike the Phase 3 modules, this file does **not** require
`lib.php` itself: it assumes lib.php is already loaded (`db()`,
`now()`, `audit()`, `app_url()`, `storage_dir()`) and uses each
helper only when it exists, with a small local fallback, so it can be
unit-tested with stubs.

## What was verified in the current code first

- `db(): PDO` (exceptions, assoc fetch), `now(): string` UTC
  `Y-m-d H:i:s`, `audit(int $envId, string $event, string $detail)`,
  `app_url()` with no trailing slash, `storage_dir()` writable and
  web-denied, `trunc(string,int)`, `e($v)`.
- The audit table is named **`audit`**, not `audit_log`:
  `audit(id, envelope_id, event, detail, ip, ua, created_at,
  prev_hash, hash)`. Signer events (`viewed`, `consent`, `signed`,
  `delegated`) carry `Name <email>` in `detail` (index.php). The
  module reads `audit` first and falls back to `audit_log`.
- `envelopes(id, title, status, created_by, created_at, expires_at,
  sha256, ...)`; statuses include draft/sent/completed/declined/
  expired/voided.
- `signers(id, envelope_id, name, email, ord, status, signed_at,
  sig_type, sig_file, viewed_at, consent_at, consent_version,
  meaning, delegated_from, ip, ua, ...)`. `sig_file` is a basename
  inside `storage_dir()` (`sig-<signerId>-<rand>.png`); phone-pad
  files follow the same convention.
- `index.php` requires the phase3 modules after `lib.php`; Phase 4
  wiring should add one require in the same place.

## Schema (created by `p4_collab_ensure_schema()`)

Idempotent `CREATE TABLE IF NOT EXISTS`, SQLite + MySQL (driver
detected via `PDO::ATTR_DRIVER_NAME`; autoincrement syntax and index
creation differ — MySQL has no `CREATE INDEX IF NOT EXISTS`, so
duplicate-index errors are tolerated). Safe to call every request;
public DB functions also ensure lazily once per request, so callers
may forget.

```sql
signer_comments (
  id, envelope_id INT NOT NULL, signer_id INT NULL,
  author_kind VARCHAR(16) NOT NULL,        -- 'signer' | 'sender'
  author_name VARCHAR(255) NOT NULL,
  body TEXT NOT NULL,
  created_at VARCHAR(32) NOT NULL,         -- UTC 'Y-m-d H:i:s'
  read_by_sender_at VARCHAR(32) NULL,
  read_by_signer_at VARCHAR(32) NULL
)
phone_pad_sessions (
  id, token_hash CHAR(64) NOT NULL UNIQUE, -- SHA-256 of the token
  signer_id INT NOT NULL, envelope_id INT NOT NULL,
  kind VARCHAR(16) NOT NULL DEFAULT 'signature',  -- | 'initials'
  status VARCHAR(16) NOT NULL DEFAULT 'pending',  -- | 'done' | 'expired'
  sig_file VARCHAR(255) NULL,              -- basename in storage_dir()
  created_at VARCHAR(32) NOT NULL,
  expires_at VARCHAR(32) NOT NULL,
  completed_at VARCHAR(32) NULL
)
p4_rate_limits (id, bucket VARCHAR(191) NOT NULL, hit_at INT NOT NULL)  -- epoch
```

Indexes: comments by `(envelope_id, id)` and
`(envelope_id, signer_id, id)`; phone-pad by
`(envelope_id, signer_id, kind, id)`; rate limits by
`(bucket, hit_at)`.

## Function signatures

```php
p4_collab_ensure_schema(): void
p4_rate_ok(string $bucket, int $max, int $windowSec): bool

// Comments
p4_comment_add(int $envId, ?int $signerId, string $authorKind,
               string $authorName, string $body): array
    // ['ok'=>bool, 'error'=>?string, 'id'=>?int]
p4_comments_for_sender(int $envId): array          // all, oldest first
p4_comments_for_signer(int $envId, int $signerId): array  // private thread
p4_comments_mark_read_sender(int $envId): int      // rows updated
p4_comments_unread_count_sender(int $envId): int
p4_comments_mark_read_signer(int $envId, int $signerId): int
p4_comments_unread_count_signer(int $envId, int $signerId): int

// Phone pad
p4_phone_pad_create(int $envId, int $signerId, string $kind = 'signature'): array
    // ['ok','error','token' (plaintext, once),'url','expires_at']
p4_phone_pad_lookup(string $token): ?array
    // session + signer_name/email + envelope_title/status; null if
    // malformed, unknown, used, or expired (marks it expired)
p4_phone_pad_complete(string $token, string $pngBinary): array
    // ['ok','error','sig_file' (basename)]
p4_phone_pad_poll(int $envId, int $signerId, string $kind): array
    // ['status'=>'none'|'pending'|'done'|'expired','sig_file','expires_at','completed_at']
p4_phone_pad_consume(int $envId, int $signerId, string $kind): ?string

// Evidence
p4_signature_id_cards(int $envId): array
p4_interim_certificate_lines(int $envId): array    // string[]

// Help
p4_help_topics(): array
p4_help_topic(string $slug): ?array
```

Constants: `P4_COMMENT_MIN_CHARS` (1), `P4_COMMENT_MAX_CHARS`
(2000), `P4_PHONE_PAD_TTL_SEC` (900), `P4_PHONE_PAD_MAX_BYTES`
(2097152).

## Comments: privacy model

PandaDoc pattern — each signer has a private thread with the sender,
and signers cannot see each other.

- Signer comment: `author_kind='signer'`, `signer_id` = that signer
  (required).
- Sender reply: `author_kind='sender'`, `signer_id` = the recipient
  signer.
- Sender internal note: `author_kind='sender'`, `signer_id` = NULL.
  Visible to the sender only; `p4_comments_for_signer()` can never
  return it.
- `p4_comments_for_signer()` is a single `signer_id = ?` filter, so
  there is no code path that mixes threads. `p4_comments_for_sender()`
  returns everything (with `signer_name`/`signer_email` joined in).
- The signer, when given, must belong to the envelope, and the
  envelope must exist — a comment cannot be planted in another
  envelope's thread. Body is 1–2000 characters after trimming
  (multibyte-aware); author name is required, truncated to 255.
- The author's own read flag is stamped on insert; the other side
  starts unread. Mark-read/unread-count functions are per side.
- Audit: event `comment`, detail names the parties only. **The body
  is never written to the audit detail**, because audit lines are
  printed on the certificate (`audit_lines()` in lib.php) — a
  private question must stay private.
- Not included: edit/delete, attachments, email notification on a
  new comment. Wiring should notify the other side (sender inbox
  badge from `p4_comments_unread_count_sender()`, signer email on a
  sender reply) and rate-limit posting, e.g.
  `p4_rate_ok('comment:signer:'.$signerId, 20, 3600)`. Escape bodies
  with `e()` on output, as everywhere else.

## Phone pad: flow and security

Desktop shows a QR code of the create URL; the signer draws on their
phone; desktop polls until done, then consumes the file once.

1. `p4_phone_pad_create()` — kind `signature` or `initials`; signer
   must belong to the envelope. Any earlier **pending** session for
   the same signer + kind is expired, so only the newest link works.
   Token is 64 hex chars from `random_bytes(32)`; only its SHA-256
   hash is stored, so a database leak does not yield usable links.
   URL is `app_url() . '/index.php?page=phone_pad&token=...'`.
   Expiry 15 minutes.
2. `p4_phone_pad_lookup($token)` — hash lookup (no plaintext compare),
   returns session + signer + envelope title for the phone page.
   Null when malformed (not 32–128 hex), unknown, already done, or
   expired; an expired pending session is marked `expired`.
3. `p4_phone_pad_complete($token, $png)` — PNG magic bytes + IHDR
   chunk + 2 MB cap, written to
   `storage_dir()/sig-phone-<signerId>-<rand16hex>.png` (0600,
   basename stored), then claimed with a compare-and-swap
   (`WHERE status='pending' AND expires_at > now`) so a token
   completes exactly once even under a race; the file is deleted if
   the claim loses. Audits `phone_pad_signature`.
4. `p4_phone_pad_poll()` — latest session state for desktop polling;
   `none` when never created; pending-past-expiry reported and
   marked `expired`.
5. `p4_phone_pad_consume()` — returns the basename once and clears
   it (CAS on the filename); a second call returns null. The file
   itself is kept for the caller to adopt as `sig_file` /
   `initials_file`, or delete if the signer redraws.

Wiring notes:

- The phone page (`page=phone_pad`) does not exist yet; it must be
  reachable without login (the token is the credential), show who
  and what is being signed from the lookup, and post the canvas PNG
  (base64-decoded server-side) to `p4_phone_pad_complete()`.
- Rate-limit both ends, e.g.
  `p4_rate_ok('phone_pad_create:signer:'.$id, 10, 3600)` and
  `p4_rate_ok('phone_pad_complete:ip:'.ip(), 20, 3600)`. The token
  is 256-bit, so guessing is not the concern; abuse of file writes
  is.
- Run the captured PNG through the normal signature normalisation
  (blank/dot rejection, trim) before adopting it, exactly as for a
  desktop-drawn pad. This module only checks that it is a PNG.
- The link is a bearer credential for 15 minutes: anyone holding it
  can submit that signer's signature image. That matches the
  signing-link model, but the UI should say "do not share this
  code", and completion still happens inside the signer's own
  signing session on desktop.
- Expired/done session rows accumulate; they are tiny. A cron prune
  (`DELETE ... WHERE created_at < now - 30 days`) is optional.
  Unconsumed `sig-phone-*.png` files from abandoned sessions are
  orphaned in storage; prune by age if that ever matters.

## Evidence

`p4_signature_id_cards($envId)` — one card per signer who has signed
(`status='signed'` or `signed_at` set), in signing order: `signer_id`,
`name`, `email`, `status`, `signed_at`, `sig_type`,
`consent_version`, `consent_at`, `meaning`, `viewed_at`,
`delegated_from`, `ip`, and `events` (that signer's `viewed` /
`consent` / `signed` / `delegated` audit rows with detail and
timestamp). Defensive throughout: `SELECT *` + PHP-side filtering, so
optional columns (`consent_version` etc.) return null instead of
erroring on older schemas, and a missing audit table yields
`events: []`. Events are matched on the signer's email inside the
audit detail in PHP (no LIKE-escaping differences between SQLite and
MySQL); a delegation event names both parties, so it appears on both
cards, which is correct. Note the card includes the signer's IP —
sender-facing evidence, do not show cards to other signers.

`p4_interim_certificate_lines($envId)` — plain-text lines for an
in-flight envelope: org, honest "interim — not the final
certificate" wording at top and bottom, envelope id/title/status/
created/expiry, original SHA-256, every signer with status and
signed-at, audit event count with first/latest event, hash-chain
check result when `audit_chain_ok()` exists, generated-at UTC, and
the same not-a-qualified-seal disclaimer as `audit_lines()`. Feed
the lines to the existing text-PDF path or render as HTML with `e()`.
Missing envelope returns a short "not found" set of lines.

## Help topics

`p4_help_topics()` returns 15 written guides in five groups — Send
(4), Prepare (2), Sign (4), Templates (2), Evidence (3). Each topic:
`slug`, `title`, `group`, `role` (`sender`/`signer` — who it is
for), `minutes`, `steps` (plain language, one action each), `tip`.
No emojis. `p4_help_topic($slug)` returns one topic or null. Steps
describe the workflow generically rather than exact button labels,
so they survive UI renames; tighten wording when the help pages are
wired and the real labels are in front of you.

## Rate limiting

`p4_rate_ok($bucket, $max, $windowSec)` — sliding window over
`p4_rate_limits`. Returns true and records the hit when fewer than
`$max` hits for the bucket fall in the last `$windowSec`; returns
false and records nothing when full, so the window reopens on its
own. Use one consistent window per bucket (old rows are pruned with
this call's window). Count + insert are not atomic, so under heavy
concurrency a few extra hits may pass — it is a brake on abuse, not
an exact quota. Bucket is truncated to 191 chars; put IPs/ids in the
bucket name as needed (they are stored as given).

## Limits and honest gaps

- No UI, routes, QR rendering, or email notifications — module only.
- Comments: no edit/delete, no attachments, no threading beyond the
  per-signer thread, no moderation. Sender replies to "everyone"
  would need one row per signer (by design, for privacy).
- Phone pad: PNG validation is magic bytes + IHDR + size only; no
  decode, dimension, or ink-coverage check here (normalisation at
  adoption time covers it). No SMS — QR/link only, as specified.
- Evidence cards rely on the audit detail containing the signer
  email (true for current index.php events); a future event that
  omits the email will not appear on a card.
- Audit failures inside comment/phone-pad actions are logged, not
  fatal: the action stands even if the audit insert fails. That
  favours not losing user work over chain completeness; revisit if
  evidence strictness matters more.
- MySQL DDL is written to the same pattern as `init_schema()` but
  was only executed against SQLite in tests (no MySQL available).

## Test evidence

`php -l phase4_collab.php` — no syntax errors (PHP 8.3.6 CLI).

Harness in `/tmp/p4test/harness.php`: stubs `db()` (in-memory
SQLite), `now()`, `audit()`, `e()`, `trunc()`, `app_url()`,
`org_name()`, `storage_dir()`, `audit_chain_ok()` **before**
including the module, seeds envelopes/signers/audit rows in the real
schema shape, then runs 48 checks — **48 passed, 0 failed**:

- Schema: ensure twice, all three tables exist.
- Comments: add signer/sender-reply/internal-note; empty, 2001-char,
  bad-kind, signer-without-id, cross-envelope signer, and missing
  envelope all rejected; 2000 chars accepted; Alice's thread is
  exactly her comment + the sender reply, Bob's is exactly his;
  neither sees the other's or the internal note; sender sees all 5;
  unread counts and mark-read per side; audit event `comment` fired
  with no body text in the detail.
- Phone pad: create (64-hex token, URL shape), token stored hashed
  only, lookup ok/garbage/unknown, poll pending, non-PNG and >2 MB
  rejected, complete writes `sig-phone-11-*.png`, token single-use,
  poll done with file, consume once then null, `phone_pad_signature`
  audited, prior pending invalidated on re-create, expiry marks and
  hides the session, poll `none`, bad kind and cross-envelope
  rejected.
- Rate limit: 3 allowed then blocked, buckets independent, invalid
  args rejected, window slides open after ageing hits.
- Evidence: ID cards return only the signed signer with consent
  version and viewed/consent/signed events; interim lines carry the
  not-final wording, title, both signers, audit count and chain
  result; missing envelope handled.
- Help: five groups present, 15 topics, shape complete, slugs
  unique, no emojis, slug lookup hit/miss.

## Suggested wiring order

1. Require the module in index.php after the phase3 modules; call
   `p4_collab_ensure_schema()` once (or rely on lazy ensure).
2. Comments: thread UI on the envelope page (sender) and signing
   page (signer), unread badges, notify the other side.
3. Phone pad: `page=phone_pad` route + QR on the signing page +
   poll endpoint + consume into the existing signature adoption.
4. Evidence: ID cards on the envelope detail page; interim
   certificate download while in flight.
5. Help: index page grouped by `group`, topic page by slug.
