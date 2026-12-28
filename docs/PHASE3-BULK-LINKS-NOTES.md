# Phase 3 helpers: CSV bulk send + Direct Links (+ QR)

Implements the helper layer for IMPROVEMENT-PLAN.md Phase 3 items 2
(CSV bulk send) and 3 (Direct Links + QR), following the abuse posture
in plan section 7 item 5 (access code recommended by default,
rate-limited, mandatory expiry, one-click disable).

**Scope:** one new file, `phase3_links_bulk.php`, plus this note. No
existing file was edited, no routes were added, and nothing runs until
`index.php` (or another caller) includes the module and renders screens
around it. All functions are `p3_`-prefixed.

```php
require_once __DIR__ . '/phase3_links_bulk.php'; // also pulls in lib.php
p3_ensure_schema(); // optional: every DB helper calls it; idempotent
```

Callers keep the responsibilities they already have in `template_use`:
authentication, template ownership (`is_admin() || created_by === uid`),
`csrf_field()` / `csrf_check()` on every POST, and the form-token
double-submit guard (`form_token_field()` / `form_token_valid()` /
`form_token_consume()`). Note the front door in `index.php` rejects
array values in `$_GET`/`$_POST`, so a header-mapping UI must post its
mapping as a JSON string and `json_decode` it before calling
`p3_csv_parse()`.

## Schema (additive only)

`p3_ensure_schema()` creates two tables if missing (SQLite and MySQL
DDL branches; safe to call on every request, runs once per process):

- `direct_links`: `id`, `token_hash` (UNIQUE, sha256 of the token —
  the plain token is never stored), `template_id`, `role_index`
  (0-based), `label`, `envelope_title`, `access_code_hash`
  (`password_hash()`), `fallback_json` (fixed people for the other
  roles; their access codes stored only as sha256 hashes in the
  signers-table format), `options_json` (deadline/reminder/OTP/email
  options captured at creation), `expires_at` (NOT NULL — expiry is
  mandatory), `enabled`, `max_uses`, `use_count`, `last_used_at`,
  `created_by`, `created_at`.
- `direct_link_attempts`: `id`, `direct_link_id` (nullable for
  unknown-token probes), `ip`, `outcome`
  (`lookup_fail|access_fail|create`), `created_at`. Backs rate
  limiting; rows older than 7 days are pruned opportunistically.
  `system_audit` was not used for counting: it has no suitable index
  and its free-text detail is not a safe counting key.

Bulk send deliberately has **no table**: per-row results are returned
as arrays, and each created envelope carries `created` + `bulk_created`
audit events. There is therefore no resumable batch record (see
Limitations).

## CSV bulk send

### Headers

First row is a header row. Matching is case/space/punctuation
insensitive (`Signer 2 E-mail` works). Comma, semicolon and tab
delimiters are auto-detected; quoted fields (including embedded
commas and newlines) are parsed with `str_getcsv()` per logical
record; a UTF-8 BOM from Excel is stripped. Recognised columns:

| Field | Headers |
|---|---|
| Envelope title | `title`, `envelope_title`, `document_title`, `subject` |
| Role 1 | `name` / `full_name`, `email` / `e_mail` / `email_address`, `access_code`, `phone` (also `role1_*`, `signer1_*`, `recipient1_*`) |
| Role N (2+) | `roleN_name`, `roleN_email`, `roleN_access_code`, `roleN_phone` (also `signerN_*`, `recipientN_*`, or `<role name> name` / `<role name> email`, e.g. `Manager email`) |

Unrecognised columns are ignored with a file-level warning; duplicate
columns warn and the first wins. A header-mapping screen can override
auto-mapping via `$opts['mapping']`
(`['title' => headerOrIndex, 'roles' => [roleIndex => ['name' => ..., 'email' => ...]]]`).
Roles with no columns can be filled for every row via
`$opts['fallback_signers']` (`[roleIndex => ['name','email','access_code'?]]`),
which replaces the old "other roles" fallback lines. The legacy
`Title | Name | Email` pipe format (current send-to-many) is still
accepted when the first line has pipes and no header words.

`p3_csv_expected_headers($tpl)` lists the canonical headers for help
text; `p3_csv_sample($tpl)` returns a downloadable sample CSV.

### Preview, then confirm

```php
// Step 1: upload (enctype="multipart/form-data") or paste
[$text, $err] = !empty($_FILES['csv_file']['name'])
    ? p3_csv_read_upload($_FILES['csv_file'])
    : [input_string($_POST['csv'] ?? ''), ''];
$parsed = p3_csv_parse($text, $tpl, ['fallback_signers' => $fallback]);
echo p3_csv_preview_html($parsed, $tpl); // access codes masked
$_SESSION['bulk_csv'] = $text;            // re-parse on confirm
```

```php
// Step 2: confirm (csrf_check + form-token guard first)
$parsed = p3_csv_parse((string)($_SESSION['bulk_csv'] ?? ''), $tpl, [...]);
unset($_SESSION['bulk_csv']);
$outcome = p3_bulk_send($tpl, $parsed, (int)current_user()['id'], [
    'deadline_days' => 30, 'reminder_days' => 0, 'require_otp' => false,
    'email_subject' => '', 'email_message' => '',
    'copy_recipients' => [], 'allow_delegate' => true,
]);
echo p3_bulk_results_html($outcome); // per-row envelope links + signing links
```

Store the raw CSV in the session rather than the parsed rows, and
re-parse on confirm: parsed rows contain plain access codes (needed
for execution), and re-parsing re-validates against the template as it
is now. Never render a row's `access_code`; use `has_access_code`.

Validation is per row with real file line numbers: missing/invalid
name or email per role, over-long title/name/email, plus
`envelope_send_problems()` guardrails (e.g. a signer role with no
signature field fails every row in the preview, not at send time).
Warnings (row still sends): missing title (template name substituted),
short access code, same email in two roles, role-1 email repeated from
an earlier line. File-level errors (nothing sends): unrecognised
header row, no data rows, more than `max_rows` rows (default 100,
matching the existing send-to-many cap; hard cap 500), CSV over 1 MiB.

`p3_bulk_send()` sends valid rows and skips invalid ones — the plan
acceptance case (20 rows, 2 bad → 18 send, results link each envelope)
is the designed behaviour. Each row reuses `copy_template_documents()`,
`create_envelope_record()` and `activate_group()` exactly like
`template_use`, so multi-document templates, groups, access codes,
email subject/message and copy recipients behave identically. A row
that fails before envelope creation cleans up its copied documents; a
failure after creation is reported as created-with-warning so the
sender opens that envelope instead of duplicating it. **Idempotency is
the caller's job** (form token): calling `p3_bulk_send()` twice sends
twice. Sending is synchronous (mail included), which is why the
100-row default cap matters on shared hosting.

## Direct Links

### Sender side

```php
$created = p3_direct_link_create((int)current_user()['id'], $tpl, $roleIndex, [
    'expires_days' => 30,              // REQUIRED (or 'expires_at' UTC); max 366
    'access_code' => '...',            // recommended; min 4 chars, hashed
    'label' => 'Website',              // optional sender-facing label
    'envelope_title' => 'Agreement for {name}', // {name} {role} {template}
    'fallback_signers' => [1 => ['name' => 'Mary', 'email' => 'mary@example.com']],
    'max_uses' => null,                // optional cap
    'deadline_days' => 30, 'reminder_days' => 0, 'require_otp' => false,
    'email_subject' => '', 'email_message' => '', 'allow_delegate' => true,
]);
// Show ONCE: $created['url'] (copyable) + QR. Only the hash is stored.
echo p3_direct_link_qr_svg($created['url']);
foreach ($created['warnings'] as $w) { /* e.g. no access code set */ }
```

Creation refuses: missing/past/>366-day expiry, a role index the
template does not have, any other role without a fixed fallback
person, and a template that cannot be sent yet
(`envelope_send_problems()` or missing document files) — a published
link must not be the thing that discovers a broken template. The UI
should preselect an expiry (e.g. 30 days) and default the access-code
field on, per plan section 7 item 5; the function itself requires the
expiry to be passed explicitly and warns when no code is set.

```php
$links = p3_direct_link_list((int)current_user()['id'], (int)$tpl['id']);
p3_direct_link_set_enabled($linkId, (int)current_user()['id'], false); // disable
p3_direct_link_set_enabled($linkId, (int)current_user()['id'], true);  // re-enable
```

List/get never return `token_hash`, `access_code_hash` or fallback
people; each row carries a derived `status`
(`active|disabled|expired|exhausted`), `role_name`,
`access_code_required`, `use_count` and `last_used_at`. Disabling is
immediate — lookup/redeem re-read the row every time, nothing is
cached. There is no token rotation: disable and create a fresh link
(the old QR then refuses). Admins pass `$ownerId = null` to list all,
or `$isAdmin = true` to get/enable/disable others' links.

### Public side (`index.php?page=direct&token=...`)

```php
$info = p3_direct_link_lookup(input_string($_GET['token'] ?? ''));
if (!$info || $info['status'] !== 'active') {
    // One generic "This signing link is not available." screen.
    // (Expired/exhausted may be worded specifically; the token holder
    // already holds the secret, so status is not an oracle.)
}
// Render: template name, role name, expiry, access-code field if
// $info['access_code_required'], name + email fields, csrf_field(),
// form_token_field(). On POST: csrf_check(), form-token check, then:
$r = p3_direct_link_start($token, $name, $email, $accessCode);
if ($r['ok'] && $r['sign_link']) { header('Location: ' . $r['sign_link']); exit; }
if ($r['ok']) { /* waiting_for_others: "You will be emailed when it is your turn." */ }
// else show $r['error'] (safe, visitor-facing wording)
```

`p3_direct_link_start()` rate-limits first (defaults per hour: 20
failed lookups/access attempts per IP, 10 creations per IP, 30
creations per link; overridable via `$opts`), verifies the access
code, claims one use atomically (`enabled` + not expired +
`use_count < max_uses` in a single UPDATE, so concurrent visitors
cannot overshoot or race a disable), then creates the envelope owned
by the link's creator with the visitor in the linked role and the
fixed fallback people in every other role. Audit distinguishes these
envelopes: envelope audit event `direct_link` (link id, role, visitor
name/email) plus `system_audit` `direct_link_use`; creation/disable/
enable are also system-audited. The visitor receives **only their own**
signing link, and only when their group is active immediately
(issued directly via `issue_token()` + `notify_signer()`, then
`activate_group()` emails the rest of the group); otherwise they are
emailed when their turn comes by the existing group flow. Other
signers' links are never returned to the visitor. If envelope creation
fails after the claim, the use is released and copied documents are
removed.

Visitor identity is self-asserted name/email, as with Documenso Direct
Links / SignNow Invite Links; the envelope options captured at link
creation can require the emailed one-time code (`require_otp`) when
stronger binding is needed.

## QR codes

`p3_qr_svg($data, $opts)` / `p3_direct_link_qr_svg($url, $opts)`
render an inline SVG (quiet zone included, `role="img"` + label,
crisp edges) from a pure-PHP encoder in the same file: byte mode, ECC
level M, versions 1–10, mask chosen by standard penalty evaluation.
No dependency, no CDN, no external service — the URL never leaves the
server. Capacity is 213 bytes (`p3_qr_max_bytes()`), well above a
direct-link URL; longer input throws `InvalidArgumentException`, and
the caller should fall back to showing the copyable link text (which
the UI should show alongside the QR anyway). Options: `size` (px,
default 240), `margin` (modules, default 4), `dark`/`light`
(`#rrggbb`), `label`.

## Function signatures

```php
// Schema / template helpers
p3_ensure_schema(): void
p3_links_ensure_schema(): void                       // alias
p3_template_roles(array $tpl): array                 // [['name','group','kind'], ...]
p3_template_fields(array $tpl): array
p3_get_template(int $templateId): ?array
p3_build_signers(array $roles, array $people): array // create_envelope_record() shape
p3_unlink_documents(array $docs): void

// CSV bulk
p3_csv_expected_headers(array $tpl): array
p3_csv_sample(array $tpl): string
p3_csv_parse(string $csv, array $tpl, array $opts = []): array
    // ['ok','delimiter','headers','mapping','unmapped','file_errors',
    //  'file_warnings','rows'=>[['line','title','signers','errors',
    //  'warnings','valid']],'summary'=>['total','valid','invalid']]
p3_csv_read_upload(array $file, int $maxBytes = P3_CSV_MAX_BYTES): array // [text, error]
p3_bulk_send(array $tpl, array $parsed, int $ownerId, array $opts = []): array
    // ['results'=>[['line','title','ok','envelope_id','links','errors','warnings']],
    //  'summary'=>['total','sent','failed','skipped'],'file_errors'=>[]]
p3_csv_preview_html(array $parsed, array $tpl): string
p3_bulk_results_html(array $outcome): string
p3_csv_norm_header(string $h): string                // internal-ish
p3_csv_role_slug(string $name): string
p3_csv_records(string $text): array                  // [recordText, startLine][]
p3_csv_detect_delimiter(string $headerRecord): string
p3_csv_map_headers(array $headers, array $roles, array $override = []): array

// Direct Links
p3_direct_link_create(int $ownerId, array $tpl, int $roleIndex, array $opts = []): array
    // ['id','token','url','expires_at','access_code_required','warnings']; throws on invalid
p3_direct_link_list(?int $ownerId, ?int $templateId = null, int $limit = 200): array
p3_direct_link_get(int $id, ?int $ownerId, bool $isAdmin = false): ?array
p3_direct_link_set_enabled(int $id, ?int $ownerId, bool $enabled, bool $isAdmin = false): bool
p3_direct_link_lookup(string $token): ?array         // public-safe; null = unknown
p3_direct_link_status(array $link): string           // active|disabled|expired|exhausted
p3_direct_link_url(string $token, string $page = 'direct'): string
p3_direct_link_verify_access(array $link, string $code): bool
p3_direct_link_start(string $token, string $name, string $email,
                     string $accessCode = '', array $opts = []): array
    // ['ok','error_code','error','envelope_id','sign_link','waiting_for_others']
p3_direct_rate_limit_check(?int $linkId, ?string $ipAddr = null, array $opts = []): array
p3_direct_rate_record(?int $linkId, string $outcome, ?string $ipAddr = null): void
p3_direct_link_row_by_token(string $token): ?array   // INTERNAL: includes hashes, never render
p3_direct_link_public_row(array $link): array
p3_direct_fallback_people(array $roles, int $exceptIndex, array $fallback): array // [people, error]

// QR
p3_qr_svg(string $data, array $opts = []): string
p3_direct_link_qr_svg(string $url, array $opts = []): string
p3_qr_matrix(string $data): array                    // rows of bool, no quiet zone
p3_qr_max_bytes(): int                               // 213
```

Constants: `P3_CSV_MAX_ROWS` (100), `P3_CSV_HARD_MAX_ROWS` (500),
`P3_CSV_MAX_BYTES` (1 MiB), `P3_LINK_MAX_EXPIRY_DAYS` (366).

## Verification done

- `php -l` clean (PHP 8.3.6).
- End-to-end test in an isolated copy (SQLite, mail log, 2-role
  sequential template), 62 checks, all passing: quoted commas and
  embedded-newline CSV fields, role-slug headers, semicolon delimiter,
  legacy pipe rows with fallback, mapping override, row cap, duplicate
  warnings, preview masking access codes; bulk 4 rows → 2 sent /
  2 skipped with envelope links, `bulk_created` audit, invite emailed
  to group 1 only; link creation refusing missing/past expiry and
  missing fallback, token/access-code/fallback-code stored hashed
  only, public-safe lookup/list, wrong-code refusal, redeem creating
  the envelope with substituted title + `direct_link` audit + visitor
  link + fallback access hash applied, `max_uses` exhaustion,
  disable/re-enable immediacy, non-owner disable refusal,
  second-group visitor waiting, expired refusal, per-IP rate limiting.
- QR matrices compared against an independent encoder (Python
  `qrcode`, test-only, not a dependency): 13 payloads across versions
  1–10 in forced byte mode each match the reference exactly under the
  chosen mask (3 differ from the reference's own mask choice only,
  which does not affect validity).

## Limitations / honest gaps

- **No UI yet.** Screens, nav, and the `page=direct` route are
  integration work in `index.php`; this module is the engine. Screens
  must follow UI-DESIGN.md (one primary action, dark/light, no emojis)
  and show the copyable link next to the QR.
- **MySQL DDL reviewed but not live-tested** (no MySQL server in the
  test environment); SQLite path is fully tested. Run the e2e suite on
  a MySQL staging install before shipping.
- **Bulk is synchronous and not resumable.** No batch table: if the
  request dies mid-batch, already-created envelopes stand (findable via
  the `bulk_created` audit / template filter) and the sender re-runs
  the remaining rows. The 100-row default cap keeps a batch inside
  shared-hosting request limits; raising it needs a queue, which the
  no-daemon constraint makes a cron-driven design.
- **Duplicate submissions** (double-click, retry) create duplicate
  envelopes unless the caller holds the form-token guard; direct-link
  visitors submitting twice likewise create two envelopes (bounded by
  rate limits and `max_uses`).
- **Rate limiting is per IP** (`ip()` = `REMOTE_ADDR`). Behind a
  reverse proxy that does not rewrite `REMOTE_ADDR`, all visitors
  share one bucket — check the deployment before relying on the
  defaults. Access codes are only as strong as their entropy;
  `password_hash` + failure rate limiting bound guessing, but a
  4-character code on a public link is still weak (the UI should
  encourage 6+; creation warns below 6).
- **Fallback people are fixed at link creation.** If the manager's
  email changes, disable the link and create a new one. Deleting a
  template leaves its links in place but unusable (lookup reports
  `disabled`, redeem refuses); a cleanup on template delete is
  integration polish.
- **QR is byte mode, ECC M, ≤213 bytes.** Direct-link URLs fit
  comfortably; arbitrary long URLs throw and need the text fallback.
  No logo-in-QR or ECC-level choice.
- CSV access codes exist in plain text inside the parsed-rows array
  (and the sender's own file/session). They are masked in the provided
  HTML helpers; any custom renderer must do the same and must not log
  parsed rows.
