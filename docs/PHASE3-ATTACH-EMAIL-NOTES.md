# Phase 3 attachment field + email polish — integration notes

Date: 13 December 2026. Companion to `phase3_attach_email.php`
(Phase 3 items 4 and 6 in `docs/IMPROVEMENT-PLAN.md`, plus the
deferred server-side signature items in
`docs/MOBILE-SIGNATURE-CHECKLIST.md`).

**Status: helper module only. Nothing is wired in.** No existing file
was edited. The module is additive, every public function is prefixed
`p3_`, and it requires `lib.php` itself if `cfg()` is not loaded yet.

## What was verified in the current code first

- `send_mail()` (`lib.php`) accepts only `html`, `reply_to`,
  `from_name` opts. **Attachments are not supported**, and unknown
  opts are silently ignored — passing `'attachments'` today would
  drop the files without any error. `mail_mime_body()` builds at most
  `multipart/alternative`. `email_tpl_completion_signer()` already
  has an `attached` flag whose docblock says "only true once
  send_mail supports attachments". This module is that support, as a
  wrapper: `p3_send_mail_with_attachments()` builds
  `multipart/mixed` itself for both the `mail()` and SMTP paths,
  mirroring `send_mail()`/`smtp_send()` (CR/LF header safety,
  `mail_from_header`, DKIM via `v6_dkim_sign_outgoing()`,
  `mail_log_file` test sink, SMTP AUTH LOGIN / STARTTLS / ssl,
  dot-stuffing). With no attachments it delegates to `send_mail()`
  unchanged.
- Branded HTML + plain-text multipart (Phase 3 item 6 first half)
  already exists: `email_tpl_html()` in `email_templates.php` +
  `mail_mime_body()`. Nothing to add there.
- `sig_image_normalise()` validates size/type/dimensions and
  re-encodes via GD, but accepts blank/dot images and never trims or
  removes a white photo background (the two Medium deferred items).
- `FIELD_TYPES` has 9 types, no `attachment`. `audit_lines()` feeds
  both the signed-PDF appendix and `generate_cert_pdf()`, so
  attachment lines added there appear in both.
- Reminder cadence already exists (`envelopes.reminder_days`,
  `cron.php`, `email_tpl_reminder()`); only the copy helper is new.

## Function signatures

### Attachment field (item 4)

```php
p3_ensure_schema(?PDO $pdo = null, bool $force = false): void
p3_attachment_field_definition(): array   // type/label/default_size/accept/max_bytes/note
p3_is_attachment_field(array $field): bool
p3_attachment_virus_scan_note(): string   // honest UI copy, see below
p3_attachment_detect_type(string $bytes): ?array        // magic bytes only
p3_attachment_validate_bytes(string $bytes, string $originalName, array $opts = []): array
    // ['ok'=>bool,'error'=>string,'meta'=>?array{kind,mime,ext,size_bytes,sha256,original_name}]
    // $opts: 'max_bytes' (clamped to 10 MB hard cap)
p3_attachment_store_bytes(string $bytes, string $originalName, int $envelopeId,
    int $signerId, ?int $fieldId = null, string $label = '', array $opts = []): array
    // ['ok'=>bool,'error'=>string,'attachment'=>?array row]
    // $opts: 'pdo','storage_dir','max_bytes','verify_signer' (default true),
    //        'audit' (default true on the app DB)
p3_attachment_accept_upload(array $file /* $_FILES entry */, int $envelopeId,
    int $signerId, ?int $fieldId = null, string $label = '', array $opts = []): array
    // same return; $opts plus 'allow_local_path' (CLI/tests only, never from request)
p3_attachment_get(int $id, ?PDO $pdo = null): ?array
p3_attachments_for_envelope(int $envelopeId, ?PDO $pdo = null): array  // + signer_name/email
p3_attachments_for_signer(int $signerId, ?PDO $pdo = null): array
p3_required_attachments_missing(array $fields, int $signerId, ?PDO $pdo = null): array
p3_attachment_download_data(int $id, array $opts = []): array
    // ['ok','error','data'=>{path,filename,mime,size_bytes,sha256,attachment,headers[]}]
    // $opts: 'pdo','storage_dir','verify_hash' (default true)
p3_attachment_delete(int $id, array $opts = []): array
p3_attachment_audit_lines(int $envelopeId, ?PDO $pdo = null): array
p3_format_bytes(int $bytes): string
```

Schema created by `p3_ensure_schema()` (SQLite + MySQL, idempotent,
DDL at most once per connection per process):

```sql
signer_attachments(
  id, envelope_id, signer_id, field_id NULL, label,
  original_name, stored_name UNIQUE, mime, size_bytes, sha256,
  scan_status DEFAULT 'not_scanned', created_at)
-- indexes on (envelope_id,id), (signer_id,id), (field_id)
```

Validation/storage rules: PDF/PNG/JPEG only, detected by **magic
bytes**; the filename extension must agree with the content; 10 MB
hard cap (`P3_ATTACH_MAX_BYTES`); PDFs need `%%EOF` and are refused
if `/Encrypt` (password-protected); images must parse via
`getimagesizefromstring`, ≤12000px / ≤50 MP, with PNG `IEND` / JPEG
EOI end-marker checks against trailing-payload polyglots. Stored in
`storage_dir()` as `attach-<envelopeId>-<32 hex>.<ext>`, mode 0600,
exclusive-create, SHA-256 recorded, row inserted after the file
lands (file unlinked if the insert fails). Upload writes an
`attachment_uploaded` hash-chained audit event including the SHA-256
when using the app DB. `verify_signer` (default on) refuses a signer
who is not on the envelope, a field belonging to another signer, and
a field whose type is not `attachment`.

**Virus scanning: there is none, and the UI must say so**
(acceptance criterion). `P3_VIRUS_SCAN_NOTE` /
`p3_attachment_virus_scan_note()`:

> Files are checked for type and size only. They are not
> virus-scanned. Only open attachments you were expecting, and scan
> them with your own antivirus before opening.

Show it at upload time (signer) and next to the download list
(sender). `scan_status` stays `not_scanned` until a real scanner
(e.g. ClamAV where the host offers it) is integrated; do not relabel
it without one.

### Signature image fixes

```php
p3_sig_image_normalise_v2(string $raw, array $opts = []): array
    // [?string $pngBytes, string $error, array $meta]
    // $opts: 'source' => 'auto'|'drawn'|'uploaded'|'saved' (default auto),
    //        'pad' => 8, 'min_ink_pixels' => 60 (use ~30 for initials)
p3_sig_ink_stats(string $raw): ?array
```

Drop-in superset of `sig_image_normalise()`: it calls that function
first (same 2 MB / PNG-JPEG / dimension limits, GD downscale to
1400px, PNG out), so the first two return elements match and call
sites can switch with `list()` and ignore meta. Added behaviour:

- **Blank rejection**: fewer than `min_ink_pixels` dark opaque
  pixels (luminance ≤210, alpha ≤110) → "That signature looks
  blank…".
- **Dot/blob rejection**: tiny or roughly-round densely-filled ink
  bbox → "only a dot or a line…". Aspect guard keeps a lone vertical
  initial ("I") acceptable; flat ink under 4px tall is refused.
- **Solid-block rejection**: ink filling >90% of a bbox covering
  >85% of the image (the black-rectangle export bug class).
- **Trim**: crop to ink/mark bbox + padding, minimum 10×10 output.
- **White-to-transparent** (photo mode): luminance ≥248 → fully
  transparent, ≤200 → opaque ink colour kept, linear alpha ramp
  between, so photo edges fade instead of haloing and no white
  rectangle stamps over document text.
- **Drawn preserved**: transparent-background images (or
  `source='drawn'`) keep alpha untouched; only the crop changes.
  `source='auto'` picks photo mode for opaque images, drawn mode
  when >2% of pixels are transparent. Pass the source explicitly at
  call sites that know it (upload tab vs pad vs saved).
- **No GD**: falls back to `sig_image_normalise()` exactly and sets
  `meta.ink_checked=false` with a warning, rather than pretending
  the checks ran. Meta also carries mode, ink counts/ratio, bbox,
  in/out dimensions, trimmed / white_to_transparent flags, warnings
  (e.g. photo background mostly non-white).

### Email attachment option + transport (item 6)

```php
p3_email_attachment_from_file(string $path, ?string $filename = null): array
    // ['ok','error','attachment'=>{filename,mime,path,size_bytes,sha256}]
    // MIME sniffed from magic bytes; PDF/PNG/JPEG only
p3_email_attachment_option(array $files, array $opts = []): array
    // $opts: 'enabled' (default false), 'max_total_bytes' (clamped to 10 MB)
    // ['attach','attachments','total_bytes','reason','send_mail_opts']
p3_completion_attachment_decision(array $env, array $opts = []): array
    // signed PDF + certificate; $opts: 'attach_pdf' (falls back to
    // $env['email_attach_pdf']), 'max_total_bytes', 'storage_dir'
p3_mail_mime_body_with_attachments(string $body, ?string $html, array $attachments): array
    // ['content_type','payload','error'], LF endings like mail_mime_body()
p3_send_mail_with_attachments(string $to, string $subject, string $body, array $opts = []): bool
    // $opts: 'html','reply_to','from_name' as send_mail(), plus
    // 'attachments', 'max_total_bytes'
p3_reminder_cadence_copy(int $reminderDays, ?string $expiresOn = null, int $sentCount = 0): array
    // ['label','sender_line','signer_line','subject_prefix']
p3_ordinal(int $n): string
```

Rules: link-only by default; attachment is per-envelope opt-in
(plan decision 6). Total raw cap 10 MB
(`P3_EMAIL_ATTACH_MAX_BYTES`; base64 adds ~33% on the wire).
**All-or-nothing**: over cap, missing file, or invalid type →
nothing attaches, reason says why (`not_enabled`, `no_files`,
`invalid_file`, `too_large_link_only`, `files_missing_link_only`),
and the email stays link-only so template copy never lies.
`p3_send_mail_with_attachments()` with over-cap/invalid attachments
sends nothing and returns false — silently dropping a promised
attachment is worse than failing. `send_mail_opts` in the decision
is the forward-compatible `['attachments'=>...]` shape for a future
`send_mail()`; today it must go through the wrapper.

MIME shape: `multipart/mixed` → first part is the existing
`mail_mime_body()` result (`multipart/alternative` plain+HTML, or
plain), then one base64 part per attachment (76-char lines,
`Content-Disposition: attachment` with ASCII `filename=` plus
RFC 5987 `filename*=UTF-8''...`). Part MIME is re-sniffed from the
bytes, never taken from the caller.

Reminder copy examples: `p3_reminder_cadence_copy(3, '20 December
2026', 1)` → label "Remind every 3 days", signer line "If you have
not signed yet, we will remind you every 3 days until it expires on
20 December 2026.", subject prefix "2nd reminder:". 0 days → "No
automatic reminders" with an empty signer line. Note
`email_tpl_reminder()` already prefixes "Reminder:" for custom
subjects; use `subject_prefix` only where the template is not
already doing it, to avoid "Reminder: Reminder:".

## Integration steps (not done here)

1. **Load + schema**: `require_once __DIR__ . '/phase3_attach_email.php';`
   where needed (or from `lib.php`). Long term move the DDL into
   `init_schema()` and call `p3_ensure_schema()` only as the
   migration bridge; until then call it before first attachment use.
2. **Field type**: add `'attachment'` to `FIELD_TYPES` and
   `[24.0, 3.2]` to `FIELD_DEFAULT_SIZE` in `lib.php` (or consume
   `p3_attachment_field_definition()`), palette entry in the editor,
   field-lines format already round-trips unknown-to-it types only
   after `FIELD_TYPES` grows — check `parse_fields()` /
   `validate_editor_fields()` / template save-load with an
   attachment field. Stamp path: an attachment field stamps nothing
   (or a small "Attachment provided: name" line — decide); it must
   not fall through to text stamping of a filename.
3. **Signer upload**: file input on the sign page per attachment
   field (`accept=".pdf,.png,.jpg,.jpeg"`, show
   `p3_attachment_virus_scan_note()`), POST handler calling
   `p3_attachment_accept_upload($_FILES[...], $envId, $signerId,
   $fieldId, $field['label'])` **after** the existing signer-token /
   access-code / OTP gates and only while the signer is still
   pending. CSRF as usual. Allow replace/remove before signing via
   `p3_attachment_delete()`; never after signing. Sign-submit gate:
   refuse while `p3_required_attachments_missing($fields, $signerId)`
   is non-empty, naming the labels. Also run
   `pdf_structure_error()` on stored PDFs if full structural
   validation is wanted (byte-level subset is already enforced).
4. **Sender view**: envelope detail lists
   `p3_attachments_for_envelope()` with the virus-scan note;
   download endpoint authorises owner/team/admin (never a public
   token), then emits `p3_attachment_download_data()` headers +
   `readfile()`. Retention/deletion flows must delete attachment
   rows/files with the envelope (they contain ID documents).
5. **Certificate**: append `p3_attachment_audit_lines($envId)` inside
   `audit_lines()` before the closing lines, so the signed-PDF
   appendix and the certificate both list attachments with hashes.
   Attachments uploaded before completion are then included;
   decide whether post-completion uploads are impossible (they
   should be — signer is no longer pending).
6. **Signature call sites**: replace `sig_image_normalise()` with
   `p3_sig_image_normalise_v2()` at `index.php` (saved ~883, drawn/
   uploaded ~908/918, initials ~945 — pass `source` and
   `min_ink_pixels=>30` for initials), `v3_pages.php` profile saved
   signature (~686), `api_gaps.php` (~269). Line numbers as of
   13 Dec 2026; re-grep before editing. Client-side pad preview
   geometry items from the mobile checklist are separate.
7. **Completion email opt-in**: add nullable
   `envelopes.email_attach_pdf INT NOT NULL DEFAULT 0` via the
   additive migration, a checkbox on New envelope / envelope detail
   ("Attach the signed PDF and certificate to completion emails"),
   then in `maybe_complete()` (and the copy-recipient loop):
   `$decision = p3_completion_attachment_decision($env);` **before**
   rendering the template, pass `'attached' => $decision['attach']`
   to `email_tpl_completion_signer()`, and send with
   `p3_send_mail_with_attachments(..., ['html'=>..., 'reply_to'=>...,
   'from_name'=>..., 'attachments'=>$decision['attachments']])`.
   Audit which mode was used (`completion_emailed` detail could gain
   `+attached` / `link-only: too_large_link_only`).
8. **Reminder copy**: use `p3_reminder_cadence_copy()` in the
   reminders setting UI and optionally as an invite detail line
   (`signer_line`); keep `email_tpl_reminder()` subject behaviour.
9. **Long-term merge**: fold `attachments` into `send_mail()` /
   `smtp_send()` / `mail_mime_body()` and make the p3 wrapper
   delegate, deleting `p3_smtp_send_mime()` duplication. Until then
   the wrapper is the only attachment-capable sender.

## Verification done for this module

- `php -l phase3_attach_email.php` clean (PHP 8.3.6).
- 47-check throwaway harness (SQLite in-memory + temp storage, not
  committed): schema idempotence; store PDF/PNG/JPEG with hash,
  random name, 0600; reject renamed exe, extension/content mismatch,
  over-cap, truncated PDF, signer-not-on-envelope, non-attachment
  field, other signer's field; list with signer join; required-field
  gate; download headers + hash-mismatch refusal; certificate lines;
  delete. Signature: blank, dot and solid-block rejected; drawn
  trimmed with alpha preserved; photo white→transparent; vertical
  initial accepted; explicit drawn source keeps white. Email:
  opt-in default off, cap → link-only, completion decision
  all-or-nothing, MIME mixed/alternative nesting, boundary closure,
  base64 round-trip, exe bytes rejected, invalid recipient / over
  cap / unconfigured mail_from return false without sending.
  Reminder copy on/off/daily/ordinal.
- SMTP path exercised against a local fake SMTP server in a
  throwaway copy of the repo (config with `smtp_host=127.0.0.1`):
  message captured and parsed — `multipart/mixed` →
  `multipart/alternative` (plain+HTML) → `application/pdf`
  attachment with correct filename and bytes; From/Reply-To/Subject
  intact; DKIM hook ran and returned null cleanly with no domain
  configured.
- Not verified: `mail()` path live (no sendmail in this
  environment; code mirrors `send_mail()`), MySQL DDL (written to
  the same patterns as `init_schema()`, untested), real Gmail/
  Outlook rendering of the mixed message, GD-absent fallback
  (GD is present here; fallback is a straight delegation).
