# HankoSign API

The API is a single endpoint, `api.php`, on the same site as the web app.
Actions are selected with the `action` query parameter; a plain
`POST api.php` creates an envelope and `GET api.php?id=<id>` returns one
envelope. The machine-readable description is at
`GET api.php?action=openapi` (no key required for that one action).

All timestamps are UTC in `Y-m-d H:i:s` format. All responses are JSON
except file downloads. There is no unauthenticated document access:
every action except `openapi` requires an API key.

## Authentication and keys

Send the key as a bearer token or a header:

```http
Authorization: Bearer sk_...
```

or

```http
X-Api-Key: sk_...
```

Keys are created by an administrator on the **API keys** page in the web
app. A key is shown once, at creation; only its SHA-256 hash is stored.
On the same page an administrator can:

- create a key with a name, a scope, an optional expiry
  (30, 90 or 365 days, or never), an optional per-key rate limit, and an
  optional webhook URL and secret;
- **rotate** a key: a new key with the same name, scope, expiry, rate
  limit and webhook settings is shown once and the old key stops
  working immediately;
- **revoke** a key: it stops working immediately.

Revoked, expired and unknown keys, and keys whose user is disabled, all
return the same `401` response. A key acts as its owning user: it can
only see envelopes, templates, direct links, documents and saved fills
that user can access (administrators can access all). Inaccessible
resources return `404`, not `403`, so their existence is not revealed.

### Scopes

| Scope   | Can do                                                                 |
|---------|------------------------------------------------------------------------|
| `read`  | All `GET` actions, plus `POST action=verify` (read-only hash lookup). |
| `write` | Everything `read` can, plus create, send and update actions.          |
| `admin` | A superset of `write`, intended for destructive operations such as deleting envelopes, templates and documents. Existing `write` keys keep every capability they already had, including those deletes, so nothing breaks when admin keys are introduced. |

Using a read key for a write action returns `403`.

## Errors

Errors are JSON with a single `error` message:

```json
{"error": "Envelope not found"}
```

| Status | Meaning                                                                 |
|--------|-------------------------------------------------------------------------|
| 401    | Missing, invalid, revoked or expired key.                               |
| 403    | Key scope is too low for the action (for example a read key writing).   |
| 404    | Not found, or not accessible to this key's user.                        |
| 405    | Wrong HTTP method for the action.                                       |
| 409    | Illegal state transition, or an Idempotency-Key conflict.               |
| 413    | Request body too large.                                                 |
| 422    | Invalid input (validation failed; the message says what to fix).        |
| 429    | Rate limited. A `Retry-After` header is included where relevant.        |
| 500    | Internal error. Details are logged on the server, never returned.       |

## Pagination

List actions accept `limit` (1–100, default 100) and `offset`
(0–100000, default 0) and echo them back:

```json
{"envelopes": [ ... ], "limit": 100, "offset": 0}
```

## Rate limits

By default each key may make 600 requests per fixed 10-minute window
(site setting `api_rate_limit_per_10min`). A key can have its own limit,
set on the API keys page, which replaces the site default for that key.
Failed authentication is limited to 120 attempts per 10 minutes per IP
address. `verify` has an additional limit of 60 requests per 10 minutes
per key. Reminding signers has a 15-minute cooldown per envelope.
Exceeding a limit returns `429` with `Retry-After: 600` (or `900` for
reminders).

## Idempotency

These `POST` actions accept an `Idempotency-Key` header
(8–128 characters from `A-Za-z0-9._-`):

- envelope create (`POST api.php`)
- `send`
- `template_envelope`
- `template_create`
- `direct_link_create`
- `bulk_send`
- `fill_save`

Keys are scoped per API key and per action. Repeating a request with
the same key and the same request content returns the stored response
with an `Idempotency-Replayed: true` header instead of doing the work
twice. Reusing the key with different content returns `409`, as does a
second request while the first is still in progress. For the newer
actions a failed request releases its claim, so the same key may be
retried after fixing the input. Stored responses are pruned after
about 48 hours. Note that a replayed `direct_link_create` returns the
same link URL again, so treat idempotency keys for that action as
secret-bearing until they expire.

## Fields

Envelope and template fields are JSON objects:

```json
{"signer": 1, "type": "signature", "label": "Signature", "page": 1,
 "x": 10, "y": 80, "w": 22, "h": 5, "required": true, "doc_index": 0}
```

- `signer` is the 1-based signer or template-role index.
- `type` is one of `signature`, `initials`, `date`, `name`, `text`,
  `number`, `checkbox`, `dropdown`, `radio`, `attachment`, `formula`,
  `comb`, `photo`. An `attachment` field asks the signer to upload a
  file (PDF, PNG or JPEG).
- `x`/`y` are percentages of the page from the top-left; `w`/`h` are
  percentages of page width/height. Omit `w`/`h` for the type default.
- `page` is 1-based; `doc_index` is 0-based for multi-document
  envelopes.
- `options` is a string (dropdown/radio choices) or, for `comb`
  fields, an object such as `{"cells": [{"x": 0, "w": 0.1}, ...]}`.
- `formula` fields need a `formula` such as `"[Qty] * [Price]"`;
  references are field labels in square brackets. Any field may carry
  a `conditional` visibility rule (string or object). Both are checked
  with the same validation as the web editor.
- `default` pre-fills a value.

Sending is refused (`422`) when a signer has no signature field, a
field points at a missing signer or document, and similar problems —
the same pre-send checks as the web app. Pass `draft` to skip the
checks and save a draft instead.

## Endpoints

Scope column: `read` means a read key is enough; `write` means a write
or admin key is required.

### Account and envelopes

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| GET | `me` | read | Current API user and key scope. |
| GET | `list` | read | Envelopes visible to the key's user. Optional `status` filter (`draft`, `sent`, `completed`, `declined`, `voided`, `expired`), `limit`, `offset`. |
| POST | *(none)* | write | Create an envelope; see below. Idempotency-Key supported. |
| GET | `?id=<id>` | read | One envelope: status, signers, documents, who it is waiting on, plus `deadline_days`, `allow_delegate` and the effective `token_days`. |
| GET | `events&id=<id>` | read | Audit events plus `audit_chain_intact`. Signer IP addresses are only shown to the owner/admin. This is the audit download; there is no separate audit file. |
| GET | `files&id=<id>&kind=signed\|cert\|original` | read | Download a PDF. `signed`/`cert` only once completed. `doc=<index>` selects a document for `original`. |
| POST | `send&id=<id>` | write | Send a draft. Returns `signing_links`. Idempotency-Key supported. |
| POST | `remind&id=<id>` | write | Remind waiting signers (15-minute cooldown). Returns fresh `signing_links`. |
| POST | `void&id=<id>` | write | Void a sent, draft or expired envelope. |
| DELETE | `envelope&id=<id>` | write | Schedule deletion in 14 days (owner/admin only). |
| GET | `signers&id=<id>` | read | Signers with `id`, name, email, `group`, `role`, `kind`, `status`, `signed_at`, `viewed_at`. No tokens or access codes. |
| POST | `delegate&id=<id>&signer_id=<id>` | write | JSON `{name, email, reason?}`. Reassign a pending signer whose turn it is, with the same guards as the web delegate flow. Returns the signer and a fresh `signing_link`; the old link stops working. |
| POST | `host_session&id=<id>` | write | In-person signing. The host session itself is bound to the host's logged-in browser (it locks the dashboard while the device is handed over), so an API key cannot create it on the host's device. This returns a fresh `signing_link` for the active signer (or `signer_id` if given) to open on the device; use **Sign in person** on the envelope page for the locked-down flow. Issuing the link replaces any emailed link for that signer. |
| GET | `attachments&id=<id>` | read | Signer attachments: id, label, original name, mime, size, sha256, scan status, signer id. Files are type-checked, not virus-scanned. |
| GET | `attachment&id=<id>&attachment_id=<id>` | read | Download one attachment (same authorisation as the web download). |
| GET | `comments&id=<id>` | read | Signer/sender comments, oldest first, paginated. |
| POST | `comment&id=<id>` | write | JSON `{body, signer_id?}`. With `signer_id` it is a reply in that signer's private thread and emails them; without one it is an internal sender note no signer can see. Body is 1–2000 characters. |

#### Create an envelope

Multipart `POST api.php`:

| Field | Notes |
|-------|-------|
| `pdf` | The document (PDF, or `.docx` which is converted). Or use `upload_id` / `upload_ids_json` instead. |
| `documents[]` | Additional documents (PDF or `.docx`), 10 documents total. |
| `upload_id` | A pending upload from `action=uploads` (single-use). |
| `upload_ids_json` | JSON array of pending upload ids. If no `pdf`/`upload_id` is given, the first id is the primary document and the rest are additional documents. All are single-use. |
| `title` | Required, max 255 characters. |
| `signers_json` | JSON array of `{name, email, group?, role?, kind?, access_code?, phone?}`. `kind` is `signer` (default) or `approver`; `group` sets signing order (same group signs in parallel). |
| `fields_json` | JSON array of fields (see Fields). If omitted, one signature field for signer 1 is placed. |
| `copy_recipients_json` | Optional JSON array of `{name, email}` who get the completed copy. |
| `deadline_days` | 3–90, default 30. |
| `reminder_days` | 0–30, default 0 (never). |
| `require_otp` | Truthy to require an emailed one-time code. |
| `draft` | Truthy to save a draft instead of sending. |
| `allow_delegate` | `0` or `1`, **default `1`** (kept for compatibility with existing callers). `1` lets a signer reassign the document to someone else ("Assign to someone else" on the signing page, and the `delegate` action). Send `0` when the signer's identity is fixed — for example staff onboarding — so the document cannot be handed to a different person. Anything other than `0`/`1` (or `true`/`false`) is `422`. |
| `token_days` | Signing-link lifetime in days, 1–90. Default: `max(token_days config, deadline_days)` — the config default is 14, so `max(14, deadline_days)` out of the box. An explicit value below `deadline_days` is raised to `deadline_days`, so a link never expires before the envelope deadline. The resolved value is stored on the envelope and also applies to reminder, reissued and delegated links. |
| `email_subject`, `email_message` | Optional invitation wording. |

Returns `201 {"id", "title", "status", "signing_links",
"allow_delegate", "deadline_days", "token_days"}` where
`signing_links` maps the first group's signer emails to their links
(empty for drafts). The envelope owner is the key's user and the
webhook is the key's webhook; owner/status/webhook fields in the
request are ignored.

### Documents (pending uploads)

Uploads are PDFs held for later use in envelope creation. They are
single-use: creating an envelope from an upload consumes it.

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| POST | `uploads` | write | Multipart `pdf`, **or** JSON `{"filename": "form.pdf", "content_base64": "..."}`. Same size cap (`max_upload_mb`) and PDF magic/structure checks either way. Max 20 pending uploads per user. Returns `201 {"upload_id", "original_name", "sha256"}`. |
| GET | `documents` | read | Pending uploads (own; administrators see all): id, original name, sha256, created_at. Envelope documents are listed inside each envelope response instead. |
| GET | `document&id=<id>` | read | One pending upload's metadata (owner/admin). |
| DELETE | `document&id=<id>` | write | Delete a pending upload and its file (owner only). |

### Templates

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| GET | `templates` | read | Templates (own; administrators see all), paginated. |
| GET | `template&id=<id>` | read | One template: roles, fields (including each field's prefill `default` and `options`), documents, created_at (owner/admin). |
| GET | `template_pdf&id=<id>&doc=<index>` | read | Download a template's stored PDF (owner/admin). `doc` is the 0-based `doc_index` from the template detail, default `0`. Returns the PDF bytes only — no signing links or secrets. Unknown template/document (or another owner's template) is `404`. |
| POST | `template_create` | write | Multipart `pdf`, `name`, `roles_json`, `fields_json`. Roles are 1–50 objects `{name, group?, kind?}`; field `signer` is the 1-based role index. Returns `201 {"id", "name"}`. Idempotency-Key supported. |
| POST | `template_update&id=<id>` | write | JSON `{name?, roles?, fields?}` (or `roles_json`/`fields_json`). Omitted parts keep their current values; the result is validated as a whole. Returns the template detail. |
| DELETE | `template&id=<id>` | write | Delete a template (owner/admin). Returns `409` while direct links reference it; retry with `force=1` to delete those links too. Envelopes already created from it are unaffected. `action=template_delete` is an alias. |
| POST | `template_envelope&template_id=<id>` | write | Create an envelope from a template. JSON `{signers, title?, deadline_days?, draft?, email_subject?, email_message?, allow_delegate?, token_days?}` (`allow_delegate`/`token_days` as on create above); `signers` fills every role in order, and each role's group/kind come from the template. Returns the resolved `allow_delegate`/`deadline_days`/`token_days`. Idempotency-Key supported. |
| POST | `bulk_send` | write | Send one envelope per row from a template; see below. Idempotency-Key supported. |

#### Bulk send

```json
POST api.php?action=bulk_send
{"template_id": 12, "title": "Agreement", "deadline_days": 30,
 "allow_delegate": 0, "token_days": 45,
 "rows": [
   {"name": "Alex Example", "email": "alex@example.com"},
   {"title": "Agreement for Sam",
    "signers": [{"name": "Sam Example", "email": "sam@example.com"},
                {"name": "Manager", "email": "manager@example.com"}]}
 ]}
```

The batch-level `allow_delegate` (default `1`) and `token_days`
(default `max(14, deadline_days)`) work as on create above and apply
to every envelope in the batch. Each row either gives `name`/`email` for the first role (plus optional
`fallback_signers` for the remaining roles, in order) or a `signers`
array aligned to all roles. A row `title` overrides the batch `title`.
At most 100 rows per batch. Invalid rows are skipped and reported,
never silently dropped. The response is
`{"template_id", "summary": {"total", "sent", "failed", "skipped"},
"results": [{"line", "title", "ok", "envelope_id", "signing_links",
"errors", "warnings"}]}` with status `201` when at least one envelope
was sent, otherwise `200`.

### Direct links

A direct link is a shareable URL for one template role: a visitor
enters their name and email and starts an envelope from the template.
Expiry is mandatory (default 30 days, max 366). The plain token is
only ever returned once, in the create response; listings never
contain token or access-code hashes.

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| GET | `direct_links` | read | Links created by the key's user or for their templates (administrators see all). Optional `template_id` filter, paginated. Each row has `status`: `active`, `disabled`, `expired` or `exhausted`. |
| POST | `direct_link_create` | write | JSON, see below. Returns `201 {"id", "url", "template_id", "role_index", "expires_at", "access_code_required", "warnings"}`. Idempotency-Key supported. |
| POST | `direct_link_disable&id=<id>` | write | Disable a link (creator, template owner, or admin). Takes effect immediately. |
| POST | `direct_link_enable&id=<id>` | write | Re-enable a disabled link. |

Create body: `template_id` (required), `role_index` (0-based, default
0), `label`, `envelope_title` (supports `{name}`, `{role}`,
`{template}`), `expires_days` (1–366) or `expires_at` (date-time),
`max_uses`, `access_code` (recommended; minimum 4 characters, stored
hashed), `fallback_signers` for every other role (an object keyed by
role index, a list aligned to all roles, or a list for the other roles
in order), plus optional `deadline_days`, `reminder_days`,
`require_otp`, `email_subject`, `email_message`, `allow_delegate`,
`token_days` (both as on create above; stored with the link and
applied to every envelope it starts).
The template must be sendable (for example every signer role needs a
signature field) or creation is refused with `422`.

### Field detection

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| POST | `detect_fields` | write | Multipart `pdf`, or JSON `{"envelope_id": <id>}` (draft envelopes only, matching the web page) or `{"template_id": <id>}`, with optional `doc_index`. Returns `{"ok", "proposals", "notes", "summary"}`. |

Proposals are suggestions from the PDF text layer (type, label, page,
x/y/w/h percentages, confidence, reason, doc_index). They are **never
applied automatically**; review them and send the ones you accept as
`fields_json` on create/template_create. Scanned or image-only PDFs
yield no proposals.

### Self-fill (fill a form yourself)

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| POST | `fill_save` | write | Multipart `file` (the PDF form), `items` (items JSON), `name`. The server stamps the items onto the PDF and stores both with SHA-256 hashes. Returns `201 {"id", "name", "hash", "stamped", "pages", "items_count"}`. Idempotency-Key supported. |
| GET | `fills` | read | Own saved fills: id, name, hash, pages, items_count, created_at, paginated. |
| POST | `fill_convert` | write | JSON `{"fill_id", "mode": "template"\|"envelope", "title"?}`. Converts a saved fill into a template (one `Filler` role) or an envelope draft. Owner only. Returns `201` with `template_id` or `envelope_id`. |

Items JSON is a bare array (0-based pages) or
`{"items": [...], "pages": [{"w": 595, "h": 842}], "pageBase": 1}`.
Coordinates are PDF points from the top-left. Item types: `text`
(`x, y, size, maxW?, text, ink`), `comb` (letter boxes:
`y, h, size, text, cells, ink`), `mark` (`x, y, w, h, glyph:
"tick"|"cross", ink`), `img` (`x, y, w, h, kind: "sign"|"photo",
dataUrl` as a PNG/JPEG data URL). `ink` is a `#rrggbb` colour. Limits:
500 items, 60 pages, 25 MB PDF, 30 saves per user per hour.

### Verify by hash

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| POST | `verify` | read | JSON `{"sha256": "..."}` or multipart `pdf` upload (hashed on the server, not kept). |

Returns `{"match": false, "sha256": "..."}` or, on a match,
`{"match": true, "sha256", "kind": "signed"|"certificate"|"original",
"status"}`. When the envelope is accessible to the key's user the
response also includes `envelope_id`, `title`, `signed_sha256`,
`cert_sha256` and `audit_chain_intact`; other users learn only that it
matched and the envelope status. Signed and certificate hashes are
matched before original-document hashes.

### Webhook deliveries

| Method | Action | Scope | Notes |
|--------|--------|-------|-------|
| GET | `webhook_deliveries` | read | Delivery log for envelopes the key's user can access (administrators see all): id, envelope_id, url, event, status, attempts, last_error, next_retry_at, created_at, delivered_at. Paginated. |

## Webhooks

Set a webhook URL (and secret) on an API key, or a site-wide webhook
in Settings. Envelopes created with that key use the key's webhook;
other envelopes use the site-wide one. The endpoint receives a JSON
POST for each event:

```json
{"event": "envelope.completed", "envelope_id": 123, "title": "Agreement",
 "status": "completed", "signed_sha256": "abc...", "at": "2026-12-13 09:25:52"}
```

Events:

| Event | When |
|-------|------|
| `envelope.sent` | An envelope is created already sent, a draft is sent, or an expired envelope is revived with a new deadline. |
| `envelope.viewed` | A signer opens their signing link for the first time. |
| `envelope.signed` | A signer signs, or an approver approves (including provider signing). Fires before `envelope.completed` for the last signer. |
| `envelope.completed` | All signers have signed and the signed PDF and certificate are ready. |
| `envelope.declined` | A signer declines. |
| `envelope.expired` | The deadline passes (detected by cron). |
| `envelope.voided` | The envelope is voided. |
| `envelope.delegated` | A signer is reassigned to a new person. |

When a secret is set, each delivery is signed:

```http
X-Signature: sha256=<hex HMAC-SHA256 of the raw request body, keyed with the secret>
```

Verify it against the **raw** body bytes, before parsing JSON, using a
constant-time comparison. PHP example:

```php
<?php
$secret = getenv('WEBHOOK_SECRET');
$raw = file_get_contents('php://input');
$given = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
$expected = 'sha256=' . hash_hmac('sha256', $raw, $secret);
if (!hash_equals($expected, $given)) {
    http_response_code(401);
    exit('bad signature');
}
$event = json_decode($raw, true);
// handle $event['event'] for $event['envelope_id']; respond 2xx quickly
```

Generic pseudocode:

```text
raw = request body bytes
expected = "sha256=" + hex(hmac_sha256(secret, raw))
if not constant_time_equals(expected, header "X-Signature"): reject 401
event = parse_json(raw)
```

Delivery and retries: the first attempt happens immediately. A
non-2xx response (or a blocked/unreachable URL) leaves the delivery
`pending`; cron retries due deliveries with exponential backoff
(about 2, 4, 8, 16 minutes, capped at an hour) up to 5 attempts, then
marks it `failed`. Webhook URLs must be public http(s) URLs; private
or reserved targets are refused. Every attempt is recorded in the
delivery log (`action=webhook_deliveries`, and the Webhooks page in
the web app, where a delivery can also be resent manually). Respond
with any 2xx status; redirects are not followed. Make handlers
idempotent: the same event may be delivered more than once.

## Examples

Create an envelope from an uploaded PDF:

```bash
curl -X POST https://example.com/sign/api.php \
  -H "Authorization: Bearer $HANKO_KEY" \
  -H "Idempotency-Key: order-1234" \
  -F pdf=@agreement.pdf \
  -F title="Agreement" \
  -F 'signers_json=[{"name":"Alex Example","email":"alex@example.com"}]' \
  -F 'fields_json=[{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":80}]'
```

Upload first (base64), then create from the upload:

```bash
curl -X POST "https://example.com/sign/api.php?action=uploads" \
  -H "Authorization: Bearer $HANKO_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"filename\":\"agreement.pdf\",\"content_base64\":\"$(base64 -w0 agreement.pdf)\"}"
# -> {"upload_id": 7, "original_name": "agreement.pdf", "sha256": "..."}

curl -X POST https://example.com/sign/api.php \
  -H "Authorization: Bearer $HANKO_KEY" \
  -F upload_id=7 \
  -F title="Agreement" \
  -F 'signers_json=[{"name":"Alex Example","email":"alex@example.com"}]' \
  -F 'fields_json=[{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":80}]'
```

Create from a template:

```bash
curl -X POST "https://example.com/sign/api.php?action=template_envelope&template_id=12" \
  -H "Authorization: Bearer $HANKO_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-1235" \
  -d '{"title":"Agreement","signers":[{"name":"Alex Example","email":"alex@example.com"}]}'
```

Create a direct link:

```bash
curl -X POST "https://example.com/sign/api.php?action=direct_link_create" \
  -H "Authorization: Bearer $HANKO_KEY" \
  -H "Content-Type: application/json" \
  -d '{"template_id":12,"label":"Website","expires_days":90,"access_code":"open-sesame"}'
# -> {"id": 3, "url": "https://example.com/sign/index.php?page=direct&token=...", ...}
```

Save a self-filled form:

```bash
curl -X POST "https://example.com/sign/api.php?action=fill_save" \
  -H "Authorization: Bearer $HANKO_KEY" \
  -F file=@form.pdf \
  -F name="Application form" \
  -F 'items=[{"type":"text","page":0,"x":100,"y":100,"w":200,"h":20,"size":11,"text":"Alex Example","ink":"#000000","label":"Name"}]'
```

Verify a document by hash:

```bash
curl -X POST "https://example.com/sign/api.php?action=verify" \
  -H "Authorization: Bearer $HANKO_KEY" \
  -H "Content-Type: application/json" \
  -d '{"sha256":"<64 hex characters>"}'
```

## Audit logging

Mutating API calls are recorded: envelope actions in the envelope's
audit trail (visible via `action=events`), and account-level actions
(uploads, template create/update/delete, direct-link changes, bulk
send, document deletion, key creation/rotation/revocation) in the
system audit log. Signing links, tokens, access codes and filled form
values are never written to audit details.
