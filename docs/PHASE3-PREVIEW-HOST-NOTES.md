# Phase 3 preview-as-signer + in-person/host mode — integration notes

Scope: IMPROVEMENT-PLAN Phase 3 item 1 (preview as signer) and item 5
(in-person/host mode), plus the deferred `signers_edit` field-clearing bug.

Deliverable so far: **`phase3_preview_host.php`** (isolated, no side effects
on include, nothing wired yet) + this file. No existing file was edited.
`php -l` clean (PHP 8.3); pure functions and `p3_signers_edit_apply()`
smoke-tested against in-memory SQLite with stubbed `db()/get_envelope()/
get_signers()/audit()` (email-correction keeps signer id + fields + access
code; removal drops only that signer's fields; host guard/identity/end
password flow verified). Not yet tested inside the running app — that is
the integration step below.

## What the code looks like today (facts the design rests on)

- Sign page (`index.php` ~492–1285, public token route): builds
  `$signConfig` (~996) — `docs[]` (url = `page=sign_original&token=…`),
  `fields[]` with `own` (this signer, and not approver), `signerName`,
  `signerIdx`, `value` only for other signers who already signed —
  emitted as `window.HANKO_SIGN`. `assets/sign.js` renders PDF.js pages,
  overlays own fields active / others muted (`.is-other`), moves the real
  form controls (`field_<id>`) into overlays once `viewerMode` flips true
  on first page render, and falls back to the server form if rendering
  fails. Guided flow, progress, signature modal all assume a live
  `#signform` with `#pad`, `#sig_text`, `#guided-btn`, etc.
- `page=sign_original` requires a valid token, identity gates passed,
  envelope `sent`, signer pending and in the active group (or signed).
  It therefore **cannot** serve preview of a draft or a later group.
  `page=prepare_doc` (index.php ~405) serves one document to a logged-in
  user who `can_access()` the envelope, any status — that is the preview
  document source.
- Envelope detail (`page=envelope`, index.php ~1397): signer table with
  Remind/new-link + correct-email forms (pending+sent), envelope actions,
  Review/Prepare/Edit-signers links, audit trail. This is where
  "Preview as…" and "Sign in person" entry points belong; Review
  (`v3_pages.php` ~267) and Prepare (~364) are the draft-side entries.
- `layout()` (index.php ~51) renders the full dashboard nav whenever
  `$_SESSION['uid']` is set — including on the public sign page. A hosted
  signer on the host's session would see (and could click) Dashboard,
  Templates, account menu, Log out. Host mode must suppress that.
- Saved signature is offered when the logged-in user's email matches the
  signer's (index.php ~796). In host mode that is the *host's* saved
  signature if host == signer email; suppress it while hosting.
- `issue_token()` (lib.php ~619) stores only the SHA-256 hash and rotates
  on every issue. There is no way to recover the emailed link's plaintext,
  so host start must issue a fresh token and the emailed link dies.
  `activate_group()` has the same property and the UI already copes.
- Audit: `audit($envId,$event,$detail)` hash-chained, joins an open
  transaction. New events used here: `host_signing_started`,
  `host_identity_confirmed`, `host_signing_completed`,
  `host_signing_ended`, `host_return_failed`, and the existing
  `signers_edited` (richer detail).

## Diagnosis: edit signers clears fields (exact cause)

`v3_pages.php` `signers_edit` POST handler (~305–342). On save it runs,
in one transaction:

```php
db()->prepare('DELETE FROM fields WHERE envelope_id=?')->execute([$id]);
db()->prepare('DELETE FROM signers WHERE envelope_id=?')->execute([$id]);
// then re-INSERTs every signer from scratch (new autoincrement ids)
```

Fields are deleted explicitly — not a cascade (schema has no FKs) and not
a prepare-save side effect. It is deliberate-but-lossy code: the flash
even says "Fields were cleared, place them again in Prepare" and the form
warns "Saving clears placed fields". Because signers are re-inserted with
new ids, even keeping the field rows would orphan them (`fields.signer_id`
would point at dead ids). Two collateral losses ride along: blank access
codes are re-hashed as `null` (existing codes silently cleared — the form
warns about this too), and signer identity (id, token/OTP/viewed state)
is reset. Draft-only, so no signed data is at risk; the cost is pure
sender rework — fix one email typo, re-place every field.

Fix (implemented in the module, patch below): match edited rows to
existing signers — **email first (case-insensitive), then slot order when
the count is unchanged** — and UPDATE matched signers **in place**. The
signer id never changes, so fields (geometry, `doc_index`, w/h, options,
defaults) are preserved by construction; no field remapping write is
needed at all. Added signers insert, removed signers delete with only
their own fields, blank access code keeps the existing hash, and an
email change clears token/OTP/viewed so a corrected address never
inherits a live link. `p3_signers_edit_remap_plan()` exposes the match
(old id → new index, `by: email|order`, dropped/added) for a dry-run
warning UI; `p3_signers_edit_apply(..., ['dry_run'=>true])` returns
preserved/dropped field counts without writing.

Order-matching caveat, stated plainly: with an unchanged count, replacing
a person in the same slot (new name + new email) inherits that slot's
fields. That is the intended "correct this slot" semantics, but the UI
should warn when a match is `by: order` and the name also changed
(dry-run plan makes this checkable before save). When the count changes,
no order guessing happens: unmatched old fields drop, new signers start
empty — also worth a confirm line from the dry-run counts.

## Module API (`phase3_preview_host.php`, all `p3_` prefixed)

Preview:

| Function | Purpose |
|---|---|
| `p3_preview_sample_value(array $field, array $signer): string` | Completed-preview fill; sender default wins, else per-type sample (name/initials/today/first option/`1`/`123`/`Sample text`) |
| `p3_preview_fields(array $fields, array $signers, int $recipientId, bool $completed=false): array` | Pure. `HANKO_SIGN` field shape + `muted`, `sample`. Own = recipient & not approver; others muted; values mirror live page, or all sample-filled when `$completed` |
| `p3_preview_data(array $env, array $signers, array $fields, int $recipientId, array $opts=[]): ?array` | Pure. Full config (`docs/fields/signerName/approver/pdfjs`) + `preview` block (recipient, width, completed, own/muted/required counts, recipient list). Docs default to `prepare_doc`. Null if recipient not on envelope. opts: `width`, `completed`, `docs`, `doc_url` |
| `p3_preview_load(int $envId, int $recipientId, array $opts=[]): ?array` | DB wrapper (same field JOIN/order as sign page). Read-only: no token, no `viewed_at`, no audit. Caller must `can_access()` or pass `opts['authorize']` |
| `p3_preview_toolbar_html(array $env, array $signers, int $recipientId, array $opts=[]): string` | GET form: recipient select, Desktop/Mobile radios, completed checkbox, Apply, Back to editing (prepare if draft else envelope). No-JS safe; `data-p3-*` hooks for enhancement |
| `p3_preview_banner_html(array $data): string` | "Previewing exactly what X will see…" / sample-fill honesty banner |
| `p3_preview_field_list_html(array $data): string` | No-JS/viewer-failed fallback list, own vs muted, sample values marked. Inputs have no `name` — unsubmittable |
| `p3_preview_shell_html(array $env, array $signers, array $data, string $innerHtml, array $opts=[]): string` | Toolbar + banner + caller viewer in width shell (mobile = inline `max-width:420px`, works pre-CSS) |
| `p3_preview_config_script(array $data): string` | `window.HANKO_SIGN=…` script tag (same JSON flags as index.php) |
| `p3_preview_width($w): string` | Normalise to `desktop`/`mobile` |

Host mode (session key `$_SESSION['p3_host']`):

| Function | Purpose |
|---|---|
| `p3_host_start(array $env, array $signer, array $hostUser, array $opts=[]): array` | Validate (sent, unexpired, pending, active group, not already hosting), `issue_token()`, set session flag (`identity_confirmed=false`, TTL default 30 min, cap 5–120), clear stale gate passes, audit `host_signing_started`. Returns `ok/error/token/sign_url/session`. Caller must `can_access()` or pass `opts['authorize']` |
| `p3_host_session(): ?array` / `p3_host_active(?int $envId=null, ?int $signerId=null): bool` | Current session (expired auto-cleared) / flag check |
| `p3_host_guard(string $page, array $allowed=P3_HOST_ALLOWED_PAGES): ?string` | Redirect URL (`host_done`) when hosting and page not allowed (`sign, sign_original, sign_download, host_done, host_end`), else null. **The** dashboard-isolation check |
| `p3_host_confirm_identity(string $typedName, bool $acknowledged): array` | Typed-name + acknowledgement attestation; sets flag, audits `host_identity_confirmed`. Not IDV; sign-page gates still apply after |
| `p3_host_identity_confirmed(): bool` | Flag check for the sign-flow intercept |
| `p3_host_end(array $opts=[]): array` | Clear flag + gate passes, audit ended/completed, return `return_url`. opts: `reason`, `host_password`+`host_user` (must verify or nothing clears — signer can't tap-return into the dashboard), `invalidate_token` (rotate while still pending; also kills emailed link; never after completion) |
| `p3_host_picker_html(array $env, array $signers, string $actionUrl): string` | Per-signer "Sign in person" POST buttons (active group only) + fresh-link warning copy |
| `p3_host_identity_html(array $env, array $signer, string $actionUrl, string $error=''): string` | Identity-confirm screen |
| `p3_host_done_html(string $actionUrl, string $signerStatus='', string $error=''): string` | Hand-device-back screen; host-password return form |

Signers-edit fix:

| Function | Purpose |
|---|---|
| `p3_signers_edit_remap_plan(array $oldSigners, array $newSigners): array` | Pure matching: email, then order (same count only). `map/matches/dropped_old_ids/added_new_indexes` |
| `p3_signers_edit_apply(int $envId, array $newSigners, array $opts=[]): array` | Draft-only, same validation as current handler, in-place update/insert/delete in one transaction, audit `signers_edited` with preserved/dropped counts. opts: `dry_run`, `authorize` |

## Integration steps (patches to existing files, in order)

1. **Load the module** — `index.php` after `require lib.php/icons.php`:
   `require __DIR__ . '/phase3_preview_host.php';`
2. **Host guard first** — immediately after `$page` is parsed (before
   public v3 pages and the sign route):
   ```php
   $p3Redirect = p3_host_guard($page);
   if ($p3Redirect !== null) { header('Location: ' . $p3Redirect); exit; }
   ```
   Note `embed_sign` is aliased to `sign` before this — keep the guard
   after that alias. Back-button/history to dashboard/envelope/templates
   now lands on `host_done`. (Static assets are files, not routes; the
   document itself is only reachable via `sign_original` + token.)
3. **Nav-less layout while hosting** — in `layout()`, when
   `p3_host_active()`, render brand + theme toggle only (no nav, no
   account menu, no New envelope, footer legal links may stay). Without
   this the signer sees dashboard links on the sign page even though the
   guard blocks following them — confusing and trust-eroding.
4. **Preview route** (private section, after `require_login()`; or in
   `v3_pages.php` private scope beside prepare/review):
   ```php
   if ($page === 'preview_as_signer') {
       $id = (int)($_GET['id'] ?? 0); $env = get_envelope($id);
       if (!$env || !can_access($env)) { layout('Not found', '<h1>Envelope not found</h1>'); exit; }
       $signers = get_signers($id);
       $data = p3_preview_load($id, (int)($_GET['signer'] ?? 0), [
           'width' => $_GET['width'] ?? 'desktop',
           'completed' => !empty($_GET['completed']),
       ]);
       if (!$data) { layout('Preview', '<h1>Add a signer first</h1>…'); exit; }
       // viewer markup: reuse the $viewerHtml block from the sign page
       // (extract it, or copy) inside p3_preview_shell_html(...), then
       // p3_preview_field_list_html($data) as fallback, then
       // p3_preview_config_script($data) + pdfjs + sign.js scripts.
   }
   ```
   Entry links: envelope detail signer rows ("Preview"), Review and
   Prepare headers ("Preview as signer", draft included — that is the
   point: check before sending).
5. **sign.js read-only branch** (small, required): preview config carries
   `preview.read_only=true`. In `assets/sign.js`: when read-only, skip
   guided/progress/modal/form wiring (there is no `#signform`), render
   overlays for all fields with own active / other muted, show `value`
   text inside own overlays too (completed sample fills; checkbox
   Yes/No like the existing other-signer branch), and never call
   `moveControlsIntoOverlays()`. Everything else (PDF.js render, paging,
   zoom, thumbnails, `viewerMode` flip, fallback reveal of
   `.sd-p3-field-list`) is reused as-is. Do not fake a stub sign form to
   avoid this patch — a submittable-looking form in preview is exactly
   the accident this feature must not have.
6. **Host routes** (private section):
   - `page=host&id=…` GET: `can_access`, render
     `p3_host_picker_html($env, get_signers($id), 'index.php?page=host&id='.$id)`
     (or embed the picker directly on envelope detail for sent envelopes
     and skip the extra page — picker HTML is self-contained either way).
   - POST `action=host_start`: `csrf_check()`, load signer, call
     `p3_host_start($env, $signer, current_user(), ['authorize' => fn() => can_access($env)])`;
     on ok `header('Location: ' . $r['sign_url'])`, else flash error.
     Do **not** `session_regenerate_id()` here: the v6 session registry
     keys on `session_id()` and `current_user()` would start failing;
     the flag + guard is the isolation, not a new session.
   - `page=host_done` GET/POST: render `p3_host_done_html('index.php?page=host_done', $signerStatus, $err)`;
     POST `action=host_end`: `csrf_check()`, then
     `p3_host_end(['reason' => $_POST['reason'] ?? 'returned',
     'host_password' => input_string($_POST['host_password'] ?? ''),
     'host_user' => current_user()])` and redirect to `return_url` on ok.
     `host_done` must be reachable while hosting (it is in the allowlist)
     and must not require anything the guard blocks.
7. **Sign-flow intercepts** (in the `page=sign` block):
   - After signer resolution + pending/turn checks, before identity
     gates: if `p3_host_active($envId, (int)$signer['id'])` and not
     `p3_host_identity_confirmed()`, handle POST `action=host_identity`
     via `p3_host_confirm_identity(...)` (csrf first), else render
     `p3_host_identity_html(...)` and exit. Access code / OTP / SMS /
     IDV gates then run unchanged — hosting does not bypass them; if
     product later wants "host vouched, skip access code", that is an
     explicit policy change with its own audit event, not a default.
   - Suppress saved signature while hosting:
     `$savedSig = p3_host_active() ? null : $savedSig;` after it is built.
     Same consideration for Part 11 re-auth (host password ≠ signer
     identity) — leave Part 11 as-is; it will simply also apply.
   - Delegate/decline panels: keep decline (signer's right), consider
     hiding delegate while hosting (assigning from the host's device
     emails a third party; harmless but surprising). Product call.
   - Signed/thank-you branch: when `p3_host_active(...)`, append a
     "Hand the device back" button linking `page=host_done` (reason
     completed is derived there from signer status). Do not auto-end the
     session on completion — the signer may still download their copy,
     and ending requires the host password by design.
8. **signers_edit patch** (`v3_pages.php` ~305–365): replace the
   delete/reinsert block with
   ```php
   $res = p3_signers_edit_apply($id, $signers);
   if (!$res['ok']) $err = $res['error'];
   else {
       flash('Signers saved. ' . $res['fields_preserved'] . ' field(s) kept'
           . ($res['fields_dropped'] ? '; ' . $res['fields_dropped'] . ' field(s) removed with removed signer(s)' : '') . '.');
       header('Location: index.php?page=prepare&id=' . $id); exit;
   }
   ```
   (validation inside `p3_signers_edit_apply` duplicates the handler's —
   the handler's own loop can then be deleted), and change the form copy
   from "Saving clears placed fields…" to "Fields stay placed for signers
   you keep (matched by email, then by position). Removing a signer
   removes their fields. Leave an access code blank to keep the current
   one." Optional but recommended: dry-run on save-confirm when
   `fields_dropped > 0` or an order-match changed the name.
9. **CSS** (`theme.css`, new classes only): `.sd-p3-toolbar` (flex, wrap,
   gap, surface/border like `.sd-viewer-bar`), `.sd-p3-field`,
   `.sd-p3-width` fieldset reset, `.sd-p3-seg` segmented radios,
   `.sd-p3-banner`, `.sd-p3-preview.is-mobile .sd-viewer` (full-bleed
   within the 420px shell), `.sd-p3-field-list .is-other` muted,
   `.sd-p3-host-picker/-row/-identity/-done` spacing. Reuse existing
   tokens; check dark mode + 360px width. Toolbar/shell already work
   unstyled, so this is polish, not a blocker.
10. **Tests**: add e2e checks — preview signer 2 on mobile width (only
    their fields active, others muted; completed shows sample fills;
    preview writes no audit/viewed/token), host flow on a sent envelope
    (start → identity → sign → host_done → wrong password stays locked →
    host password returns to envelope; dashboard URL typed mid-host
    redirects; emailed link dead after host start; audit shows
    started/confirmed/completed), signers_edit (fix email typo → fields
    intact incl. doc_index/w/h; remove signer → only their fields gone;
    blank access code preserved).

## Acceptance mapping (IMPROVEMENT-PLAN Phase 3)

- Item 1: "preview signer 2 on mobile width; only their fields active;
  completed preview shows sample fills" — toolbar recipient + width +
  completed toggles, own/muted from the same rule as the live sign page,
  sample fills per type. Read-only by construction (no form, no token).
- Item 5: "host a signing on a tablet; signer never sees dashboard;
  completion returns to host view" — guard + nav-less layout + host_done
  password return. "Returns to host view" is deliberately *via* the host
  password: an unauthenticated return would hand the dashboard to whoever
  holds the tablet, which is the failure this feature exists to prevent.

## Open decisions for Ankit

1. Access code/OTP during hosting: keep (current design) or let the host
   vouch and skip, with an audit event? Keeping is safer; skipping is
   smoother at a counter where the code was emailed to the signer.
2. Delegate panel while hosting: hide or keep?
3. Host session TTL 30 min default — right for counter use?
4. Preview for completed/voided envelopes: allowed in this design
   (sender-side, read-only). Restrict to draft/sent if preferred.
