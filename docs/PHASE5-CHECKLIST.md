# Phase 5 checklist — "Fill it yourself" + API completion

Date: 13 Dec 2026. Local repo only; nothing deployed or pushed.
Generic product language throughout (application/registration forms);
no organisation-specific wording in UI, help, fixtures, docs or comments.

## Plan items

1. **Fill shell / open** — Done. `page=fill` shell (`phase5_fill.php`,
   `assets/fill.js`): PDF up to 60 pages / 25 MB with plain rejection,
   password sheet (bundled PDF.js, `isEvalSupported:false`), photo intake
   downscaled to 2200px with paper cleanup, IndexedDB session resume with
   7-day expiry + Discard, password never persisted. AcroForm PDFs offer
   "Use form's own fields" vs "Fill over it" (flatten disclosed), never silent.
2. **Tap detection + tools** — Done. `assets/formdetect.js` (adapted MIT
   algorithm, attribution header + NOTICE.md): comb letter boxes, DD/MM/YYYY
   date groups with breaks, box/table cell, solid/dotted line, tick/cross,
   free text. Typing dock with synchronous focus, chips, size controls,
   auto-shrink, overflow warning.
3. **Sign / photo** — Done. Shared `assets/sigpad.js` draw, typed, upload,
   signature-from-paper-photo cleanup, saved signature fetch (same-origin,
   on tap only); photo pan/zoom crop-to-box, passport 35:45 fallback.
4. **Saved details** — Done. 10 starter fields + custom, browser-only by
   default (localStorage), comb-aware chips, explicit opt-in server sync
   (AES-256-GCM at rest, `p5enc:v1:`), clear-on-device / clear-everywhere.
   No plaintext-forever storage.
5. **Output** — Done. Bundled pdf-lib 1.17.1 (local, MIT licence beside it)
   vector write; page-picture path for password/photo; KB fitting
   100/200/300/500 KB / 1 MB with honest can't-fit and rasterise disclosure;
   download + Web Share where supported; sanitised `-filled.pdf` name.
6. **Save to HankoSign** — Done. Explicit-only upload; server FPDI stamp,
   SHA-256 of original + stamped, audit `form_filled` counts only (never
   values), saved-forms list, convert to template or draft envelope
   (`source='self_fill'`). Rate limit 30 saves/user/hour; item validation
   (types, geometry, image magic bytes, size caps); other-user access 404.
7. **Editor/signer carry-over** — Done. `comb` + `photo` field types in
   palette, editor, signer page and stamping (letters centred per cell,
   group-aware; photo fills box, magic-byte validated, hash on certificate).

## Privacy

Client-side fill makes zero external requests (asserted in browser journeys:
all requests same-origin). Nothing is uploaded unless the user explicitly
chooses Save to HankoSign. Details sync is off by default.

## Evidence

- E2E: **583 checks passed** (514 Phase 4 baseline + 19 Phase 5 server
  checks + 26 API checks + 8 state-machine checks + module suites).
  State-machine unit suite: 137/137 (`tests/test_state_machines.php`).
  API scratch suite: 83/83. Colab: 525 passes before the installer
  section, where that VM host checks blocked fresh install (environment). Two pre-existing test-fixture bugs fixed en route
  (test SMS account SID contained underscores the validator rejects;
  `tests/swarm-v6/test_service_tests.php`, `tests/swarm-v5/test_backup_sms.php`).
- Detection: node harness `tests/formdetect.test.js` **31/31**; browser taps
  on generated fixtures **9/9** (16/20-cell combs, 8-cell date groups with
  breaks `00101000`, tick snap, table cell, photo box).
- Browser journeys (headless Chromium, desktop + 390px): open letter-box
  form, comb + date + tick, output PDF, result sheet, download, zero
  external requests — 14/14. Sign draw + photo crop + Save to HankoSign via
  UI (record created, link shown). KB shrink 250 KB scan → 189 KB under a
  200 KB limit, downloaded file verified.
- Screenshots: `phase5-*.png` in `~/workspace/hankosign-restyle-shots/`
  (landing, open, comb, filled, result, sign sheet/drawn, photo sheet/crop,
  signed, saved, KB shrink; desktop + mobile where relevant).
- Fixtures: `tests/make_fill_fixtures.py` generates application-form (2pp),
  registration-form, letterbox-form, table-form, rotated-form, acroform-form
  into `tests/fixtures/` (fictional data, generic titles).
- `php -l` clean on all root PHP; `node --check` clean on fill.js/formdetect.js.

## Bugs found and fixed during verification

- **High**: global theme `canvas{background:#fff}` made the transparent ink
  layer opaque white, hiding the form page under it (detection/output still
  worked). Fixed in theme.css (`.fill-ink-canvas{background:transparent}`,
  border/radius reset, `.fill-thumb{height:auto}` for the same global rule's
  160px height squashing the result thumbnail).
- **Medium**: selection delete/resize buttons showed their text labels
  overflowing the 44px circles; labels hidden (aria-labels kept).
- **Low**: mobile topbar overflow clipped Zoom/Save; wraps now, filename on
  its own row.
- **Test-only**: SMS fixture SID underscores (above); e2e staging config key
  format (64-hex) documented in this run.

## Limitations (plain)

- Detection assumes upright pages; `/Rotate 90` pages display sideways and
  comb detection will not fire (free text + vector output still correct).
- No perspective correction for form photos (v1).
- Server stamp uses Helvetica/WinAnsi: non-Latin text becomes `?` in the
  server-saved copy (client download renders it as pictures correctly).
- KB-shrink and password/photo outputs rasterise pages (disclosed in UI);
  text is not selectable in those files.
- MySQL DDL not live-tested (SQLite tested; additive schema only:
  `users.details_enc/details_sync/details_updated_at`, `self_fills` table).
- Not live-tested: real password PDF, camera capture, iOS Safari
  share/keyboard. Code paths follow the studied app + mock-verified payloads.
- Saved-fill `items_json` retains filled values in the database (needed for
  convert); audit/logs never contain values.

## Attribution

- Form Filler (MIT, Copyright (c) 2026 Raj Tries): header in
  `assets/formdetect.js`, entry + licence text in `NOTICE.md`. No branding
  in UI.
- pdf-lib 1.17.1 (MIT, Copyright (c) 2019 Andrew Dillon):
  `assets/pdflib/LICENSE` + `NOTICE.md`. Bundled locally, no CDN.

## API + state machines (same release)

- API: see docs/API.md for the full surface (auth/scopes/rotation,
  documents, envelopes, templates CRUD, direct links, bulk send, signers/
  delegate, attachments, comments, detection, fill save/convert,
  verify-by-hash, webhooks HMAC + delivery log, idempotency, rate limits).
- State machines: see docs/STATE-MACHINES.md (envelope, signer/approver/CC,
  direct link, webhook delivery, API key, fill session) with transition
  tables, race-safe conditional updates, audit per transition, API 409 on
  invalid transitions, terminal-state immutability.

## Wording pass (13 Dec 2026, evening)

Plain-language exits so self-fill users are not confused, and recipients
sent a document to sign never see these choices at all:

- Result sheet: primary **Download filled form** ("Saved to your device
  only. Nothing is uploaded."), **Share filled form** ("Send the filled
  form using another app on this device. Nothing is uploaded.", note
  hidden when sharing is unsupported), secondary **Save a copy in
  HankoSign** ("Stored in your HankoSign account with an audit record,
  so you can find it later and check it has not changed."), then
  **Keep editing**. Topbar action renamed Save -> **Finish** (it opens
  these choices; it does not save anything by itself).
- Fill page intro, landing lede, busy/toast/saved messages and dashboard
  card updated to the same wording. Saved list heading: "Copies saved
  in HankoSign".
- Template/envelope conversion moved behind **Advanced: reuse this
  form** with plain explanation; buttons "Make a reusable template" and
  "Start a document to send for signing" (no envelope/template jargon
  at first level).
- New help guide "Fill a form yourself" (Fill group) explaining each
  exit, noting recipients never see these choices.
- Signer-flow separation verified: `assets/sign.js`/`editor.js` contain
  no self-fill/save/account copy; fill assets load only on the
  login-required `page=fill` (`phase5_fill.php`); envelope, direct-link
  and in-person flows render via sign.js only.
- Evidence: e2e **583 checks passed** (unchanged baseline, Colab PHP +
  SQLite), `php -l`/`node --check` clean, 390px screenshot
  `phase5-save-sheet-plain.png` in `~/workspace/hankosign-restyle-shots/`.
  Backups in `~/workspace/hankosign-backups/ux-wording/`.
