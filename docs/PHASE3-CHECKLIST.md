# Phase 3 checklist — preview, bulk, Direct Links, attachments, in-person, email polish

Date: 13 December 2026. Local repo only; not deployed, not pushed.
Plan: `docs/IMPROVEMENT-PLAN.md` Phase 3. Module notes:
`docs/PHASE3-PREVIEW-HOST-NOTES.md`, `docs/PHASE3-BULK-LINKS-NOTES.md`,
`docs/PHASE3-ATTACH-EMAIL-NOTES.md`.

## Items + acceptance evidence

1. **Preview as signer** — `page=preview_as_signer` (login + can_access),
   recipient select, desktop/mobile width, completed sample fills,
   read-only sign.js branch (no sign form, own fields active, others
   muted), no token/viewed/audit writes. Entry links on envelope detail.
   Evidence: e2e `phase3 preview signer2 mobile completed`,
   `phase3 preview read-only no sign form`, `phase3 preview writes no audit`.
2. **CSV bulk send** — upload or paste CSV (or legacy pipe rows),
   header auto-mapping + mapping selects on preview, validation preview
   flags bad rows, confirm sends valid rows only, per-row results link
   each envelope. Evidence: e2e 20-row CSV with 2 bad rows →
   preview flags, 18 sent, results link envelopes. Legacy send-to-many
   test updated to preview/confirm and passes.
3. **Direct Links + QR** — per template role, mandatory expiry,
   optional access code (recommended in UI; hashed), max uses, rate
   limiting, one-click disable, pure-PHP QR SVG (no CDN/dependency),
   token stored hashed, shown once. Signed-out landing, generic refusal
   when disabled/expired, `direct_link` audit distinguishes signers.
   Evidence: e2e direct link created with QR, landing signed out, start
   reaches sign page, audit distinguishes, disabled link refuses.
4. **Attachment-request field** — new `attachment` field type in editor
   palette + signer flow; PDF/PNG/JPEG magic-byte validation, 10 MB cap,
   stored with envelope, listed + downloadable on envelope detail,
   listed on certificate/audit with SHA-256, honest "not virus-scanned"
   note at upload and download. Evidence: e2e attachment input + virus
   note, completes, stored, downloads, certificate lists it.
5. **In-person/host mode** — envelope detail → Sign in person picker,
   identity-confirm screen, nav-less layout + route guard while hosting
   (dashboard redirects to hand-back), saved signature suppressed,
   hand-device-back screen, host password required to return.
   Evidence: e2e host picker, identity screen, dashboard locked, wrong
   password stays locked, host password returns.
6. **Email polish** — branded HTML + plain-text multipart already from
   Phase 0 (verified, not regressed); per-envelope opt-in "Attach signed
   PDF to completion emails" (link-only default, 10 MB cap, all-or-
   nothing with audit reason). Evidence: e2e completion email attaches
   signed PDF + certificate (mail log ATTACHMENT lines).

## Deferred mobile-pass items folded in

- Drawn-initials overlay preview: sign.js now renders drawn initials
  image in overlay. Blank/dot signature rejection + uploaded signature
  trim/white-to-transparent via `p3_sig_image_normalise_v2` on drawn,
  uploaded, saved and initials paths. Evidence: e2e blank signature
  rejected. Review-panel initials fidelity and overlay/stamp geometry
  (Low) remain as logged in the mobile checklist.

## Bugs fixed

- **Edit signers clears all fields (Phase 2 deferred, medium): fixed.**
  Fields remapped to kept signers (email, then position), blank access
  codes preserved, removed signers' fields dropped and counted, flash
  reports kept/dropped. Evidence: e2e edit signers keeps fields.
- API-created envelopes now run the same send guardrails as web
  (422 on guardrail errors for non-draft); approver-only envelopes
  allowed on web and API (plan defaults applied).

## Schema (additive only)

- `envelopes.attach_signed_pdf`, `envelopes.source`,
  `signers.source`, `signers.in_person_host` (nullable/defaulted).
- New tables `direct_links`, `direct_link_attempts`,
  `signer_attachments` (created idempotently, SQLite + MySQL DDL).

## Tests

- `php -l` clean: index, lib, v3_pages, api, phase3_* modules.
  `node --check` clean: sign.js, editor.js.
- e2e local staging (PHP 8.3 + SQLite, opcache off): **490 checks PASS**
  before the standalone v6 service suite, including 24 new Phase 3
  checks; baseline was 482. The standalone
  `tests/swarm-v6/test_service_tests.php` fails 3 SMS-mock checks
  locally (86 passed, 3 failed) — pre-existing environment issue,
  unrelated to Phase 3; previous phases stubbed these suites on Colab.

## Remaining limitations (plainly)

- No virus scanning of signer attachments (stated in UI).
- Direct-link access code is recommended, not forced, in the create UI.
- Host mode: emailed link dies when hosting starts (token rotation);
  access-code/OTP gates still apply after identity confirm.
- Real-iPhone feel and Gmail rendering still owed after deploy.
- Colab (PHP 8.3.6 + SQLite): 487 checks PASS incl. all 24 Phase 3 checks; only failure was the excluded standalone swarm suite file in the tarball. Playwright phase3 screenshots not captured this session (no local Playwright); e2e covers the flows, visual check owed.
