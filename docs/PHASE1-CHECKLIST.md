# Phase 1 checklist — document-rendered signing (13 Dec 2026)

Parity target: near-identical experience to DocuSign / Dropbox Sign /
Adobe-class platforms, in HankoSign's own code and vermillion-seal
identity. Signer journey reference: Dropbox Sign. Signature adoption
reference: DocuSign. No copied logos, assets, copy or code.

Status: **all 6 items done and verified.** Backups of every edited file
are in `~/workspace/hankosign-backups/phase1/` (relative paths, `.orig`
suffix). Nothing pushed or deployed; local copy only. A parallel
branding task was creating `brand/` assets during this work; no brand
assets or header/logo placement were touched or overwritten, and no
overlap was observed in the working tree.

## Renderer decision

- **PDF.js client-side, bundled locally** (plan §7 recommended default).
  Server-side page images rejected: Imagick/Ghostscript/pdftoppm are not
  guaranteed on shared hosting. Native embed kept only as the PDF link /
  fallback context, not as the overlay surface.
- Version: **pdfjs-dist 3.11.174** legacy UMD build (older-phone
  compatible), from the npm registry tarball. `isEvalSupported:false`.
- Bundle: `assets/pdfjs/pdf.min.js` ~369 KB, `pdf.worker.min.js`
  ~1.1 MB, `standard_fonts/` ~800 KB, `cmaps/` ~1.7 MB; `assets/`
  total ~3.9 MB / 190 files. SHA-256 `pdf.min.js`
  `978fd1b2d134a98e98966186a97777bebf87d8e770dadab1ece3687e21a5aa6c`,
  worker `38cde5311957b86bc3669f93e7d2566de333a90055ed6635bef60d9bf00e96f2`.
- Licence: Apache License 2.0 (`assets/pdfjs/LICENSE` shipped);
  standard fonts and cMaps carry their own Foxit/Liberation licence
  files. Credited in `NOTICE.md`; no licence text on screen.
- No CDN, no external requests: e2e asserts the sign page has no
  external `src`/`href`; Playwright request log across the full journey
  recorded **0 external requests**. Document bytes are fetched
  same-origin from the existing token-gated `sign_original` endpoint
  (now `Cache-Control: no-store, private` + `Content-Length`).
- CSP widened only for same-origin PDF.js operation:
  `font-src 'self' data: blob:`, `worker-src 'self' blob:`.
- `.htaccess` cache/nosniff headers for `.js`/`.bcmap`/`.pfb`;
  `Options -Indexes` already off; empty `index.html` in `assets/` and
  `assets/pdfjs/` for hosts ignoring `.htaccess`. `README-INSTALL.md`
  upload/upgrade lists include `assets/`.

## Items

### 1. Renderer + fallback — done, verified
- All pages of all envelope documents render in the sign page in order
  (multi-document, landscape, rotated and mixed-size pages included),
  lazy canvas rendering (IntersectionObserver, DPR capped at 2),
  prev/next + "Page X of Y", zoom in/out, Fit width, desktop thumbnail
  rail (hidden on mobile), document pages paper-white in both themes.
- Fallback: the server-rendered Phase 0 form is the no-JS path and stays
  in the DOM. The viewer only replaces it after the first page renders;
  PDF.js missing/blocked, document load failure, first-render failure or
  a 25 s load timeout reveals the form + PDF links with an explanatory
  note. Verified in browser by aborting `pdf.min.js` (fallback visible,
  viewer hidden, signing still possible) and with JavaScript disabled.
- Evidence: screenshots 01/02 (light/dark welcome + viewer), 17
  (mobile), 23 (fallback), 24 (no-JS); e2e bundled-asset and
  no-external-request checks.

### 2. Field overlays + two-way focus — done, verified
- Own fields highlighted vermillion at stored x/y% (top-left, matching
  stamp geometry), required asterisk in tag, done state green, current
  guided field outlined. Real form controls are moved into overlays
  (not duplicated), so names/order/submission are unchanged; text, date,
  name, number, dropdown, checkbox, radio and initials complete inline;
  signature overlay is a button ("Sign here", then adopted preview).
- Other signers' fields muted grey with "Name: Label" tag (plan §7
  default); clicking explains ownership; already-signed values shown
  muted. Approvers see the rendered document with all fields muted.
- No "(document N, page P)" labels remain (e2e asserts absence).
- Alignment: stamped output measured with PyMuPDF — witness signature
  image at exactly 60%/78%, initials image 10%/60%, signature image
  10%/75%, rotated-page date 10%/70% (displayed orientation; FPDI
  normalises rotation), city text 10.5%/20%, annex dropdown 10.7%/50%.
  Renders: `phase1-stamped-page1..4.png`.
- Evidence: screenshots 01, 03, 04, 07, 14; e2e viewer-config check.

### 3. Guided progression — done, verified
- Dropbox state machine **Get Started → Next → Next req. → Continue**,
  remaining counter + progress bar, red missed-field banner naming gaps
  with "Go to …" jump, green all-complete banner, welcome required/
  optional counts + deadline. Signature fields group as one item,
  initials as one adopted item; consent no longer counted as a field.
- Mobile zoom-to-field: guided landing zooms so the field is ~150 px
  wide (capped 1.9×, never full-page shrink), scrolls it to centre,
  overlays/controls keep ≥44 px tap targets.
- Evidence: screenshots 01 (Get Started), 03/04 (Next), 08 (Next req. +
  banner), 09 (Continue → review), 17/18 (mobile welcome/zoom at 184%).

### 4. Signature capture modal — done, verified
- Tabs in order **Draw / Type / Upload / Saved** (Saved only for the
  logged-in email-matched signer); Type keeps the four Phase 0 OFL
  script styles with live preview. Full name + initials in the same
  modal; initials typed in the same style or drawn on a mini pad.
- Adopt once applies to every signature field and every initials field;
  server applies adopted initials to all initials fields and stamps a
  same-style initials image (~25×9 mm) in both single- and
  multi-document paths (legacy text stamp kept for non-adopted posts).
- Modal: focus trap, Escape/backdrop/Cancel, inline validation (no
  browser dialogues), returns focus; no-JS keeps the section inline.
- Evidence: screenshots 05/06 (Type, light/dark), 15 (Draw), 19
  (mobile, sticky Adopt actions), 07 (applied signature + initials);
  e2e initials stored/applied checks. Upload/Saved tabs verified by
  existing Phase 0 e2e checks (tab label now "Saved").

### 5. Review-then-commit + versioned consent — done, verified
- Continue enters a review step: completed-document viewer above,
  per-field summary with Edit jumps, five-paragraph plain-English
  disclosure, consent checkbox, explicit **Sign document** separate
  from field completion. Submit outside review is intercepted (gaps →
  banner/jump; complete → review). No-JS shows fields + disclosure +
  consent + Sign in one form.
- Consent version `2026-12-13.1` (`CONSENT_VERSION` in `lib.php`)
  recorded on the signer row, in the audit consent event and in the
  audit appendix/certificate. Stale/mismatched version refused with a
  re-review message; legacy posts without a version record the current
  one. Approver flow carries the same disclosure/version/audit.
- Evidence: screenshots 09/10 (review light/dark), 21/22 (mobile
  review light/dark); e2e consent-version stored/in-audit/stale-refused
  and approver consent checks.

### 6. Delegate/reassign — done, verified
- "Assign to someone else" panel (signers and approvers): new name,
  email, optional reason shared with the sender only. Reuses the
  existing correct-email token rotation (`issue_token()`): old link
  dies immediately, original token never emailed or shown.
- Sender opt-out checkbox on new envelope ("Signers can assign to
  someone else", default on; preserved on copy-to-draft). Refused in
  Part 11 mode, to own email, to an existing signer email, or after 20
  delegations per envelope. Race-guarded update on current token hash;
  access code/OTP/viewed state cleared (issued to the original person).
- Emails: new signer gets the normal invitation with their own link;
  sender and original signer get a delegation notice with the reason;
  co-signers get a generic notice with **no reason and no links**
  (e2e asserts reason occurrence count). Audit events `delegated`,
  invite, `delegation_notice_emailed/failed`; webhook
  `envelope.delegated`; envelope detail shows "Assigned from …";
  confirmation page explains the old link no longer works.
- Evidence: screenshots 12 (panel), 13 (confirmation), 14 (delegated
  signer sees prior signer's muted completed fields), 16 (completed
  after delegated signing); e2e delegate block (revocation, emails,
  audit, access-code clearing, opt-out, existing-signer refusal);
  browser journey: old link dead, new signer signed, envelope completed.

## Schema additions (additive migration, existing pattern)
- `signers.initials_text`, `signers.initials_file`,
  `signers.initials_style`, `signers.consent_version`,
  `signers.delegated_from`; `envelopes.allow_delegate` (default 1).

## Verification
- `php -l` clean: `index.php`, `lib.php`, `v5_docs.php`,
  `email_templates.php`, `icons.php`. `node --check assets/sign.js` OK.
- E2E (Colab, PHP 8.3.6, SQLite, staged copy): verbatim
  **`ALL TESTS PASSED (440 checks)`**, exit 0, PHP warnings 0, fatals 0.
  Baseline 413 + 27 new Phase 1 checks = 440. Nine standalone module
  checks bypassed in Colab staging only (same as Phase 0); the repo
  test file retains them. Two Phase 0 checks updated for legitimately
  changed UI (progress counts exclude consent; Saved tab label).
- Playwright full journey (desktop light/dark, mobile 390×844,
  fallback, no-JS): invite → welcome counts → guided completion across
  2 documents / 4 pages (portrait, landscape, rotated, small annex) →
  adopt modal (Type and Draw) → Next req. banner → review + disclosure
  → consent → Sign → waiting; delegate → old link dead → new signer
  signs → completed + signed PDF download. 0 external requests; the
  single console error was the deliberately aborted PDF.js request in
  the fallback test. PHP warnings 0.
- Screenshots: `~/workspace/hankosign-restyle-shots/phase1-01..24*.png`
  plus `phase1-stamped-page1..4.png`, every one visually inspected;
  fixes below were re-shot.

## Bugs found
Fixed:
- **[High]** Approver POST fall-through: an errored approver
  approve/decline/delegate post could fall through into the generic
  signing handler. Generic signing POST now runs only for
  non-approvers and non-decline/delegate/approve/unlock/OTP actions.
- **[Medium]** Overlay class collision: existing Prepare CSS
  `.sd-overlay{inset:0}` stretched signer field overlays to full page
  height. Renamed to `.sd-field-overlay` (found in screenshots).
- **[Medium]** Hidden sign-bar buttons still displayed (button display
  overrode `[hidden]`), showing two primaries (Get Started + Sign
  document) and Continue in review. `[hidden]{display:none!important}`.
- **[Medium]** Delegate error invisible when sender opted out (panel
  hidden, banner suppressed). Banner now shows it.
- **[Low]** Thumbnails stretched (flex column) with page number beside
  the canvas; sticky progress covered the viewer toolbar and review
  heading; mobile zoom overshot (2.6× cap → 1.9×, 150 px target);
  modal Adopt actions below the fold on mobile (now sticky); other
  signers' completed fields turned green instead of staying muted;
  duplicate required asterisk inside checkbox overlay; initials overlay
  now shows the adopted script style.
- **[Low]** Orphan signature/initials artefact files on later
  validation error (cleanup unlink added); signature overlay refresh
  would have wiped its button (targets inner span); initials progress
  consistency before adoption.
- **[Test]** Other signer names now appear on the sign page by design
  (muted overlays), so tests identify signers by greeting, not by mere
  name presence.

Deferred (out of Phase 1 scope, unchanged from Phase 0 unless noted):
- Field width/height geometry, drag/resize editor (Phase 2); overlay
  widths are type-based approximations of the stamp boxes until then.
- Preview-as-signer, templates/bulk improvements (Phase 3).
- In-person signing, signer comments, finish-later/resume beyond what
  exists.
- Welcome count is total required fields while the counter shows
  remaining (auto-filled date counts complete, peer behaviour); kept.

## Files changed
- `index.php` — sign/approver render rewrite, delegate handler, consent
  + initials POST handling, CSP, PDF response headers, new-envelope
  delegate opt-out, copy-draft preservation, envelope detail.
- `assets/sign.js` (new) — viewer, overlays, guided state machine,
  adopt modal, review.
- `assets/pdfjs/**` (new) — PDF.js 3.11.174, worker, standard fonts,
  cMaps, licences; `assets/index.html`, `assets/pdfjs/index.html`.
- `theme.css` — viewer/overlay/modal/review/sticky-bar/mobile/print.
- `lib.php` — schema additions, consent version/disclosure,
  allow_delegate persistence, initials stamping (single-doc), audit
  lines.
- `v5_docs.php` — initials image stamping (multi-doc).
- `email_templates.php` — delegation notice template.
- `icons.php` — arrow-left/right, minus, fit, assign icons.
- `.htaccess`, `NOTICE.md`, `README-INSTALL.md` — asset caching,
  licence credit, install lists.
- `tests/test-e2e.py` — 27 Phase 1 checks; 2 Phase 0 checks updated.
- `docs/PHASE1-CHECKLIST.md` (new), `docs/IMPROVEMENT-PLAN.md`,
  `docs/UI-DESIGN.md` — completion notes.

## Remaining for Phase 2
Field editor rebuild: w/h schema migration, drag-from-palette placement
on the Phase 1 renderer, resize handles, properties panel (required,
label, options, recipient reassign with colour), snap/keyboard nudging,
multi-document placement, contacts, and stamp geometry honouring field
w/h so overlays and stamps share exact boxes.
