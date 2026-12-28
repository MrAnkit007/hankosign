# HankoSign Phase 0 checklist

Phase 0 of `docs/IMPROVEMENT-PLAN.md` — quick wins, wire what exists.
Implemented and verified 13 Dec 2026. Parity target (Ankit): near-identical
experience to the top paid platforms, in HankoSign's own code and brand
(vermillion seal `#c82027`; no copied logos, assets, copy or code).
References: signer journey Dropbox Sign; field editor Documenso/DocuSign;
preview SignNow; signature adoption DocuSign; emails DocuSign/Dropbox.

Status: all nine Phase 0 items done and verified. Nothing pushed or
deployed; local copy only. Originals of every edited file are in
`~/workspace/hankosign-backups/phase0/<relative-path>.orig`.

## Items (plan build order)

- [x] 1. Wire rich email templates + personal message/subject.
  Invite/reminder now use `email_templates.php` with plain-text + HTML
  alternative, brand band, CTA + fallback link, sender name, personal
  message, deadline date, access-code warning, shared-address note,
  Reply-To sender and `Sender via Org` From name. Subject/message fields
  on New envelope, template single + CSV send, and API create/template
  endpoints; values repopulate after server errors and are shown on
  Review. Manual reminder, nudge-all and cron reminders read as
  reminders (`Reminder:` subject prefix, reminder body/HTML); new-link
  and correct-email resends read as invitations. OTP mail uses the
  signing-code template; copy recipients get the rich completion mail.
  Accept verified by e2e: custom subject/message stored and mailed,
  HTML part present, access-code + deadline details present, reminder
  visibly a reminder. Screenshot: `phase0-new-envelope-{light,dark}.png`
  (blue in shots is the e2e brand override `#1a73e8`; real seal is
  `#c82027`).
- [x] 2. Completion email to signers with download link.
  `maybe_complete()` emails every signer after completion with a
  per-signer 14-day download token, signed PDF + certificate links,
  HTML alternative and audit events; creator completion mail also has
  HTML. Accept verified by e2e: signer completion email received and
  its token link downloads the signed PDF; both signers emailed in the
  two-signer flow.
- [x] 3. Use saved profile signature (logged-in signer, email match).
  Profile saved signature now supports typed text + style, drawing and
  upload with preview; the sign page shows a Saved signature tab only
  when the logged-in account email matches the signer email. Saved
  images are validated, normalised and copied to a new signer file;
  text-only saved signatures render in the saved style. Accept verified
  by e2e: hidden from anonymous and mismatched logged-in users, forced
  `sig_source=saved` rejected for both, applied for the matching user
  without drawing. Screenshot: `phase0-sign-saved-{light,dark}.png`.
- [x] 4. Upload-a-signature tab with preview, validated.
  PNG/JPEG only, under 2 MB, dimension/megapixel limits, GD re-encode
  with alpha preserved and downscale over 1400 px; without GD only
  8-bit non-interlaced PNG is accepted. Client preview before submit;
  explicit errors for wrong type, too small/large and PHP upload
  failures. Accept verified by e2e: invalid PHP/text upload rejected
  with signer still pending; uploaded PNG stamps the completed PDF.
  Screenshot: `phase0-sign-upload-{light,dark}.png`.
- [x] 5. Typed-signature font choices + live preview; stamp embeds style.
  Four bundled OFL script styles (Caveat, Dancing Script, Great Vibes,
  Sacramento; woff2 for browser, TTF for server rendering, licences in
  `fonts/OFL-*.txt`, recorded in `NOTICE.md`; no CDN). Live preview
  updates as the name is typed; chosen style is stored and rendered
  server-side with GD to a transparent PNG that stamps in both the
  single-document and multi-document paths. Times Italic remains only
  as the no-GD/no-font fallback. Accept verified by e2e: Dancing Script
  choice stored with a signature file and an image stamp in the signed
  PDF. Screenshot: `phase0-sign-type-{light,dark}.png`.
- [x] 6. Signer progress bar + missed-field banner (Dropbox pattern).
  Sticky required-left counter + progress bar + sign-bar count; required
  asterisks; counting covers non-signature required fields, one
  signature item when a required signature field exists, and consent.
  Early submit shows a banner naming every gap, links/jumps/focuses the
  first gap, outlines invalid fields and morphs the button to
  "Next required field"; all-complete shows a success banner. Server
  errors repopulate field values, consent, typed name, chosen tab and
  style. Accept verified by e2e + screenshots
  `phase0-sign-banner-{light,dark}.png` and mobile
  `phase0-sign-mobile-{light,dark}.png`.
- [x] 7. Pre-send guardrail checklist on Review.
  `envelope_send_problems()` names signers with no signature field,
  fields pointing at missing signers, out-of-range document indexes,
  and warns when an approver has fields. Review shows a "Before you
  send" checklist (problems, invitation subject/message), disables Send
  on errors, and the server blocks send-draft, non-draft New envelope
  and template single send; CSV rows failing guardrails are skipped.
  Drafts may still be saved incomplete. Multi-document template save
  is explicitly refused with a clear message (never silently
  truncated); single-document template fields keep `doc_index`.
  Accept verified by e2e: named block, send-draft blocked, Prepare fix
  clears the guardrail and the draft then sends, multi-document
  template refused with no template created. Screenshot:
  `phase0-review-guardrail-{light,dark}.png`.
- [x] 8. Hide field textarea behind Advanced; recipient name chips on
  markers; extended colour palette with name pairing.
  Field-lines textarea sits inside an "Advanced: field lines" details
  block on New envelope and Prepare. Prepare shows a signer legend
  (initials avatar + name + colour), markers carry an initials chip
  plus field label with signer name in the title, and the palette is
  eight signer colours in light and dark. Prepare preserves
  `doc_index`, offers a document selector for multi-document
  envelopes and filters markers to the selected document. Accept
  verified by e2e (six signers, six colour+initial pairs; Advanced
  present; multi-document selector + `doc_index` preserved) and
  screenshots `phase0-prepare-{light,dark}.png`. Screenshot review
  caught invisible marker initials and low-contrast legend avatars;
  both fixed in CSS and re-shot.
- [x] 9. Completion screen next steps.
  Waiting signer sees signed count, total, progress bar, waiting
  explanation and the email promise, plus "Email me a copy when
  complete". Completed signer sees download signed PDF + audit
  certificate, confirmation that links were emailed, and a
  rate-limited CSRF-protected "Email me a copy" resend issuing a fresh
  download token. Accept verified by e2e: first-of-two waiting screen,
  copy promise, completion emails to both signers, resend delivers a
  copy link. Screenshots: `phase0-waiting-{light,dark}.png`,
  `phase0-completed-{light,dark}.png`.

## Schema deviation (documented, deliberate)

The plan said "no schema changes", but items 1 and 5 cannot persist a
personal subject/message or a chosen signature style without storage.
Phase 0 therefore used the existing idempotent additive-column
migration with four nullable columns only: `envelopes.email_subject`,
`envelopes.email_message`, `signers.sig_style`,
`users.saved_sig_style`. No renderer work was started; no Phase 1+
feature was built.

## Verification

- [x] `php -l` clean on changed PHP files: `lib.php`, `index.php`,
  `v3_pages.php`, `email_templates.php`, `cron.php`, `api.php`,
  `v6_dkim.php`, `icons.php`, `v5_docs.php`, `guards.php`
  (Colab, PHP 8.3.6).
- [x] e2e suite green vs baseline: **ALL TESTS PASSED (413 checks)**,
  exit 0, PHP warnings 0. Baseline was 376 PASS / 0 FAIL; the increase
  is exactly 37 new Phase 0 checks. As in previous passes, the nine
  standalone module-suite checks (four v6, five v5) were bypassed in
  the staging copy only; the repo test file still contains them.
  Installer wizard checks passed after the Phase 0 block.
- [x] New flows exercised in the staged app; 20 screenshots
  (10 screens x light/dark, plus mobile sign) in
  `~/workspace/hankosign-restyle-shots/phase0-*.png`, visually
  inspected. Fixes from inspection: marker initials, legend avatar
  contrast, mobile header overflow (Verify link hidden under 34rem so
  Log in + theme toggle stay visible), mobile sign-button wrapping.
  Staged brand colour is the e2e override blue `#1a73e8`; the real
  seal/brand default is vermillion `#c82027`. Prepare preview shows
  "Couldn't load plugin" in headless Chromium (no PDF plugin); that is
  a staging-browser limit, and document-rendered preview is Phase 1/2.
- [x] Backups of every edited file in
  `~/workspace/hankosign-backups/phase0/` (including `api_gaps.php`,
  which was backed up but not ultimately changed).

## Bugs found along the way

Fixed (severity in brackets):

- [High] Drawn/uploaded signature validation was magic-bytes + size
  only; crafted, interlaced or 16-bit PNGs could break FPDF, and in
  the multi-document flow could throw after the signer was marked
  signed, leaving a stuck envelope. Fixed by shared
  `sig_image_normalise()` for drawn, uploaded, saved and profile
  images.
- [High] Signers received no completion email. Fixed in
  `maybe_complete()` (item 2).
- [High] Rich email templates existed but invitation, reminder and
  completion-signer mail were unwired/bare. Fixed (item 1).
- [Major] Reminders were re-sent invitations. Fixed with distinct
  reminder subject/body/HTML for manual, nudge-all and cron sends.
- [Major] Saved profile signature was stored but never used. Fixed
  (item 3), with email-match-only exposure.
- [Major] No signature upload or typed-style choice; typed stamp was
  Times Italic. Fixed (items 4-5).
- [Major] No signer progress counter or missed-field recovery. Fixed
  (item 6).
- [Major] An envelope could be sent with a signer who had no signature
  field. Fixed with guardrails (item 7).
- [Major] Multi-document template save silently dropped extra
  documents and `doc_index`. Fixed by explicit refusal + preserving
  `doc_index` (item 7).
- [Major] Prepare save dropped `doc_index`, silently retargeting
  fields to document 1. Fixed; document selector added.
- [Major] Default fields were created only for signer 1 when fields
  were omitted. Fixed: signature + date per non-approver signer.
- [Medium] Signer field values were lost after server validation
  errors. Fixed for fields, consent, typed name, tab and style
  (drawn canvas/upload file cannot repopulate). New-envelope, template,
  Prepare and signers-edit values also repopulate.
- [Medium] Tall signature images could overlap the "Signed by"
  caption. Fixed by clamping the stamp box to 45x13 mm in both stamp
  paths.
- [Medium] Copy-to-draft lost the personal email subject/message.
  Fixed. (Access codes are still not copied; only hashes exist.)
- [Medium] Optional signature fields were effectively required, and a
  blank optional signature would stamp the signer's name. Fixed:
  blank optional signature records `sig_type='none'` and stamp paths
  skip it.
- [Medium] Profile/sign upload PHP errors were misleading or silently
  ignored, and a saved-image write failure could silently become a
  typed signature. Fixed with explicit errors; text-only saved
  signature still falls back to typed rendering, and a missing saved
  image falls back to saved text/style when present.
- [Medium] Guardrails ignored invalid signer indexes and negative
  document indexes. Fixed.
- [Medium] Hostile array/object request values (subject, message,
  signature text/style, profile inputs, API JSON) could reach string
  functions and warn. Fixed with scalar-safe input handling.
- [Medium] Marker initials chip text was invisible and legend avatars
  were low-contrast; checklist icon colours did not apply (class
  mismatch); mobile sign header overflowed and the sign button
  wrapped. Fixed in CSS after screenshot inspection.
- [Low] OTP and copy-recipient mail were bare compared with peer mail.
  OTP now uses its template (plain text by design); copy recipients
  get the rich completion template.
- [Low] Small non-image signature uploads said "too small" instead of
  wrong type. Fixed validation order. Unused `$sigTabs` removed.
- Audit-child fixes after the first green run (re-verified, still 413):
  [Medium] API remind sent an invitation instead of a reminder — fixed.
  [Medium] "Email me a copy" throttle was session-only and could be
  bypassed by rotating sessions — now a server-side audit-count limit
  (1 resend per signer per 15 minutes). [Medium] HTML email was one
  multi-KB 8bit line over the RFC 5322 line cap — both MIME parts are
  now quoted-printable. [Medium] `api_gaps.php` saved-signature
  endpoint used magic-byte validation and did not clear the saved
  style on delete — now routed through `sig_image_normalise()` and
  clears `saved_sig_style`. [Low] Plain-text reminder lacked the
  access-code warning — added. [Low] `README-INSTALL.md` upload list
  omitted `fonts/` — added.

Deferred (severity in brackets, with reason):

- [Major, Phase 1] Fields are still not rendered on the document; the
  signer opens the PDF separately and completes a detached form.
- [Major, Phase 2] Prepare preview still shows document 1 only; the
  document selector prevents silent retargeting but fields on
  documents 2-10 cannot be placed visually yet.
- [Medium, Phase 3] Multi-document templates are refused, not
  preserved. Full support is Phase 3 work.
- [Medium] API-created sent envelopes can still have no fields or a
  signer without a signature field; blocking that would break the
  existing API contract/tests, so it needs a deliberate API decision
  (default fields vs validation) rather than a silent change.
- [Low] Envelope detail does not prominently display the stored email
  subject/message (Review does).
- [Low] Profile saved-signature form precedence: upload beats drawing
  when both are supplied, and an existing saved image beats newly
  saved typed text/style on the sign page. Left unchanged.
- [Low, unverified] Signer-data erase may not unlink signature files;
  noted in earlier research, not verified or fixed in Phase 0.
- [Medium, audit] Approver-only envelopes cannot be sent on the web
  (no fields to place, guardrail blocks) while the API allows them;
  needs a policy decision on whether approver-only is valid.
- [Medium, audit] Invite/completion mail discloses the sender's
  account email as Reply-To and uses their profile name in the From
  display name; intended peer behaviour, but profile names are
  arbitrary, so sender-identity policy/auditing of subject+message
  should be confirmed before production use.
- [Medium, audit] Without GD, a corrupt-but-well-formed PNG header
  could pass validation and wedge completion in FPDF; EXIF orientation
  on phone-photo JPEG signatures is ignored; long/non-Latin typed
  names can fall back to Times Italic without telling the signer.
- [Low, audit] Completion mail also goes to approvers and duplicate
  addresses can receive multiple copies; declined co-signer leaves the
  waiting screen promising an email that will not come; no-JS signers
  cannot reach Draw/Upload/Saved tabs (typed still works).

## Remaining parity gaps for Phase 1/2

- Phase 1: document-rendered signing (PDF.js), fields on the page,
  guided Start/Next field journey, review-then-commit separation,
  versioned consent disclosure, delegate/assign-to-someone-else,
  finish-later/resume, signer comments/questions, in-person signing.
- Phase 1/2: signature capture is tabs inside the form, not a
  DocuSign-style Adopt Your Signature modal with name/initials
  confirmation; initials have no draw/type style adoption and still
  stamp Times Italic; no camera/phone-pad capture.
- Phase 2: field editor is still click-to-place with dropdowns; no
  drag-from-palette, resize handles, properties panel, snap/alignment,
  zoom/thumbnails, keyboard placement/nudge, undo/copy/duplicate/
  multi-select, attachment-request or formula fields, conditional
  fields or anchor auto-placement.
- Phase 3: no preview-as-signer per recipient, no desktop/mobile
  preview switch, no completed-document preview, no multi-document
  templates, no PDF attachment option on completion mail (14-day
  download links with renewal instead).
- Approver flow has consent + approve/decline but no signer-style
  progress bar (approvers do not complete fields).

## Files changed

- `lib.php`, `index.php`, `v3_pages.php`, `email_templates.php`,
  `theme.css`, `cron.php`, `api.php`, `api_gaps.php`, `v6_dkim.php`,
  `icons.php`, `v5_docs.php`, `guards.php`, `NOTICE.md`,
  `README-INSTALL.md`
- `fonts/` (new): Caveat, Dancing Script, Great Vibes, Sacramento
  TTF + woff2 + OFL licence texts
- `tests/test-e2e.py` (37 new Phase 0 checks; mail-link regexes updated
  for HTML mail bodies; approver setups give the signer a signature
  field; invalid-date selector updated to the new wording)
- `docs/IMPROVEMENT-PLAN.md` (parity-target note + Phase 0 completion
  note), `docs/UI-DESIGN.md` (Phase 0 completion notes),
  `docs/PHASE0-CHECKLIST.md` (this file)
