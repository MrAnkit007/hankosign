# Phase 2 checklist — field editor rebuild (13 Dec 2026)

Status: **implemented and verified on Colab** (PHP 8.3.6 + SQLite staging,
`opcache.enable=0`, three encryption keys plain base64, php-mysql installed).
Local only; nothing pushed or deployed.

## Verification summary

- `php -l` clean: lib.php, v5_docs.php, index.php, v3_pages.php, api.php,
  icons.php. `node --check` clean: assets/editor.js, assets/recipients.js,
  assets/sign.js.
- E2E verbatim: **ALL TESTS PASSED (471 checks)** vs the 440 Phase 1
  baseline (31 net new: Phase 2 block plus 3 existing checks updated for
  legitimate UI changes — prepare visual editor, multi-doc template now
  preserved instead of refused, prepare doc selector now JS-built).
  Nine standalone v5/v6 module checks bypassed in the Colab staging copy
  only, same as previous phases; the repo test file retains them.
  Zero PHP warnings/fatals in the server log.
- Playwright journey (Chromium on Colab, real key/pointer events):
  **JOURNEY PASSED (45 checks)**, zero console errors, zero external
  requests, zero PHP warnings. Screenshots
  `~/workspace/hankosign-restyle-shots/phase2-01..14*.png` plus
  `phase2-stamped-page1..5.png` and `phase2-signed.pdf`, all visually
  inspected; visual bugs found were fixed and re-shot (see bug log).
- Stamped geometry (PyMuPDF, A4 595x842pt): signature boxes placed at
  x=10%/55%, y=70%, w=30%, h=8% stamped as image rects
  (59.5, 596.1, 178.5x53.9pt) and (327.2, 600.0, 178.5x46.2pt) — width
  exactly 30% of page width, image aspect-preserved and centred in the
  box. Annex text field stamped on document 2; merged PDF = 3 documents
  + appendix (5 pages).

## Item 1 — Schema w/h% + stamp honours box — DONE, VERIFIED

- Additive migration in `init_schema()`: `fields.w`, `fields.h`,
  `fields.default_value`, `templates.documents_json` (all nullable).
- `FIELD_DEFAULT_SIZE` per type reproduces the old fixed stamp boxes
  (signature 22x5%, initials 12x3.2%, date 18x2.4%, name/text/checkbox/
  dropdown 24x2.4%, number 18x2.4%, radio 24x4%); `field_size()` clamps
  w 2–100 / h 1–60 and supplies defaults for NULL/legacy rows.
- One shared stamp helper `v5doc_stamp_field()` used by both the
  single-document path (lib.php) and the multi-document merge
  (v5_docs.php): signature/initials images fit the box preserving aspect
  (vertically centred), typed signature shrinks to fit width, caption
  below the box (above it near the page bottom), text wraps by real
  string widths inside the box and clips with an ellipsis, font size
  scales with box height.
- Evidence: e2e `phase2 legacy NULL w/h envelope still completes`,
  `phase2 legacy signature stamps at default 22% width` (~130.9pt),
  `phase2 stamped signature honours resized width` (~178.5pt at 30%),
  `phase2 w/h defaults from old field lines`,
  `phase2 explicit w/h/default stored`. Pre-Phase2-shaped data (NULL
  w/h) tested in staging.

## Item 2 — Palette, drag/click-place, resize, properties, auto-save — DONE, VERIFIED

- New `assets/editor.js` (vanilla, no new deps beyond bundled PDF.js)
  used in Prepare (auto-save mode) and New envelope (documents from the
  file inputs, recipients from the structured rows, fields synced to the
  Advanced textarea). Three zones: palette left with the active
  recipient named and coloured in the header (palette edge adopts the
  recipient colour), document canvas centre, properties right
  (recipient, label, required, options for dropdown/radio, default
  value, per-type validation hint, geometry readout, duplicate/delete).
  All 9 field types. Drag from palette with ghost, click-to-place
  (Shift keeps the type armed), keyboard place from the palette,
  drag-move, SE resize handle.
- Auto-save endpoint `index.php?page=prepare_save`: POST JSON, CSRF
  header, sender auth + `can_access`, draft-only (409 on sent),
  server-side `validate_editor_fields()` (type whitelist, signer must
  belong to the envelope, label non-empty and sanitised, page/doc_index
  bounds, geometry clamped on-page, max 300 fields), transactional
  replace, audit `fields_edited` only when the set actually changed.
- Advanced textarea is a faithful import/export: field-lines format
  extended with trailing `width%; height%; default` columns; old lines
  still parse with defaults. Labels/options/defaults have `;` and
  newlines replaced with a space so round-trips are exact.
- Default values prefill the signer form (text/number/date/name,
  dropdown/radio selected, checkbox ticked for 1/yes/true); the posted
  value always wins.
- Signer overlay now uses stored w/h instead of type-based widths.
- Evidence: journey palette drag, click-place for second recipient,
  reassign recolours instantly, resize handle grows field, auto-save
  reports saved, Advanced round-trip; e2e auto-save ok + resized
  geometry in DB, rejects unknown type / bad signer / bad doc_index
  (422), anonymous denied, CSRF 419, sent envelope 409, label XSS
  escaped, default prefill.

## Item 3 — Snap guides, multi-select, duplicate, undo, zoom, thumbnails — DONE, VERIFIED

- Snap to other fields' edges/centres and page guides (5/10/50/90/95%),
  0.9% threshold, vermillion guide lines, hold Ctrl/Cmd to disable.
  Shift+click multi-select (moves/deletes/copies together), duplicate,
  snapshot undo/redo history 100 deep (selection restored too), zoom
  0.4–3 with fit-width, thumbnail rail, prev/next page, scroll tracking.
- Evidence: journey snap guide visible while dragging + field snaps to
  alignment edge (left = 10%), shift+click multi-select, multi delete,
  undo restores multi delete and exact geometry.

## Item 4 — Keyboard operation + full shortcut set (Ankit follow-up) — DONE, VERIFIED

- Ctrl/Cmd+C copy, Ctrl/Cmd+V paste (offset +2%, same recipient/type/
  properties), Ctrl/Cmd+X cut, Ctrl/Cmd+Z undo, Ctrl/Cmd+Shift+Z and
  Ctrl/Cmd+Y redo, Ctrl/Cmd+D duplicate, Delete/Backspace delete,
  Ctrl/Cmd+A select all **on the current page** (decision: page-scoped,
  matching the visible canvas; documented in the help panel), Escape
  (close help, then cancel placing, then deselect), arrows nudge 0.25%
  (Shift = 2%), Alt+arrows resize, Tab/Shift+Tab cycle fields on the
  current document, Enter/F2 focus properties, `?` toggles the
  shortcuts help panel. Toolbar buttons carry shortcut tooltips.
- History stack covers place, move, resize, delete, paste and property
  changes. Shortcuts never fire while typing in inputs/textareas/
  selects/contentEditable, and only act inside the editor (or body
  focus), so browser defaults elsewhere are untouched. Internal
  clipboard only; multi-selection copy/paste/cut/delete/nudge work.
- Evidence: journey real key events for copy/paste/cut/undo/redo/
  duplicate/delete/nudge/coarse nudge/alt-resize/select-all/escape/
  multi-select, undo restores exact geometry, typing in the label field
  does not trigger shortcuts. Help panel screenshots light
  (`phase2-04-shortcuts-light.png`) and dark
  (`phase2-05-shortcuts-dark.png`) listing all 16 shortcuts.

## Item 5 — Multi-document placement + templates preserve all documents — DONE, VERIFIED

- Document switcher in the editor; `doc_index` carried through
  auto-save, prepare POST, copy-draft, template save/use (single + CSV)
  and the API. `index.php?page=prepare_doc` serves one envelope document
  to the authorised sender for rendering.
- Template save no longer refuses multi-document envelopes: all
  documents are copied and recorded in `templates.documents_json`
  (legacy single-document templates still read via fallback). Template
  list shows a Documents count; template use lists document names and
  renders fixed-role recipient rows. Guardrails use the real document
  count everywhere (the old hard-coded `1` is gone).
- Evidence: e2e 3-doc envelope fields target each doc, template saves
  all 3 documents, documents_json holds 3, template round-trip keeps
  doc targeting + signature width, 3-doc envelope signs/completes,
  merged PDF page count; journey places fields on doc 2 ("Annex note")
  and doc 3 (checkbox), stamps land on the right documents.

## Item 6 — Structured recipients + contacts typeahead — DONE, VERIFIED

- New `assets/recipients.js`: rows with name/email/group/kind/role/
  access code, signer colour chip, add/remove, paste-lines import kept
  under Advanced, inline email validation and duplicate warning, submit
  blocked with an inline message (draft save exempt). Rows sync to a
  hidden scalar `signers_json` (the app rejects array POST values);
  server `parse_signers_json()` is preferred with the legacy textarea
  kept in `<noscript>` as fallback. Applied to New envelope, Edit
  signers and Template use (fixed roles).
- Contacts typeahead `index.php?page=contacts`: auth-required JSON,
  derived from the sender's own past signers and copy recipients (no new
  table, no external service), minimum 2 characters, LIKE-escaped,
  grouped by email, ordered by uses/recency, limit 8. Typing 3 letters
  ("Rit") fills the repeat recipient.
- Evidence: journey typeahead fills rita@example.com, invalid email
  flagged inline before send; e2e contacts finds past recipient by 3
  letters, anonymous 401, invalid email rejected server-side,
  structured recipients create envelope.

## Also done

- Prepare and New-envelope visual editor is the primary path;
  click-to-place retained; recipient switcher; zoom/page nav; mobile
  editor stacks palette horizontally with properties below (usable, not
  gated — `phase2-08-editor-mobile.png`); Advanced textarea remains if
  JS/rendering fails.
- Brand wiring (logged per plan): `<meta name="theme-color"
  content="#c82027">` and apple-touch-icon via `index.php?page=
  brand_icon` serving `brand/icon-180.png`, so installs exposing only
  index.php still work. README-INSTALL.md updated for `assets/` and
  `brand/` in upload/upgrade lists.
- Security: sender auth unchanged; all new endpoints authorised;
  auto-save draft-only; field bounds/types/recipient validated
  server-side; labels XSS-escaped; CSRF on auto-save; contacts scoped
  to the sender's own history.

## Bugs found and fixed during verification

- High: snap guides were wiped by the marker re-render during drag
  (guides drawn, then `renderMarkers()` cleared them). Fixed ordering;
  guide now visible and snapping verified in journey.
- Medium: undo/redo dropped the selection, so Ctrl+D after redo did
  nothing. History snapshots now store selected indexes and restore
  them.
- Medium: palette/recipient avatar for signer 1 rendered pink
  (accent-soft) instead of signer blue — a later `.sd-avatar` rule
  overrode it and no explicit signer-1 rule existed. Fixed.
- Low: thumbnail button overflowed its rail; toolbar wrapped; shortcuts
  table key column too wide. CSS fixes, re-shot.
- Test-only: legacy stamp-width check could not see the compressed
  single-document content stream; test now decompresses streams.
  Journey appendix page-count assumption corrected (appendix paginates).

## Deferred / known gaps (honest)

- Medium (pre-existing, unchanged): Edit signers still clears all fields
  on save. Kept deliberately; revisit with a field-remap flow.
- Low: marker labels truncate with ellipsis at small widths (initials
  prefix + label); properties panel shows the full label.
- Low: editor drag re-renders markers on every pointer move (no pointer
  capture); works and is verified, but very large field counts may feel
  less smooth than peers.
- Parity gaps remaining vs DocuSign/Dropbox Sign/Adobe class: no
  preview-as-signer, no conditional/formula fields, no attachment or
  in-person signing, no Direct Links, templates/bulk polish — all
  Phase 3/4 scope, untouched. No real-time co-editing. Ctrl+A is
  page-scoped, not document-scoped (documented decision).

## Backups

Every edited file was backed up before editing to
`~/workspace/hankosign-backups/phase2/<relative>.orig`:
`.htaccess` (backed up, not edited), `README-INSTALL.md`, `api.php`,
`assets/sign.js`, `docs/IMPROVEMENT-PLAN.md`, `docs/UI-DESIGN.md`,
`icons.php`, `index.php`, `lib.php`, `tests/test-e2e.py`, `theme.css`,
`v3_pages.php`, `v5_docs.php`. New files with no original:
`assets/editor.js`, `assets/recipients.js`, `docs/PHASE2-CHECKLIST.md`.
