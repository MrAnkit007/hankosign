# HankoSign Phase 5 — "Fill it yourself" form-fill mode

Plan written 13 Dec 2026, after studying rajmans123-netizen/form-filler
(MIT, Raj Tries) — see `docs/FORM-FILLER-STUDY.md`. Execution-ready in
the style of `IMPROVEMENT-PLAN.md` phases. No code written yet.

## 1. Why

HankoSign today is send-for-signing: an envelope, recipients, evidence.
The daily pain next to it is self-fill: a PDF form (Indian bank/exam/
government letter-box forms, application/registration forms, ID + photo boxes)
that *you* must complete, sign, shrink under a KB limit and send back.
Form Filler proves the flow and, crucially, the detection method for
printed/scanned forms where Phase 4 text detection finds nothing.
Phase 5 adds that front door without weakening envelope evidence.

## 2. Architecture decisions (settled in this plan)

1. **Client-side fill, server-optional save.** The fill session runs in
   the browser like Form Filler: pdf.js renders (already bundled),
   tap detection runs locally, items are drawn locally. Two exits:
   (a) **Download/share immediately** — nothing reaches the server;
   (b) **Save to HankoSign** — upload original + items JSON, server
   stamps via existing FPDI path and stores as a `self_fill` record
   with hash + audit, optionally convertible to an envelope/template.
   Rationale: privacy parity with the studied app for personal forms,
   evidence parity with HankoSign when the user wants it. Default exit
   is download; save is explicit.
2. **Reuse `detect.js` under MIT, adapted not pasted blindly.** Keep the
   algorithm and thresholds as the starting point; rename to
   `assets/formdetect.js`, add header attribution (below), wrap in our
   module style, add unit fixtures. Attribution, exact text:
   `// Adapted from Form Filler (https://github.com/rajmans123-netizen/form-filler), Copyright (c) 2026 Raj Tries, MIT License. See NOTICE.md.`
   plus a Form Filler entry in `NOTICE.md` with the full MIT text.
3. **pdf-lib bundled locally, no CDN.** Vendor pdf-lib 1.17.1 (MIT) into
   `assets/pdflib/` with licence file, mirroring `assets/pdfjs/`.
   Client-side vector write needs it; server FPDI remains the stamper
   for saved records. No Google Fonts; use existing HankoSign fonts —
   form text in a bundled metric-compatible sans (Arimo is OFL; either
   bundle Arimo with licence or reuse an existing bundled font — decide
   at build, licence file either way).
4. **Profile details: browser-only by default, server-encrypted opt-in.**
   Recommendation: details chips read from localStorage (like Form
   Filler) so personal data never leaves the device unless the user
   turns on "sync my details" in Profile, in which case they are stored
   server-side encrypted at rest with the existing config key material
   and shown/clearable in Profile. Signature stays with existing saved
   signature handling. Both stores get explicit Clear controls and the
   local session gets a 7-day expiry (fixing Form Filler's keep-forever).
5. **New field/item types, shared vocabulary.** Client items: `text`,
   `comb`, `mark` (tick/cross), `img` (sign/photo). Server field types
   gain `comb` and `photo` additively so saved self-fills and templates
   can carry them; editor palette gains Comb and Photo in a later item
   only if cheap — self-fill first.
6. **No silent AcroForm flatten.** If the PDF has form fields, offer
   "use the form's own fields" (pdf.js annotation layer values mapped
   to items) or flatten-with-warning. Never destroy existing values
   silently.

## 3. Items and acceptance criteria

### 5.1 Fill mode shell + open (PDF, password, photo)
- Entry: dashboard "Fill a form" + landing link; route `page=fill`.
- Open PDF (≤60 pages, ≤25 MB — byte cap Form Filler lacks), password
  prompt, or photo of paper form with shadow cleanup (`cleanPaper`
  adapted, MIT attribution).
- Pages render lazily; ink overlay canvas; undo (80), zoom steps,
  resume session from IndexedDB with 7-day expiry + Discard.
- Acceptance: sample letter-box form, a scanned form photo, and a
  password PDF all open on 390px; reload mid-fill offers resume;
  oversize file rejected with plain message; zero external requests
  (network log asserted in journey test).

### 5.2 Tap detection + text/comb/mark tools
- `assets/formdetect.js` per decision 2; mask at 2 px/pt, LRU 6 pages,
  built in background after first render.
- Tap → comb (capitals per box, date groups, overflow warning), box,
  line, free; frame mode for sign/photo; label-tap recursion.
- Typing dock above keyboard (visualViewport), synchronous focus in tap
  handler, auto-shrink to fit, A−/A+, ink black/blue.
- Tick/cross snap into small boxes/comb cells; date tool inserts today
  DD/MM/YYYY (and into comb groups correctly).
- Acceptance: fixture corpus (generated letter-box, date-group, table,
  dotted-line, scanned-style forms) — detection kind + geometry asserted
  in node harness; typing `15/08/1998` into DD/MM/YYYY comb lands
  grouped; overflow warned; faint-box fixture degrades to free text,
  never crashes.

### 5.3 Sign + photo tools
- Sign reuses `assets/sigpad.js` (not Form Filler's pad): draw / type /
  upload / saved; plus signature-from-paper-photo with shadow cleanup,
  luminance-to-alpha, ink recolour, trim.
- Photo: crop sheet (pan/zoom, aspect = detected box, passport
  fallback), 300dpi clamp, fill box exactly.
- Acceptance: signature fits detected box with margin; photo fills box
  without distortion; paper-signature fixture (shadowed photo) extracts
  clean ink; saved signature offered; nothing uploaded in download path.

### 5.4 My details chips + profile sync (opt-in)
- 10 starter fields (name, father, mother, DOB, mobile, email, address,
  city, state, PIN) + custom fields; chips above keyboard; one tap
  fills current item (comb-aware: DOB into date groups, name into
  letter boxes).
- Browser-only default; optional server sync encrypted, Profile page
  shows source, last sync, Clear everywhere.
- Acceptance: chip fill into comb/box/line; clear removes local +
  server copies; sync off = no details in any network payload (asserted);
  DOB chip into DD/MM/YYYY comb groups correctly.

### 5.5 Output: vector write, page pictures, KB fit, share
- Vector path via bundled pdf-lib: original preserved, items drawn,
  inverse-transform mapping for rotated/offset pages, non-encodable
  scripts (Hindi, ₹) as 8× PNG text pictures, disclosed in UI.
- Page-picture path (own minimal writer or pdf-lib image pages) for
  password/photo forms; KB chips 100/200/300/500/1 MB with scale +
  quality binary search and honest can't-fit message; UI states
  shrinking rasterises.
- Download + Web Share file where supported; sanitised filename.
- Acceptance: output opens in pdf.js + PyMuPDF; stamped text positions
  measured exact on normal and rotated pages; Hindi text renders;
  300 KB fit of 3-page fixture ≤300 KB and readable (visual check);
  share sheet offered only when `canShare` true.

### 5.6 Save to HankoSign + convert
- "Save to HankoSign" uploads original + items; server stamps (FPDI),
  stores `self_fill` record (hash, audit `form_filled`, page/item
  counts — never item text in audit), listed on dashboard with
  download/verify; convert to template (items → fields, comb/photo
  types) or envelope draft.
- Acceptance: saved record verifies by hash; converted template sends
  and signs end-to-end; audit contains no filled values; download-only
  path creates no server record.

### 5.7 Editor/signer carry-over (only if cheap after 5.1–5.6)
- Comb + Photo in editor palette/properties and signer flow; Phase 4
  detection proposes combs where text layer shows box rows.
- Acceptance: comb field placed, signed, stamped letters centred per
  box (PyMuPDF measured); otherwise explicitly deferred with reason.

## 4. Schema (additive only)

- `envelopes.source` already exists (Phase 3); add value `self_fill`
  usage, no DDL. New table `self_fills` (id, user_id, name, doc_hash,
  stored_path, pages, items_count, created_at) if reusing envelopes
  proves awkward — decide at build, additive either way.
- `fields.type` gains `comb`, `photo` values (VARCHAR already); comb
  geometry in existing x/y/w/h + `options` JSON for cells.
- `users.details_enc` nullable TEXT for opt-in synced details.
- No changes to signer/audit tables; new audit events `form_filled`,
  `form_saved`, `details_synced`, `details_cleared`.

## 5. Security

- No CDN, no external requests in fill mode; CSP-compatible (no eval;
  pdf.js `isEvalSupported:false` as Form Filler does).
- Byte/page caps, hostile-PDF limits reused from Phase 4 detection;
  image decode caps; items JSON schema-validated server-side on save
  (types, bounds, counts) before FPDI stamping; upload validation and
  XSS escaping unchanged; rate-limit save endpoint.
- Local storage: session expiry 7 days, details/signature clear
  controls, password never persisted; UI copy states what stays on
  device vs what Save uploads. No filled values in audit/logs.

## 6. Mobile UX

Follow Form Filler's proven patterns inside HankoSign identity: bottom
tool dock (Type/Tick/Cross/Date/Sign/Photo/Ink), bottom sheets,
per-tool hint pill, typing bar above keyboard, safe-area insets,
≥44px targets, 16px inputs, dark/light parity (page stays paper-white),
one primary action per screen (Save), no emojis, inline SVG icons.
Desktop: same dock centred, drag/resize with mouse, keyboard shortcuts
where they don't conflict with editor's.

## 7. Test plan (vs 514 baseline)

- Node harness for `formdetect.js` + combLetters against fixture corpus
  (generated PDFs rendered to masks; geometry assertions).
- E2E additions: fill routes, save/convert, details sync/clear, audit
  privacy; baseline 514 must stay green.
- Playwright 390px + desktop journey: open sample → comb type → tick →
  date → sign → photo → KB shrink → download; zero external requests;
  screenshots `phase5-*.png`, visually inspected.
- PyMuPDF stamp measurement incl. rotated page; Colab PHP 8.3 + SQLite
  recipe as previous phases; MySQL DDL reviewed, live-tested at install.

## 8. Order, risks, limits

Order: 5.1 → 5.2 → 5.5 (usable alone) → 5.3 → 5.4 → 5.6 → 5.7.
Risks/limits, stated in UI: faint/hand-drawn boxes may need nudge
(drag/resize always available); scanned forms need straight-on photos,
no perspective correction in v1; scripts beyond the bundled font render
as text pictures (sharp, but not selectable); KB shrink rasterises;
detection thresholds hand-tuned — fixture corpus is the guardrail;
iPhone Safari canvas/share behaviour needs real-device check after
deploy, as with earlier phases.

## 9. Licence checklist for the build

- `NOTICE.md`: add Form Filler (MIT, Copyright (c) 2026 Raj Tries) and
  pdf-lib (MIT) entries with full licence text; adapted files carry the
  header attribution in decision 2.
- No Raj Tries name/branding in UI; no copied CSS/identity — HankoSign
  vermillion/slate identity throughout.
