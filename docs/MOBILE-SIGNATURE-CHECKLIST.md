# Mobile signature + mobile UI checklist — 13 Dec 2026

Scope: peer-grade signature drawing (phones first) + whole-app mobile
optimisation at 360–430px. Local repo only; nothing pushed or deployed.
Backups of edited files: `~/workspace/hankosign-backups/mobile-signature/`.

## Scope A — signature drawing

New shared module `assets/sigpad.js` (`window.HankoSigPad.create`),
used by signer signature pad, signer initials pad, and profile
saved-signature pad (old duplicated inline pad removed).

| Item | Evidence |
|---|---|
| DPR scaling, crisp strokes, exact coords | Backing store = CSS size × DPR, supersampled toward ~1400px wide (cap 2100). Journey at deviceScaleFactor 3: drawn stroke smooth in `mobile-sign-drawn-390.png`. |
| Pointer Events, no scroll/zoom while drawing | `touch-action:none` (CSS), pointer capture, `preventDefault` on down/move. |
| Stroke smoothing, ink-like width | Quadratic midpoint smoothing; velocity-based width (fast = thinner), pen pressure honoured when present; coalesced events consumed; jitter filter. |
| Minimum stroke / tap dot | Single-point stroke renders as a dot; export enforces min height 90px so flat signatures pass server min-dimension checks. |
| Clear + Undo last stroke | Buttons on all three pads, disabled state synced. Journey: undo kept first stroke, undo-all cleared preview (PASS). |
| Full-width pad, generous height, landscape, rotate hint | Portrait phone pad height clamp(170px,46vw,220px); landscape 52dvh; rotate tip shown portrait-only (journey PASS). |
| Preview exactly as it stamps | Trimmed transparent PNG preview ("How it will appear on the document") under each pad; guide baseline/X excluded from export. Journey: preview shown, export 1400px wide, aspect >1.5 (PASS). |
| Initials pad same treatment | Same module, 700px export, undo/clear/preview (journey PASS). |
| Finger + stylus, palm rejection | pointerType-agnostic; single active pointer, extra touches ignored. Journey injected a second touch mid-stroke; stroke unaffected. |
| Resize/rotation preserves drawing | Strokes stored normalised 0..1, redrawn on ResizeObserver/resize. |
| Baseline guide | Dashed line + vermillion X, display-only. |
| Stamps crisply in final PDF | PyMuPDF on journey signed PDF: signature embedded 1400×485px, stamped 202×70pt = exactly the 34%-wide field box, aspect preserved; initials 700×281px in 83×33pt. Render: `mobile-stamped-page1.png`. Multi-document path unchanged from Phase 2 (same stamp code); e2e multi-doc checks pass. |

Server validation unchanged: PNG/JPEG only, <2MB, 10–4000px,
≤8MP, GD downscale to 1400px wide. Export sizes (1400/700) sit
inside those limits by construction.

## Scope B — mobile UI (360–430px)

- Viewport: `width=device-width,initial-scale=1,viewport-fit=cover,
  interactive-widget=resizes-content` (keyboard resizes layout).
  Pinch zoom preserved (no maximum-scale).
- Safe-area insets: body, header/footer (landscape notch),
  signature modal sheet, sign bar, nav panel.
- No horizontal overflow: `overflow-x:clip` backstop plus real fixes
  (long unbroken strings wrap anywhere; shortcuts table scrolls;
  typeahead wraps). Journey overflow checks PASS on landing, login,
  dashboard, new envelope, profile, signer welcome, review at
  390px light, 390px dark, 360px.
- Tap targets ≥44px: small/table buttons, segmented controls,
  viewer/editor icon buttons (min-width too), typeahead items,
  summaries, overlay controls, footer legal links, nav burger and
  theme toggle, recipient/property controls; field overlays ≥48px;
  editor markers min-height 32px on phones (compromise, see limits).
- iOS zoom: all inputs/selects/textareas 16px on mobile, including
  `.mono` hash input (specificity fix).
- Signature modal: bottom-sheet/full-height on phones, sticky
  Cancel/Adopt actions with safe-area padding; no autofocus on
  touch (keyboard does not pop over the pad).
- Sign bar: one deliberate row in review (count hidden on phones,
  Back flexes), single safe-area offset (no see-through gap).
- Sticky header no longer covers anchors: scroll-margin-top on
  targets, delegate/decline panels, fallback field rows.
- Editor on phones: stacked layout kept (not gated), palette is a
  horizontal snap-scroll strip, tap-select scrolls properties into
  view, canvas 56dvh, zoom % hidden to save width.
- Tables: edge-to-edge wrap with scroll-shadow hint; Actions column
  reachable by swipe.
- Dark/light parity: pad stays paper-white in both themes (ink
  colour fixed); screenshots light + dark inspected.
- Brand truncates instead of squeezing; custom logo capped 120px.
- Very small widths (≤22.5rem) tightened.

## Bugs found and fixed in this pass

1. **High** — Export after modal closed produced a solid black
   rectangle stamp: pad hidden ⇒ canvas rect 0 ⇒ ink width scaled
   ~1500×. Fixed by caching last visible CSS size in sigpad and
   using it for export. Caught by journey PDF render; re-verified
   stamped 1400×485px at exact field-box size.
2. **Medium** — Legacy `canvas#pad` aspect-ratio rule beat the new
   pad height (pad rendered 76px tall on phones). Specificity fix.
3. **Medium** — Synthetic/coalesced-empty pointermove dropped all
   stroke points (dot only). Fallback to the event itself.
4. **Medium** — Editor shortcuts table clipped at 360px with no
   scroll (masked by overflow-x:clip). Now scrolls; first column
   auto width on phones.
5. **Medium** — iOS focus zoom on SHA-256 `.mono` input (14.7px).
6. **Low** — Sign-bar double safe-area offset left a see-through
   gap; review state wrapped to two sticky rows.
7. **Low** — Icon-only viewer/editor buttons ~32–42px wide.
8. **Low** — Long unbroken strings (TOTP URI, filenames, emails)
   overflowed; now wrap anywhere.
9. **Low** — Editor properties panel off-screen after tap-select on
   phones; now scrolls into view.
10. **Low** — Modal autofocus popped the keyboard over the pad on
    touch devices; autofocus now mouse/keyboard only.

## Deferred / remaining mobile limitations (plainly)

- Editor field markers are still small targets on phones
  (32px min-height compromise; a true 44px would misrepresent field
  geometry). Dragging is usable, precise placement is better on
  desktop or landscape.
- Tables still scroll horizontally on phones; no sticky first
  column. Scroll shadow hints at more content.
- iOS Safari keyboard behaviour relies on
  `interactive-widget=resizes-content` (ignored by older Safari)
  plus sticky actions; no visualViewport polyfill.
- Palm rejection is single-pointer only; a palm landing *before*
  the finger still starts a stroke (Undo covers it).
- Real-device check still owed: Playwright touch emulation is not
  a phone. Signature feel, Safari canvas behaviour and the
  landscape pad should be tried on Ankit's iPhone after deploy.
- Email/installer viewports not touched in this pass.

## Verification (Colab, PHP 8.3 + SQLite, opcache off)

- `php -l` clean: index.php, v3_pages.php, lib.php, install.php.
- `node --check` clean: sigpad.js, sign.js, editor.js.
- E2E: **ALL TESTS PASSED (482 checks)**, 0 PHP warnings/fatals.
  Baseline Phase 2 was 471 with the 9 standalone v5/v6 module
  suites bypassed uncounted; this run stubs those 9 in the staging
  copy only (counted), plus 2 new mobile checks (sigpad asset,
  mobile pad markup). Genuine comparable count: 473 vs 471.
- Playwright journey (`~/workspace/hankosign-mobile-journey.py`):
  **39 checks passed** at 390×844 (light + dark) and 360×740,
  touch emulation, deviceScaleFactor 3: overflow, 16px inputs,
  profile pad draw/undo/preview, full signer journey (welcome →
  guided → draw modal → undo → initials → adopt → text field →
  review → consent → sign → completed → download), zero console
  errors, zero external requests.
- Stamped PDF measured with PyMuPDF (above).
- Screenshots: `~/workspace/hankosign-restyle-shots/mobile-*.png`
  (21 files: landing/login/dashboard/new at 390, 390-dark, 360;
  profile pad; signer welcome/modal/drawn/initials/adopted/review/
  completed; stamped page render). Inspected visually.
- Colab session stopped after verification.

## Files changed

- `assets/sigpad.js` (new), `assets/sign.js`, `assets/editor.js`
- `index.php`, `v3_pages.php`, `theme.css`
- `tests/test-e2e.py` (2 new checks)
- `docs/MOBILE-SIGNATURE-CHECKLIST.md` (this file)

## Late signature-audit addendum (13 Dec 2026)

The parallel signature/stamping audit arrived after first verification.
Item 1 (pad height specificity) was already fixed. Additionally fixed
and re-verified with the mobile journey (39 checks, stamped images
embedded, 0 PHP warnings, Colab session stopped):

- Export aspect frozen at first-stroke pad size, so rotating the
  phone after drawing no longer stretches the stamped signature.
- Trim bbox now includes ink radius (edge ink no longer clipped)
  and the in-progress stroke (no first-stroke preview flash;
  undo/clear enable mid-stroke).

Deferred from that audit (server-side / preview-fidelity, beyond this
pass's presentation scope; logged for Phase 3+):

- Drawn initials preview as typed text on document overlay/review,
  while the stamp uses the drawn image (Medium).
- Overlay signature preview geometry (52px cap, centred) differs
  from left-aligned fit-to-box stamp (Low).
- Server accepts blank/dot signature images; no ink-coverage check
  (Medium, pre-existing).
- Uploaded signature photos are not trimmed or white-to-transparent;
  a white rectangle can stamp over document text (Medium,
  pre-existing).
- Typed signature renders at 64px font (~165ppi at default box);
  saved-signature preview omitted over 600KB (Low, pre-existing).
- Full redraw per pointermove is O(points^2) on very long
  signatures; fallback pad (sigpad.js failed to load) has dead
  undo/clear (Low).
