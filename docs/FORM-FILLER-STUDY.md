# Form Filler study — rajmans123-netizen/form-filler

Studied 13 Dec 2026 for HankoSign Phase 5 planning. Static read only; the
clone at `~/workspace/form-filler-study/` was not executed, built or
installed. Author: Raj Shah / Raj Tries (@raj_triess). Live app:
https://rajmans123-netizen.github.io/form-filler/ (GitHub Pages).

## Repo map

| File | Size | Role |
|---|---|---|
| `index.html` | 22.7 KB, 279 lines | Landing + editor + 5 bottom sheets; all CSS inline |
| `app.js` | 52.1 KB, 781 lines | Whole app: open, render, tap, tools, sign, photo, save, shrink |
| `detect.js` | 8.3 KB, 165 lines | Tap detection: ink mask → comb / box / line / free |
| `sample.pdf` | 3.8 KB | Made-up demo form |
| `icon.svg` | 0.6 KB | Favicon |
| `README.md` / `LICENSE` | — | Docs; MIT, Copyright (c) 2026 Raj Tries |

No build step, no package.json, no tests, no service worker. Two runtime
dependencies, both loaded lazily from cdnjs at first use (not bundled):

- pdf.js **3.11.174** (`pdf.min.js` + worker) — same version HankoSign
  already bundles locally in `assets/pdfjs/`.
- pdf-lib **1.17.1** — writes added content into the original PDF.

Fonts: Google Fonts (Arimo for form text, Bricolage Grotesque for UI).

## How it works

### Architecture

Fully client-side single-page app. State object `S` holds document bytes,
pages, placed items (`text`, `comb`, `mark`, `img` — all in PDF points,
top-left origin), images, undo stack (JSON snapshots, cap 80), and an LRU
cache of up to 6 page ink-masks. Pages render lazily via
IntersectionObserver; a separate ink canvas overlays each page so items
redraw without re-rendering the PDF. One `drawItem()` renderer serves
screen, page-picture export and the demo.

Opening: PDF (password prompt via pdf.js `onPassword`, `isEvalSupported:
false`, 60-page cap) or a photo of a paper form (downscaled to 2200px,
shadow-cleaned, becomes a one-page A4-width form). Session (bytes + items
+ images) autosaves to IndexedDB so a tab reload — common when the phone
camera opens — offers "Continue your last form".

### Tap detection (the core idea)

Detection is **image-based and tap-driven**, not text-based. For each page
it renders at 2 px/pt and builds a binary ink mask (luminance < 212).
On tap, `detectAt()` scans up/down from the tap for horizontal rules
(long ink runs with paper just above/below, so text rows are rejected;
dotted rules accepted at ≥17% ink), then left/right for vertical sides
(≥85% column coverage). Classification:

- **comb** — a row of letter boxes: tapped cell is roughly square
  (w/h 0.45–1.7, h ≤ 40pt), then it walks right (and left within the
  group) collecting same-size cells (±25%), treating wider gaps as group
  breaks — this is how DD / MM / YYYY groups are found. Cap 80 cells
  each way. `combLetters()` maps typed text one capital per box, spaces
  leave blanks, and separators (`15/08/1998`) jump to the next group;
  overflow is flagged, not silently dropped.
- **box** — a cell/table cell whose top and bottom rules span side to
  side (distinguishes a real cell from an underline inside a frame).
- **line** — a rule just below (≤24pt) or just above (≤5pt) the tap;
  tapping a label above letter boxes recurses to find the comb below.
- **free** — nothing printed nearby; text lands where tapped.

A `frame` mode (solid rules only, longer minimums, wider reach) is used
for sign/photo taps, where printed hint text inside the box would
otherwise confuse line detection. Geometry returns in points; text size
is derived from cell height, and long text auto-shrinks to fit `maxW`.

### Tools

Seven dock tools: Type, Tick, Cross, Date (today, DD/MM/YYYY), Sign,
Photo, ink colour (black/blue). Items are selectable with drag-move,
corner-resize and delete; comb items are fixed-geometry. Typing happens
in a dock bar that rides above the phone keyboard via `visualViewport`;
the keyboard is opened synchronously inside the tap handler (required on
mobile) and text typed before detection finishes is kept.

- **Sign**: draw pad (quadratic smoothing, fixed 2.6px stroke, trimmed
  to ink) or photo of a paper signature. `inkOnly()` shadow-cleans,
  converts luminance to alpha, recolours ink to the chosen ink colour,
  trims. Signature auto-saved for reuse; placed fitted into the detected
  box with 10% margin, else 120pt wide at tap point.
- **Photo**: crop sheet with pan + zoom slider, aspect locked to the
  detected photo box (passport 35:45 fallback), exported at 300dpi
  clamped 300–900px wide, placed filling the box exactly.
- **My details**: 10 fields (name, father, mother, DOB, mobile, email,
  address, city, state, PIN) saved in localStorage; shown as one-tap
  chips above the keyboard while typing. No label matching — the user
  taps the field, then taps the chip.
- **Paper cleanup** (`cleanPaper`): estimates local paper brightness via
  a max-filtered downscale, divides it out, lifts paper to white. Used
  for form photos and signature photos.

### Saving

Three output paths, chosen automatically:

1. **Vector**: pdf-lib loads the original bytes, flattens any AcroForm,
   draws items with Helvetica (standard font), mapping screen frame to
   PDF frame via the inverse viewport transform — rotated pages and
   offset crop boxes handled. Text Helvetica can't encode (Hindi, ₹,
   emoji) is rendered to a PNG at 8× and embedded as a picture.
2. **Page pictures**: hand-written minimal PDF writer (no library)
   embedding JPEG page renders with items drawn on. Used for
   password PDFs, photo forms, or if pdf-lib fails.
3. **KB limit**: chips for 100/200/300/500 KB, 1 MB. `fitPdf()` tries
   scale steps 1→0.25, at each scale binary-searches JPEG quality
   0.6–0.92 to fit the byte budget; honest failure message if it can't
   stay readable. Note: shrinking always rasterises — vector sharpness
   is traded for size, and the UI says so.

Download via blob anchor; Send via Web Share API with file where
supported (WhatsApp/email share sheet). Output name sanitised.

### Mobile UX patterns worth noting

Bottom dock tools, bottom sheets, hint pill per tool, sticky top bar
with undo/zoom/Save, safe-area insets, 42px+ targets, zoom steps
1/1.6/2.4×, scroll-to-field when keyboard opens, honest-limits copy on
the landing page, resume-after-reload. No dark mode. Demo mode
(`?demo` imports a `demo.js` that is **not in the repo** — dead code
path publicly, and `window.NP` exposes internals for it).

## Privacy verdict: claim holds, with two caveats

"Nothing is uploaded" is true for document content. Evidence from code:

- No `fetch`/XHR/beacon of user data anywhere. The only fetches are
  `sample.pdf` (same origin) and `fetch(dataURL)` to convert local
  canvas output to bytes.
- Every external URL contacted:
  - `cdnjs.cloudflare.com` — pdf.js 3.11.174 + worker, pdf-lib 1.17.1
    (code only, loaded on first open/save; app needs internet first use)
  - `fonts.googleapis.com` / `fonts.gstatic.com` — Arimo + Bricolage
  - `instagram.com/raj_triess` — footer link, only if tapped
- Storage is all on-device: localStorage keys `formfiller-details-v1`
  (personal details, plaintext), `formfiller-sign-v1` (signature PNG
  data URL, plaintext), `formfiller-ink`; IndexedDB `formfiller/kv`
  session (full document bytes + items + images, plaintext, kept until
  Discard). PDF password held in memory only, never stored — but note a
  password PDF's *bytes* are stored in the session, so the password
  protection is only as good as device access.
- Caveats: (1) CDN code runs with full page privileges — a compromised
  cdnjs could read documents; no SRI hashes on the script tags.
  (2) GitHub Pages sees visitor IPs like any host. Neither contradicts
  the claim as worded, but HankoSign should not repeat the pattern:
  bundle locally (already our rule), add SRI if anything remote remains.

## Code quality / security notes

Generally clean, well-commented, defensive (page caps, render scale caps
16MP/4096px, mask LRU, pdf.js eval disabled, output filename sanitised,
user text via `textContent` in chips/toasts). Do **not** copy as-is:

- **CDN dependencies without SRI** — bundle pdf-lib locally instead.
- **`innerHTML` templates** with interpolated values in a few places
  (page number label, selection box) — values are internal today, but
  HankoSign keeps its escape-everything rule.
- **Plaintext personal data + signature in localStorage/IndexedDB** with
  no expiry, no "forget me" beyond session Discard, and details/signature
  survive Discard. HankoSign needs explicit clear controls and expiry.
- **No file-size cap** on open (only 60 pages); a huge PDF/photo can
  OOM a phone. Add byte caps.
- **Signature pad is weaker than HankoSign's sigpad.js** (no DPR
  supersampling target, no velocity width, no undo-stroke, no palm
  rejection, no pressure). Keep ours.
- **`window.NP` + missing `demo.js`** — debug surface; don't ship.
- AcroForm flatten is silent and lossy (existing filled values become
  static); fine for self-fill, must be disclosed if adopted.
- No tests at all. Detection thresholds are hand-tuned constants with no
  fixture corpus — Phase 5 must build one (sample.pdf + generated forms).

## Licence obligations

MIT, Copyright (c) 2026 Raj Tries. Reuse of code (e.g. `detect.js`)
requires keeping the copyright and permission notice in copies or
substantial portions. HankoSign already has `NOTICE.md` for SignuDoc,
FPDF, FPDI, PDF.js and fonts — Phase 5 adds a Form Filler entry there
plus a header comment in any adapted file. pdf-lib is also MIT
(Andrew Dillon); bundling it needs its licence text beside it, same as
PDF.js. No trademark/endorsement implied; do not use his name, app name
or branding in UI beyond the notice.

## Gap analysis vs HankoSign (Phases 0–4)

Already have, equal or better: pdf.js bundled locally (same version),
document-rendered pages, guided signer flow, sigpad (superior), saved
signature, upload-signature trim/white-to-transparent, editor with
palette/properties/undo/shortcuts, text-based field detection with
human confirmation, templates/bulk/direct links, attachments, comments,
formulas/conditionals, audit + certificate + verify-by-hash, emails,
mobile optimisation, dark/light.

Form Filler adds: tap-driven image-mask detection (works on scanned /
printed forms where Phase 4 text detection yields nothing), letter-box
combs with date groups, tick/cross marks, photo-box crop-to-fit,
profile-details chips, paper-photo form intake with shadow cleanup,
signature-from-paper-photo recolour, KB-limit fitting, share-sheet send,
resume session, and the whole self-fill flow (no envelope, no recipient).

HankoSign adds over it: sending to others, multi-signer order, identity
/ consent / audit evidence, server-side stamping (FPDI) with hash chain,
accounts/teams, API, and accountability a self-fill tool deliberately
doesn't have. Phase 5 is a new front door on the same engine, not a
replacement for envelopes.
