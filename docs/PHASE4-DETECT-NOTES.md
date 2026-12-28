# Phase 4 — Heuristic field detection (`phase4_detect.php`)

Adobe-style "detect fields": the module reads a PDF's embedded text layer and
**proposes** signature/form fields. It never creates, saves or sends a field.
Human confirmation is mandatory — the editor must show every proposal as a
movable/resizable/deletable ghost field and only persist what the sender
accepts. Pure PHP 8.1+, no dependencies, no CDN, no external calls, no `eval`.
Shared-hosting safe.

## API

```php
require_once __DIR__ . '/phase4_detect.php';   // include once

$result = p4_detect_fields_in_pdf($path, $docIndex = 0);
// [
//   'ok'        => bool,
//   'proposals' => [ [
//       'type' => 'signature',          // signature|initials|date|name|text|
//                                       // number|checkbox|dropdown|radio|
//                                       // attachment|formula
//       'label' => 'Signature',
//       'page' => 1,                    // 1-based
//       'x' => 23.19, 'y' => 9.8,       // % of page; x from left, y from TOP
//       'w' => 20.17, 'h' => 5.0,       // % of page
//       'confidence' => 0.8,            // 0..1, tiered (see below)
//       'reason' => "Label 'Signature:' with a ruled line",
//       'doc_index' => 0,               // passed through from the caller
//   ], ... ],                           // deduped, capped at 60,
//                                       // sorted by page, then y, then x
//   'notes' => [ '2 page(s), 2 content stream(s) scanned, ...', ... ],
// ]

echo p4_detect_summary($result);  // plain-language summary incl. limits
```

- `ok=false` only when the file cannot be read as a PDF at all: missing /
  unreadable, empty, over the 25 MB cap, no `%PDF-` header, or encrypted
  (`/Encrypt` present). The last note explains why, in user-safe wording.
- A readable PDF with nothing detected returns `ok=true`, `proposals=[]`,
  and notes explaining the likely cause (usually a scan with no text layer).
- `notes` are diagnostic and safe to show (collapsed/"details" in the UI is
  fine). They state page/stream/text counts and any limit that was hit.
- `doc_index` is opaque to the module; it is copied onto every proposal so
  multi-document envelopes can route proposals back to the right file.

### Suggested editor integration (not in this module)

1. On upload/template creation, offer "Detect fields". Run detection
   server-side on the stored PDF; never trust a client-supplied path.
2. Show `p4_detect_summary()` above the editor; render proposals as ghost
   fields coloured by confidence, with `reason` as a tooltip/label.
3. Sender accepts/edits/deletes each one; only accepted fields are saved,
   through the existing field-save path with its normal validation.
4. Keep the placeholder tokens visible in the document until fields are
   placed — detection does not strip `{{...}}` text from the PDF.

## How it works

### PDF parsing (pure PHP)

- Caps the file at **25 MB** before reading; verifies the `%PDF-` header.
- Scans indirect objects (`N G obj ... endobj`) directly — xref tables are
  ignored, so slightly broken files still parse. Finds `/Type /Page`
  dictionaries (not `/Pages`), their `/MediaBox` (inherited root box as
  fallback, A4 595×842 pt if none) and `/Contents` references (single ref or
  array). Streams are assigned to pages via `/Contents` when possible;
  otherwise content-like streams are assigned sequentially in file order and
  a note warns that page numbers need checking (this is the common case when
  page objects live in compressed object streams).
- Decodes streams: uncompressed as-is; `FlateDecode` via
  `gzuncompress`/`gzinflate`/`gzdecode` with a hard output cap. A direct
  `/Length` is honoured when present. Other filters (images, fonts, LZW,
  ASCII85, object/xref streams with predictors) are skipped and counted in
  the notes.
- Tokenises content streams: literal strings with full unescaping
  (`\n \r \t \b \f \( \) \\`, line continuations, up-to-3-digit **octal**),
  hex strings (incl. UTF-16BE), arrays, names, numbers, `<<dict>>` skipping,
  comments. Text-showing operators `Tj`, `TJ` (large negative kerns become
  word spaces), `'` and `"`. Position tracked approximately from `Tm`,
  `Td`/`TD`, `T*`, `TL`, `Tf`, plus `q`/`Q`/`cm` transforms. Glyph width is
  estimated at 0.5 em, so x-positions of label ends and line starts are
  approximate — another reason confirmation is mandatory.
- Also extracts horizontal stroked vector lines (`m`/`l`/`S`, thin wide
  `re`) as candidate ruled lines, and small square `re` rectangles
  (6–22 pt) as candidate drawn checkboxes.

### Heuristics (in priority order)

1. **Placeholders** — `{{signature}}`, `{{date}}`, `{{name}}`,
   `{{initials}}`, `{{text:Label}}`, any `{{type:Label}}` for the app's
   field types, `{{email}}` → text/Email, unknown tokens like `{{city}}` →
   text field labelled "City". DocuSign-style anchors `/s1/`, `/sig1/`,
   `/date1/`, `/initials1/`, `/name1/`, `/text1/`, `/check1/`, `/radio1/`
   (word-boundary guarded so URLs don't match). Box over the token.
2. **Date blanks** — `__/__/____` → date field.
3. **Checkbox squares in text** — `☐ □ ☑ ☒ [ ] [x]`, labelled from the text
   after the square (or the nearest run to its right).
4. **Known labels** — `Signature:`, `Signed:`, `Signed by:`, `Sign here`,
   `Signature of …`, `Date:`, `Date signed:`, `Dated:`, `Date of signature:`,
   `Name:`, `Print name`, `Full name`, `Name of signer/applicant`,
   `Initials:`, `Initial here`, `Email:` / `Email address:` (→ text), plus
   whole-run captions (`Signature`, `Print name`, …) printed under a line.
   - With a ruled line on the same line to the right, directly above
     (caption under line) or directly below: box **over the line**, width
     from the line. A label never claims a line with another text run
     between them, so it cannot steal the next field's line.
   - Without a line: box **right of the label** (under it if no room).
   - Skipped when the same run shows the field already filled in
     (`Name: John Smith`) or the label is part of a sentence
     (`sign here to accept`).
5. **Generic `Label: ____`** — any other `Words:` (or short `Words`) before
   a ruled line, or a standalone `Label:` run near a line → text field with
   that label; `amount/total/price/quantity/age/…` → number,
   `date/expiry/dob/…` → date.
6. **Drawn checkbox squares** — small vector rectangles with text to their
   right; squares with no nearby text are ignored (icons/borders).
7. **Ruled line only** — leftover `____` runs (not full-width dividers) →
   text field. Vector lines alone never propose a field (table borders).

### Confidence (honest tiers)

| Confidence | Meaning |
|---|---|
| 0.95 | Placeholder `{{...}}` or anchor `/s1/` token |
| 0.80 | Known/generic label + ruled line; checkbox square with text |
| 0.70 | Drawn vector square/line variants; uncolonised generic label |
| 0.60 | Label only (no line found); `__/__/____` date blank |
| 0.40 | Ruled line only; checkbox square with no text |

### Default box sizes (% of page)

signature 22×5 · initials 12×3.2 · date 18×2.4 · name/text/dropdown 24×2.4 ·
number 16×2.4 · checkbox/radio 4×2.4 · attachment 24×3.2 · formula 18×2.4.
Over a ruled line, width comes from the line (clamped 8–70%, signature
minimum 14%) and height from the type default; the box bottom sits on the
line. All geometry is clamped onto the page and rounded to 2 dp.

### Dedupe / cap / sort

Near-identical proposals (same page, IoU > 0.45 or centres within
2% × 1.2%) collapse to the highest-confidence one. At most **60** proposals
are returned (highest confidence kept, note added when truncated), sorted by
page, then y, then x.

## Limits and failure modes (tell the user, don't hide these)

- **Scanned/image PDFs yield nothing** — no embedded text layer, no OCR.
  Same for text drawn as outlines. `ok=true`, zero proposals, summary says so.
- **Custom font encodings without a usable text layer** (glyph codes that
  aren't ASCII/WinAnsi, missing ToUnicode) produce gibberish runs that match
  no labels. ToUnicode CMaps are not decoded.
- **Encrypted PDFs** are refused (`ok=false`) rather than guessed at.
- **Object streams / xref streams** are not decoded. Page content streams
  are still found, but page assignment falls back to file order (noted).
- **Form XObjects** (`Do`) are not followed; text inside them is missed.
- **Existing AcroForm fields** are not read — detection is text-heuristic
  only, so a fillable PDF's real widgets are not imported by this module.
- **Dropdown, radio, attachment, formula** are only proposed from
  placeholders/anchors; there is no reliable text heuristic for them.
- **Rotation** (`/Rotate`), CropBox-vs-MediaBox offsets, and strongly
  sheared/rotated text are approximated; positions on such pages need extra
  checking. Multi-column layouts can misassociate labels and lines.
- Positions are approximate by design (0.5 em glyph estimate, no font
  metrics). Expect to nudge boxes in the editor.

## Hostile-input guards

No `eval`, no external calls, no shell. Limits (`p4_detect_limits()`):
25 MB file · 20,000 objects · 400 streams decoded · 10 MB raw / 16 MB
inflated per stream (inflate output capped at cap+1 to catch zip bombs) ·
48 MB total inflated · 200 content streams tokenised · 20,000 text runs ·
2,000 chars per run · tokenizer/array/string iteration guards throughout.
Truncated or corrupt streams are skipped, never fatal.

## Self-test evidence

Synthetic PDFs generated in `/tmp` (not committed), PHP 8.3 CLI,
`php -l phase4_detect.php` clean. A 2-page document exercising: label+line
in one run, label with separate line run, line with `Print name` caption
below, `Initials:`/`Email:`/generic `Address:`/`Total amount:` (→ number),
`{{signature}} {{date}} {{text:City}}`, `/s1/` anchor, `☐` and `[ ]`
checkboxes, line-only, `__/__/____`, filled-in `Name: John Smith` (skipped),
`TJ` array, `'` operator after `Td`/`TL`, octal escape `D\141te:`,
`Sign here` label-only, drawn checkbox rect, stroked vector line under
`Signed:`, and page-2 fields — run **uncompressed and FlateDecode**:
23 proposals each, identical, all confidence tiers present, geometry inside
the page, `doc_index` passed through, sorted page/y/x. Plus: scanned-style
PDF (image-only content) → `ok=true`, 0 proposals, summary explains scans;
garbage file, missing file, 26 MB sparse file → `ok=false` with reasons;
truncated Flate PDF → returns structure, no crash. A second harness with no
`/Type /Page` objects verified the sequential fallback, hex strings, the
`"` operator and `T*`. 53 assertions, all passing.

Not yet verified: real-world PDFs from Word/Google Docs/Acrobat producers,
rotated pages, and object-stream-heavy files — test against a handful of
real agreements before enabling for senders, and tune label patterns from
what it misses.
