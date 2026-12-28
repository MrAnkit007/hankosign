# HankoSign brand guidelines

Created 13 Dec 2026. Assets live in `brand/` at the repo root. This document is
the source of truth for the logo, colours, type and voice. UI tokens in
`theme.css` already implement this palette; if the two ever disagree, fix the
CSS to match this document (or update both in the same change).

## The idea

A *hanko* is the personal seal stamp used in Japan to sign documents: a small
vermillion stamp pressed onto paper in place of, or beside, a handwritten
signature. HankoSign's mark is that stamp — a rounded-square vermillion seal
with a white carved **H** inside it. The H's crossbar is not straight: it
sweeps up to the right like the flourish at the end of a signature, so the mark
reads as both *seal* and *signature* in one gesture.

The mark is original artwork drawn for HankoSign (geometry shared with the
in-app `seal_svg()` in `index.php`). It is not derived from DocuSign, Dropbox
Sign, Adobe or any other signing platform's branding.

Design constraints it was built to:

- Reads at 16px (favicon) and at 512px (app icon) with no redraw.
- Works on white, on the dark theme, and knocked out in one colour.
- No emoji, no gradients, no external fonts or assets — plain SVG paths.

## Logo variations (`brand/`)

| File | Use |
|---|---|
| `logo-primary-light.svg` / `.png` | Default lockup on light backgrounds: seal mark + "Hanko" in slate, "Sign" in vermillion |
| `logo-primary-dark.svg` / `.png` | Lockup on dark backgrounds: "Hanko" white, "Sign" in lifted vermillion `#F0564F` |
| `logo-stacked-light.svg` / `logo-stacked-dark.svg` | Square placements: social avatar, app splash, presentation title |
| `logo-mark.svg` | Mark only (app-icon style): avatars, favicons at large sizes, watermarks |
| `logo-mono-black.svg` | One-colour black lockup: print, fax-era forms, single-colour documents |
| `logo-mono-white.svg` | One-colour white lockup (white seal, black carved H): on vermillion or slate grounds |
| `seal-stamp.svg` / `.png` | Completion stamp: seal rotated −4° with carved inner ring, for "signed/completed" moments in UI and certificates |
| `favicon.svg` | Simplified mark for browser tabs: thicker strokes, tighter inset |
| `favicon.ico`, `icon-16.png`, `icon-32.png`, `icon-180.png`, `icon-512.png` | Raster icons: legacy favicon, apple-touch-icon (180), PWA/manifest (512) |

The wordmark is live text in the SVGs, set in the system stack
`Inter, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif`, weight 700,
letter-spacing −3 at the 150-unit size. The viewBox carries headroom so no
font in that stack clips. For print or third-party handoff where the exact
rendering matters, use the PNG exports (256px tall, transparent).

### Usage rules

- **Clear space:** keep at least the height of the seal's corner radius
  (≈ ¼ of the mark's height) empty on all sides of any lockup.
- **Minimum size:** lockup 96px wide on screen; mark alone 16px (use
  `favicon.svg` below 32px). Below that, use plain text "HankoSign".
- **Backgrounds:** light lockup on white/`#F6F8FA`; dark lockup on
  `#0E141D`/`#151E2A`; mono-white on vermillion `#C82027` or slate `#16283F`.
  Never place the vermillion seal on a vermillion or busy photographic ground.
- **Dark mode:** swap the lockup variant, never recolour the seal itself. The
  seal stays `#C82027` in both themes; only the wordmark changes ("Sign"
  lifts to `#F0564F` on dark for contrast — 5.41:1 on `#0E141D`, vs 3.25:1
  for the base vermillion).
- **Organisation override:** installs may set their own name/logo/brand colour
  (Settings → Branding). That replaces the header lockup for that install;
  HankoSign branding remains the default and the product identity in docs,
  emails' footer ("Sent by …") and this file.

### Don't

- Don't stretch, rotate (except the seal-stamp variant), outline, add shadows
  or gradients, or recolour the seal outside the palette below.
- Don't set the wordmark in a script/handwriting font — script is for
  signatures, not the product name.
- Don't place the mark inside another rounded square or circle badge; the
  seal already is the container.
- Don't use emoji as brand or UI decoration anywhere.

## Colour palette

Matches `theme.css` tokens (light / dark).

| Role | Light | Dark | Notes |
|---|---|---|---|
| Seal vermillion (brand) | `#C82027` | `#C82027` | Primary action, seal, "Sign" in wordmark. 5.69:1 on white |
| Vermillion lifted (dark wordmark) | — | `#F0564F` | "Sign" on dark only |
| Vermillion hover | `#A81B21` | `#D92B32` | |
| Heading slate | `#16283F` | `#F2F6FB` | "Hanko" in wordmark, headings. 14.9:1 on white |
| Body text | `#333F52` | `#DBE4EF` | |
| Secondary text | `#50617A` | `#A7B4C4` | |
| Page background | `#F6F8FA` | `#0E141D` | |
| Card / paper | `#FFFFFF` | `#151E2A` | |
| Surface | `#F4F7FA` | `#1B2736` | |
| Border hairline | `#DFE6EE` | `rgba(214,226,240,.14)` | |
| Link indigo | `#4A5FC1` | `#93A5E8` | Links and focus rings — deliberately not vermillion, so links never read as the primary action |
| Success | `#14663F` | `#7FD6A8` | |
| Warning | `#7A4A00` | `#F2C36B` | |
| Danger | `#9C1C1C` | `#FF9D94` | Distinct from brand vermillion; errors only |

Signer field colours (`--signer-1..4` in `theme.css`) are functional coding,
not brand colours; they must always pair colour with the signer's name/initials.

## Typography

- **UI and wordmark:** system stack —
  `system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`.
  No webfonts for UI (shared-hosting friendly, instant render). Weights:
  400 body, 600 labels/buttons, 700 headings and wordmark.
- **Scale:** 12 meta / 13 small / 14 secondary / 16 body / 20 h2 / 30 h1 /
  38 display (see `--text-*` in `theme.css`).
- **Mono:** `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` for
  hashes, codes and audit references only.
- **Script fonts** (Caveat, Dancing Script, Great Vibes, Sacramento in
  `fonts/`, OFL) are exclusively for typed signatures. Never for headings,
  buttons or the wordmark.

## Voice and tone

Plain, calm, factual — the tone of a trustworthy clerk, not a salesperson.

- Say what happened and what to do next, in that order. One primary action
  per screen and per email.
- Honest limits stated plainly, once, where they matter: "simple electronic
  signature for everyday agreements, not a qualified/PAdES trusted seal."
  Never imply legal advice or qualified-signing status.
- Errors name the fix, not the fault: "Enter your email and a message",
  not "Invalid input".
- No hype words (revolutionary, seamless, magic), no exclamation marks in
  product UI or emails, no emoji.
- Dates for people ("13 Dec 2026"), raw UTC only in audit detail/title text.
- Product name is **HankoSign** — one word, capital H, capital S. Never
  "Hanko Sign", "hankosign" (except in URLs/filenames), or "Hanko".

## Where the brand appears today

- Site header: inline seal mark + organisation name (`seal_svg()` in
  `index.php`), admin-uploaded logo overrides when set.
- Favicon: inline SVG data URI in the page head (same geometry).
- Landing hero and completion screens: seal mark; completion uses the
  rotated stamp treatment (`.sd-stamp`).
- Emails: vermillion product band with the product name, slate headings,
  indigo fallback links (`email_templates.php`).

## Ready to wire (assets exist, small code change each)

These were left unwired on 13 Dec 2026 because Phase 1 signer work was
editing `index.php` / `theme.css` / `email_templates.php` in parallel:

1. **Apple touch icon + theme colour** in `layout()` head:
   `<link rel="apple-touch-icon" href="brand/icon-180.png">` and
   `<meta name="theme-color" content="#c82027">`. Note `brand/` must be
   web-served; on installs where only `index.php` is exposed, serve the icon
   through a page route like the existing logo route instead.
2. **PWA manifest icons:** `icon-192` (generate from `favicon.svg` geometry)
   and `icon-512.png` with `"purpose": "any maskable"` — the mark's inset
   already sits inside the maskable safe zone.
3. **Email seal:** small `seal-stamp.png` beside the product name in the
   email band. Needs a publicly reachable image URL per install, so gate it
   on the install's base URL being configured; keep the text-only band as
   fallback (many clients block images by default).
4. **Social avatar / Open Graph:** `logo-stacked-dark.svg` on `#0E141D`, or
   `logo-mark.svg` alone. `docs/social-preview.png` predates this system and
   should be regenerated from the stacked lockup.

## File inventory

`brand/` — 9 SVGs (primary light/dark, stacked light/dark, mark, mono
black/white, seal stamp, favicon), PNG lockups (light/dark, transparent),
`seal-stamp.png`, `favicon.ico` (16/32/48), `icon-16/32/180/512.png`.
Preview sheets: `~/workspace/hankosign-restyle-shots/brand-variations.png`,
`brand-small-sizes-header.png` (outside the repo).
