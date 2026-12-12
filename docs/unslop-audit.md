# HankoSign UI audit — unslop

Audited 12 Dec 2026 against the **unslop** skill by Damir Sokolovsky
([@heydamir](https://x.com/heydamir)), https://github.com/heydamir/unslop,
CC BY 4.0, verified at commit `896748a3220f50b16070b065941d9abba9e9b4f3`.
Installed at `~/workspace/custom-skills/unslop/` (see its `ATTRIBUTION.md`).
Files read: `theme.css`, `index.php`, `v3_pages.php`, `install.php`,
`icons.php`. No app code was changed for this audit; fixes below are for
the coordinator to integrate.

## Verdict: light slop in the tokens, heavy "unapplied design system"

The classic AI tells are mostly **already gone**: no gradients anywhere
(no `gradient` in any audited file), no glows or colored shadows, no
emoji in the interface, no hype copy, no exclamation marks, no greeting
headlines, sentence-case headings, real line icons (`icons.php`), a
dark/light toggle, `prefers-reduced-motion` respected (`theme.css:85`).
Copy is plain and specific — keep it.

What remains is the opposite failure unslop warns about: **a designed
system that the rendered pages barely use**, so the actual UI reads as
bare template HTML with violet pill buttons. Most `sd-*` components in
`theme.css` are never emitted by the PHP (`sd-header`, `sd-nav`,
`sd-brand`, `sd-footer`, `sd-panel`, `sd-segmented`, `sd-tabs`,
`sd-steps`, `sd-timeline`, `sd-tool`, `sd-marker`, `sd-avatar`,
`sd-dropzone`, `sd-dialog`, `sd-menu`, `sd-form-narrow`: 0 uses across
`index.php` + `v3_pages.php` + `install.php`), and of 19 icons in
`icons.php` only `sun`/`moon` are ever rendered. The redesign job is
therefore mostly **applying** the system, plus fixing the brand color.

## Direction (unslop's five lines)

- **Product.** Self-hosted e-signing on shared hosting: upload a PDF,
  place fields, send signing links, keep the sealed copy and audit trail.
- **Character.** Calm, exact, stamped.
- **World.** Paper and ink: a hanko is a personal seal pressed in
  vermillion ink. The logo already knows this — `docs/logo.svg` is a
  vermillion `#C82027` rounded-square seal with a white H/signature
  flourish. Warm paper neutrals, ink text, vermillion as the one accent.
- **Moments.** (1) The document page itself in prepare/sign — the real
  PDF with signer-colored fields is the rich content; keep chrome quiet
  around it. (2) The completion moment: a vermillion seal stamp on
  "Thank you" / completed envelope, the one place color gets loud.
- **Signature.** The seal: small vermillion rounded-square mark beside
  the wordmark and as the "completed/signed" stamp. Nowhere else.

Template check: today, swapping the name would leave a generic violet
admin UI. With vermillion-as-seal + paper neutrals + the stamp moment,
only HankoSign could look like that.

## Findings, by unslop pass

### 1. Spacing — off-grid values throughout

- `theme.css` spacing uses 27 distinct rem values; 19 are off the 4px
  grid (`.35rem`=5.6px, `.45rem`=7.2px, `.55rem`, `.65rem`, `.85rem`,
  `1.1rem`, `1.6rem`, …). Examples: nav padding `.35rem .65rem`
  (`theme.css:95`), button gap `.45rem` (`theme.css:121`), badge
  padding `.12rem .65rem` (`theme.css:162`), card padding `1.1rem`
  (`theme.css:143`).
  Fix: snap to the scale 4/8/12/16/20/24/32/40/48 — nav `8px 12px`,
  button gap `8px`, badge `2px 10px`→`4px 8px`, card padding `20px`,
  panel `24px`, page padding `24px 16px 48px`. Same size for same
  things: sibling cards already share padding; keep it that way.
- Inline one-off spacing in PHP: `gap:12px` + `margin:0` figures
  (`index.php:835-836`), `style="display:inline"` action forms with
  trailing spaces as the only gap (`index.php:846-866`,
  `v3_pages.php:409,458-459`). Fix: one `.sd-actions` row (already
  defined, `theme.css:136`, used twice) with `gap:8px`; delete the
  inline styles (25 `style=` in `index.php`, 4 in `v3_pages.php`).
- `install.php:385-397` has its own spacing set (`11px 18px` buttons,
  `2px 10px` badges, `880px` column) that matches neither the grid nor
  `theme.css`. Fix: reuse the same tokens (see Color).

### 2. Color — violet template accent, real brand ignored

- `--brand:#5340d6` violet (`theme.css:13`, header comment lines 1-4
  calls it "Soft Studio" tokens) is the default AI accent family.
  Unslop: "Avoid the purple to blue family unless the brand really is
  purple." HankoSign's brand is vermillion `#C82027` (`docs/logo.svg`).
  Fix: `--brand:#c82027` (white on it ≈ 5.9:1, passes 4.5:1), hover
  darker `#a81b21`, accent-soft a pale vermillion tint `#fbe9e7`,
  accent-ink `#a81b21` on light / `#ff9d94`-family on dark. Keep the
  admin `brand_color()` override (`index.php:46`) but default to seal
  red, and set `--on-brand` from luminance so a pale custom brand
  doesn't get white text.
- Neutrals are blue-grey (`--page:#f3f4f8`, `--fg:#1c1d2b`,
  `theme.css:17-20`) — the ink ramp, wrong world for paper/seal.
  Fix: warm ramp, very low saturation so surfaces never read as a
  color: page `#f7f4ee`, card `#fdfbf7`, raised `#efe9df`, text
  `#1f1b16`, secondary `#5e554a`, muted `#7b7266` (unslop tokens,
  warm light); dark: page `#161513`, card `#1c1a18`, raised `#262421`,
  text `#efe9de`. Borders become hairlines: text at 8-10% opacity
  instead of solid `#e6e7ee`/`#cfd0dc` (`theme.css:20`).
- Accent is spent everywhere because **every button is primary**:
  84 `<button>`s across the three PHP files, only 15 carry any class,
  and `btn-danger`/`btn-ghost` are never used. Envelope detail stacks
  6+ violet pills (Remind, Send draft, Void, Copy, Remind everyone,
  Create download link, Schedule deletion — `index.php:846-866`);
  member rows repeat 3 violet pills per row (`index.php:1144-1146`);
  even "Log out" is a primary pill (`index.php:38`). Fix: one primary
  per screen; everything else secondary (raised surface + hairline) or
  ghost; destructive = quiet red text/secondary until confirm. This
  single change does more than any recolor.
- Status badges ignore status: dashboard and webhook badges always
  render accent-soft violet with the raw lowercase status
  (`index.php:1210`, `v3_pages.php:462`), while
  `theme.css:164-172` defines per-status colors that are never
  emitted. Fix: emit `badge badge-completed` etc. and sentence-case
  the label ("Completed", "Waiting"); or drop the pill for quiet mono
  text + a small status dot.
- `install.php` is a second palette: Google blue `#1a73e8` buttons
  (`install.php:390`), its own greys and dark block
  (`install.php:385-397`), solid saturated status badges
  `#137333/#b06000/#b3261e` (`install.php:378,393,422`). The installer
  is the first screen a new user sees and it matches nothing else.
  Fix: same tokens as `theme.css` (inline a trimmed copy — it must
  stay standalone), status as soft tint + dark text like the app.
- Favicon is a black tile with a white swoosh (`index.php:45`), not
  the vermillion seal. Fix: ship the seal mark as the favicon.

### 3. Icons — good set, unused

- `icons.php` is exactly right in kind (one stroke set, currentColor,
  aria-hidden) but stroke-width 2 at 24px reads heavy next to 15-16px
  text; unslop tokens: 16-18px, stroke 1.5. `.sd-icon` is `1.15em`
  (`theme.css:102`). Fix: `width:18px;height:18px`, stroke 1.5,
  secondary/muted color, fixed 8px gap to label.
- 17 of 19 icons are never rendered; nav and actions are text-only.
  Fix: use them where they explain (New envelope `plus`, Templates
  `template`, Verify `shield`, People `users`, Settings `settings`,
  Sign `pen`), one per nav row, same icon box so labels align. Drop
  icons that would be decoration (don't put one on every card title).
- "+ New envelope" (`index.php:1199`) is a text plus doing an icon's
  job, and the dashboard's main action is a plain link while "Search
  and filter" gets the primary pill. Fix: primary button with `plus`
  icon; search becomes secondary.

### 4. Copy — mostly clean, small fixes

- Good already: plain headlines ("Verify a signed PDF", "Not your
  turn yet"), honest limits in the footer (`index.php:47`), no hype.
- Raw machine values shown to people: status `sent`/`completed`
  (`index.php:831,1210`), `Created 2026-12-12 21:04:33 UTC`
  (`index.php:831,1211`), `1 page(s)` (`index.php:836`), SHA-256
  prefix in card meta. Fix: sentence-case status, human date
  ("12 Dec 2026"), "1 page / 3 pages", move hash to detail page in
  mono. Numbers: `done/total signed` is fine; add `tabular-nums`.
- Landing (`v3_pages.php:16`) is one paragraph and a row of
  middot links — honest but no moment and no primary action. Fix:
  headline stays specific ("Sign documents online with $org" is
  fine), one primary "Log in" button + quiet "Verify a signed PDF"
  link, and the seal mark as the visual. No invented claims, no
  "trusted by" row — there is no source for one.
- Placeholders are concrete (`Consulting agreement`,
  `you@example.com`) — keep. `Search actor, event or detail` is a
  wordy placeholder; label already says it, shorten to `Search`.

### 5. Type — default bold headings, too many near sizes

- `h1/h2/h3` set size but no weight (`theme.css:77-79`), so headings
  render browser-bold 700; buttons/labels/badges are 600
  (`theme.css:123,162,183`). Unslop: weights 400/500, hierarchy from
  size and color. Fix: h1 28px/1.15 weight 500, h2 20px weight 500,
  labels 500, buttons 500, badge 500. Keep 600 only for the wordmark.
- 12 font sizes in `theme.css` (`.8/.83/.85/.88/.9/.92/.95/1.02/1.05/
  1.2/1.4/1.65rem`), several indistinguishable. Fix: 12 meta, 13-14
  secondary, 15-16 body, 20 h2, 28 h1. `h1` 1.65rem=26.4px and
  letter-spacing `-.01em` (`theme.css:77`) — tracking only from
  40px display sizes; set 0.
- Table headers are uppercase tracked labels
  (`theme.css:235`: `text-transform:uppercase;letter-spacing:.04em`)
  — the classic tell. Fix: sentence case, 13px, secondary color,
  weight 500, no tracking.
- System font stack (`theme.css:33`) is a non-choice; acceptable for
  shared hosting (no webfont request), but then character must come
  from color/seal/spacing. If a webfont is ever allowed, unslop's
  warm/crafted row (Instrument Sans + Newsreader for landing headline
  only) fits the paper world. Do not add Inter-by-default.
- Italic: none found. Good.

### 6. Layout — shell defined, not emitted

- `layout()` emits `<header>` + `<hr>` + bare links and a `<p>` footer
  (`index.php:46-49`); the sticky `.sd-header`/`.sd-nav`/`.sd-footer`
  system (`theme.css:88-102`) is dead code, and the bottom ~60 lines
  of `theme.css` (from "Beat layout()'s inline <style>") fight an
  inline style block that no longer exists — `index.php:46` only sets
  button background now. Fix: emit the shell classes, delete the
  specificity-war block, keep one source of truth.
- Admin nav is 15 flat links + email + logout pill + toggle in one
  wrapping row (`index.php:35-38`), no grouping, no `aria-current`
  (CSS for it exists, `theme.css:98`, never emitted). Fix: group
  (Envelopes / Templates / Verify | People / Teams / Settings…),
  quiet text links with 32-36px rows, active = surface step +
  hairline, email as muted meta, Log out as ghost. On mobile the nav
  already scrolls horizontally (`theme.css:330-331`) — keep, but only
  once the classes are actually emitted.
- Content column `64rem` centered (`theme.css:32,72`) suits forms;
  dashboard/settings would read better wider (`body.wide` exists,
  never used). Fix: forms 28-36rem, dashboard/detail 72-80rem.
- Equal cards grid (`theme.css:139-140`) with identical content is
  the template grid; envelope cards carry no thumbnail despite
  `.sd-thumb` existing. Fix: list rows or cards with the real first
  page thumbnail (the moment), status, waiting-on line; vary nothing
  else. Empty state is one sentence (`index.php:1203`) while
  `.sd-empty` exists — use it, with the primary action inside.

### 7. Details — everything is a pill

- `border-radius:999px` appears 14 times in `theme.css`: nav links,
  toggle, all buttons, badges, segmented, step numbers, progress,
  timeline dots, avatars, radio markers. Unslop: radius by size —
  controls 8-10px, cards 12-16px, panels 14-20px, pills only for
  badges/dots. Fix: buttons/inputs/nav 8px, cards 12px (from 16px
  `--radius-lg` + 20px padding, nested thumb 8px), keep badge pill.
  `install.php` buttons are already 8px (`install.php:390`) — the app
  should match the installer here, not vice versa.
- Card hover lift + growing shadow (`theme.css:144-145`:
  `translateY(-2px)`, `--shadow-lift`) on every card. Fix: surface
  step / border darkening on hover; shadow stays small and neutral
  (`0 1px 2px rgba(0,0,0,.05)` light; surface steps in dark, where
  `--shadow-card` is currently a heavy black blur, `theme.css:55`).
- Notices use `border:1px solid currentColor` (`theme.css:175-182`) —
  saturated full-strength borders. Fix: soft tint background, hairline
  border in the semantic hue at low opacity, text in the dark shade.
- Focus ring is a violet glow `0 0 0 3px rgba(83,64,214,.32)`
  (`theme.css:31`). Keep a visible ring (accessibility) but in the
  seal accent at lower alpha, or 2px solid offset outline like the
  forced-colors rule already does (`theme.css:364`).

### 8. Visuals — no filler, but also no moment

- No blobs/orbs/stock imagery anywhere. Good.
- But also no product visual: landing has none, dashboard cards have
  no thumbnails, completion is a bare "Thank you, {name}" heading
  (`index.php:415`). Fix per Direction: real page thumbnails on
  cards, the document preview as the hero of prepare/sign, vermillion
  seal stamp on completion. Generate nothing; the product is the
  visual. Logo in header is optional uploaded image or bare
  `<strong>` text (`index.php:40,46`) — always show seal mark +
  wordmark at weight 500-600, 16-18px.

### 9. Motion — nearly clean

- Transitions are named and short (`theme.css:124,144`); press is a
  1px translate. Good. Unify easing to one curve
  `cubic-bezier(0.22,1,0.36,1)`, 120-180ms.
- `.sd-skeleton` pulses forever (`theme.css:318-319`) — unused today;
  if used, only while actually loading, and it already stops under
  reduced-motion. No `transition:all`, no hover scale, no parallax.
  Keep it that way.

## Priority order for the coordinator

1. **Emit the shell** (`sd-header/sd-nav/sd-footer`, `aria-current`,
   grouped nav, ghost logout) and delete the dead specificity-war CSS.
2. **Button hierarchy**: one primary per screen; secondary/ghost for
   the rest; danger quiet until confirm. (`index.php:38,846-866,
   1144-1146` first.)
3. **Brand color**: vermillion seal accent + warm paper neutrals +
   hairline borders; favicon = seal; installer on the same tokens.
4. **Radius + spacing snap**: controls 8px, cards 12px, spacing on
   the 4px scale; kill inline `style=` spacing.
5. **Type**: weights 400/500, five sizes, sentence-case table headers.
6. **Status/meta**: per-status badge classes, human dates, page
   counts, tabular numbers.
7. **Moments**: card thumbnails, completion seal stamp, landing
   primary action + seal mark.
8. Icons at 18px/stroke 1.5 in nav and primary actions.

Items 1-2 need no visual redesign decision and fix most of the
template feel; 3 is the direction change to confirm with Ankit before
applying (it changes the default brand color for every install,
though `brand_color()` override still wins per-site).

---

Part of unslop by Damir Sokolovsky ([@heydamir](https://x.com/heydamir)),
CC BY 4.0. Keep this credit in copies and adaptations.
