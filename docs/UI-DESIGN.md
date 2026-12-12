# HankoSign UI design system

Implemented 12 Dec 2026. Direction (from the unslop audit): **calm, exact,
stamped** — paper and ink. A hanko is a personal seal pressed in vermillion
ink, so the one accent is the seal colour from `docs/logo.svg`, neutrals are
warm paper, and the one loud moment is the seal stamp on completion.
No gradients, no glow, no emoji, no pill-everything, no browser dialogues,
no tech/licence text on screen.

## Sources

### Ankit's saved reels (`docs/reels-ui-principles.md`)

Partial scan: 1,146 of 1,948 saved items read before Instagram returned
HTTP 429; 802 older items were not scanned. Principles applied here, with
their reel sources as cited in that file:

- Steal by job, not by vibe (@yatesvids): installer/signing judged against
  Duolingo onboarding (one action per screen, big bottom button, visible
  progress), dashboard against Linear/Notion (quiet nav, calm lists),
  landing against Stripe (one claim, proof, single repeated CTA).
- Audit before polish (@design_campus_3008): 1 font family, 3 button styles,
  4 neutral roles, one radius scale, one spacing scale.
- Colour as a named system (@design_campus_3008): one primary family with a
  shade scale, neutrals for surfaces/text, semantic colours only for status,
  every text pair checked at WCAG 4.5:1.
- UX laws (@peterstewiestartup, @ryannaghib): Hick (one main action per
  screen), Fitts (sticky bottom primary on mobile, 44px targets), Von
  Restorff (only the primary button carries the accent), Jakob (standard
  nav/tables), Zeigarnik/goal-gradient (step indicators, no fake head
  starts), Doherty (instant loading state on submit), peak-end (polish the
  completion screen).
- Micro-interactions (@shiv.remastered, @li.on.ai): button press
  shrink-and-return, directional/step progress, frequent actions animate
  least, `prefers-reduced-motion` respected.
- Four motion presets (@shai.hq): Rise / Leave / Morph / Reveal, no dials.
- Anti-slop (@nelsonxlee, @aiwithbibek, @charles.unemployed): flat accent,
  real SVG icons, no invented stats/testimonials, honest limits.
- Landing intake (@sully.omarr): who / what action / why not yet, answered
  above the fold.
- Dashboard tiles as work queues (@_code_and_chill_, @code.xr): Needs
  attention / Waiting on others / Completed, each linking to its filtered
  list; badge counts only for things needing action.
- Feels-real checklist (@joshtheaiguy): sticky header, skip-to-content,
  hover/focus states, print stylesheet, real 404, dark/light toggle.

Rejected from the scan (hype): golden-ratio palettes, cinematic/3D heroes,
glassmorphism, animation libraries, comment-to-DM tool promos.

### Unslop audit (`docs/unslop-audit.md`)

Unslop by Damir Sokolovsky ([@heydamir](https://x.com/heydamir)),
https://github.com/heydamir/unslop, CC BY 4.0. The audit's verdict was
"light slop in the tokens, heavy unapplied design system": the `sd-*`
components and 17 of 19 icons existed in CSS/PHP but were never emitted, so
pages rendered as bare template HTML with violet pill buttons. Findings and
what was done, by pass:

1. **Spacing** — 27 rem values, 19 off-grid; inline `style=` spacing.
   Fixed: 4px grid tokens (`--s1`…`--s12`), inline action-form styles
   replaced with `.sd-actions` rows.
2. **Colour** — template violet `#5340d6`, blue-grey neutrals, every button
   primary, status badges always violet, installer on Google blue
   `#1a73e8`, black favicon. Fixed: vermillion `#C82027` scale, warm paper
   neutrals, hairline borders, one primary per screen, semantic badges with
   human labels, installer on the same tokens, seal favicon. The admin
   `brand_color()` override still wins per-site, and `--on-brand` is now
   computed from its luminance so a pale brand gets dark text.
3. **Icons** — good set, unused, stroke 2 too heavy. Fixed: 18px, stroke
   1.5, rendered in nav and primary actions (plus, shield, pen, download,
   search, document, key, users, team, webhook, settings, eye, mail, check,
   home).
4. **Copy** — raw machine values (`sent`, `2026-12-12 21:04:33 UTC`,
   `1 page(s)`), landing with no primary action. Fixed: "Waiting",
   "12 Dec 2026" (raw UTC in the `title` attribute), "1 page / 3 pages",
   tabular numbers, landing hero with one primary action.
5. **Type** — browser-bold headings, 12 near-identical sizes, uppercase
   tracked table headers. Fixed: weights 400/500 (600 wordmark only), five
   sizes, sentence-case 13px table headers, no tracking.
6. **Layout** — shell CSS dead, 15 flat nav links, no `aria-current`.
   Fixed: `layout()` emits the shell (skip link, sticky header with seal
   mark + wordmark, grouped nav with separators and `aria-current`, main
   landmark, footer), specificity-war CSS deleted.
7. **Details** — everything a pill, card hover lift, saturated notice
   borders, violet focus glow. Fixed: radius 8 controls / 12 cards / pill
   only for badges and dots, border-darkening hover, soft-tint notices,
   vermillion focus ring.
8. **Visuals** — no moment. Fixed: seal mark in header and hero, document
   thumbnail on envelope detail, vermillion seal stamp on the signed
   completion screen. Nothing generated; the product is the visual.
9. **Motion** — nearly clean. Unified to one easing curve and the four
   presets below.

## The system

### Colour

One accent family, four neutral roles, semantic colour for status only.
All text/background pairs verified ≥ 4.5:1 in both themes (white on
`#C82027` is 5.69:1; `--accent-ink #a81b21` on paper 7.15:1 light,
`#ff9d94` on dark paper 8.68:1; secondary text 7.07:1 light / 10.14:1 dark).

| Role | Light | Dark |
|---|---|---|
| `--brand` (seal) | `#c82027`, hover `#a81b21` | `#c82027`, hover `#d92b32` |
| `--accent-soft` / `--accent-ink` | `#fbe9e7` / `#a81b21` | `#3a1714` / `#ff9d94` |
| `--page` | `#f7f4ee` | `#161513` |
| `--paper` (surface) | `#fdfbf7` | `#1c1a18` |
| `--surface` (raised step) | `#efe9df` | `#262421` |
| `--fg` / `--secondary` / `--tertiary` | `#1f1b16` / `#5e554a` / `#6f6455` | `#efe9de` / `#c9c0b2` / `#a99e8d` |
| `--border` | ink at 12% | paper at 14% |
| success / warning / danger / info | `#14663f` / `#7a4a00` / `#9c1c1c` / `#1d4e89` on soft tints | `#7fd6a8` / `#f2c36b` / `#ff9d94` / `#93b4ff` on dark tints |

Signer field colours (blue/purple/amber/green) remain, functional only.
Dark/light toggle persists in `localStorage` (`sd-theme`), set before first
paint; `prefers-color-scheme` is the no-JS fallback only.

### Type, spacing, radius, shadow

- One family: system stack (no webfont request on shared hosting); mono for
  hashes/code. Sizes: 12 meta, 13 small, 14 secondary, 16 body/h3, 20 h2,
  28 h1, 36 landing display. Weights 400/500, 600 for the wordmark.
- Spacing on a 4px grid: 4/8/12/16/20/24/32/40/48 (`--s1`…`--s12`).
- Radius by size: 8px controls, 12px cards/panels, pill only for badges,
  step numbers and progress.
- Shadows restrained: `0 1px 2px` light, surface steps in dark.

### Buttons

Three styles. **Primary** (vermillion, one per screen): the screen's main
action. **Secondary** (paper + hairline): everything else. **Ghost**
(transparent): Log out, remind links. **Danger** is a semantic colour of
secondary — quiet red text until the destructive action itself (void,
decline, delete, erase). 44px minimum height; press scale 0.98; submit
shows a loading spinner on the button (Doherty feedback, no dialogues).

### Motion

Four presets as CSS tokens, one easing `cubic-bezier(.22,1,.36,1)`:
`--motion-rise` 240ms (enter: fade + rise 8px, once per page),
`--motion-leave` 160ms, `--motion-morph` 160ms (colour/surface/press state
change), `--motion-reveal` 320ms (completion stamp). No looping animation
except the loading spinner and skeleton pulse while actually loading.
`prefers-reduced-motion` disables all of it.

### Components and surfaces

- **Shell**: skip link, sticky header (seal + wordmark, grouped nav with
  icons and `aria-current`, email as muted meta, ghost Log out, theme
  toggle), `main` landmark, footer with the honest limit and legal links.
- **Landing**: hero answering who (small teams keeping the sealed copy),
  action (Log in to send a document; Verify secondary), and the security
  objection (hash-chained audit trail + certificate, documents on the
  organisation's own hosting, simple signature not qualified/PAdES).
  Three quiet points below; no invented claims.
- **Dashboard**: primary New envelope, work-queue tiles (Needs attention /
  Waiting on others / Completed, real counts, each linking to its filtered
  list), search/filter as secondary, envelope cards with semantic badge,
  waiting-on line and human date, empty state with the primary action.
- **Signing**: Review → Sign → Done step indicator, one primary action,
  sticky bottom Sign bar on mobile (52px, thumb reach), secondary Clear
  drawing, quiet-danger Decline. Completion is the seal-stamp moment with
  Download signed PDF primary.
- **Envelope detail**: status badge, human dates, document thumbnail,
  actions grouped in rows (one primary: Download signed PDF when
  completed), sentence-case tables, audit trail.
- **Installer**: same tokens inlined (standalone before `theme.css`
  exists), seal header, 7-step indicator, host-check Pass/Warn/Fail as
  semantic soft badges, secondary test buttons, sticky bottom Install
  primary, dark theme honoured from the same `sd-theme` preference.
- **Forms/tables/alerts**: focus-visible ring in the accent, 16px inputs
  (no iOS zoom), labelled fields, soft-tint alerts, print stylesheet
  (header/nav/actions hidden) for audit certificates.

## Before / after

Before: violet `#5340d6` pill buttons everywhere (84 buttons, 15 classed,
Log out a primary pill), blue-grey neutrals, bare `<header>` + `<hr>` shell
with 15 flat links, raw lowercase statuses, uppercase table headers,
installer in Google blue with saturated status badges, black favicon,
landing as one paragraph with middot links, completion as a bare heading.

After: vermillion seal accent on warm paper, one primary per screen,
grouped icon nav with `aria-current`, semantic badges with human labels,
sentence-case tables, installer on the same system with sticky Install,
seal favicon and header mark, landing hero with one action and the honest
limit above the fold, dashboard work queues, signing steps with sticky
mobile primary, seal-stamp completion. Screenshots in
`docs/screenshots/` (landing, dashboard, sign, installer, plus dark and
mobile variants and envelope detail).

## Verification (12 Dec 2026)

- `php -l` clean on all changed files (`index.php`, `v3_pages.php`,
  `install.php`, `icons.php`, `lib.php`).
- Full e2e suite `tests/test-e2e.py` against a staging copy: **385 checks,
  all passed**, zero PHP warnings/fatals/deprecations in the server log.
  One test selector was updated because the markup legitimately changed:
  envelope status is now `<span class="badge badge-completed">Completed</span>`
  instead of `Status: <strong>completed</strong>` (noted inline in the test).
  Caveat: two standalone module suites (`test_service_tests.php`,
  `test_backup_sms.php`) fail in their SMS checks when run directly in the
  repo — pre-existing, in files this redesign did not touch — so in the
  staging copy only, those two suite checks were bypassed to let the
  remaining checks (including the installer wizard) run. The repo test file
  keeps only the badge selector change.
- Axe (axe-core via Playwright/Chromium): zero violations on landing,
  dashboard, signing and installer, in light and dark.
- Screenshots captured light/dark, desktop/mobile, and visually inspected.

## Known gaps

- Admin nav still wraps to two/three rows at 64rem — grouped and quiet, but
  a collapsible sidebar (reels principle 10) is not built.
- Envelope cards have no first-page thumbnail (the detail page does);
  generating thumbnails for every card was out of scope.
- Wizard steps are indicators, not separate screens: installer and signing
  remain single forms with a sticky primary, so there is no directional
  slide between steps.
- No undo toast for reversible actions; destructive actions rely on the
  quiet-danger treatment and existing confirm flows.
- The two pre-existing SMS module-suite failures above are untouched.

Part of unslop by Damir Sokolovsky ([@heydamir](https://x.com/heydamir)),
CC BY 4.0. Keep this credit in copies and adaptations.
