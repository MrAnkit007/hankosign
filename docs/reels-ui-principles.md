# UI/UX principles from Ankit's saved Instagram reels — applied to HankoSign

Extracted 12 Dec 2026 from Ankit's Instagram saved items (`@ankit.pareek_007`),
read-only. Nothing was saved, unsaved, or changed on Instagram.

## Coverage — read this first

- Saved total reported by Instagram: **1,948**.
- **Scanned: 1,146 items (23 pages of 50)**, newest first, then Instagram
  returned **HTTP 429 (rate limit)** on page 24. Per the connector rules all
  Instagram calls stopped there, so **802 older saved items were not scanned**
  in this pass and no per-reel transcript fetch was possible. Re-run the
  remaining tail in a later session if full coverage is wanted; the principles
  below come from the 1,146 scanned.
- Search terms used against caption + hashtags + creator handle/bio + the
  stored video summary (core insight/narrative): UI design, UX, user
  interface/experience, colours / color theory / palette, animations,
  micro-interactions, typography / fonts, buttons / CTA, landing page /
  hero section, dashboard, web design, app design, Duolingo, flow /
  onboarding, Figma / Framer / Webflow, visual hierarchy / whitespace /
  spacing / layout, design system / tokens, dark mode, hover / scroll / GSAP,
  conversion, accessibility / contrast / WCAG, icons, branding, CSS / Tailwind.
- Broad keyword hits: 332 of 1,146 (inflated — "button" and "animation"
  appear in many unrelated video summaries). Strict matches (term in caption
  or core summary): **144**. The usable design-education core is much smaller,
  roughly 18 reels, cited below. The rest is mostly AI-tool promotion.
- Pattern worth noting: the dominant design theme in the saves is not
  decoration, it is **anti-generic-AI-design** ("unslop" skills, design-system
  files, reference-driven design) plus classic UX laws and micro-interactions.
  That matches Ankit's stated taste: Duolingo-style, one action per screen,
  no confusing UI or unnecessary text, no emojis, real icons, dark/light
  toggle. Every principle below was filtered through that taste and through
  HankoSign's reality: plain PHP on shared hosting, no framework, no build
  step, a trust/security product where clarity beats spectacle.

Current-state note: `theme.css` already has design tokens, light/dark themes,
a 44px `--tap` target, one system font stack, no emojis and reduced-motion
support. It also contains **59 distinct hex values** (light + dark + semantic
+ signer colours) and only three transition rules — so the gaps the reels
point at are token discipline/audit and purposeful motion, not a rewrite.

---

## The principles

### 1. Steal by job, not by vibe — one named reference per design problem

- Source: @yatesvids — https://www.instagram.com/reel/Dfgr7GGPmel/
- Principle: "Modern and professional" produces generic output. Assign each
  design job a proven reference: Apple for animation, **Duolingo for
  onboarding**, **Linear for app UI**, Pentagram for typography, Muji for
  minimalism, Airbnb for search/filters, Aesop for art direction, Notion for
  dashboards, **Stripe for landing-page layout**, Framer for
  micro-interactions.
- HankoSign: write the reference map into the redesign brief and judge each
  surface against its one reference only — installer and signing flow vs
  Duolingo onboarding (one question/action per screen, big bottom button,
  visible progress); dashboard vs Linear/Notion (quiet sidebar, dense but
  calm lists, keyboard-fast search); landing vs Stripe (one claim, product
  screenshot, proof, single CTA repeated); motion vs Framer (small, springy,
  state-explaining). Do not mix references on one screen.

### 2. Audit before polish — count, group, reduce to a system

- Source: @design_campus_3008 — https://www.instagram.com/reel/DfR_hUCBPhH/
- Principle: a UI audit of a real app found 17 grey shades, 4 fonts and 9
  primary-button styles. The fix was counting and reducing (greys 17→4,
  fonts 4→1, buttons 9→3) into a design system, not "polishing" screens.
- HankoSign: run that audit on `theme.css` + inline styles in `index.php` /
  `install.php` before any redesign. Targets: **1 font family** (system stack,
  already true — keep it, no webfont on shared hosting), **3 button styles**
  (primary, secondary, ghost; danger is a semantic colour of primary, not a
  fourth style), **4 neutral roles** (page, surface, border, text — each with
  light/dark values), one radius scale, one spacing scale. Any new colour or
  button variant must replace an existing token, not add to the pile.

### 3. Colour as a named system: primary / neutral / semantic, contrast-checked

- Source: @design_campus_3008 — https://www.instagram.com/reel/DfXJNuyBSBl/
- Principle: one primary colour family with a shade scale for interactive
  elements, neutral greys for background/text, and semantic colours
  (success/warning/error) only for feedback — all named as variables
  (`primary/500`, `neutral/700`, `error/500`) and checked for WCAG contrast
  (white on primary at 4.5:1). A hover colour must come from the scale, never
  be invented per screen.
- HankoSign: keep the existing flat violet brand (`--brand:#5340d6`) as the
  single primary family and derive hover/active/soft/ink from it as named
  steps; keep success/warning/danger/info strictly for status (envelope
  states, installer Pass/Warn/Fail) so colour always means something. Verify
  every text/background token pair in both themes at 4.5:1, including signer
  colours on their tints. Coordinator brand-colour override must auto-check
  `--on-brand` contrast and fall back to white/black text accordingly.

### 4. UX laws, applied literally (the two strongest teaching reels)

- Sources: @peterstewiestartup — https://www.instagram.com/reel/Ddz0B_LCnR-/
  and @ryannaghib — https://www.instagram.com/reel/DgxygUcOb7F/
- Principles and HankoSign mapping:
  - **Hick's Law** — every extra choice slows the user; one main action per
    screen. Landing: one primary CTA ("Install on your hosting"), everything
    else a text link. Dashboard nav: group into ≤7 items (Miller's Law) with
    hierarchy, not 15 equal links. Installer: one decision per step.
  - **Fitts's Law** — primary action big and close; on mobile, bottom of the
    screen within thumb reach. Signing flow: sticky bottom bar with the one
    next action ("Next field", then "Sign") at ≥44px (already `--tap`).
  - **Von Restorff effect** — the important element must be the only one that
    looks different. Only the primary button gets the brand colour; if three
    things are violet, none of them is the action.
  - **Jakob's Law** — users expect familiar patterns; do not reinvent search,
    settings, tables or checkout-like flows to look unique. Standard sidebar,
    standard table, settings top-right.
  - **Zeigarnik + goal-gradient** — show unfinished progress ("Step 3 of 5",
    "4 of 6 fields complete") to pull completion; motivation rises near the
    end. Installer and signing both get a persistent progress bar/checklist.
    Do not fake a head start — only pre-check steps that genuinely passed
    (e.g. requirements check) — this is a trust product.
  - **Doherty threshold** — respond within ~400ms or show something
    immediately. Every button press gets instant visual feedback; any PHP
    action that can take longer (send envelope, SMTP test, PDF seal) shows a
    loading state on the button itself, never a frozen screen.
  - **Aesthetic-usability + peak-end rule** — good-looking feels easier, and
    people remember the best moment and the ending. Spend the polish budget
    on the two endings: installer "You're live" screen and signer "Signed —
    download your copy" screen. Those are the screenshots people share.

### 5. Micro-interactions are the premium feel — same pixels, better motion

- Source: @shiv.remastered — https://www.instagram.com/reel/DgsEoveSQFd/
- Principle: identical dashboard, same colours — the version with motion
  feels premium. The 13 techniques: button press shrink-and-spring-back,
  sliding tab indicator (position + width animate together), counting
  numbers, cards expanding from where they sit, slide direction matching
  navigation (forward = from right, back = from left), smoothly animated
  sorting, drag-and-drop items shifting live, **interruptible** animations
  that retarget from current state, animated undo.
- HankoSign (all doable in plain CSS, no library): button `:active` scale
  0.98 with a springy `cubic-bezier` return; tab underline that slides;
  dashboard status counts count up once on load (never animate legally
  meaningful numbers like amounts/dates in a document); envelope rows expand
  in place instead of jumping to a new page where feasible; installer/wizard
  steps slide directionally; toast with **Undo** for reversible actions
  (void draft, remove recipient, delete template) — never for a completed
  signature, which must not look reversible. Skip the reel's magnetic
  buttons and mouse-spotlight: gimmicks on a signing product.

### 6. Motion rules: confirm, expand, crossfade, stage — and animate less the more frequent the action

- Source: @li.on.ai — https://www.instagram.com/reel/DgwJeJExB-u/
- Principle: pulse to confirm success instead of instant swap; expand the
  same element rather than disconnecting it; crossfade icons with blur
  instead of hard-swapping; rubber-band at edges; reveal with masks; **stage
  the focus** by dimming the background; and frequency-of-use — the more
  often an action happens, the less animation it should have.
- HankoSign: field completed in signing flow = brief pulse + check draw, then
  auto-advance focus to next field; modal = dimmed backdrop staging one
  decision (final sign confirmation, destructive confirms); theme toggle
  sun/moon crossfades; dashboard list filtering/sorting gets ≤150ms or no
  animation at all (high frequency), while first-run and completion moments
  (low frequency) may have the one delightful animation. Respect
  `prefers-reduced-motion` everywhere (already in `theme.css` — keep).

### 7. Four motion presets, no dials

- Source: @shai.hq — https://www.instagram.com/reel/Ddd4MR1B359/ (Cube Motion)
- Principle: instead of tweaking easing/duration per element, use four
  opinionated presets — Rise (enter), Leave (exit), Morph (state change),
  Reveal (scroll into view) — with fixed duration/curve/stagger.
- HankoSign: define exactly four CSS custom properties/utilities
  (`--motion-rise`, `--motion-leave`, `--motion-morph`, `--motion-reveal`)
  in `theme.css` and ban ad-hoc transition values in page styles. This is
  the motion equivalent of the 3-button rule: consistency is the design.

### 8. Anti-slop: the pile-up is what makes it look AI-made

- Sources: @nelsonxlee — https://www.instagram.com/reel/DfK-CGnIS0j/ ;
  @aiwithbibek — https://www.instagram.com/reel/DfMB84QAtoL/ ;
  @charles.unemployed — https://www.instagram.com/reel/DgslyvPszKp/
- Principle: generic AI design tells — purple gradients and glows, emoji
  labels, sparkle icons, shouty copy, random spacing, no hierarchy, pill
  badge above the headline, one italic serif word in the headline, cream
  background, everything in a card, three icon-cards in a row, pulsing green
  "live" dots, made-up stats, numbered sections, sections fading in on
  scroll. None is fatal alone; the pile-up is. The fix order is an audit in
  passes: spacing, colour, icons, copy, type, layout, details.
- HankoSign: this is the biggest landing-page risk, because the brand colour
  is violet. Keep violet **flat** — no gradient hero, no glow, no sparkle
  icon, no emoji feature labels (real SVG icons only, per Ankit's rule), no
  invented stats or testimonials, no "supercharge your signing" copy. Real
  product screenshot, specific claims (runs on cPanel shared hosting, no
  per-envelope fee, your data on your server), honest limits stated plainly
  (simple e-signature, not qualified/PAdES signing). Audit passes in the
  reel's order before launch.

### 9. Landing page starts with intake: who, what action, why not yet

- Source: @sully.omarr — https://www.instagram.com/reel/DfOJxegPQmA/
- Principle: before building, answer who the page is for, what they should
  do, and why they are not converting yet; then write specific copy ("exactly
  what you get" instead of "save time"), never invent reviews/prices, and ban
  the default AI fonts/gradients.
- HankoSign landing, answered: who = small teams/freelancers on shared
  hosting who cannot justify per-envelope SaaS pricing; action = download
  and install (or view the GitHub repo); objection = "is a PHP script secure
  and legal enough?" — so the page must answer that above the fold with the
  audit trail, hash chain, and the honest not-qualified-signing limit, not
  bury it. Structure: claim → screenshot → how it works in 3 steps → honest
  comparison vs SaaS e-signing → install requirements → FAQ → CTA. One CTA
  wording, repeated.

### 10. Dashboard: bento only where every tile is an action

- Sources: @_code_and_chill_ — https://www.instagram.com/reel/DeHGjlZPIHF/ ;
  @code.xr — https://www.instagram.com/reel/Dd6aZjFTo4D/ (sidebar) and
  https://www.instagram.com/reel/Ddq_KtoTzhP/ (dashboard cards)
- Principle: the showcased dashboards combine a collapsible sidebar
  (icon-only mode, clear active state, hover states, badges) with stat cards
  and activity; accent-theme switching re-tints the whole UI from one token.
- HankoSign: sidebar collapses to icons, active item unmistakable, badge
  counts only for things needing action. Stat tiles must be work queues, not
  decoration: **Needs attention** (failed sends, expiring), **Waiting on
  others**, **Completed this month**, each tile linking to the filtered list.
  No charts unless they answer a question the user actually asks. Dark/light
  toggle already exists — the accent re-tint is the brand-colour token doing
  its job; do not add a theme-picker rainbow.

### 11. Loading states that match the real layout

- Source: @nine.agents — https://www.instagram.com/reel/DXZ8G_CEwy8/
- Principle: skeleton loaders break when hand-maintained separately from the
  real component; generate/derive them from the actual layout so structure
  and spacing match.
- HankoSign: PHP pages are server-rendered, so skeletons matter only for the
  few async actions (installer checks, SMTP/DB test, envelope send, verify).
  For those, show a placeholder with the same shape as the result (checklist
  rows for installer checks) plus button-level spinner — never a blank page
  or a generic full-screen spinner. Combined with the Doherty rule (#4):
  something visible within 400ms.

### 12. The "feels real" checklist — take the relevant half

- Source: @joshtheaiguy — https://www.instagram.com/reel/DdJrv9bBc6X/
- Principle: AI-built sites feel fake because small features are missing:
  dark mode, sticky header, mobile menu, hover states, loading states,
  search, skip-to-content, FAQ, password toggle, confirmation modals, real
  404, print stylesheet, copy-to-clipboard, last-updated dates.
- HankoSign picks: sticky header + mobile menu, hover/focus states on every
  interactive element, skip-to-content link, password visibility toggle on
  installer/admin login, confirmation modal only for destructive or final
  actions, real 404 page in brand, **print stylesheet** (audit trail /
  certificate of completion must print cleanly — genuinely important here),
  copy-to-clipboard for verification links, cron URLs and API keys in admin,
  search/filter on envelope list. Skip: floating contact button, newsletter
  signup, cookie banner unless analytics is actually added, UTM anything.

### 13. Audit against a named guideline set, dimension by dimension

- Source: @shai.hq — https://www.instagram.com/reel/Dca53kjBjqr/
- Principle: audit an existing UI against Apple's human-interface principles
  across spacing, typography, motion, hierarchy and interaction — including
  "kill latency", direct manipulation, interruptibility, behaviour over
  animation.
- HankoSign: use the same five dimensions as the redesign review checklist,
  in that order, per surface (landing / dashboard / signing / installer).
  "Behaviour over animation" is the tie-breaker: if a motion does not
  explain a state change, cut it.

### 14. A design-system file the coding agent must obey

- Sources: @aiburner_official — https://www.instagram.com/reel/DcVKALgIKw_/ ;
  @fork.cast_ — https://www.instagram.com/reel/DbsxqF0jtDo/ (Awesome DESIGN.md)
- Principle: give the AI a complete plain-text design system — colours,
  typography scale, spacing, button styles — plus web-design guidelines
  (focus management, animation, layout, accessibility) and screenshot-based
  self-checking, instead of re-describing taste every prompt.
- HankoSign: this document plus a short `DESIGN.md` in the repo root (tokens,
  3 buttons, 4 motions, anti-slop ban list, reference map from #1) that any
  future coding session reads first. Screenshot-check each surface in light
  and dark, mobile and desktop, before calling it done.

---

## Hype / oversell — do not build these

- **Golden-ratio colour formula** (@harr.ysalce —
  https://www.instagram.com/reel/DehVqSExtab/): rotating hue 137.5° and
  desaturating 60% is a poster trick, not a "perfect palette". HankoSign
  colours must come from roles + contrast checks (#3), not numerology.
- **Cinematic/3D landing pages** — ThreeUI/WebGL heroes, aurora smoke,
  cursor-tracking heroes, scroll-world 3D, GSAP+Lenis smooth-scroll
  (@guzatech, @srii_tech_, @numanwebs, @noborta.ai, @itsjeetsarkar in the
  scan): heavy, slow on shared hosting, hostile to reduced-motion and to
  trust. A signing product's landing should load instantly and look like the
  product.
- **Glassmorphism navbar** (@code.xr —
  https://www.instagram.com/reel/DdjQL6hT9ho/): even the reel's own comments
  criticised the UX. Translucent blur over a document-signing UI hurts
  legibility; skip.
- **Comment-to-DM skill/tool promos** (the bulk of the 144 strict matches:
  "comment DESIGN/UNSLOP/Code", star counts, "$5K websites in hours",
  workshop funnels): the *principles* inside some are sound (captured above);
  the tools, star counts and income claims are marketing. Do not add
  dependencies to a dependency-free PHP app because a reel sold a plugin.
- **Cloning other sites' animations** (@aiburner_official —
  https://www.instagram.com/reel/DbnYhPvoOra/): reference patterns (#1), do
  not copy assets/code from commercial sites into a public repo.
- **Animation-resource shopping lists** (@ayzz.thedesigner —
  https://www.instagram.com/reel/DZe7GM_iY5P/ — Spline/Rive/Lottie/Icons8):
  useful categories, wrong weight class. HankoSign motion = CSS transitions
  and inline SVG; no Lottie/3D runtime on shared hosting.
- **Dashboard demo bait** (@code.xr "Dashboard V7/V3"): polished mock data
  with no real states. HankoSign dashboard must design the empty, error,
  expired and failed-send states first — those are the real product.

## Priority order for the redesign

1. **P0 — system:** token audit/reduction (#2, #3), 3 buttons, 4 motion
   presets (#7), `DESIGN.md` (#14), anti-slop pass on landing (#8, #9).
2. **P0 — flows:** one action per screen + progress + sticky primary in
   installer and signing (#1, #4); instant feedback/loading on every async
   action (#4 Doherty, #11); peak-end completion screens (#4).
3. **P1 — feel:** micro-interactions (#5, #6), collapsible sidebar + action
   tiles (#10), feels-real checklist picks (#12).
4. **P2 — verify:** five-dimension audit (#13), contrast check both themes,
   screenshot check mobile/desktop × light/dark, reduced-motion check.

## Remaining coverage

802 older saved items (pages 24–39) were not scanned due to the 429 stop.
If Ankit wants them covered, re-run the same term list over the tail in a
fresh session; expect more of the same AI-design-tool promos, with any new
genuine design-education reels appended to this file.
