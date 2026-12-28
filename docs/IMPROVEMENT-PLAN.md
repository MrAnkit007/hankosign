# HankoSign improvement plan

Date: 13 December 2026. Planning document — no code changed by this plan.
Basis: `docs/UX-AUDIT-SIGNING-PLATFORMS.md` (DocuSign, Dropbox Sign, Adobe
Acrobat Sign, PandaDoc, SignNow, Documenso vs HankoSign, code-inspected),
`docs/UI-DESIGN.md` (three UI passes, 13 Dec 2026), and spot-checks of the
codebase on 13 Dec 2026. Claims about current behaviour cite audit sections
or files; anything not verified is marked **unverified**.

Effort key (single developer + AI pair, PHP shared hosting, no build step,
cron only): **S** = 0.5–2 days, **M** = 3–10 days, **L** = 2–5 weeks.
Estimates include testing on a staging copy (Colab PHP 8.3 + SQLite recipe
in `docs/UI-DESIGN.md`) but not Ankit's review time.

---

## 1. Executive summary

### Where HankoSign stands

HankoSign is a self-hosted, server-rendered PHP e-signature tool for shared
hosting. Its trust machinery is genuinely strong — stronger, in places,
than the six commercial/open-source peers audited — while its two core
interactive surfaces (placing fields, and signing) are the weakest parts of
the product. The 13 Dec UI passes fixed the chrome: Stripe-reference theme,
layout/forms system, grouped navigation. What remains is not polish; it is
the signing experience itself.

### Strengths to protect (do not trade away in any phase)

1. **Hash-chained audit trail** — full event table with prev_hash/hash,
   CSV export, "intact/BROKEN" verdict on the envelope page.
2. **Audit appendix inside the signed PDF** plus a **separate audit
   certificate** — evidence travels with the document, not just in the app.
3. **Public verify-by-hash page** — upload a PDF or paste a SHA-256, get
   match kind, status, chain verdict and seal validity with honest
   self-signed warnings. No audited peer offers an equivalent.
4. **One-page send** — New envelope is a single page (Document / Signers
   and fields / Options), not a multi-screen wizard or separate invite
   page. Peers' wizards are a friction source HankoSign does not have.
5. **Zero plan-gating** — every feature in the code is available to every
   install. Dropbox Sign, PandaDoc and SignNow gate field types,
   reassignment, in-person signing and bulk behind tiers.
6. **Self-hosted on PHP shared hosting** — no per-seat or per-envelope
   metering, data on the operator's hosting, cron-only background work.
   Only Documenso shares the self-host model, with much heavier infra
   (PostgreSQL, Docker, signing certificate operations).
7. **Honest fallbacks** — copyable signing links when email is
   unconfigured, hash-bound summary PDF if stamping fails, default
   signature+date placement so an envelope is never unsignable by omission.
8. **Layered signer access checks** — per-signer access code (hashed,
   lockout), envelope-wide emailed OTP, optional SMS/IDV, Part 11 mode.
   Comparable to or stronger than Dropbox Sign/Documenso defaults.
9. **Group-number signing order** — parallel and sequential routing in one
   integer, less concept load than Adobe's role matrix.

### Core problem statement

A signer using HankoSign today never sees their fields on the document.
The PDF opens in a separate browser tab; signing is a detached HTML form
whose fields are labelled "(document N, page P)". Every audited peer
renders the document with highlighted fields and guides the signer
field-to-field with a remaining count. Symmetrically, the sender places
fields through a click-to-place overlay backed by a visible textarea of
field lines — no palette, no drag, no resize, no preview of what the
signer will see. HankoSign asks both parties to trust placement they
cannot see. For a product whose differentiator is verifiable evidence,
that is the wrong place to be weak: the evidence is excellent, the moment
of signing is not.

Secondary problem: several finished pieces were never wired in (rich email
templates, saved profile signature), so the product feels barer than the
code actually is. Those are the cheapest wins available.

**Plan in one line:** wire what exists (Phase 0), put the document under
the signer's fields (Phase 1), rebuild field placement as a real editor
(Phase 2), then preview/templates/email polish (Phase 3) and
differentiators (Phase 4) — without giving up one-page send, no-gating,
or shared-hosting deployability.

---

## 2. Everything we are missing

Grouped by area. Severity: **blocker** = core task broken or trust-damaging
for a first-time user; **major** = peers all have it, absence is felt on
most envelopes; **minor** = felt occasionally or by power users.

### 2.1 Signer experience

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Fields rendered on the document with highlighting | All six | PDF in separate tab; detached form, "(document N, page P)" labels | Signer cannot see context, verify placement, or tell what they are agreeing to next to their signature | **Blocker** |
| Guided progression (Start/Next/Guide Me) | DocuSign Start tag, Dropbox morphing button, SignNow Guide Me + orange arrow, Adobe counter+arrows, PandaDoc Start/Next, Documenso Next Field | Review→Sign→Done step indicator only; form in placement order | Signers hunt for fields; missed required fields surface only as a server error after submit | **Blocker** |
| Remaining-required-fields counter | Dropbox, Adobe, Documenso (third-party), SignNow welcome counts | None | No sense of progress or completeness before committing | Major |
| Missed-field recovery (banner + jump to first incomplete) | Dropbox red banner + "Next req.", SignNow guide restart | Server error "Please complete: *label*" | Signer re-scans whole form | Major |
| Review-then-commit separation (apply ≠ sign) | Adobe Apply → Click to Sign; Documenso "Are you sure?" consent dialog | Single submit signs everything | No final look at the completed document before it is binding | Major |
| Delegate / assign to someone else | DocuSign, Adobe, Dropbox (Premium), PandaDoc forward | Sender-only correct-email; signer must contact sender | Wrong-recipient envelopes stall | Major |
| Finish later / resume draft | DocuSign Finish Later, SignNow save-progress | Link reuse only; entered data lost (**unverified** whether partial form state persists — audit found none) | Long forms restart from zero | Minor |
| Signer comments/questions to sender | PandaDoc comments panel | None | One unclear clause abandons the envelope | Minor |
| In-person / host signing | SignNow kiosk, Adobe Get Signature in Person, DocuSign In-Person role, PandaDoc (Business+) | Copyable link only | Counter/reception signing exposes sender session or is impossible | Major for walk-in use cases, minor otherwise |

### 2.2 Field editor / prepare

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Drag-from-palette placement | All six | Click-to-place only; signer+type chosen in dropdowns first | Placement is slow and undiscoverable | **Blocker** for senders with >2 fields |
| Field resize (width/height) | All six, corner handles | x/y% only; fixed stamped size per type (drawn signature 45mm) | Signatures overflow small boxes or shrink in large ones | Major |
| Properties panel (recipient, required, label, options) | Dropbox right panel, Documenso properties, SignNow settings panel | Text line editing in visible textarea | Sender edits a DSL, not a document | Major |
| Snap / alignment guides | PandaDoc auto-snap (documented), SignNow snapping guides, Documenso snap | None | Ragged field alignment looks unprofessional on the signed PDF | Major |
| Zoom, page thumbnails in editor | Dropbox/SignNow/DocuSign editors | Page number input + Previous/Next; embedded browser PDF viewer | Precise placement on dense pages is guesswork | Major |
| Keyboard placement/nudge, focusable markers | SignNow shortcuts; Documenso Radix focus patterns | Markers are plain divs, mouse/touch only | Keyboard-only senders cannot place fields at all | Major (accessibility) |
| Undo / copy-paste / duplicate / multi-select | Dropbox, PandaDoc, SignNow | Double-click deletes; no undo | One misclick costs re-placement | Minor |
| Recipient identity beyond 4 colours | Documenso colour+highlight, Adobe colour dots + palette adopts colour | 4-colour cycle by index mod 4; label text on marker | 5th signer indistinguishable from 1st by colour; colour-blind senders rely on label only | Minor |
| Multi-document visual placement | Peers treat envelope as one package | Prepare previews original document only; saving drops `doc_index` | Fields on documents 2–10 cannot be placed visually and are silently retargeted | Major (silent data loss) |
| Attachment-request field | DocuSign, Adobe, PandaDoc Collect files, SignNow | Not in the 9 field types | ID/proof uploads happen outside the envelope, unaudited | Major for onboarding/KYC flows |
| Formula / calculated fields | DocuSign, Adobe, SignNow | None | Totals computed by hand, errors signed | Minor |
| Conditional fields | DocuSign, Dropbox (gated), PandaDoc (Business+), SignNow | None | Branching agreements need separate envelopes | Minor |
| Anchor/placeholder auto-placement | Documenso `{{signature, r1}}`, DocuSign AutoPlace, SignNow `/s1/`, PandaDoc tags | Fixed default signature+date only | Every envelope hand-tagged from scratch | Major for repeat documents |
| AI/heuristic field detection | Adobe hover-detect, Dropbox AI beta, Documenso Detect with AI, SignNow Magic Fields | None | Zero-tagging send impossible | Minor (all peers warn accuracy; human review mandatory) |
| Contact picker / address book | Implicit in all SaaS senders | Recipients typed as `group \| Name \| email \| role \| access code \| kind` text lines; no picker | Typos in emails; repeat recipients retyped | Major |

### 2.3 Preview

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Preview-as-signer per recipient | DocuSign per recipient, Dropbox per signer, SignNow mock session | Review is a table | Sender cannot catch misplaced fields or wrong-signer assignment before sending | **Blocker** (pairs with 2.1) |
| Desktop/mobile preview switch | SignNow; older DocuSign guides | None | Mobile signer layout surprises | Minor |
| Preview completed document | SignNow tab | None | Sender imagines the stamped result | Minor |

### 2.4 Signature capture

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Upload signature image | All six | Not offered | Users with an existing signature image must redraw badly with a mouse | Major |
| Typed-signature font choices + live preview | DocuSign Select Style, Adobe style choice, Documenso font style, Dropbox changeable font | Plain text input; stamped Times Italic 16pt; no preview | Typed signing looks like a form field, not a signature | Major |
| Saved signature reuse | DocuSign, Dropbox (Free ≤5), SignNow multiple/default, Documenso profile default | Profile signature stored (`v3_pages.php` saved_signature action; `api_gaps.php` put/delete) but **never read by the sign flow** — verified in code 13 Dec | Repeat signers redraw every time; dead feature confuses anyone who finds it | Major |
| Adopt-once-then-one-click | DocuSign Adopt Your Signature; Adobe apply-then-commit | One signature applied to all signature fields (good) but no adopt dialog/confirmation of name+initials | Misspelled sender-typed names propagate silently | Minor |
| Camera / phone-pad capture | Dropbox smartphone camera, Adobe Mobile SMS pad | None | Desktop mouse signatures look poor | Minor |
| Initials draw/type with style | Peers treat initials as adopted artefact | Text field, auto-derived "J.S.", Times Italic 14pt | Initials look typed, inconsistent with drawn signature | Minor |

### 2.5 Emails / notifications

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Personal message + subject per envelope | All six (Adobe up to 10,000 chars) | None; subject fixed "Please sign: *title*" | Invite reads like system mail; lower trust/completion | Major |
| Invite carries sender name, deadline date, access-code warning | Adobe sender-name-first subject; peers include context | Plain text: greeting, link, "no account needed", expiry days (`lib.php:591` per audit). No sender name/branding/deadline date/access-code warning | Signer cannot tell who sent it or by when; access-code signers surprised at the gate | Major |
| Rich templates actually wired | — (internal) | `email_templates.php` has invitation, reminder, completion-signer and more; only decline/expiry/completion-to-sender wired. Verified 13 Dec: completion flow emails creator via `email_tpl_completion_sender` and copy recipients with a plain inline body; `email_tpl_completion_signer` exists and is not called | Product feels barer than the code is | Major (cheapest fix in this plan) |
| Completion email to signers with copy/link | Documenso all parties, Adobe Signed and Filed, Dropbox PDF/link, PandaDoc link | **Signers not emailed on completion**; must revisit old link | Signers have no record unless they kept the invite | Major |
| Reminder emails distinct from invite | Peers' reminders are recognisable | Reminders re-send the same plain invitation | Signer cannot tell first ask from third | Minor |
| PDF attachment option | Dropbox/PandaDoc optional | Link-only, 14-day download links | Some recipients' mail policies block links; archival copies harder | Minor |

### 2.6 Dashboard / status

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Folders/tags/bulk actions | SignNow folders, Adobe filters, PandaDoc queues+analytics | Work-queue tiles, search, status filter, "x/y signed", waiting-on line — already good | Power users manage envelopes one at a time | Minor |
| Per-recipient viewed state surfaced | DocuSign history, PandaDoc viewed status | Audit log has viewed events; dashboard shows waiting-on names (**unverified** whether viewed is shown per signer outside audit) | Sender cannot tell "not opened" from "opened, stalling" at a glance | Minor |
| Envelope card thumbnails | — | Detail page has first-page thumbnail; cards do not (known gap in UI-DESIGN.md) | Scanning a list of similar titles is slower | Minor |

### 2.7 Templates / bulk

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Template keeps all documents + field targeting | All six | First document only; extra docs/`doc_index` dropped | Multi-document templates silently incomplete | Major (silent data loss) |
| CSV bulk with header mapping, preview, per-row results | Documenso, SignNow, Adobe, PandaDoc | Paste rows `Title \| Name \| Email`, max 100, invalid rows skipped+counted, no preview/results | 100-row send is an act of faith | Major for bulk senders |
| Direct/template signing links + QR | Documenso Direct Links, SignNow Invite Links, Dropbox template links | None | Self-serve signing (waivers, onboarding) needs known emails | Major for walk-in/self-serve |
| Template roles with send-time assignment polish | Documenso roles, PandaDoc roles | "Use template" line per role — works, text-line based | Same typing-error class as recipients | Minor |

### 2.8 Mobile

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Signer document view usable on phone | Dropbox Form View, Adobe Liquid Mode (limited), SignNow native apps | Responsive form + sticky Sign bar; document in separate tab | Phone signers flip tabs to read what they sign | Major (subsumed by 2.1) |
| Field tap targets on rendered page | Documenso bottom bar (but full-page shrink makes later fields hard to tap — anti-pattern) | N/A until rendering exists | Must design zoom-to-field, not shrink-to-fit | Major when Phase 1 lands |
| Sender field placement on mobile | Peers mostly desktop-first editors | Click overlay works by touch (**unverified** quality) | Acceptable if desktop editor is good | Minor |

### 2.9 Accessibility

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| Keyboard-operable field editor | SignNow shortcuts; Documenso Radix patterns | Markers not focusable; no keyboard placement | Keyboard-only senders excluded from prepare | Major |
| Non-colour field identity | Adobe dots+labels; PandaDoc red/grey is the cautionary tale | Label text on markers (partial mitigation) | Colour-blind senders/signers need name+required text, not colour alone | Minor |
| Screen-reader signing path | DocuSign Screen Reader Mode; Adobe tagged-PDF rendering | Form is labelled HTML (good); canvas signature keyboard equivalent is typing only; accessibility page is two sentences | Probably serviceable, unproven; claim in UI-DESIGN.md (axe zero violations) not re-verified in audit | Minor |

### 2.10 Admin / team

| Gap | Peers | HankoSign today | Impact | Severity |
|---|---|---|---|---|
| — | Adobe admin-locked defaults, role matrices | Teams, members, API keys, webhooks, DKIM, audit log already present; nav grouped 13 Dec | Admin surface is comparatively complete; risk is bloat, not absence | — |

Admin is the one area with no material gap. That itself is diagnostic:
effort went into ops/trust machinery around a thin core loop.


---

## 3. Everything we have done wrong

Honest self-critique. Each item: what was done, why it hurts, what correct
looks like. Deliberate simplifications that are actually fine are listed
separately at the end so they are not "fixed" by accident.

### Wrong decisions

1. **Signer form detached from the document.**
   *Done:* sign page is an HTML form; the PDF is a link that opens in a
   new tab; fields labelled "(document N, page P)".
   *Hurts:* the signer signs blind to context. They cannot see the clause
   above their signature, cannot confirm the field sits where the sender
   intended, and must tab-flip on mobile. Every peer renders fields on
   the document. This also undermines HankoSign's own evidence story: the
   audit proves what was signed, but the human moment of signing is
   uninformed.
   *Correct:* document rendered in-page, signer's fields overlaid and
   highlighted, guided Next-field progression, remaining count, final
   review before commit (Phase 1).

2. **Field editor built text-line-first.**
   *Done:* the source of truth is a visible textarea of
   `signer#; type; label; page; x%; y%; required; options; doc#` lines;
   click-to-place appends lines; Prepare adds draggable markers but keeps
   the textarea front and centre.
   *Hurts:* senders edit a config file, not a document. No palette, no
   resize, no properties, no snap, no zoom, no keyboard. The DSL leaked
   into the UI and became the UI.
   *Correct:* palette + drag/click-place + resize + properties panel;
   text lines demoted to import/export behind "Advanced" (Phase 2, with
   the textarea hidden in Phase 0).

3. **Finished email templates left unwired.**
   *Done:* `email_templates.php` contains invitation, reminder,
   completion-signer, download-links and more; the live invite is a plain
   inline string and reminders re-send it verbatim. Verified in code
   13 Dec: completion emails the creator through a template and copy
   recipients through an inline body; `email_tpl_completion_signer` is
   never called.
   *Hurts:* signers get bare, context-free mail and no completion email,
   while the fix already exists in the repo. Classic build-without-wire.
   *Correct:* wire templates, add personal message/subject, sender name,
   deadline date, access-code warning (Phase 0).

4. **Saved signature stored but never used.**
   *Done:* Profile lets a user save a typed/drawn signature
   (`v3_pages.php` saved_signature; API put/delete in `api_gaps.php`);
   the sign flow never reads it.
   *Hurts:* a visible feature that does nothing teaches users the product
   is unfinished, and repeat signers redraw every time.
   *Correct:* one-click "use saved signature" for logged-in signers
   (Phase 0).

5. **No completion email to signers.**
   *Done:* sender and copy recipients are emailed; signers must revisit
   the invite link.
   *Hurts:* the party with the most at stake gets no record. Peers all
   email the completed copy/link to signers.
   *Correct:* completion email to every signer with download link
   (Phase 0).

6. **Silent data loss in templates and multi-document prepare.**
   *Done:* saving a template keeps only the first document and drops
   `doc_index`; Prepare previews the original document only and its save
   drops multi-document targeting.
   *Hurts:* silent truncation is worse than a missing feature — the
   sender believes the template/envelope is complete when it is not.
   *Correct:* preserve all documents and targeting, or block with a clear
   message until supported. Never silently drop (Phase 0 guardrail,
   Phase 3 full fix).

7. **Flat 15-item admin nav shipped, then noted as a "known gap".**
   *Done:* pass 2 of the 13 Dec UI work compacted the bar by hiding
   email/icons and documented two-row wrapping instead of grouping.
   Ankit caught it from screenshots; pass 3 fixed it with Manage/Settings
   menus and an account menu.
   *Hurts:* process lesson — a known structural problem was polished
   around and shipped. The same pattern (document the gap, ship anyway)
   is how items 3 and 4 survived.
   *Correct:* grouping/structure before compaction tricks; screenshot
   review against the actual admin view before calling a pass done.
   Already fixed; keep the lesson.

8. **Geometry model too thin (x/y% only, no width/height).**
   *Done:* fields have position but no size; stamped size fixed per type.
   *Hurts:* resize is impossible without a schema change, and signatures
   cannot be fitted to the box the document provides. Every peer stores
   field size.
   *Correct:* add w/h% with defaults for existing envelopes; stamp path
   honours w/h (Phase 2, schema migration is the careful part).

9. **Recipient entry as raw text lines with no picker or validation UI.**
   *Done:* `group | Name | email | role | access code | kind` typed by
   hand; duplicate emails rejected server-side; no contacts.
   *Hurts:* typos become wrong-recipient envelopes (which then cannot be
   delegated by the signer — gap 2.1), and repeat sending is retyping.
   *Correct:* structured recipient rows with validation, contacts with
   typeahead (Phase 2/3). Keep paste-lines as a power-user import.

10. **Colour as the primary field-identity signal, capped at 4.**
    *Done:* markers cycle blue/purple/amber/green by signer index mod 4.
    *Hurts:* signer 5 looks like signer 1; colour-blind users get label
    text only as mitigation.
    *Correct:* larger palette always paired with recipient name/initials
    on the marker and in properties (Phase 0 chips, Phase 2 editor).

11. **Consent as a lone checkbox with no disclosure surface.**
    *Done:* "I agree to use electronic records and signatures for this
    document." Timestamp stored; static info page; no versioned
    disclosure text.
    *Hurts:* weaker than DocuSign's ERSD flow and Adobe's terms gate;
    if consent wording ever needs to change, there is no version to point
    to in the audit.
    *Correct:* disclosure screen/step with versioned text recorded in the
    audit event (Phase 1, alongside guided signing).

12. **Effort allocation: ops depth before core-loop depth.**
    *Done:* SSO, DKIM, SBOM, backup, Part 11, provider sessions and a
    15-item admin nav were built around a signing flow with no in-document
    fields.
    *Hurts:* the product is impressive to administer and weak to sign
    with. Signers are the users who decide whether senders stay.
    *Correct:* Phases 0–2 spend effort on signer/sender core loop before
    any new admin surface. Anti-goal in §6.

### Deliberate simplifications that are actually fine (keep)

- **One-page send, no wizard.** Peers' wizards and SignNow's separate
  invite page are friction. Keep one page; add preview, don't add steps.
- **Group numbers for signing order.** One integer expresses parallel +
  sequential. Keep; explain it in UI copy instead of replacing it.
- **Signer/approver/copy-recipient kinds only.** Adobe's role matrix is
  concept load. Approver-without-fields is cleaner than PandaDoc's silent
  signer→CC conversion. (A viewer kind is the only plausible addition;
  copy recipient already covers most of it.)
- **Link-only downloads, no PDF attachments by default.** Safer for
  deliverability and revocation. Offer attachment as an option later,
  don't flip the default.
- **Default signature+date auto-placement.** Prevents unsignable
  envelopes. Keep as fallback, label it clearly in the editor.
- **No document builder.** HankoSign is a placer/signer like Dropbox Sign
  and Documenso, not PandaDoc. Pricing tables/variables/content blocks
  stay out.
- **Server-rendered PHP, no JS framework, no CDN.** Correct for shared
  hosting. Phase 1/2 add bundled local JS (PDF rendering, editor) without
  changing this stance.

---

## 4. Features and flows to copy

Per peer: the specific pattern, exact flow, adaptation to HankoSign's
stack, effort, dependencies. Copy behaviour, never branding.

### 4.1 Dropbox Sign — guided-tour button + counter + banners
- **Flow:** one primary button morphs through states: **Get Started** →
  **Next** (through every field, optional included) → on attempted finish
  with missed required fields, red banner + button relabels **Next req.**
  and the missed field gets a red box → all complete, green banner +
  **Continue** → review + **I Agree**. Required-field counter sits
  top-left throughout; red asterisks mark required.
- **Adaptation:** Phase 0 ships the form-level version (sticky counter,
  asterisks, missed-field banner linking to first incomplete field).
  Phase 1 reuses the same state machine on the rendered document.
  Pure PHP-rendered page + small vanilla JS; no dependency.
- **Effort:** S (form-level), included in Phase 1 for document version.
- **Dependencies:** none for Phase 0.

### 4.2 Documenso — palette + properties + colour model
- **Flow:** select recipient in sidebar (their fields highlight, palette
  context follows), drag field types from palette onto page, corner-handle
  resize, click field for properties (required/read-only, label, font
  size, placeholder, default, limits, options), reassigning recipient in
  properties recolours instantly, auto-save. Send blocked until every
  signer has ≥1 signature field.
- **Adaptation:** the cleanest editor model for HankoSign's scale. Left
  palette (9 existing types + attachment later), centre canvas (Phase 1
  renderer), right properties. Active recipient always named + coloured
  in the palette header — this also avoids the DocuSign/Adobe
  recipient-default trap (§6). Auto-save via small POST endpoints;
  text lines become import/export.
- **Effort:** L (2–4 weeks with schema w/h + stamp changes).
- **Dependencies:** Phase 1 renderer; w/h schema migration.

### 4.3 SignNow — preview mock session + Guide Me
- **Flow (preview):** **Open Preview** runs a mock signing session;
  switch recipients and desktop/mobile layouts; **Preview Completed
  Document** tab shows the filled result; "Back to Editing" returns.
- **Flow (signing):** welcome pop-up states required + optional counts;
  **Guide Me** leads sequentially with an orange arrow to the next field,
  progress updates, Tab/arrows/Next navigation, direct tap still allowed;
  missed fields restart the guide; Finish/Decline top-right.
- **Adaptation:** preview reuses Phase 1 signer rendering in read-only
  mode per recipient, with a width toggle. Guide Me's welcome counts and
  arrow are cheap on top of the Dropbox button state machine.
- **Effort:** M for preview (after Phase 1), S–M for guide polish.
- **Dependencies:** Phase 1.

### 4.4 DocuSign — adopt-signature + per-recipient preview + signature ID card
- **Flow:** first signature field opens **Adopt Your Signature**: confirm
  name/initials, choose Select Style (typed font) / Draw / Upload, Adopt
  and Sign; later fields one click. Sender Preview steps through each
  recipient's view. Hovering an applied signature shows an ID card
  (who/when).
- **Adaptation:** adopt dialog = signature capture modal with
  Draw/Type/Upload tabs, font choices with live preview, name/initials
  confirmation (pre-filled but editable — never pre-fill email, §6).
  Signature ID card fits HankoSign's evidence identity: on the completed
  envelope view, each stamped signature links to its audit events.
- **Effort:** M (modal + font embedding in stamp path), S (ID card).
- **Dependencies:** font choice needs a free script font bundled
  server-side for PDF stamping; check licence (OFL fonts are fine).

### 4.5 Adobe Acrobat Sign — apply-then-commit + hover detection (later)
- **Flow:** click field → Type (style choices) / Draw / Image / Mobile
  capture → **Apply** places it; final **Click to Sign / Submit** is a
  separate explicit commit. In Acrobat Prepare, hovering morphs the
  cursor over "Client Signature"/"Date" lines; click confirms the field.
- **Adaptation:** apply-then-commit becomes Phase 1's review step:
  complete fields → review completed document → explicit Sign commit.
  Hover detection is a Phase 4 heuristic idea only, with mandatory human
  confirmation; Adobe's own auto-detection defaults to Text + first
  recipient and needs cleanup — copy the interaction, not the defaults.
- **Effort:** S (review step, within Phase 1), L (detection, Phase 4).
- **Dependencies:** Phase 1.

### 4.6 PandaDoc — auto-snap + comments; anti-patterns to avoid
- **Copy:** documented **auto-snapping while dragging** (hold Cmd/Ctrl to
  disable), multi-select/duplicate/copy-paste, corner-dot resize, next
  field inherits resized size. Signer **comments panel** (ask sender a
  question, email notification) as a Phase 4 candidate.
- **Avoid:** type-to-sign pre-filling the signer's **email** as their
  signature when the contact lacks a full name; promotional upsell on
  the completion screen; recipient with no fields silently becoming CC;
  red/grey colour-only required signalling; document-builder scope creep.
- **Effort:** snap included in Phase 2 editor; comments M–L Phase 4.
- **Dependencies:** Phase 2.

### 4.7 Documenso / SignNow — Direct Links, CSV bulk, placeholders
- **Direct Links (Documenso) / Invite Links+QR (SignNow):** template
  becomes a signing URL/QR per role; self-serve without knowing emails.
  Adaptation needs abuse controls: rate limiting, optional access code,
  expiry, per-link disable. Effort M, Phase 3.
- **CSV bulk (Documenso/SignNow/Adobe):** template + CSV upload, header
  mapping, validation preview, per-row results. Replaces paste-rows.
  Effort M, Phase 3.
- **Placeholders/anchors (Documenso `{{signature, r1}}`, SignNow `/s1/`,
  DocuSign AutoPlace):** scan uploaded PDF text, propose assigned fields
  for sender confirmation. Hard part on shared hosting is PDF text
  extraction with positions in pure PHP; FPDI is already vendored but is
  a parser/stamper, not a text extractor (**unverified** how far it gets
  us). Effort M–L, Phase 3/4. Start with docx-converted documents where
  text positions are knowable, if at all.

### 4.8 Dropbox Sign / Adobe — camera and phone-pad capture (optional)
- **Flow:** signature modal offers smartphone camera (Dropbox) or SMS
  link to a phone signature pad (Adobe).
- **Adaptation:** phone-pad via short-lived link + QR shown on desktop,
  drawn signature posted back to the session. No native app, no SMS
  provider needed if QR/link based. Effort M, Phase 4, only if desktop
  signature quality proves to be a real complaint.
- **Dependencies:** Phase 1 capture modal.


---

## 5. Phased roadmap

Build order within each phase is the recommended sequence. Acceptance
criteria are written so Ankit can verify each item himself on a staging
install. Every phase ends with: php -l clean, e2e suite green on staging
(376 checks at last run; count will grow), screenshots light/dark +
mobile for changed screens, UI-DESIGN.md updated.

### Phase 0 — Quick wins: wire what exists (1–2 weeks total)

Goal: stop feeling barer than the code is. No schema changes, no renderer.

1. **Wire rich email templates + personal message/subject.** Invite and
   reminder use `email_templates.php`; New envelope gains optional
   subject + message; invite includes sender name, deadline date,
   access-code warning when a code is set. *Effort S.*
   Accept: send yourself an envelope with a message and access code; the
   invite shows your name, message, deadline date and code warning;
   reminder email is visibly a reminder, not a re-sent invite.
2. **Completion email to signers** via `email_tpl_completion_signer`
   with download link. *Effort S.*
   Accept: sign as a test signer; on full completion the signer inbox
   receives the completion email and the link downloads the signed PDF.
3. **Use saved profile signature.** Logged-in signer matching the envelope
   email gets "Use my saved signature" one-click plus redraw option.
   *Effort S.*
   Accept: save a signature in Profile, open a signing link while logged
   in, apply saved signature without drawing.
4. **Upload-a-signature tab** with preview, validated like drawn PNG.
   *Effort S.*
   Accept: upload a PNG signature; it stamps on the completed PDF at the
   field position.
5. **Typed-signature font choices + live preview.** 3–4 script styles in
   browser; chosen style stored; stamp path embeds the matching free
   font. *Effort S–M* (font embedding is the work).
   Accept: type a name, switch styles with live preview, sign; stamped
   PDF shows the chosen style, not Times Italic.
6. **Signer progress bar + missed-field banner** (form-level Dropbox
   pattern): sticky "N required fields left", asterisks, submit with
   gaps shows banner linking to first incomplete field. *Effort S.*
   Accept: open a signing link with 3 required fields; counter decrements
   as you fill; submitting early banners and jumps to the first gap.
7. **Pre-send guardrail checklist** on Review: every signer has ≥1
   signature field, approver fields flagged, multi-document template/
   prepare truncation blocked with a clear message instead of silent
   drop. *Effort S.*
   Accept: try to send an envelope whose signer has no signature field —
   blocked with a named reason; save a multi-document template — either
   preserved or explicitly refused, never silently single-document.
8. **Hide field textarea behind "Advanced"; recipient name chips on
   markers; extend colour palette** with name pairing. *Effort S.*
   Accept: Prepare shows markers with recipient initials; textarea only
   under Advanced; 6 signers get 6 distinguishable colour+name pairs.
9. **Completion screen next steps:** "email me a copy" resend; when
   waiting on others, state progress ("2 of 3 signed — we'll email you
   when complete"). *Effort S.*
   Accept: sign first of two; completion screen states the wait and the
   email promise; resend button delivers the copy link.

Out of scope: any document rendering, editor rebuild, new field types.
Risks: email template variables mismatched to call sites (mitigate:
send-to-self test matrix); font licensing (use OFL fonts only, record in
NOTICE.md); saved-signature identity check must not let a logged-in user
sign as a different envelope email.

**Status: Phase 0 completed and verified 13 Dec 2026.** All nine items
done; evidence, bugs fixed/deferred and remaining parity gaps are in
`docs/PHASE0-CHECKLIST.md`. E2e on Colab PHP 8.3.6:
**ALL TESTS PASSED (413 checks)** vs the 376 baseline (37 new Phase 0
checks; nine standalone module checks bypassed in staging only), zero
PHP warnings; 20 light/dark screenshots visually inspected. One
documented deviation: "no schema changes" was not strictly kept —
items 1 and 5 need persistence, so four nullable columns were added
through the existing additive migration (`envelopes.email_subject`,
`envelopes.email_message`, `signers.sig_style`,
`users.saved_sig_style`). No renderer or Phase 1+ work was started.
Next is Phase 1: document-rendered signing.

### Phase 1 — Signer experience core: document-rendered signing (3–5 weeks)

**Status: implemented and verified 13 Dec 2026.** All six items below
shipped: bundled PDF.js 3.11.174 renderer with form fallback, field
overlays with muted other-signer fields, Dropbox guided state machine
with mobile zoom-to-field, DocuSign-style adopt modal (Draw/Type/
Upload/Saved, initials in the same modal), review-then-commit with
versioned consent (`2026-12-13.1`) in the audit, and delegate/reassign
reusing token rotation. E2E `ALL TESTS PASSED (440 checks)` vs the 413
Phase 0 baseline; Playwright journey + stamped-output alignment
evidence in `docs/PHASE1-CHECKLIST.md`. Next is Phase 2: field editor
rebuild.

Goal: signer sees fields on the document, guided, with review-then-commit.
This is the product's centre of gravity; everything else queues behind it.

**PDF rendering decision (recommendation): PDF.js bundled locally,
client-side.** Trade-offs:
- *PDF.js client-side (recommended):* no server CPU/storage cost on
  shared hosting, crisp zoom, text layer available for future anchor
  detection, one bundled JS asset (no CDN — ship in repo, update
  deliberately). Costs: ~1–2 MB asset, signer device does the work,
  very old phones may struggle; needs a graceful fallback to today's
  form + PDF link.
- *Server-side page images:* consistent rendering, thin clients. Costs:
  needs Imagick/Ghostscript/pdftoppm on the host — **not guaranteed on
  shared hosting**; storage per envelope; image quality vs bandwidth;
  zoom means re-render or huge images. Rejected as primary path.
- *Browser native `<embed>` (today):* zero cost, but no field overlay
  alignment control, no page/zoom API, inconsistent mobile behaviour.
  Keep only as fallback.
Overlay math reuses existing x/y% geometry, so Phase 1 does not need the
Phase 2 schema change.

Build order:
1. **Renderer spike + fallback:** bundle PDF.js, render all pages of all
   envelope documents in the sign page, page navigation + zoom/fit,
   thumbnails on desktop. Fallback link/form preserved if rendering
   fails. *Effort M.*
   Accept: open a signing link for a 10-page PDF on desktop and phone;
   pages render, zoom works, no external requests in devtools.
2. **Field overlays + two-way focus:** signer's fields highlighted on
   page at x/y%; click field focuses its input (inline on document where
   feasible, else anchored panel); completing a field marks it done on
   the page. Other signers' fields shown muted or hidden (decision §7).
   *Effort M.*
   Accept: each required field is visible on its page; completing it
   changes its on-page state; no "(document N, page P)" labels remain.
3. **Guided progression:** Dropbox button state machine (Get Started →
   Next → Next req. → Continue) + counter + banners; SignNow welcome
   counts; zoom-to-field on mobile with minimum tap target (never
   Documenso-style full-page shrink). *Effort M.*
   Accept: phone signing of a 5-field document never requires pinch-zoom
   hunting; missed field produces banner + jump.
4. **Signature capture modal:** Draw / Type (font choices from Phase 0) /
   Upload / Saved tabs; adopt-once, apply to all signature fields;
   initials handled in the same modal. *Effort M.*
   Accept: first signature field opens modal; subsequent fields apply in
   one click; initials consistent with signature style.
5. **Review-then-commit + versioned consent:** completed-document review
   step, disclosure text with version recorded in audit, explicit final
   Sign action separate from field completion. *Effort S–M.*
   Accept: after last field, signer reviews the filled document and
   consents before anything is binding; audit shows consent version.
6. **Delegate/reassign:** "Assign to someone else" with new name/email +
   reason; old link revoked, all parties emailed, audit events. Reuses
   correct-email link rotation. *Effort M.*
   Accept: delegate a test envelope; old link dead, new signer can sign,
   sender notified, audit shows the chain.

Out of scope: field editor changes, new field types, in-person mode.
Risks: PDF.js asset size/update discipline; overlay alignment across
page sizes/rotations (test with rotated and mixed-size PDFs); signer
devices with JS disabled (fallback path must remain fully signable);
multi-document envelopes (renderer must page across documents in order).

### Phase 2 — Field editor rebuild (3–5 weeks)

**Status: implemented and verified 13 Dec 2026.** All six items below
shipped, plus the full keyboard shortcut set (copy/paste/cut/undo/redo/
duplicate/select-all-page/nudge/resize/help panel) requested during the
build: w/h geometry with per-type defaults and a shared stamp helper,
palette + drag/click-place + resize + properties with auto-save, snap
guides, multi-select, structured recipients with contacts typeahead,
and multi-document templates preserving every document. E2E
`ALL TESTS PASSED (471 checks)` vs the 440 Phase 1 baseline; Playwright
journey (45 checks) and stamped-geometry evidence in
`docs/PHASE2-CHECKLIST.md`. Next is Phase 3: preview-as-signer,
templates/bulk polish, Direct Links, attachment and in-person signing.

Goal: sender places fields visually, Documenso-style, on the Phase 1
renderer.

Build order:
1. **Schema: field w/h%** with defaults per type for existing envelopes;
   stamp path honours w/h (signature scales into box, text wraps/clips
   predictably). Migration tested on staging copy of real-shaped data.
   *Effort M.*
   Accept: old envelopes still stamp correctly; resized field stamps at
   the new size.
2. **Palette + drag/click-place + resize + properties panel** (recipient,
   required, label, options, default). Active recipient named + coloured
   in palette header. Auto-save. Text lines become import/export under
   Advanced. *Effort L.*
   Accept: place 6 fields for 2 signers without touching a textarea;
   reassigning a field recolours it instantly.
3. **Snap guides, alignment, multi-select, duplicate, undo, zoom,
   thumbnails.** PandaDoc auto-snap behaviour; Cmd/Ctrl disables.
   *Effort M.*
   Accept: dragging near another field's edge shows a guide and snaps;
   undo restores a deleted field.
4. **Keyboard operation:** markers focusable, arrow-key nudge (Shift =
   coarse), Delete, Enter opens properties; palette reachable by Tab.
   *Effort S–M.*
   Accept: place, move, resize and delete a field keyboard-only.
5. **Multi-document placement:** document switcher in editor; fields keep
   `doc_index` through save; template save preserves all documents.
   *Effort M.*
   Accept: 3-document envelope, fields on each, send, sign, stamps land
   on the right documents; template round-trips all 3.
6. **Structured recipient rows + contacts typeahead** replacing raw text
   lines as the default (paste-lines kept as import). *Effort M.*
   Accept: add a repeat recipient by typing 3 letters; invalid email
   flagged inline before send.

Out of scope: formula/conditional fields, AI detection.
Risks: editor JS complexity without a framework (keep vanilla, modular);
auto-save conflicts (single-editor assumption stated in UI); stamp
fidelity for resized text fields (define overflow behaviour explicitly).

### Phase 3 — Preview, templates, bulk, emails polish (3–4 weeks)

Goal: sender confidence and repeat-send efficiency.

1. **Preview as signer** per recipient with desktop/mobile width toggle
   and completed-document preview (SignNow pattern), reusing Phase 1
   rendering read-only. *Effort M.*
   Accept: preview signer 2 on mobile width; only their fields active;
   completed preview shows sample fills.
2. **CSV bulk send** with header mapping, validation preview, per-row
   results. *Effort M.*
   Accept: 20-row CSV with 2 bad rows: preview flags them, 18 send,
   results list links each envelope.
3. **Direct Links + QR** per template role, with rate limit, optional
   access code, expiry, disable switch. *Effort M.*
   Accept: open link signed-out, sign; disable link, it refuses; audit
   distinguishes direct-link signers.
4. **Attachment-request field** with size/type limits, stored with
   envelope, listed on detail + certificate. *Effort M.*
   Accept: signer uploads ID PDF; sender downloads it from envelope
   detail; certificate lists it. State virus-scan limits honestly in UI.
5. **In-person/host mode:** sender selects signer, hands device over,
   identity confirm, guided signing, returns to host screen without
   exposing account. *Effort M.*
   Accept: host a signing on a tablet; signer never sees dashboard;
   completion returns to host view.
6. **Email polish:** branded HTML + plain-text multipart using existing
   branding settings, attachment option under size cap, reminder cadence
   copy. *Effort S–M.*
   Accept: invite renders branded in Gmail and as clean plain text with
   images off.

Out of scope: formula/conditional, comments, detection.
Risks: Direct Link abuse (rate limiting + access code default-on
recommendation); attachment storage growth vs retention policy;
in-person session isolation bugs (test back-button/history behaviour).

### Phase 4 — Differentiators (opportunistic, pick by demand)

**Status: implemented and verified 13 Dec 2026.** All six items below
done in the local repo (514 checks local vs 490 Phase 3 baseline);
evidence in `docs/PHASE4-CHECKLIST.md`, release state in
`docs/RELEASE-READINESS.md`. BYO-key AI detection not built — heuristic
detection with mandatory human confirmation is the shipped version.

1. **Heuristic field detection** (label/line detection: "Signature:",
   "Date:", ruled lines) proposing fields for human confirmation;
   optional BYO-key AI provider later. Adobe interaction, never Adobe
   defaults. *Effort L.*
2. **Formula + conditional fields** with server-side evaluation and audit
   of inputs vs outputs. *Effort L.*
3. **Signer comments/questions thread** (PandaDoc pattern) with privacy
   between signers. *Effort M–L.*
4. **Phone-pad signature capture** via QR/link (Adobe/Dropbox pattern).
   *Effort M.*
5. **Help content as product:** role-grouped 1–2 minute guides (Send /
   Prepare / Sign / Templates) linked contextually; written guides +
   screenshots first. *Effort M ongoing.*
6. **Evidence differentiators:** signature ID card linking stamped
   signatures to audit events (DocuSign pattern, S); interim audit
   certificate for in-flight envelopes (Adobe pattern, S–M); verify page
   already leads the field — keep it prominent in landing copy.

Out of scope permanently: see anti-goals.

---

## 6. Anti-goals — what NOT to copy

- **Plan-gating** field types, reassignment, in-person signing or bulk
  (Dropbox Sign, PandaDoc, SignNow). No-gating is a differentiator.
- **Promotional upsell on the completion screen** (PandaDoc), usage-credit
  overage (PandaDoc), envelope allowances (DocuSign), per-seat metering.
- **Recipient-default traps:** fields silently belonging to the first/
  selected recipient (DocuSign), auto-detection defaulting to Text +
  first recipient (Adobe). Active recipient is always named and coloured.
- **Email-as-signature prefill** (PandaDoc failure mode). Type-to-sign
  pre-fills confirmed full name only, editable, never an email address.
- **Silent conversions:** signer with no fields becoming CC (PandaDoc),
  template dropping documents (current HankoSign — fixing, not copying).
- **Colour-only signalling** for required/optional or recipient identity
  (PandaDoc red/grey). Always pair with asterisk/label/name.
- **Document-builder scope creep:** pricing tables, variables, content
  blocks, proposal editor (PandaDoc). HankoSign places fields and signs.
- **Dual-surface inconsistency** (Adobe classic/new, PandaDoc classic/new).
  One editor, one signer experience, migrated fully or not at all.
- **Bloated enterprise admin:** role matrices, admin-locked everything,
  approval chains for their own sake. Admin is complete; freeze it.
- **Native apps / daemon requirements / paid APIs / CDN dependencies.**
  Shared-hosting deployability is a feature.
- **Identity guardrails (non-negotiable):** vermillion seal `#c82027` as
  the one brand accent; no emojis in UI; real open-source icons; dark/
  light toggle always; one primary action per screen; no browser
  dialogues in normal flows; no tech/licence text on screen; free and
  self-hosted; honest limits stated (simple signature, not qualified/
  PAdES, unless and until that changes).

---

## 7. Open decisions for Ankit

Each with a recommended default. None blocks Phase 0.

1. **PDF rendering approach for signer/editor.**
   Options: PDF.js bundled client-side (recommended) vs server-side page
   images vs native embed with overlay hacks.
   *Default: PDF.js bundled locally, native/form fallback.* Reasoning in
   Phase 1. Revisit only if asset size or old-device performance bites.
2. **Other signers' fields visible during signing?**
   Peers generally show own fields highlighted; others muted or hidden.
   *Default: own fields highlighted, others shown muted with signer name
   on tap/hover* — transparency without confusion. Approvers see all.
3. **Signature upload/camera scope.**
   Upload in Phase 0 (recommended). Camera/phone-pad deferred to Phase 4
   unless desktop signature quality draws complaints.
   *Default: upload now, phone-pad later.*
4. **Order: signer experience (Phase 1) before editor (Phase 2)?**
   Editor-first is tempting because senders are the paying-equivalent
   users, but signers decide completion and the renderer is shared.
   *Default: Phase 1 signer first, editor second, as planned.*
5. **Direct Links abuse posture (Phase 3).**
   Public signing links invite spam/abuse on a self-hosted install.
   *Default: access code required by default, rate-limited, link expiry
   mandatory, one-click disable.*
6. **Email attachments of signed PDF.**
   Link-only today (safer). Attachment is convenient but risks
   deliverability and uncontrolled copies.
   *Default: keep link-only; add per-envelope opt-in attachment under a
   size cap in Phase 3.*
7. **Typed-signature fonts.**
   3–4 OFL script fonts bundled server-side for stamping.
   *Default: proceed; record licences in NOTICE.md.* Ankit may want to
   eyeball the font choices before Phase 0 item 5 ships.
8. **Delegate/reassign policy.**
   Allow signer-initiated delegation always, or sender opt-in per
   envelope (DocuSign makes it a sender setting)?
   *Default: sender opt-in per envelope, default on for new envelopes* —
   matches peer norms and keeps sender control.
9. **Template priority vs signer experience.**
   If time forces a choice between Phase 3 template/bulk work and
   pulling Phase 4 detection forward: *default templates/bulk first* —
   deterministic value over probabilistic detection.

---

## Parity target (Ankit, 13 Dec 2026)

Ankit's direction: **"I want near identical experience to these top paid
ones."** The target state for HankoSign is a near-identical user
experience to the top paid platforms (DocuSign / Dropbox Sign / Adobe
Acrobat Sign class) — same flows, same polish, same guided signer
journey, same field-editor feel — implemented in HankoSign's own code,
brand and identity (vermillion seal, own name; no copied logos, assets,
copy or code from those platforms). "Better than before" is not the bar
for any item; match the peer pattern as closely as the current phase's
scope allows, and record any remaining gap explicitly so a later phase
closes it.

Reference platform per area:

- **Signer journey** (guided progression, counter, banners): Dropbox Sign.
- **Field editor** (palette, properties, recipient colours): Documenso /
  DocuSign.
- **Preview as signer** (per-recipient, desktop/mobile, completed):
  SignNow.
- **Signature adoption** (adopt modal, style choice, one-click reuse):
  DocuSign.
- **Emails** (invite/completion quality and format): DocuSign / Dropbox
  Sign.

Anti-goals in §6 still stand: parity of experience, not of plan-gating,
upsells, metering or branding.

*Traceability: gaps and peer patterns from
`docs/UX-AUDIT-SIGNING-PLATFORMS.md` Parts 1–5; UI state from
`docs/UI-DESIGN.md`; code spot-checks 13 Dec 2026 (`email_templates.php`
function list, completion flow in `lib.php`, saved-signature actions in
`v3_pages.php`/`api_gaps.php`, vendored FPDI/FPDF, `<embed>` preview in
`index.php`). Unverified items are marked inline.*
