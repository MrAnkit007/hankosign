# HankoSign competitive analysis

Date: 13 December 2026. Prices and plan gating checked 13 December 2026
(see Sources; confirm at checkout before quoting, as vendors change
prices and run promotions).

Competitors: DocuSign eSignature, Dropbox Sign, Adobe Acrobat Sign,
PandaDoc, SignNow, and Documenso (open-source, closest peer).

HankoSign state used here: Phases 0–5 complete in the local repo —
rich emails and saved/uploaded/typed signatures (Phase 0);
document-rendered guided signing (Phase 1); drag-from-palette field
editor (Phase 2); preview-as-signer, CSV bulk send, Direct Links + QR,
attachment-request field, in-person/host mode (Phase 3); heuristic
field detection with human confirmation, formula and conditional
fields, signer comments, phone-pad signature capture, signature ID
cards, interim audit certificate (Phase 4); on-device "Fill it
yourself" form filling (Phase 5); plus a full authenticated API with
webhooks and formalised, enforced state machines for envelopes,
signers, direct links, webhook deliveries, API keys and fill sessions.
Evidence base: `docs/UX-AUDIT-SIGNING-PLATFORMS.md`,
`docs/IMPROVEMENT-PLAN.md`, `docs/PHASE5-CHECKLIST.md`, `docs/API.md`,
`docs/RELEASE-READINESS.md`, and the compliance limits in
`docs/REPORT.md` / `docs/MAPPING.md`. Local end-to-end checks pass
(575 checks, PHP + SQLite); that is local evidence, not a claim about
any particular live deployment, mail provider, or real device.

## Verdict

**HankoSign is now feature-close to the paid field on the core
send–sign–evidence workflow, wins clearly on cost, data control and
on-device form filling, and loses clearly on qualified/trusted
signatures, native mobile apps, integrations, and vendor-backed
compliance and support.** It is a credible free, self-hosted
alternative for simple electronic signatures on ordinary business
documents. It is not a substitute where a qualified signature, a
trusted certificate chain, a regulated-industry compliance programme,
or a large integration catalogue is the actual requirement.

Three sentences of context:

- The old gaps that mattered most — signers not seeing fields on the
  document, a text-line field editor, no preview-as-signer, thin
  signature capture, bare emails, no delegation, no in-person mode,
  no attachment/formula/conditional fields, no direct links, no
  comments, no field detection — are closed by Phases 0–4, with no
  plan gating on any of them.
- What remains is mostly not "missing screens": it is trust services,
  certifications, native apps, integrations, localisation, and
  support — things money and organisations buy, not just code.
- The one capability no competitor in this set matches is Phase 5:
  filling a paper-style form (letter boxes, date groups, ticks,
  signature, photo) entirely on the user's own device, with nothing
  uploaded unless the user explicitly chooses to save it.

## How to read the scores

Each matrix row is scored for HankoSign against the field as a whole:

- **Win** — HankoSign is better than most or all of the six, or does
  something they do not do.
- **Match** — a user switching from a typical paid plan would find the
  capability present and comparable, even if details differ.
- **Lose** — the field is materially ahead, or HankoSign's version
  carries a caveat the field does not.

Scores are about the product a user gets, not about effort or intent.
Where a competitor claim could not be verified from reachable public
sources, it is marked **unverified** rather than assumed.

## Pricing and plan gating (checked 13 December 2026)

All prices USD, list price before tax, annual billing unless stated.
"Entry" is the cheapest way to send real documents, not a trial.
API access is listed separately because every vendor except HankoSign
and Documenso meters it separately from the sending plans.

| Product | Entry price | Envelope / user limits | API access tier | Bulk send / templates gating |
|---|---|---|---|---|
| **HankoSign** | Free, MIT-licensed, self-hosted on PHP shared hosting (operator pays only for hosting they likely already have, plus any optional external services they connect) | No per-seat, per-envelope or per-template metering in the software; practical limits are the operator's hosting (upload size, storage, mail quota) | Included: full API + HMAC webhooks on every install, scoped keys (read/write/admin), idempotency, key rotation, delivery log | Included: CSV bulk send (up to 100 rows per batch via API), templates, Direct Links + QR — none gated |
| **DocuSign eSignature** | Personal $10/mo billed annually upfront ($11 annual billed monthly, $15 month-to-month), 1 user; Standard $25/user/mo upfront ($30 / $45); Business Pro $40/user/mo upfront ($45 / $65) | Personal 5 envelopes/month; Standard and Business Pro 100 envelopes/user/year on annual plans (10/user/month on monthly plans); 1–50 users self-serve; signers free, no account | Separate Developer plans: Starter $50/mo billed annually ($75 monthly) for 40 envelopes/month; Intermediate $300/mo (100/month); Advanced $480/mo (100/month). Free developer account is sandbox/test only | Templates on every plan (shared templates from Standard, locked templates on Business Pro); bulk send, web forms, PowerForms and signer attachments on Business Pro; SSO/advanced authentication on quote-only Enhanced |
| **Dropbox Sign** | Free: 3 signature requests/month, unlimited self-signing; Essentials $15/mo billed yearly ($20 monthly), 1 user; Standard $25/user/mo yearly ($30 monthly), 2+ users; Premium quote-only | Paid plans: unlimited signature requests; templates capped at 5 (Essentials) / 15 (Standard) / unlimited (Premium); self-serve teams above 5 users directed to sales | Separate API plans by volume: API Essentials from $75/mo billed yearly ($900/year) for 50 requests/month; API Standard from $250/mo ($3,000/year) for 100/month; Premium quote-only | Bulk send and branding from Standard (so a solo sender pays the 2-seat minimum, from $600/year); template links included earlier; conditional/masked advanced fields, SSO, SMS authentication and data residency on Premium. Attachment/in-person gating is **conflicting between sources** — see Unverified claims |
| **Adobe Acrobat Sign** | No free sending plan. Signing is bundled in Acrobat: Standard $14.99/mo individual annual billed monthly ($24.99 month-to-month), Pro $19.99/mo ($29.99 monthly); teams $16.99 / $23.99 per licence/mo annual. Standalone Acrobat Sign Solutions is quote-only | Transaction limits are **conflicting between sources**: Adobe help reportedly lists Acrobat Standard/Pro transactions as unlimited, while licence-based Sign Solutions tiers include 150 transactions/user/year unless the contract says otherwise; signers per transaction 10 (Standard) / 25 (Pro and Solutions) | Production API sits in quote-only Acrobat Sign Solutions, not in the Acrobat Standard/Pro licence plans; a free Developer Edition exists for building/testing | Reusable templates, web forms, branding and Send in Bulk (manual, up to 50 recipients) from Acrobat Pro; CSV bulk send (up to 1,000), signer attachments, SMS/ID authentication in quote-only Sign Solutions |
| **PandaDoc** | Free: 5 documents/month shared across the account, up to 5 templates; Starter $19/seat/mo billed annually ($35 monthly); Business $49/seat/mo annually ($65 monthly); Enterprise quote-only (per seat or per document) | Paid plans: unlimited document uploads and e-signatures in the editor; templates 5 on Free/Starter, unlimited on Business; automated documents (API, bulk send, forms, automations) consume paid Usage Credits, overage up to $5/document, credit-pack prices not published | API exists on plans but API-created documents consume Usage Credits and pause when credits run out on Starter/Business; a separate API Developer Plan is reported at $40/mo for 40 documents/month (**secondary source only**) | Bulk send and web forms on Business/Enterprise and still consume Usage Credits; CRM integrations, branding, approval workflows on Business; SSO, data residency, notary and qualified signatures on Enterprise/add-ons |
| **SignNow** | No permanent free plan (7-day trial). Business $8/mo billed annually ($20 monthly); Business Premium $15/mo annually per SignNow's own pricing guide ($30 monthly) — some December 2026 checks show $20 annually, see Unverified claims; Enterprise $30/mo annually ($50 monthly); Site License from $1.50 per signature invite, quote-based | Unlimited users on every paid plan; sending is metered instead: 100 signature invites/year per account on annual plans (10/month on monthly plans), shared across the account, no rollover; extra invites $0.96 / $1.80 / $3.60 by tier | Full API access on Site License; separate API pricing reported from $146/mo on an annual commitment for 1,000 invites/year, with a free sandbox | Unlimited templates and storage on every plan; bulk send, signing links and payments from Business Premium; branding, SMS delivery, advanced authentication, formula and conditional fields from Enterprise; SSO and industry compliance on Site License |
| **Documenso** | Cloud Free: 5 documents/month, up to 10 recipients/document, no card; Individual $25/mo billed yearly ($300/year), 1 user; Teams $40/mo yearly ($480/year) including 5 users, then $8/user/mo; Platform $250/mo yearly ($3,000/year); Enterprise custom. Self-hosted Community Edition is AGPL-3.0, no licence fee | Paid cloud plans: unlimited documents; Teams includes one team; Platform unlimited users | API included from Individual (personal use), Teams (automation, embedded signing), Platform (unlimited API, white-label embedding); self-hosted API included in the software | Templates, Direct Links and CSV bulk send are core features with no plan restriction found in public docs (**bulk-send gating unverified**); self-hosting needs the operator to provide PostgreSQL, email, storage and a signing certificate; Business/Enterprise self-hosted licences (support, SSO, compliance features) are paid and unpublished |

What the table means in practice:

- A solo sender who needs bulk send, direct links and an API pays, at
  list price, roughly: DocuSign Business Pro plus a Developer plan
  ($480 + $600/year and up), Dropbox Sign Standard at the 2-seat
  minimum plus an API plan ($600 + $900/year and up), PandaDoc
  Business plus usage credits ($588/seat/year plus credits), SignNow
  Business Premium for bulk but Site License/API pricing for the API,
  Adobe Acrobat Pro for manual bulk but a sales quote for CSV bulk
  and API, Documenso Individual/Teams ($300–$480/year), or HankoSign
  at the cost of hosting already paid for. These are list-price
  illustrations, not quotes.
- Metering is the hidden price everywhere except HankoSign and paid
  Documenso: envelopes (DocuSign), invites (SignNow), transactions
  (Adobe Solutions), credits (PandaDoc), API requests (Dropbox Sign).
  "Unlimited" in this market usually means unlimited in one channel
  (for example web-app sending) with automation still capped.
- Template caps (Dropbox Sign 5/15, PandaDoc 5 until Business) are a
  quiet upgrade lever. HankoSign and SignNow do not cap templates;
  Documenso does not appear to either.

## Feature matrix

| Dimension | HankoSign today | The field | Score |
|---|---|---|---|
| **Signer UX** | No-account signing link; document rendered in-page (bundled PDF.js, no CDN) with the signer's fields on the document; guided Get Started flow, required-field counter, missed-field banner, mobile zoom-to-field; signature adoption modal (draw / type with font choices and live preview / upload / saved signature / phone-pad capture); review-then-commit; versioned consent; decline with reason; delegate/reassign; access code and emailed one-time code gates with lockouts; completion email with signed copy | All six render the document with guided next-field progression (DocuSign Start tag, Dropbox Sign morphing Next button and Form View, Adobe counter and arrows, PandaDoc Start/Next, SignNow Guide Me, Documenso Next Field). Dropbox Sign's fields-only Form View and camera signature capture, and SignNow's guided tour, remain the polish benchmarks. Delegate exists at DocuSign/Adobe/PandaDoc and gated at Dropbox Sign; not found at Documenso | **Match** — guided in-document signing, adoption, delegation and completion copies are all present; Dropbox Sign Form View and SignNow Guide Me are still slightly richer tours |
| **Editor** | Drag-from-palette editor on the rendered document: 13 field types (signature, initials, date, name, text, number, checkbox, dropdown, radio, attachment, formula, comb letter-boxes, photo), resize, properties panel, snap guides, multi-select, undo/redo, zoom and thumbnails, 16 keyboard shortcuts, recipient colour + name chips, multi-document placement, pre-send guardrails (every signer needs a signature field, unassigned fields flagged); raw field lines demoted to an advanced import/export | All six have palette + drag + resize + properties. PandaDoc documents auto-snapping; SignNow has snapping guides and click-to-place; Documenso's recipient colour coding is the cleanest model. Adobe has two surfaces (Acrobat and standalone, classic and new) with inconsistent capability; DocuSign fields silently default to the first/selected recipient | **Match** — a real visual editor with resize, snap and keyboard support; PandaDoc/SignNow remain marginally more refined, and HankoSign avoids the recipient-default trap |
| **Templates** | Templates keep all documents and field targeting, roles with signing order and approver kind, send-from-template, convert a saved self-filled form into a template; no template cap | Templates everywhere, but capped at Dropbox Sign (5/15) and PandaDoc (5 until Business); PandaDoc templates carry variables, content blocks and pricing tables (document-builder scope HankoSign deliberately does not copy); DocuSign locked templates on Business Pro | **Match** — uncapped multi-document templates with roles; loses only against PandaDoc's builder-grade templates, which are a different product |
| **Bulk send** | CSV bulk send with header mapping, validation preview, per-row results; API bulk send up to 100 rows per batch, invalid rows reported, never silently dropped; included on every install | DocuSign Business Pro+, Dropbox Sign Standard+ (2-seat minimum), Adobe Pro manual up to 50 / Solutions CSV up to 1,000, PandaDoc Business+ plus usage credits, SignNow Business Premium+, Documenso template CSV. Per-row CSV field prefill is strongest at SignNow/PandaDoc | **Win** — CSV bulk with preview and per-row results, ungated; only Adobe Solutions' 1,000-row ceiling and CSV field-prefill depth beat it |
| **Direct links** | Direct Links + QR per template role: visitor enters name/email and starts an envelope; mandatory expiry, optional access code, max uses, rate limiting, one-click disable; creatable via UI and API | Documenso Direct Links and SignNow Invite Links/QR are the reference patterns; Dropbox Sign template links; DocuSign PowerForms/Web Forms on Business Pro; PandaDoc web forms on Business plus credits; Adobe web forms from Acrobat Pro | **Match** — self-serve signing links with abuse controls, ungated; the field's versions are comparable, several are plan-gated |
| **Attachments** | Attachment-request field: signer uploads PDF/PNG/JPEG during signing, stored with the envelope, listed on the detail page and certificate with SHA-256; type-checked but **not virus-scanned**, stated in the UI and certificate | DocuSign signer attachments (Business Pro), Adobe file attachment (Solutions), PandaDoc Collect files (not on Free), SignNow attachment request; Dropbox Sign attachments requested per signer rather than a placeable field, gating conflicting between sources; Documenso has no attachment-request field in its documented set | **Match** — a real attachment field with hash evidence; loses a point for no virus scanning, which hosted vendors handle invisibly |
| **In-person signing** | In-person/host mode: sender selects the signer and hands the device over, host session locks the dashboard while signing, completion returns to the host; direct links/QR also cover walk-in signing | SignNow kiosk mode is the strongest; DocuSign In-Person Signer role; Adobe Get Signature in Person app flow and hosted role; PandaDoc in-person on Business+; Dropbox Sign in-person is template-link based, single-signer, plan-gated; Documenso links/QR only, no documented kiosk | **Match** — host mode with session isolation covers counter signing; SignNow's high-throughput kiosk remains ahead |
| **Field detection / auto-fields** | Heuristic detection from the PDF text layer (signature/date/name labels, ruled lines) proposing fields for mandatory human confirmation, in the editor and via API; proposals are never applied automatically; scanned or image-only PDFs yield no proposals | Adobe hover-detect and auto-detection (with defaults needing cleanup), Dropbox Sign AI Auto-place (beta, limited, accuracy warning), Documenso Detect with AI (gated; self-hosting needs an AI provider configured), SignNow Magic Fields, DocuSign AutoPlace anchor tags and AI template suggestions, PandaDoc PDF form-field and tag conversion | **Lose** — text heuristics with confirmation are honest and private, but the field's AI/anchor/form-field detection covers scanned and untagged documents HankoSign cannot |
| **Formulas / conditionals** | Formula fields (arithmetic over labelled number/date fields) and conditional visibility rules, evaluated server-side at completion and audited; duplicate/renamed label references caught at save validation; included ungated | DocuSign formula + conditional fields; Adobe calculated fields; SignNow formula + conditional (Enterprise); Dropbox Sign conditional logic on higher plans, no formula field found; PandaDoc conditional fields on Business+, formula only in quote-builder contexts; Documenso neither in its documented set | **Win** — server-evaluated formulas and conditionals with an audit trail, ungated, where several competitors gate them or lack formulas entirely |
| **Comments** | Signer comments/questions thread: signer asks from the signing page, sender is notified by email and replies from the envelope page, threads are private per signer; API can list and post comments | PandaDoc's comments panel is the reference; DocuSign collaborative commenting from Standard; others rely on email outside the envelope or have no signer question thread found | **Match** — per-signer private Q&A inside the envelope, matching the best-documented peer pattern |
| **Self form-fill mode** | "Fill it yourself": open a PDF (up to 60 pages / 25 MB, password sheet supported) or a photo of a paper form; tap detection for letter-box combs, DD/MM/YYYY date groups, table cells, lines, tick/cross, free text; sign (draw/type/upload/from a paper photo), add a photo cropped to the box; saved-details chips stored browser-only by default with explicit opt-in encrypted server sync; output fitted to KB limits (100 KB–1 MB) with honest rasterisation disclosure; download/share; optional explicit Save to HankoSign with stamp, hashes, audit counts only, and convert to template or draft envelope. Client-side fill makes zero external requests; nothing uploads unless the user chooses Save | No competitor in this set offers an equivalent on-device paper-form filler. Adobe Fill & Sign and Dropbox Sign self-signing cover signing your own PDF, not tap-to-fill letter-box forms with KB fitting. Documenso self-signing is envelope-based. Form-filling apps exist outside this competitor set, but they are not signing platforms and typically upload the document | **Win** — unique in this set: private, on-device filling of letter-box paper forms, with an optional bridge into templates and envelopes |
| **API / webhooks** | Full authenticated API on every install: document upload (multipart and base64), envelopes, templates CRUD, direct links, bulk send, signers/delegate, attachments, comments, field detection, fill save/convert, verify-by-hash; scoped hashed keys, rotation, expiry, per-key rate limits, idempotency keys; HMAC-signed webhooks (8 envelope events) with delivery log, exponential-backoff retries, manual resend, secret rotation; OpenAPI description endpoint | Every competitor has a mature API, but production access is a separate paid product at DocuSign ($50/mo and up), Dropbox Sign ($75/mo and up), Adobe (quote-only Solutions), PandaDoc (usage credits / developer plan) and SignNow (Site License / API plan); Documenso includes API from Individual up. Competitor APIs add OAuth app ecosystems, embedded signing SDKs, and large integration catalogues HankoSign does not have | **Win on access, lose on ecosystem** — scored **Win** for an ungated, complete API with webhooks on a free install; embedded-signing SDKs and prebuilt integrations remain a field advantage (see Gaps) |
| **Audit trail / certificate / verify** | Hash-chained audit trail with CSV export and chain verdict; audit certificate PDF plus an interim certificate for in-flight envelopes; audit appendix inside the signed PDF; signature ID cards linking stamped signatures to audit events; public verify page and API verify-by-hash (upload or paste SHA-256, file hashed not kept) with honest self-signed-seal warnings | DocuSign Certificate of Completion, Adobe Audit Report (interim and final), Dropbox Sign audit trail merged or separable, PandaDoc audit trail + appended certificate, SignNow tamper-evident Document History attached to the signed file, Documenso sealed PDF + audit log. No peer in this set offers an equivalent public verify-by-hash page | **Win** — hash chain, interim certificate, ID cards and public verification are more transparent than the field's certificate presentation |
| **Branding** | Organisation name, logo and colour, sender name, support email; branded rich emails with personal subject/message; DKIM signing from the operator's own domain with a DNS-record helper; the whole product runs on the operator's domain. No per-team or per-envelope branding variants | Branding is plan-gated at DocuSign (Standard+), Dropbox Sign (Standard+), PandaDoc (Business+), SignNow (Enterprise+), Adobe (Pro logo/custom URL); Documenso white-label embedding on Platform. Hosted vendors offer deeper per-brand/per-team controls and remove their own mentions only on higher tiers | **Match** — own-domain, own-logo, DKIM-signed mail with no upsell; loses on multi-brand/team variants, wins on never showing a vendor's brand by default |
| **Mobile** | Responsive web app, no native app: document-rendered signing with zoom-to-field and minimum tap targets, sticky action bar, shared signature pad with palm rejection, phone-pad capture via QR/link for desktop signers, dark/light mode, 44px targets; editor is usable but desktop-first | Native iOS/Android apps at DocuSign, Adobe, PandaDoc and SignNow (send, sign, track, in-person, offline claims at SignNow); Dropbox Sign mobile-web Form View and camera capture; Documenso responsive web only, with small-field tap problems reported on phones | **Lose** — mobile signing is genuinely good, but there is no native app, no push notifications, no offline mode, and sender-side field placement on a phone is not a peer of the apps |
| **Pricing / self-hosting** | Free and MIT-licensed; runs on ordinary PHP shared hosting / cPanel with MySQL or SQLite, upload-and-go installer, cron for reminders/expiry/retries; no Node, no Postgres, no Docker, no daemon, no CDN; unlimited users, envelopes, templates and API use within hosting limits | Documenso self-hosting is the only peer route and needs Docker/Kubernetes-style infrastructure, PostgreSQL, email, storage and a signing certificate, under AGPL-3.0 with paid Business/Enterprise licences for support/SSO/compliance features. The other five are hosted-only, per-seat, per-envelope, per-invite, per-transaction or per-credit | **Win** — the cheapest credible route in the set, on hosting many small organisations already pay for; the trade is operator responsibility (see Data ownership) |
| **Data ownership / privacy** | Documents, audit data and keys stay on the operator's server; signer-data export and erasure, retention and scheduled deletion, encrypted backup/restore to S3-compatible storage or WebDAV, session listing/revocation, TOTP 2FA, no phone-home (update checking off by default), self-fill data browser-only by default. The operator owns patching, backups, mail deliverability, TLS and host security — there is no vendor security team, SOC 2 report, or data-residency guarantee behind it | Hosted vendors hold documents in their cloud under their terms, with mature security programmes (SOC 2, ISO 27001 and similar at the large vendors), data-residency options on top tiers, and vendor-managed backups and deliverability. Documenso self-hosting matches the ownership model with heavier infrastructure | **Win on control, lose on assurance** — scored **Win** because ownership is the differentiator users choose it for; organisations that need a vendor's certifications should read this row as a loss |
| **Compliance (simple vs advanced/qualified, Part 11, PAdES)** | **Simple electronic signatures only.** The PDF seal is PAdES-style (B-B, B-T with a configured RFC 3161 timestamp, B-LT/B-LTA evidence embedding) but self-signed by default: it proves tamper-evidence, not trusted identity, and does not display as trusted in Adobe without a paid, identity-vetted document-signing certificate. A qualified-signature provider interface exists but is config-gated and needs a Qualified Trust Service Provider account, a qualified certificate in the signer's name, and identity proofing — none of that is included or live-proven. Part 11 support is software features (identity-confirmed accounts, password re-entry, meaning of signature, audit export, retention lock); full 21 CFR Part 11 compliance is organisational validation, SOPs and training, not software alone. SSO is OIDC (Google/Entra/Okta/generic) and SAML interfaces the operator must connect to their own identity provider; neither is a turnkey enterprise SSO product claim. SMS one-time codes and ID verification are likewise config-gated provider interfaces, off by default. This is stated in the footer, landing page and certificates; it is not legal advice | DocuSign and Adobe offer advanced and qualified signatures (DocuSign via its own EU qualified trust service, Adobe via trust-list providers), Part 11 configurations, HIPAA programmes and FedRAMP/SOC 2/ISO attestations on enterprise tiers. PandaDoc, SignNow and Dropbox Sign state qualified-signature support via providers/add-ons on higher tiers. Documenso states simple signatures, with advanced/qualified reported as planned for H2 2026 — whether that shipped by December 2026 is **unverified**. All of this is tier-gated and, for qualified signing, priced per signature | **Lose** — honestly and by design: simple signatures with strong evidence, no qualified/trusted claim, no compliance programme behind it |

Score summary: **Win** — bulk send, formulas/conditionals, self
form-fill, API/webhooks (access), audit/certificate/verify,
pricing/self-hosting, data ownership (control). **Match** — signer
UX, editor, templates, direct links, attachments, in-person signing,
comments, branding. **Lose** — field detection, mobile, compliance.

## Differentiators

1. **Free self-hosted on shared hosting.** Every competitor either
   charges per seat/envelope/invite/transaction/credit or, in
   Documenso's case, needs container infrastructure and PostgreSQL.
   HankoSign installs by uploading files to the PHP hosting a small
   business or community organisation already pays for. That removes
   both the subscription and the "which plan unlocks bulk send?"
   question.
2. **On-device form filling.** Phase 5 fills the paper forms that
   signing platforms ignore: letter boxes, split date groups, tick
   boxes, photo boxes, KB upload limits. It runs entirely on the
   user's device, makes zero external requests, and only uploads if
   the user explicitly saves — then the filled form can become a
   template or envelope. No competitor in this set does this.
3. **No plan gating.** Bulk send, direct links, attachments, formula
   and conditional fields, comments, in-person signing, branding,
   the full API and webhooks are in every install. Across the field,
   each of those is gated somewhere: bulk send (all five hosted
   vendors), templates capped (Dropbox Sign, PandaDoc), conditional
   fields (Dropbox Sign, PandaDoc, SignNow), branding (four of five),
   API (all five, as a separate metered product).
4. **Data ownership with public verification.** Documents never leave
   the operator's server, and anyone can check a signed PDF against
   the install's records by hash without an account. Hosted vendors
   ask users to trust the vendor's cloud and the vendor's certificate;
   HankoSign lets a third party verify tamper-evidence directly.
5. **Honest limits as a feature.** Simple-signature status,
   self-signed seal warnings, "not virus-scanned" attachment notices,
   heuristic-detection confirmation, and rasterisation disclosure in
   form filling are stated in the product, not buried. There is no
   promotional completion upsell, no usage-credit overage, and no
   envelope-allowance anxiety.

## Gaps, ranked by user impact

Effort key: **S** = days, **M** = 1–3 weeks, **L** = month-plus or
architectural/organisational. "Needs" names what closing the gap
actually requires beyond writing code.

| # | Gap | Who feels it | Effort | What it needs |
|---|---|---|---|---|
| 1 | **No qualified or advanced signatures, no trusted PAdES display.** Simple signatures only; the seal is self-signed tamper-evidence. Documents that legally or contractually require a qualified signature, or a certificate chain Adobe trusts, cannot be done here | Anyone signing under eIDAS qualified-signature requirements or counterparty policies demanding trusted certificates | **L** | A Qualified Trust Service Provider contract, qualified certificates in signers' names, identity proofing, HSM/QSCD-backed keys, per-signature fees, and legal review per jurisdiction. The provider interface exists; the trust service, not the code, is the gap. A paid document-signing certificate is the smaller step for trusted display only |
| 2 | **No native mobile apps, push notifications or offline signing.** Mobile web signing is good; sending and field placement are desktop-first | Senders who work from a phone; signers on poor connections | **L** | iOS/Android apps (or a serious PWA with offline queueing), app-store presence, push infrastructure, and ongoing per-platform maintenance — a permanent cost centre for a free product |
| 3 | **No integration catalogue or embedded-signing SDKs.** The API is complete, but there are no prebuilt Google Drive/Box/Dropbox/CRM connectors and no React/Vue embedding components | Teams whose documents live in a CRM or drive; product builders embedding signing | **M–L** | Each connector is an OAuth app, review process and maintenance commitment; embedding needs SDKs plus a hosted-iframe security model. Start with the two or three integrations users actually ask for |
| 4 | **Field detection is text heuristics only.** Scanned/image PDFs get no proposals; there are no anchor tags, PDF form-field conversion, or AI detection | Senders with scanned contracts or Word-generated forms who want zero manual tagging | **M** | Anchor-tag and AcroForm-field conversion are deterministic and fit shared hosting; AI detection needs a bring-your-own-key provider design so documents are not silently sent to a third party, with mandatory human confirmation kept |
| 5 | **No vendor compliance programme or support organisation.** No SOC 2 / ISO 27001 attestation, no HIPAA BAA, no data-residency guarantee, no SLA, no support desk. Part 11 and SSO are software features/interfaces the operator must validate and connect | Regulated buyers and procurement processes that screen on attestations before features | **L** | Audits, policies, insurance, support staffing — organisational spend that contradicts the free self-hosted model. The honest answer for these buyers is a hosted vendor, not a roadmap promise |
| 6 | **Payments, document builder and variables are absent.** No payment collection during signing, no pricing tables, no template variables/content library (PandaDoc/DocuSign territory) | Sales-led document workflows: quotes, proposals, deposits with signature | **M–L** | A payment provider integration with PCI scope handled by the provider; a builder is a second product and a deliberate non-goal unless demand proves otherwise |
| 7 | **Localisation and formal accessibility evidence are thin.** Signer experience is English-first (DocuSign claims 44+ signer languages); accessibility patterns are strong in code (focus rings, 44px targets, reduced-motion, forced-colors, dark/light) but there is no published VPAT/ACR from an independent audit | Non-English signers; public-sector buyers with accessibility procurement rules | **M–L** | Translation workflow plus per-language review for legal consent text; an independent WCAG audit and published conformance report |
| 8 | **Deliverability and channels depend on the operator.** Email quality rests on the operator's SMTP/DKIM setup; SMS/WhatsApp delivery and ID verification need the operator's own provider accounts | Operators on weak shared-hosting mail; signers who ignore email | **M** | Mostly configuration and documentation, plus provider adapters; the cost and account ownership stay with the operator by design |
| 9 | **Attachment uploads are not virus-scanned; no DLP.** Type-checked and hashed, disclosed in UI and certificate | Anyone receiving signer uploads from the public via direct links | **M** | A scanning service or ClamAV where the host allows it, quarantine states in the state machine, and honest degradation where scanning is unavailable |
| 10 | **Power-user organisation is basic.** No contacts/address book with typeahead, no folders/tags, no bulk dashboard actions, limited reporting/analytics versus PandaDoc/DocuSign | High-volume senders managing hundreds of envelopes | **S–M** | Straightforward product work on the existing stack; contacts and saved recipient groups are the highest-value slice |
| 11 | **Form-fill and stamping edge cases.** Rotated pages display sideways and detection does not fire; no perspective correction for form photos; server-stamped copies render non-Latin text as `?` (client downloads are correct); MySQL schema paths and real-device camera/share behaviour need live verification per deployment | Users filling rotated or photographed forms, or forms in non-Latin scripts | **M** | Rotation handling in the fill renderer, a perspective-correction step, embedded Unicode fonts in the server stamp path, and a live-hosting verification pass |
| 12 | **Identity proofing is bring-your-own.** Access codes and emailed one-time codes are built in; government-ID checks, knowledge-based authentication and e-witness/notary flows are provider interfaces, not included services | High-value agreements where email possession is not enough identity evidence | **M–L** | An ID-verification provider contract and per-check fees, plus jurisdiction-specific legal review; notary/witness flows are regulated services, not features |

## Recommended positioning

**One-liner:** HankoSign is the free, self-hosted e-signature tool
that runs on the shared hosting you already have — send, sign, bulk
send, direct links and a full API with no per-seat fees and no plan
gating, plus private on-device filling for paper-style forms — for
simple electronic signatures where you keep your own documents.

**Target users:**

- **Small businesses and freelancers** sending contracts, quotes,
  consent forms and agreements who are paying per seat for a handful
  of envelopes a month, or hitting template/bulk-send upgrade walls.
- **Community organisations, clubs and associations** with a website
  on shared hosting, a small budget, and recurring forms (membership,
  waivers, registrations) suited to templates and direct links/QR.
- **Self-hosters and privacy-conscious teams** who want documents,
  audit data and keys on their own server, an API without a metered
  developer plan, and public verify-by-hash for counterparties.
- **People and regions where paper forms still rule** — letter-box
  application and registration forms, photo and signature boxes,
  strict KB upload limits — where the job is filling a form correctly
  on a phone, privately, before any signing platform is involved.
- **Developers on PHP hosting** who need signing inside an existing
  site or product without adopting Node/Postgres infrastructure or a
  per-envelope API bill.

**Not the target:** organisations that need qualified signatures,
trusted certificate display, HIPAA/Part 11 programmes with vendor
attestations, native mobile apps, or a CRM integration catalogue.
Saying so plainly is part of the positioning.

## Unverified and conflicting claims

Flagged rather than guessed, per the evidence available on
13 December 2026:

- **Dropbox Sign attachment/in-person gating conflicts.** The earlier
  UX audit found attachments and in-person signing on Standard/
  Premium; December 2026 secondary readings of the pricing page list
  signer attachments, in-person signing and template links inside
  Essentials. Treat the current gating as unverified until checked
  against Dropbox Sign's own feature comparison at purchase time.
- **Adobe transaction limits conflict.** Secondary sources variously
  report Acrobat Standard/Pro transactions as unlimited (per Adobe
  help) and licence-based plans as capped at 150 transactions/user/
  year. The 150 figure is consistently tied to Acrobat Sign
  Solutions licence tiers; whether it also binds Acrobat-bundled
  signing is unverified. Acrobat Sign Solutions pricing itself is
  quote-only and unpublished.
- **SignNow Business Premium price conflicts.** SignNow's own pricing
  guide (accessed 13 December 2026) lists $15/mo billed annually;
  some December 2026 third-party checks of the pricing page show
  $20/mo, and plan names have changed during 2026. Confirm the price
  shown at checkout. SignNow API tier details beyond the $146/mo
  1,000-invite figure in its own guide are secondary-source only.
- **PandaDoc usage-credit pack prices are unpublished**, so the true
  cost of API/bulk/form volume on Starter/Business cannot be verified
  from public pages; overage "up to $5/document" is the published
  ceiling. The $40/mo API Developer Plan figure is secondary-source
  only. Free-plan API document limits are reported inconsistently.
- **Documenso bulk-send gating and advanced/qualified status are
  unverified.** Public docs describe CSV bulk send with no plan
  restriction found; advanced/qualified signatures were reported as
  planned for H2 2026, with no confirmation found that they shipped.
  Self-hosted Business/Enterprise licence prices are unpublished.
- **DocuSign API inclusion conflicts.** Some secondary sources say
  Business Pro "includes APIs"; DocuSign's own October 2026 pricing
  guide sells production API access as separate Developer plans from
  $50/mo. This analysis follows DocuSign's own guide.
- **Several competitor prices come from dated secondary readings of
  official pricing pages** (Dropbox Sign, Adobe, PandaDoc, Documenso)
  because the official pages render incompletely to text fetch.
  DocuSign and SignNow figures above were read on the vendors' own
  pages. All prices should be confirmed at checkout.
- **Compliance statements for competitors** (qualified signatures,
  Part 11, HIPAA, attestations) are vendor-stated support as reported
  in November–December 2026 secondary comparisons, not independently
  audited here, and are tier- and configuration-dependent. Nothing in
  this document is legal advice about any product, including
  HankoSign.

## Sources

Accessed 13 December 2026 unless a different read date is stated.
HankoSign-internal sources are the repo docs named in the
introduction; competitor feature findings build on
`docs/UX-AUDIT-SIGNING-PLATFORMS.md` (13 December 2026), whose
per-platform source index remains the reference for help-page and
video evidence.

Pricing and gating:

- DocuSign (vendor page, last updated October 2026):
  https://www.docusign.com/blog/docusign-plans-and-pricing
- Dropbox Sign (secondary readings of the vendor pricing page,
  9 November–December 2026):
  https://techpresso.co/blog/dropbox-sign-pricing ·
  https://docsautomator.co/blog/dropbox-sign-pricing/ ·
  free-plan limits: https://help.dropbox.com/plans/dropbox-sign-free-plan
- Adobe Acrobat Sign (secondary readings of Adobe pricing/help,
  November–December 2026):
  https://signsend.com/adobe-sign-pricing ·
  https://docflare.app/blog/docusign-vs-adobe-sign
- PandaDoc (vendor pricing page via the UX audit, fetched
  13 December 2026, plus secondary readings checked
  3–10 December 2026):
  https://www.pandadoc.com/lp/pricing/ ·
  https://www.softdesk.io/software/pandadoc ·
  https://themepatio.com/review/pandadoc
- SignNow (vendor pricing guide, accessed 13 December 2026;
  conflicting $20 Premium figure from December 2026 third-party
  checks):
  https://blog.signnow.com/signnow-pricing/ ·
  https://themepatio.com/review/airslate-signnow
- Documenso (secondary readings of the vendor pricing page, checked
  7–9 December 2026):
  https://dirtystatic.com/articles/documenso-replaces-docusign-with-open-source-signing/ ·
  https://www.softdesk.io/software/documenso ·
  field types: https://docs.documenso.com/docs/concepts/field-types

Compliance context (vendor-stated support, secondary comparison read
26 November 2026):

- https://unified.to/blog/12_e_signature_apis_to_integrate_with_in_2026_docusign_adobe_acrobat_sign_dropbox_sign_and_unified_e_signature_apis
