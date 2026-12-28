# UX audit: document-signing platforms vs HankoSign

Date: 13 December 2026. Audit only — no code changed.

Platforms audited: DocuSign, Dropbox Sign (HelloSign), Adobe Acrobat Sign, PandaDoc, SignNow, Documenso (open-source, closest peer).
HankoSign inspected in code at `~/workspace/hankosign-repo/` (README, `docs/UI-DESIGN.md`, `docs/MAPPING.md`, `index.php`, `v3_pages.php`, `lib.php`, `email_templates.php`, `cron.php`, `theme.css`, `v5_docs.php`, `config.sample.php`). Nothing was run live, so rendering in a real browser, email deliverability, and config-gated provider behaviour (QES/SMS/IDV) are undetermined.

## Method and evidence limits

- Public help/product/documentation pages only. No accounts created, no logins, no live product tests.
- Official YouTube/Instagram videos were also checked. YouTube text fetch generally exposed titles, descriptions and chapters, not transcripts/thumbnails/durations. Adobe Learn is the exception: it publishes full transcripts. Observations are tagged **[video]**, **[video chapters/description]**, **[transcript]**, **[help/docs]** or **[third-party]** so video-sourced UI claims are distinguishable from help-page claims.
- Instagram: no useful official reel showing real editor/signer UI was found for DocuSign, Adobe, Dropbox Sign, SignNow or Documenso. PandaDoc's official @pandadochq reel shows signing/certificate fragments, not the editor (see PandaDoc). "Not found" is not proof none exists.
- Anything not confirmed from reachable public sources is marked **unverified**.
- Pricing checked December 2026 where noted; several prices come from dated secondary readings of official pricing pages because the pages rendered incompletely. Confirm at checkout before quoting.

---

# Part 1 — Per-platform findings

## 1. DocuSign eSignature

### Sender flow
- Marketed as 3 steps ("Upload your document. Add recipients and signature fields. Send and track signatures online"); actual sequence: Start / Send an Envelope → upload (drag-drop, desktop, template, Google Drive/Box/Dropbox/OneDrive, email/CRM import) → recipient name+email, role, signing order → email subject/message → drag fields → Preview → Send. [help/docs] https://www.docusign.com/learn/how-to-use-docusign
- Video chapters confirm the same fixed linear order, and show how little demo time field placement gets (07:53–08:17 of ~14 min) versus setup. **[video chapters]** "How to Use Docusign: Step-by-Step Tutorial Demo" https://www.youtube.com/watch?v=9mTmwR2ZUSc
- Recipient roles: Needs to Sign, In-Person Signer, Receives a Copy, Needs to View, Specify Recipients; max 99 recipients/envelope; optional signing order, identity verification/access code per recipient. Multiple files travel in one "envelope" as one transaction. https://support.docusign.com/s/document-item?language=en_US&bundleId=ulp1643236876813&topicId=sqo1578456318623.html&_LANG=enus
- Friction (inference from documented flow): "envelope" jargon, dense recipient-row options, fields defaulting to the first/selected recipient, and post-send correction only while In Process (Manage > Correct).

### Field placement ("add fields live")
- Left "Standard Fields" palette, drag-and-drop onto page **[video chapters/description + help/docs]**: Signature, Initial, Stamp, Date Signed, Name/Full Name, Email, Company, Title, Text, Number/currency, Checkbox, Dropdown, Radio, Formula/calculated, Attachment, Approve/Decline, Note, custom fields.
- Formula fields calculate from number/date fields (+ − × ÷); conditional fields hide/reveal on answers; validation, tooltips, required/read-only/shared, font formatting. https://www.docusign.com/en-au/products/electronic-signature/features
- Recipient assignment: select recipient in upper-left dropdown **before** placing; each recipient colour-coded; new fields belong to the first/selected recipient by default — a documented catch. Alignment/justification tools exist **[transcript summary]**; explicit snap-to-guide behaviour **unverified**.
- Auto-placement: AutoPlace anchor tags (field placed wherever defined anchor text appears), PDF form-field auto-tagging, and AI field suggestions in Agreement Template Builder (from Feb 2026, initially US English per third-party comparison).
- Templates save documents, fields, routing/settings; shared from Standard, locked templates on Business Pro. Bulk send Business Pro+ (CSV recipients, can populate role/field data). PowerForms/Web Forms self-service links on Business Pro.

### Preview before signing
- Sender: Preview steps through **each recipient's view**, switchable per recipient, before Send; older guides show desktop/tablet/mobile preview toggle. **[video-adjacent guides + help/docs]**
- Signer: scroll full document, right-hand page thumbnails, yellow **Start** tag jumps to first required field, Next/tag moves field-to-field, **Finish** enabled only when required fields complete. Zoom controls / explicit % progress bar **unverified** — guidance is tag-based.

### Taking signatures
- First signature field opens **Adopt Your Signature**: confirm/edit name + initials (pre-filled from sender-typed name — misspellings propagate), then **Select Style** (typed handwriting font), **Draw** (mouse/trackpad/finger/stylus), or **Upload** image; **Adopt and Sign**. Later fields then apply in one click. **[video support page + help/docs]** https://support.docusign.com/s/articles/Sign-Adopt-Your-Signature
- Sender/admin can restrict Draw/Upload or require fresh capture per field. Saved signature/initials reused across envelopes via profile.
- Consent: checkbox "**I agree to use electronic records and signatures**" + Continue, under Electronic Record and Signature Disclosure (ERSD), admin-customisable.
- Mobile: email/SMS/WhatsApp invite, tap Review Document, draw with finger; mobile-web guided button is **Next** (upper right) rather than desktop's yellow Start tag (left). In-person: In-Person Signer role, host facilitates on shared device.
- Hovering an applied signature shows a signature ID card (who/when) — a trust detail most peers lack. [help/docs]

### Signer experience
- Email/SMS/WhatsApp secure **Review Document** link; no account needed. Optional gates: access code, SMS/phone one-time code, knowledge-based or government-ID verification.
- ERSD consent → Start tag → guided fields → Adopt and Sign → Finish. **Other Actions**: Finish Later, Print & Sign, Assign to Someone Else (delegate, revokes original), Decline to Sign with reason — sender-setting dependent.
- Completion: confirmation with Download/Print; completed copy emailed; if others still signing, signer's part completes while envelope stays in progress.

### Status and follow-up
- States: waiting/in process, completed, declined, voided (sent/delivered/viewed in history).
- Automated reminders off by default; sender sets first send + frequency; manual resend. Expiry default 120 days, configurable, optional warning email; expired = Voided, recipients locked out.
- Envelope History timeline + downloadable **Certificate of Completion** PDF (envelope ID, sender/subject, page/signature/initial counts, signer IP, signature image, sent/viewed/consented/signed timestamps, disclosure accepted).
- Downloads: combined PDF, separate documents, and/or certificate separately.

### Mobile and accessibility
- Responsive signing converts document to HTML with toggle back; DocuSign itself notes responsive mode had not been recently assessed and cannot be considered WCAG 2.2 AA, recommending normal rendering + Screen Reader Mode. Accessibility hub commits to WCAG 2.2 AA / Section 508; VPATs published for Signing, Sending, iOS. https://www.docusign.com/accessibility

### Pricing (one line)
Per-seat + envelope allowance, no free sending plan: Personal $10/mo annual-upfront (1 user, 5 envelopes/mo), Standard $25/user/mo, Business Pro $40/user/mo (100 envelopes/user/year annual); signers free. USD, page updated Oct 2026. https://www.docusign.com/blog/docusign-plans-and-pricing

### Videos cited
- "How to Use Docusign: Step-by-Step Tutorial Demo" — https://www.youtube.com/watch?v=9mTmwR2ZUSc **[video chapters]**
- "Docusign eSignature: How to Send an Envelope" (1:37) — https://www.youtube.com/watch?v=U34J915Xmqg **[video description]**
- "Sign a Document with Docusign" (1:09, 11 Apr 2024, support-hosted; exact YouTube URL unverified) — https://support.docusign.com/s/articles/Sign-Adopt-Your-Signature
- "Docusign eSignature: How to Send an Envelope Using a Template" (1:48) — https://www.youtube.com/watch?v=ggM3TyvgJs8
- "Docusign eSignature: How to Use the Drawing Field" — https://www.youtube.com/watch?v=yUVl572wTtM
- Teaching design itself is a pattern: 1–2 minute single-task videos grouped by role (Signer/Sender/Template Creator/Admin). https://partners.docusign.com/s/article/DocuSign-eSignature-Fundamentals
- Instagram: no useful official UI reel found.

---

## 2. Dropbox Sign (HelloSign)

### Sender flow
- Linear wizard: Sign documents → select/upload file(s) → Next → signer names/emails → Next → drag fields in editor → Next → CC, subject/message, optional expiry → Send for signature. Up to 20 signers/request; Free capped at 3 signers/document. Signing order optional; CCs get notifications + completed copy. https://help.dropbox.com/share/how-to-send-a-dropbox-sign-signature-request
- Friction: recipients entered before field placement (fixes need reassignment/edit); expiry only for English users on paid plans, >24h and within 90 days; HIPAA mode removes editable title/message; attachments, in-person, advanced fields, reassignment are plan-gated.

### Field placement
- Three-zone editor **[help/docs]**: left field palette (+ thumbnails), centre canvas, right properties on selection (Assigned To, required/optional, name; conditional logic/validation/masking on higher plans); top bar zoom, undo/redo, copy/paste fields, keyboard shortcuts. https://help.dropbox.com/view-edit/dropbox-sign-editor
- Standard fields (all plans): Signature, Initials, Sign date, Textbox, Checkbox. Advanced/premium: Dropdown, Radio, Clickable links, Conditional logic, regex validation, Masked fields. Auto-fill Name/Email/Company/Title/Date Signed from signer profile. https://help.dropbox.com/view-edit/signer-fields-dropbox-sign
- Attachment is **not** a placeable field: sender requests up to 5 attachments per signer (required/optional), signer uploads at end; Standard/Premium. Formula field: **not found/unverified**.
- Assignment via per-field **Assigned To**; required by default; fields colour-differentiated per signer. Guardrail: each signer needs at least one non-date field before continuing.
- Alignment: multi-select by drag box, alignment buttons in right sidebar; single-field snap guides **unverified**.
- **AI Auto-place Fields** (beta): detects text-field locations, places/aligns/sizes them, can place Date Signed from a date label; radio/dropdown/checkbox unsupported; 10 pages/run; limited availability; explicit "review required, may be inaccurate" warning. https://help.dropbox.com/create-upload/how-to-create-and-save-signatures/use-ai-auto-place-fields-dropbox-sign
- Templates store document, roles, fields, merge fields; template links for self-serve signing. Bulk send Standard+ (100-recipient cap **unverified** from official pages).

### Preview before signing
- Sender: **Preview** button shows signer view; template preview has dropdown to choose signer's view incl. Form View; web-only. https://help.dropbox.com/view-edit/dropbox-sign-editor
- Signer: full document, **Get Started**, Download original, required-field counter top-left, red asterisks, **Next** through every field incl. optional. Missed required → red banner, button relabels **Next req.**, red box on field. Completion → green banner + **Continue**. This morphing single primary button (Get Started → Next → Next req. → Continue → I Agree) is the richest guided-tour pattern in this audit. https://help.dropbox.com/share/dropbox-sign-signing-experience
- Signer thumbnail navigation/zoom **unverified**. Mobile **Form View**: fields-only structured completion, toggle to full document, full document shown before signing; sender must enable per request/template.

### Taking signatures
- Signature Creator: **draw, type, upload photo, or smartphone camera** handoff (distinctive). Updated modal tabs Draw / Type / Upload / Saved; saved signatures browsed one at a time with arrows + count.
- Saved signatures: account users, Free up to 5; shared-login risk explicitly warned. Admin can restrict signature types (saved signatures bypass the restriction). Type font changeable; exact font list **unverified**. Initials separate field type.
- Final step: document review + Terms of Service + **I Agree**; exact e-records consent wording **unverified**. Edit link to go back before final agreement.
- Mobile browser signing incl. Form View; decline is mobile-web only, not in app. In-person: Standard/Premium, template-link based, single-signer only, iPad/tablet, internet required — more cumbersome than handing over a sent document.

### Signer experience
- Email **Review & Sign**, no account needed. Optional access code (case-sensitive, limited attempts) or SMS one-time code.
- Decline via ellipsis menu, reason required, clears entered data, cannot return. Delegate/reassign if enabled (Premium per one article): new signer name/email + reason, all parties emailed.
- Completion: confirmation page; final PDF emailed (or link if PDF-copy off); CCs get completed copy.

### Status and follow-up
- Documents page hub; manual reminders from more-options; automatic reminders day 3 and day 7; notifications for sent/signed/opened/daily outstanding summary. Exact user-facing state labels only partly verified ("Out for signature", "Completed" in admin reporting).
- Audit trail returned with signed PDF incl. on Free (self-signed "Just Me" has none); cannot be turned off; team plans can separate into second PDF on download (recipients still get merged PDF).
- Downloads: PDF, CSV of response data (emailed ZIP), signed documents (emailed ZIP).

### Mobile and accessibility
- Strengths: no-account browser signing, Form View, camera signature capture, saved signatures. Friction: Form View sender-enabled, decline not in app, template preview web-only.
- Published VPAT (Dec 2024) for WCAG 2.0/2.1/2.2 A/AA with partial-support issues recorded (logo alt-text, some screen-reader descriptions, no skip-to-content) — documented effort, not full conformance. https://aem.dropbox.com/cms/content/dam/dropbox/warp/en-us/accessibility/VPATDropboxSign.pdf

### Pricing (one line)
Per-seat: Free 3 requests/month + unlimited self-sign; Essentials $15/mo yearly ($20 monthly) 1 user; Standard $25/user/mo yearly ($30 monthly) 2+ users; Premium custom; paid = unlimited requests. Read 9 Nov 2026 via secondary source; free limit confirmed in help. https://help.dropbox.com/plans/dropbox-sign-free-plan

### Videos cited
- "Sign Documents in Dropbox with Dropbox Sign" — https://www.youtube.com/watch?v=jg1uvbIyZHA **[video description]** (end-to-end inside Dropbox, less palette detail)
- Official Dropbox Tutorials playlist, Dropbox Sign section (titles incl. "How to Send and Track Documents Online", "How to Sign Documents Using Dropbox Sign", "Creating a Template with Dropbox Sign"; individual URLs/dates not exposed — unverified) — http://www.youtube.com/playlist?list=PLr5Dz0J1etmpYZfp6jXU8DWL3wOTSgrNl
- "What is Dropbox Sign?" Dropbox Learn — https://learn.dropbox.com/video-library/what-is-dropbox-sign **[transcript]** confirms upload → signers → fields → send; signer "guided through every field step by step", type/draw/upload, no account.
- Instagram: no useful official UI reel found.

---

## 3. Adobe Acrobat Sign

Note: Adobe has classic and "new" experiences; new send experience "does not yet match full functionality of classic", and new recipient experience (18 Nov 2026) lists file attachment, stamp, image, payment, conditional and calculated fields as unsupported. Two overlapping surfaces: Acrobat (desktop/web) "Request e-signatures" and standalone Acrobat Sign web app.

### Sender flow
- New experience, four phases: 1) Add files, 2) Agreement details/settings, 3) Recipients/signature cycle, 4) Authoring (Preview & add fields) → Save draft or Send. https://helpx.adobe.com/sign/web/using/sending/request-signatures-from-others/new.html
- Multiple files combined into one PDF in list order (drag to reorder); agreement name defaults from first filename = email subject; global message up to 10,000 chars. In-flow settings: deadline, reminder frequency, password for final PDF, recipient language, restricted access — many admin-locked defaults.
- Recipients: email (+ optional name), role, email/SMS delivery (premium), per-recipient authentication, private message, allowed signature types; Myself/Individual/Group/Electronic Seal/CC; sequential vs parallel, reorder arrows. Roles across help: Signer, Approver, Acceptor, Form Filler, Certified Recipient, Delegator variants, CC.
- Acrobat surface **[transcript]**: recipients first (Add recipients window, + to add/CC), then Prepare document, then separate Review & send screen (agreement name, message, reminder frequency right side, default "Every week"). "Send documents for electronic signature" https://www.adobe.com/au/learn/acrobat/web/send-documents-for-electronic-signature ; "Send a contract for e-signature in Acrobat" https://www.adobe.com/uk/learn/acrobat/web/send-contract-for-e-signature
- Friction (inference): changing group discards all configuration; admin defaults shape the UI; two surfaces + classic/new inconsistency.

### Field placement
- Authoring: select recipient dropdown (top-left), click-to-place or drag-drop from left panel (new) / right-rail tabs (classic: Signature Fields, Signer Info, Data, More, Stamps); move/resize, context menu changes type/recipient. Multi-select align (vertical/horizontal/size-match) in classic guide.
- Field types: Electronic Signature, Digital Signature (certificate), Initials, Signature Block (signature+email±title/company), Stamp; Name, Email, Company, Title, Date of signing, Date; Text (only multiline), Number, Checkbox/group, Radio, Dropdown; Image, File Attachment (25 pages/5 MB), Hyperlink; calculated/formula + regex as Text properties. https://helpx.adobe.com/sign/web/form-field-authors/form-field-reference/field-types0.html
- Colour coding per recipient: colour dot in recipient list, selected recipient frame + palette adopt colour, selecting recipient highlights their fields. Snap guides **unverified**.
- **Auto-detection differentiator [transcript]**: in Acrobat Prepare, hover the document and the cursor morphs (signature icon over "Client Signature", calendar over "Date"); click to confirm, adjust type/Required/date format. No palette step in that demo. Standalone authoring also "automatically attempts to detect fields" — with prominent caveats: auto-placed fields default to Text and first recipient, needing cleanup.
- Text tags in source docs (`{{Sig_es_:signer1:signature}}`), PDF form-field detection. Library templates, save-as-template in bulk send. Bulk: Acrobat Pro (manual ≤50) / Sign Solutions CSV ≤1,000 child agreements, each independent with own audit report.

### Preview before signing
- Sender: "Preview & add fields" authoring view; "Send now" bypasses if template trusted. Distinct preview-as-signer **not verified** in new-experience help.
- Signer: native PDF rendering, search, right-pane thumbnails, pagination, zoom/fit; **required-fields-remaining counter** with prev/next arrows; Tab advances reading order; "clear visual progress indicators", pulsing Submit. Red asterisks on required fields.

### Taking signatures
- Click field → panel: **Type** (script font, style choices), **Draw**, **Image** upload (BMP/PNG/GIF/JPG), **Mobile** capture (SMS link to phone signature pad). **Apply** places it; final **Click to Sign / Submit** is a separate explicit commit — apply ≠ signing. **[transcript + help/docs]** "Fill and sign a PDF form" https://www.adobe.com/learn/acrobat/web/fill-sign-pdf-form
- Fill & Sign modal **[transcript]**: typed name in script with "choose a different style", applied signature rides in loaded cursor (hover and drop), scale/reposition after placement, saved copy draggable again.
- Initials similar; saved for reuse if signed in; guest reuse **unverified**. Sender/group can limit allowed types per recipient.
- Consent: landing "gate" overlay, Terms/legal notices accepted before interacting, document greyed behind; exact checkbox wording **unverified**.
- In-person: mobile app "Get Signature in Person" (hand over, verify email, draw, Finish; first signer only) and web In-Person Signer hosted role (Solutions/Government, admin-enabled).

### Signer experience
- Email sender-name-first subject, branded, **Review and sign**; no sign-up. Authentication: email-only default, email OTP, sender password, phone SMS/voice 6-digit (10-min), KBA (US), government ID + selfie, federated IdP; failed-auth thresholds can auto-cancel.
- Terms gate → guided fields (own fields only) → Apply → Click to Sign/Submit. Options menu: Decline (cancels agreement), Delegate, Clear data, View history, language switcher, Download PDF.
- Completion: signed document auto-sent to signer + sender ("Signed and Filed"), audit report attachable by admin setting.

### Status and follow-up
- Manage filters: All, In Progress, Waiting for You, Completed, Drafts, Templates, Canceled, Expired; detail pane status/expiration/per-recipient activity; cancel with reason, reminders, share draft.
- Reminders cyclic (daily/weekly/business-day/every-other/third/fifth) + ad-hoc; daily reminders live 10 days, others 60. Expiry: sender/group deadline, auto-expire locks signing; hard 365-day in-progress expiry unmodifiable.
- **Audit Report** PDF (Interim in-flight, Final at terminal state), GMT-standardised, transaction ID; appendable to completion email/downloads. Bulk downloads: PDF, form-field CSV, error/activity reports.

### Mobile and accessibility
- New recipient experience on Acrobat PDF viewer: native rendering preserves tag structure for screen readers, announces zoom/page/processing, correct Tab order. **Liquid Mode** reflow for single-HTML agreements only (no JS, text-tag fields), toggle Liquid/PDF — not general PDF reflow.
- ACR/VPAT Dec 2024, WCAG 2.2 A/AA, Section 508, EN 301 549. https://www.adobe.com/accessibility/compliance/acrobat-sign-2024-acr.html

### Pricing (one line)
Bundled in Acrobat per-license plans, standalone Sign Solutions quote-only: Standard $14.99/mo, Pro $19.99/mo individual annual-billed-monthly (bulk/templates/web forms), teams $16.99/$23.99 per license/mo; no free sending plan; Sign Solutions licences ~150 transactions/user/year. USD, checked Nov 2026 (secondary).

### Videos cited
- "Send documents for electronic signature" (Adobe Learn) — https://www.adobe.com/au/learn/acrobat/web/send-documents-for-electronic-signature **[transcript]**
- "Send a contract for e-signature in Acrobat" (Adobe Learn) — https://www.adobe.com/uk/learn/acrobat/web/send-contract-for-e-signature **[transcript]**
- "Fill and sign a PDF form" (Adobe Learn, ~4.5 min) — https://www.adobe.com/learn/acrobat/web/fill-sign-pdf-form **[transcript]**
- "Adobe Acrobat Sign 101: Getting Started" webinar (43 min, description only) — https://business.adobe.com/resources/webinars/adobe-acrobat-sign-101-getting-started.html
- Embedded classic-environment video in HelpX (title/length unverified, fetch 429) — https://helpx.adobe.com/au/sign/using/send-document-for-signature.html
- Instagram: no useful official UI reel found.

---

## 4. PandaDoc

PandaDoc is a document builder plus signing, not just upload-and-sign. Classic and redesigned ("new") experiences coexist in help, so flows differ by rollout.

### Sender flow
- Start from template, blank document, or uploaded PDF → add recipients/roles → add fields → Send. Short guide: Create Document → template/upload/blank → recipients → drag fields and assign → send. https://www.pandadoc.com/recipes/send-doc-fast/
- New experience separates writing (editor) from setup tasks one step at a time with document preview beside; right sidebar narrowed to fillable fields + recipients; File/Edit/Insert/View/Format menus for the rest. https://support.pandadoc.com/en/articles/18515687-welcome-to-the-new-document-creation-experience
- Recipient-first assignment promoted: choose recipient, add all their fields (auto-assigned, colour-coded); Manage recipients/order/forwarding from top bar; final Send screen allows recipient/settings changes.
- Friction: templates, roles, variables, pricing tables, approvals, payments, content blocks surround the signing task. Cannot send until all fields assigned; recipient with no fields silently becomes CC (elegant, can surprise).

### Field placement
- Right-hand Content/Fields panel (mirror image of Dropbox Sign's left palette); select role/recipient under "Fillable fields for", click or drag-and-drop. **[help/docs + video transcript summary]**
- Field types: Text, Signature, Initials, Date, Checkbox, Radio, Dropdown, Billing details (Stripe), Collect files, Stamp. Collect files = attachment field (jpg/png/gif/mp4/zip/docx/pdf/xlsx/csv/pptx ≤50 MB, required/optional, not on Free eSign). https://support.pandadoc.com/en/articles/15030605-fields-classic-experience
- Formula: no general signer formula field verified; formula columns only in Quote builder beta (Enterprise, arithmetic only). Pricing tables auto-calculate (quote logic, not a fillable field).
- Required/optional per field (signature defaults required, can uncheck); text multiline auto-expanding; masking (text/date/dropdown); linked fields replicate repeated data; conditional fields Business/Enterprise.
- **Auto-snapping while dragging** (hold Cmd/Ctrl to disable) — explicitly documented, unlike DocuSign/Adobe. Multi-select, duplicate, copy/cut/paste, corner-dot resize, next field inherits resized size.
- Auto-placement, deterministic: PDF form fields converted via "Place fields" (default not required; radio/image/barcode not converted); curly-brace field tags `{signature______}` in uploaded PDFs parsed and suggested. AI detection on flat PDFs **unverified** from official help.
- Templates carry roles, fields, variables, setup tasks; content library/variables/pricing tables. Bulk send Business/Enterprise + usage credits: template + generated CSV, upload, fix red errors, review, send; dated folder output, email confirmation.

### Preview before signing
- Sender: persistent preview beside setup steps; post-send preview/summary (viewed status, copy link, reminder, expiry) without reopening editor. Distinct per-recipient preview-as-signer **unverified**.
- Signer: full document, review first, **Start** jumps to fields; required red, optional grey; **Next** (left) appears once typing in a required field, moves to next required (skips optional). Comments panel right — signer can ask sender questions, email notification. No explicit remaining-count/progress bar verified; signer page nav/zoom **unverified**.

### Taking signatures
- **Draw, Type, Upload image**; initials Draw/Type only. Workspace can enable/disable types (Settings → Recipient experience).
- Documented failure mode: Type tab pre-fills recipient name, but if contact lacks full name it pre-fills **email**, which recipients must delete/retype. Font choices/count **unverified**; saved-signature reuse for no-account recipients **unverified**.
- Initials can sit in header/footer repeating every page. Optional eSign disclosure gate before viewing/signing; default wording **unverified**.
- Mobile app create/track/approve/negotiate/eSign; browser signing no account. In-person Business/Enterprise: mobile app/browser, select recipient, pass device, Start signing, Finish, next signer; no email/phone needed for signer, but certificate shows host name/email; ID verification unsupported in person.

### Signer experience
- Email **Open the document** or shared link (text/messenger); no account. Identity verification (Business/Enterprise): passcode, SMS/email OTP, KBA (US), government ID + biometric selfie; before opening or before signing; ID check $2/attempt.
- Review → Start → red/grey fields → Next → signature boxes → **Finish** (top) → Completed or next signer. Decline via Other actions: document Declined, inaccessible to all recipients, notifications stop. Forward (if enabled): review forwarding or signature forwarding (new signer on certificate, sender notified).
- Download PDF top-right; completed-copy email link unless workspace disables. Optional promotional completion window ("All set!…") upselling PandaDoc signup — friction/dark-pattern risk if left on.

### Status and follow-up
- Dashboard: Drafts, Actions required, Waiting for others (Sent, Viewed, Suggest edits, Waiting for payment, To approve), Finalized (completed/paid/declined/expired). Document summary: status, per-recipient states, reminders, timestamped activity log incl. delivery failures, engagement data, download/print/archive/convert-to-template (Business/Enterprise per article).
- Auto-reminders at template/document level, configurable first send + cadence, cap 10/recipient/document. Expiry voids + removes access, optional 1-day warning; Starter default 60 days unchangeable, Business/Enterprise customisable.
- Audit trail top-right on sent document (creation/sending/completion, viewing/signing/approval, payment, recipient changes, verification attempts). Signature certificate appended to PDF on completion. Downloads: PDF, print, completed-copy email with optional PDF attachment.

### Mobile and accessibility
- App + browser signing, in-person handover, recipient view in 16 languages. No Form-View-style fields-only mobile mode found (**unverified absence**).
- Accessibility statement found covers marketing website (AudioEye, WCAG 2.2 AA target), **not** the signer/editor app; app VPAT **unverified**. Required-vs-optional by red/grey colour needs non-colour redundancy — whether labels/icons also distinguish is **unverified**.

### Pricing (one line)
Per-seat + usage credits: Free 5 docs/month; Starter $19/seat/mo yearly ($35 monthly); Business $49/seat/mo yearly ($65 monthly); Enterprise per-seat or per-document quote; API/forms/bulk consume credits, overage up to $5/document. Fetched 13 Dec 2026. https://www.pandadoc.com/lp/pricing/

### Videos cited
- "How to Use PandaDoc - Demo for Free Trial Users" (~11:26, 29 Jun 2023) — https://youtu.be/8Kz80Du2v4w **[third-party transcript summary — unverified]**; proposal-template builder walkthrough, fields ~6:20, reminders/expiry, delivery email/link/in-person.
- "How to request + capture eSignatures [Demo of PandaDoc]" — https://www.youtube.com/watch?v=DVSWyEmFN0E **[video chapters]**: 00:20 upload & add eSignature, 01:48 recipient eSigns, 03:05 signing order. Most HankoSign-comparable demo.
- "Top 6 ways to create an electronic signature (for free)", PandaDoc segment 3:50 — https://www.youtube.com/watch?v=9ZflXmRwEuY **[video chapters]**
- Channel titles "How to eSign with PandaDoc (for beginners)" / "How to create a PandaDoc template (for beginners)" confirmed, URLs not retrieved — unverified.
- Instagram: official @pandadochq reel https://www.instagram.com/reel/DSDixf1E6IT/ — compliance promo, signing/certificate fragments, not editor/palette. **[search summary — unverified frame-by-frame]**

---

## 5. SignNow

### Sender flow
- Dashboard **+Create** → one-off Document or reusable Template; multiple files combined into one package; PDF/Word/Excel/PowerPoint/OpenDocument/RTF/XML/images ≤50 MB; upload lands directly in edit mode. https://helpcenter.signnow.com/en/articles/13149477-send-a-document-for-signature
- Recipients before fields: roles signer/approver/viewer, CC, then Save and Continue to fields; signer with no fields = viewer. Prepare fields, optional sender sections via **Me (Fill Out Now)**, preview, Continue to separate **Invite Page** (emails, message, settings; SMS/Bulk Invite/Invite Links plan-gated). Simultaneous or sequential (same step together).
- Friction: dense — document-vs-template choice, roles, assignment, preview, separate invite screen; plan gating changes visible workflow.

### Field placement
- Left toolbar; **drag-and-drop or click-field-then-click-to-place**; right-side settings panel (recipient, required/optional, validation, labels/defaults, permitted signature methods). Classic three-zone editor. https://www.signnow.com/help/add-edit-fields
- Field types: Signature, initials, text, date/time, checkbox, radio group, dropdown, attachment request, stamp, calculated/formula, hyperlink; sender-side variants too.
- Recipient colour coding in editor: one help summary says switching recipients shows fields colour-coded; video research could **not verify** editor colour coding from descriptions/help text — treat as **unverified**. In signer session, colour = requirement state (required red, optional grey).
- Semi-transparent field boxes (underlying lines visible); optional **Field Snapping** with horizontal/vertical alignment guides; keyboard shortcuts (copy/paste/duplicate/create/tab/undo/redo/zoom).
- Auto-placement: native PDF fillable fields detected (Add Fields/Skip prompt); **Magic Fields** detect likely name/date/signature (size reportedly fixed, checkbox/radio/attachment unrecognised); anchor tags `/s1/`. Conditional fields; calculated fields with formulas/rounding/currency/cross-page refs; Smart Fields prefill from CSV/CRM.
- Templates: upload as template, convert document, unassigned roles for send-time entry. Bulk Invite separate copies, manual or CSV addresses; Invite Links/QR self-service.

### Preview before signing
- **Open Preview** = mock signing session; switch recipients **and desktop/mobile layouts**; **Preview Completed Document** tab shows filled result. Most complete pre-send check in this audit. "Back to Editing" top-left.
- Signer: guided signing highlights next required field, inline validation, final review. Exact progress-bar presentation, signer zoom/thumbnails **unverified**.

### Taking signatures
- Draw, type, upload; sender/admin can restrict per field or workspace (e.g. draw-only). Multiple saved signatures/initials/stamps with default; workspace can block saving or auto-apply first signature to matching fields. Initials separate + saved.
- Mobile draw styles pen/pencil, black/blue/grey; photo upload. Exact modal tab labels **unverified** from video frames. Consent: default Electronic Record and Signature Disclosure template + workspace toggle; exact signer wording **unverified**.
- Native iOS/Android; **Kiosk mode** one-device high-throughput in-person signing (plan-dependent).

### Signer experience
- Email/SMS/link invite, browser or app; SMS recipients get explicit consent screen before content. Authentication by plan/config: email verification, access password/code, SMS OTP, 2FA, stronger identity proofing.
- Welcome/consent pop-up states required + optional field counts before starting; **Guide Me** leads sequentially, **orange arrow** points to next field, progress indicators update; Tab (desktop), arrows/Next (mobile), direct tap still allowed; order left-to-right/top-to-bottom, required-only by default (optional includable); missed fields restart guide. **Finish/Done** and **Decline** (reason) top-right; decline can be hidden by admin. Save-progress draft, resume from invite link (not generic links). Free-form signing (signer adds own fields) not on mobile web.
- Delegate: "addressee assigns signer" marketed; exact signer UI/availability **unverified** from help. Completion: Signed under My Documents/Completed; sender emailed signed copy unless >9.5 MB; CCs get completed copy.

### Status and follow-up
- Waiting for Others, Signed, Completed, Quick Access folders. Auto-reminders + expiry on Invite Page (example "Expires in: 30 Days"); exact intervals by plan **unverified**.
- Document History: append-only tamper-evident log (viewed, authenticated, signed, declined, reminder, resent, completed; role, email, timestamps, IP). Download signed document with history attached as final page; visible signature stamp (name, email, timestamp, document ID); certificate inspectable in Acrobat.

### Mobile and accessibility
- Native apps (send, sign, saved signatures, in-person/kiosk, scan-to-create, claimed offline prep/signing); workspace can force app/browser/choice. Editor keyboard shortcuts/tabbing/zoom documented. WCAG/Section 508 features claimed on marketing page; current VPAT/exact level **unverified**.

### Pricing (one line)
Not per-seat: unlimited users, metered invites — Business $8/mo, Business Premium $15/mo, Enterprise $30/mo billed annually incl. 100 invites/year/account (monthly billing 10 invites/mo); Site License from $1.50/invite; 7-day trial, no permanent free plan. Note: some Dec 2026 third-party checks show Premium $20/mo — confirm checkout. https://blog.signnow.com/signnow-pricing/

### Videos cited
- Official channel https://www.youtube.com/channel/UCap5EPWIJNTDtNQEofyg0Hg — task-split tutorials listed ~2 years ago: "Getting Started with SignNow", "How to Send Documents for Signature in SignNow", "How to Electronically Sign a Document", "How To Add Fillable Fields To a Document" (individual URLs/durations not returned — not invented). **[channel listing]**
- "Welcome to SignNow" — https://www.youtube.com/watch?v=TakjjVP6gSY **[video description]** (marketing-led)
- "Speed up document workflows with SignNow" — https://www.youtube.com/watch?v=QqA5iMH8dv0 **[video description]** (minimal UI evidence)
- "eStamp Your Documents Online" — https://www.youtube.com/watch?v=jAI39zW7p3E **[channel listing + description]**
- Instagram: no useful official UI reel found.

---

## 6. Documenso (open-source — closest peer)

### Sender flow
- Documents → **Upload Document** (select/drag PDF) → straight into editor. **PDF only**, ≤50 MB (configurable self-hosted), up to 5 documents at once standard plans. https://docs.documenso.com/docs/users/getting-started/send-first-document
- **+ Add Signer**: name/email, role Signer/Approver/Viewer/CC (Assistant prefills for others in fuller model); optional signing order (parallel default; sequential positions/groups). **Add Fields**: select recipient in sidebar, drag fields on. Every signer must have ≥1 signature field or send is blocked.
- **Send Document** or Preview → review → Email distribution or **None** (manual signing links), customise subject/message/reply-to → Draft becomes Pending.
- Friction: shorter/more linear than SignNow; PDF-only needs conversion elsewhere; mandatory signature field prevents informational "signer" sends (change role instead).

### Field placement
- Palette: Signature, initials, auto-filled name/email/date, text, number, radio, checkbox, dropdown. **No attachment-request or formula field** in official list. https://docs.documenso.com/docs/concepts/field-types
- Drag from palette, drag to reposition, corner-handle resize, click for properties (required/read-only, label, font size, placeholder, default, char limit, numeric min/max/format, options, checkbox/radio layout), auto-save. Fields **snap** for alignment (visible smart guides/grid **unspecified**).
- **Recipient colour coding is explicit and central**: fields colour-coded by recipient, selecting recipient highlights theirs, reassigning in properties recolours instantly. https://docs.documenso.com/docs/users/documents/add-fields
- Auto-placement: PDF placeholders `{{signature, r1}}` detected on upload, converted to assigned fields, placeholder recipients created. **Detect with AI**: proposes recipients + signature/date/text locations page-by-page for review; org/team/infra gated; self-hosting needs AI provider configured.
- Templates store PDF, roles, fields, settings; use = fill recipients/prefills, email or manual links. **Direct Links**: template as signing URL/QR for a role, self-service without knowing email. **Bulk send** from template via CSV, one document per row.
- Friction: no attachment/stamp/hyperlink/conditional/formula in documented set; sender attachments separate from signer uploads.

### Preview before signing
- Sender: Preview/review section before Send; recipient-view switching or desktop/mobile mock session **unverified** (weaker than SignNow/Dropbox Sign here).
- Signer: unique link, full document, own fields highlighted. Third-party hands-on: left "Sign Document" panel (name prefilled, signature pad, fields-remaining count, Download PDF, Reject), **Next Field** scrolls, signature field "Click to insert field", primary becomes **Complete**, then "Are you sure?" consent dialog with disclosure link → Sign. Exact UI **third-party verified only**. Signer zoom/thumbnails **unverified**.

### Taking signatures
- Draw (mouse/touch), type + font style, upload image; settings can restrict methods. Account default profile signature (draw/type/upload), per-document override without changing default; embedded signing can retain non-account signature with client user ID (Platform). Initials field, sans/handwriting font family setting, derive from name.
- Consent: active interaction + clear electronic-signing notice + affirmative action documented; exact cloud wording **unverified**.
- Browser-based, touchscreen draw; no native app found. Direct Links/manual links/QR support walk-in signing; dedicated kiosk **unverified/not documented**.

### Signer experience
- Email: document title, sender/team identity, custom/default message, unique link (active until completion/deletion/expiry); no account by default. Access options: email verification, access code, passkey; require-account/2FA settings; recipient passkey/2FA Enterprise.
- Required fields + validation before submit. Reject must be enabled in settings; rejection → Rejected immediately, others locked out, owner notified, cannot reactivate. Delegate/reassign: **not found/unverified** (Assistant is prefill, not delegation).
- Completion: confirmation + download copy; on full completion signers/approvers/viewers emailed completed document, CCs get first notification with it, owner downloads from dashboard.

### Status and follow-up
- Four states: Draft, Pending, Completed, Rejected; detail page per-recipient status. Manual reminder: actions → Resend, select unsigned, subject prefixed "Reminder:". Automatic reminders in org/team/document settings (defaults 5 days then every 2 days **third-party only**).
- Expiry per recipient, org default 3 months, customisable days/weeks/months/years or never; expired message to recipient, owner notified, audit entry, resend resets clock.
- Completion seals PDF with digital certificate; audit log (creation/sending, viewing/signing, IP, timestamps, auth methods) attachable to document. Separate certificate/audit downloads **third-party reported only**.

### Mobile and accessibility
- Responsive browser signing, no native app. Third-party phone test: whole page scaled to phone width, later-page fields small/hard to tap, offset by bottom bar (fields remaining, Next Field, Complete). Sender mobile placement **unverified**.
- Radix UI primitives (ARIA, keyboard, focus management), visible focus rings, landmarks, associated errors, live regions per code-derived overview; official WCAG/VPAT **unverified**.

### Pricing (one line)
Cloud: Free forever 5 docs/month, ≤10 recipients/doc, no card; Individual $25/mo yearly unlimited docs; Teams $40/mo yearly incl. 5 users then $8/user/mo; Platform $250/mo yearly. Self-host core AGPL-3.0 (Docker/Compose/Railway/Kubernetes/manual; operator provides PostgreSQL, email, signing certificate); Business/Enterprise paid licensing/support. Prices checked 12 Dec 2026 via third-party review of pricing page.

### Videos cited
- "Signing Flow Overview" (official channel; embed https://www.youtube-nocookie.com/embed/9YEttq39xLo; description/chapters/transcript not retrieved, fetch 429) **[third-party index of official video]**
- No other official how-to series found — minimal official video presence vs SignNow/DocuSign.
- Secondary real-UI walkthroughs: "Sign Any Document Digitally Locally for Free - Documenso" (Fahd Mirza, 31 Aug 2024) https://www.youtube-nocookie.com/embed/e1_9uHxFSc4 ; "Documenso: Free Open-source Document Signing Platform" (Elestio) https://www.youtube-nocookie.com/embed/U9yj2fAv-gg **[third-party]**
- Instagram: no official UI reel found; third-party OddLatLong reel https://www.instagram.com/reel/Dbb9Ea9iORL/ reportedly shows editor → send → signer drawn signature. **[third-party search summary]**

---

# Part 2 — HankoSign today (from code)

Server-rendered PHP, one `?page=` route per screen, no JS framework. Core loop is small; much of the repo is trust/ops machinery (seal, SSO, backup, DKIM, SBOM) around a simple signing flow.

## Sender flow
- **Not a wizard.** "New envelope" is one page, three stacked sections (Document / Signers and fields / Options), one "Create envelope" button that sends immediately unless "Save as draft" ticked (`index.php` ~839–865). Drafts get Edit signers / Prepare fields / Review (table + Send) screens (`v3_pages.php` 264–390).
- Files: PDF or `.docx` only (`.doc`/`.docm` rejected helpfully); 1 main + up to 9 extra = **10 documents, 1000 pages**; per-file `max_upload_mb` default **20 MB** (1–200 configurable); PDF structure-checked, docx converted server-side (LibreOffice or pure-PHP with layout caveats).
- Recipients typed as text lines `group | Name | email | role | access code | kind` (`lib.php:953`); max 50 signers UI (100 record layer), duplicate emails rejected, **no contact picker**.
- Kinds: **signer** or **approver** only (approvers approve/decline, no fields); "role" is free-text label; copy recipients separate list (CC equivalent); no viewer role, no notary/witness kind.
- Signing order = group numbers (same group parallel, later groups wait, only active group emailed; early opener sees "Not your turn yet").
- Options: team visibility, deadline 3–90 days (default 30), reminder interval 0–30 days, require emailed OTP, save-as-draft.
- **No message/subject customisation** per envelope or signer. Branding global only (org name, logo, colour, sender name, support email).

## Field placement
- **9 types**: signature, initials, date, name, text, number, checkbox, dropdown, radio (`lib.php:600`). No attachment, formula, stamp, note, payment, auto date-signed. Dropdown/radio options comma-separated; required/optional; server validation.
- **Click-to-place, not drag-from-palette.** New envelope: clicking embedded PDF preview appends a signature field line for signer 1, page 1 only, to a textarea. Prepare (drafts only): signer + type dropdowns, page number input + Previous/Next, click document to place, **drag markers to move, double-click to delete** (`v3_pages.php` ~345–388). The textarea of field lines (`signer#; type; label; page; x%; y%; required; options; doc#`) stays visible and is the source of truth.
- Geometry x/y percent only, **no width/height, no resize**; stamped size fixed per type (drawn signature 45mm, typed Times Italic 16pt). `docs/MAPPING.md:194` confirms.
- Colour coding: markers cycle 4 signer colours (blue/purple/amber/green) by index mod 4, label as marker text; signers beyond 4 reuse colours.
- **No snap, guides, alignment, multi-select, copy/paste, undo, zoom, keyboard placement**; markers plain divs, not focusable.
- Assignment via signer dropdown before clicking, or editing signer number in text line.
- Auto-placement: only a default — no fields given → signature + date auto-placed signer 1 at (10%,78%) and (60%,78%) page 1. No anchor/text-search tags.
- Templates: save envelope as template (roles + fields JSON + **first document only**; extra docs/`doc_index` dropped); "Use template" (line per role) or **"Send to many"** paste rows `Title | Name | Email`, max 100 rows, invalid rows skipped+counted. No CSV upload, header mapping, preview, per-row results.
- Multi-document caveat: fields can target a document via 9th text column, but Prepare previews original only and its save drops `doc_index` — visual placement effectively single-document.

## Preview
- Sender: browser's own PDF viewer embedded (`<embed>`, object URL) with click overlay; Prepare embeds stored PDF with `#page=N`; envelope detail first-page thumbnails + page count + truncated SHA-256. Review is a **table**, not visual signer-view. **No preview-as-signer.**
- Signer: **document not rendered in signing page** — "Open *filename* (PDF)" links open original in new tab (browser viewer nav/zoom varies); plain HTML form below; field labels carry "(document N, page P)" as only location guidance.
- Review → Sign → Done step indicator (Review pre-marked done); **no next-field guidance, no in-document highlighting, no completion percentage**.

## Taking signatures
- Draw: canvas pad 700×160, pointer events, 2.5px round-cap, Clear; PNG data URL validated server-side. Type: plain text input, **no font choices, no live preview**; stamped Times Italic 16pt + "Signed by *name* *timestamp* UTC" caption. One signature applied to every signature field.
- **Upload image: not offered.** Saved signature on Profile (typed/drawn, `v3_pages.php` 583–622) is **stored but never read by sign flow** — reuse does not happen today.
- Initials text field, blank auto-derived ("J.S."), Times Italic 14pt; name/date auto-fill if blank.
- Consent: single checkbox "I agree to use electronic records and signatures for this document." Timestamp stored/audited. No adopt-signature dialog.
- Mobile: responsive, sticky bottom Sign bar 52px, canvas touch via pointer events. **No in-person mode** (copyable signing links shown to sender as fallback; `embed_sign` is alias of sign page).

## Signer experience
- Invite email actually wired: plain text, subject "Please sign: *title*", greeting, link, "no account needed", expiry days (`lib.php:591`). No sender name/branding/access-code warning/deadline date. Richer templates exist in `email_templates.php` but only decline/expiry/completion-to-sender are wired; reminders re-send same plain invitation.
- Access checks in order: per-signer access code (hashed, 10 failures → 15-min lockout) → envelope-wide emailed 6-digit OTP (15-min, throttled resend, same lockout) → optional config-gated SMS/IDV (off default) → optional Part 11 mode (logged-in identity-confirmed account matching signer email, password re-entry, meaning of signature). Token 32-byte random, default 14-day life.
- Consent single checkbox; static "Electronic signatures" info page; no disclosure screen/versioned consent text.
- Guided completion: form fields in placement order, required markers, server error "Please complete: *label*". No field-by-field wizard.
- Decline with optional reason; closes whole envelope, emails sender, webhook. **Delegate/reassign: no** — sender corrects pending signer email, new link issued, old killed. Approvers Approve/Decline.
- Completion: seal-stamp "Thank you, *name*. You have signed *title*." + Download signed PDF/audit certificate if fully complete, else "Waiting for the other signers".
- Copy recipients emailed 14-day download link; sender gets "fully signed" email; **signers not emailed on completion** — must revisit link. No PDF attachments anywhere (link-only).

## Status and follow-up
- States Draft, Waiting, Completed, Declined, Voided, Expired with semantic badges; signer Pending/Signed/Declined (approvers stored "signed", audit "approved"). Dashboard work-queue tiles (Needs attention, Waiting on others, Completed), search title/signer, status filter, "x/y signed", "Waiting on group N: names". No folders/tags/bulk actions.
- Reminders: manual per signer ("Remind / new link" — fresh token, old dies), remind everyone waiting, automatic cron every `reminder_days` active group only.
- Expiry: deadline editable after sending (3–90 days from now); cron flips overdue to Expired, audits, emails owner, webhook; expired cannot revive (copy-to-draft path). Void, copy-to-draft, correct-email, scheduled deletion 14-day grace, retention auto-deletion.
- Audit: full table (when UTC, event, detail, IP) + "Hash chain: intact/BROKEN"; CSV export with prev_hash/hash; events created/invite/viewed/access-code/OTP/consent/signed/declined/reminded/voided/expired/completed.
- Downloads: signed PDF + audit certificate separate (sender, signer via link, copy recipient token, sender-created 14-day links); signed PDF also has audit appendix page appended (partly combined); no ZIP; original downloadable; signed SHA-256 shown.
- Public verify page: upload PDF or paste SHA-256 → match kind, envelope, status, audit-chain, PAdES seal validity/signer certificate with honest self-signed warnings; file hashed, not kept.

## Mobile and accessibility (in code)
- Responsive breakpoints, hamburger grouped nav, scroll-wrapped tables `scope="col"` sticky headers, sticky sign bar. Skip-to-content, landmarks, labelled navs, `aria-current`, dropdowns `aria-expanded`/`aria-haspopup` + Escape/arrows/Home/End + focus return, theme toggle `aria-pressed`, `role="alert"/"status"`, autocomplete attributes, labelled fields. `:focus-visible` rings, 44px tap targets, `prefers-reduced-motion`, `forced-colors`, print stylesheet, dark/light persisted + `prefers-color-scheme`. `docs/UI-DESIGN.md` claims axe-core zero violations landing/dashboard/signing/installer both themes (their claim, not re-verified here).
- Gaps in code: prepare markers/click overlay mouse/touch only (no keyboard placement, overlay aria-label but no interactive role); signature canvas keyboard equivalent only via typing name; colour-coding mitigated only by label text; accessibility page two sentences + contact support.

---

# Part 3 — Comparison table (platform × dimension)

Legend: ● strong/present, ◐ partial/gated, ○ absent/weak, ? unverified. Judgements from public docs/video evidence above, Dec 2026.

| Dimension | DocuSign | Dropbox Sign | Adobe Sign | PandaDoc | SignNow | Documenso | HankoSign |
|---|---|---|---|---|---|---|---|
| Sender flow simplicity | ◐ wizard, jargon | ● linear wizard | ◐ 4 phases, admin-heavy | ◐ builder complexity | ◐ dense, invite page | ● stepped, short | ● one page, text lines |
| Drag-from-palette fields | ● left | ● left | ● left/right by surface | ● right | ● left + click-place | ● palette | ○ click-place only |
| Field types breadth | ● incl. formula/attachment | ◐ advanced gated, no formula found | ● incl. formula/attachment | ● collect-files, no formula | ● incl. formula/attachment | ◐ no attachment/formula | ◐ 9 types, no attachment/formula |
| Recipient colour coding | ● | ● | ● | ● | ? editor unverified | ● explicit | ◐ 4 colours cycle, label text |
| Snap/alignment guides | ? | ◐ align buttons | ◐ align tool classic | ● auto-snap documented | ● snapping guides | ◐ snap, guides unspecified | ○ none |
| Resize fields | ● | ● corner drag | ● | ● corner dots | ● | ● corner handles | ○ fixed size |
| Auto-placement / AI | ● anchor + AI suggestions | ◐ AI beta limited | ● hover-detect + auto-detect | ◐ form-field/tag conversion | ● Magic Fields + anchors | ● placeholders + AI detect | ○ default sig+date only |
| Templates | ● | ● + template links | ● library | ● roles/variables | ● | ● + Direct Links | ◐ first doc only |
| Bulk send | ◐ Business Pro+ CSV | ◐ Standard+ | ◐ Pro/Solutions CSV | ◐ Business+ credits CSV | ◐ Bulk Invite CSV | ● template CSV | ◐ paste rows ≤100, no CSV/preview |
| Sender preview-as-signer | ● per recipient | ● per signer + Form View | ? not verified | ? not verified | ● recipient + device + completed | ◐ review step only | ○ table review only |
| Signer in-document fields | ● thumbnails, Start tag | ● Next, counter, banners | ● counter, thumbnails, zoom | ● Start/Next, red/grey | ● Guide Me orange arrow | ● highlighted, Next Field* | ○ separate tab + form |
| Next-field guidance / progress | ● Start/Next, Finish gated | ● counter, Next req. | ● counter + arrows | ◐ Start/Next, no counter verified | ● Guide Me + counts | ◐ remaining count* | ○ step indicator only |
| Signature draw/type/upload | ● Adopt modal | ● + camera + saved | ● + mobile pad | ● draw/type/upload | ● draw/type/upload | ● draw/type/upload | ◐ draw/type, no upload |
| Type-to-sign fonts/preview | ● style choice | ◐ change font | ● style choice | ? count unverified | ? catalogue unverified | ● font style | ○ no choice/preview |
| Saved signature reuse | ● | ● (Free ≤5) | ◐ signed-in | ? no-account unverified | ● multiple/default | ● profile default | ○ stored, never used |
| Initials | ● adopted | ● field | ● | ● draw/type, header/footer | ● saved | ● derive/font setting | ◐ text, auto-derive |
| Consent/disclosure | ● ERSD checkbox | ◐ Terms + I Agree | ◐ gate overlay | ◐ optional disclosure | ◐ disclosure template/toggle | ◐ notice + confirm* | ◐ single checkbox |
| Access code / OTP / IDV | ● code/SMS/KBA/ID | ◐ code/SMS | ● OTP/password/SMS/KBA/ID | ◐ Business+ incl. ID selfie | ◐ plan-gated | ◐ code/passkey, 2FA Enterprise | ● code + OTP + SMS/IDV gated + Part 11 |
| Decline with reason | ● Other Actions | ● reason required | ● cancels | ● locks all out | ● can be hidden | ◐ must enable | ● optional reason, closes envelope |
| Delegate/reassign | ● assign to someone else | ◐ Premium | ● delegate | ● forward if enabled | ? marketed, UI unverified | ○ not found | ○ sender correct-email only |
| In-person signing | ● role | ◐ Standard+, single signer | ● app + hosted role | ◐ Business+ | ● kiosk mode | ◐ links/QR only | ○ copyable link only |
| Signer completion email/copy | ● | ● PDF/link | ● Signed and Filed | ● link, optional attachment | ● sender copy, CC copy | ● all parties emailed | ◐ sender + CC only, signer not emailed |
| Personal message/subject | ● | ● (HIPAA removes) | ● 10k chars | ● | ● invite page | ● subject/message/reply-to | ○ none |
| Dashboard states | ● | ◐ labels partly verified | ● filters | ● queues + analytics | ◐ folders/statuses | ● 4 states, simple | ● badges + work queues |
| Reminders | ● configurable, off default | ◐ day 3/7 auto | ● cyclic + ad-hoc | ● configurable, cap 10 | ◐ invite config | ● manual + scheduled | ● manual + cron interval |
| Expiry | ● 120d default | ◐ paid English, ≤90d | ● deadline, 365d hard | ◐ Starter 60d fixed | ◐ invite config | ● per recipient, never option | ● 3–90d, editable, cron |
| Audit trail/certificate | ● Certificate of Completion | ● merged/separable | ● Audit Report interim/final | ● trail + certificate | ● History attached, stamp | ● sealed + audit log | ● hash-chain, appendix, certificate, verify-by-hash |
| Mobile signing | ● app + web | ● Form View standout | ● app + web + Liquid | ● app + web | ● native apps + kiosk | ◐ responsive, small fields* | ◐ responsive form + sticky bar |
| Accessibility evidence | ● VPAT, screen-reader mode | ◐ VPAT partial | ● ACR WCAG 2.2 | ? app unverified | ? claim unverified | ◐ Radix, no VPAT verified | ◐ strong code patterns, axe claim unverified here |
| Free tier | ○ trial only | ◐ 3/mo | ○ trial only | ◐ 5 docs/mo | ○ trial only | ● 5/mo + self-host | ● self-hosted, no per-seat/envelope fees |

\* Documenso signer UI details third-party verified only.

---

# Part 4 — HankoSign gap analysis

## Where HankoSign already matches
- **No-account signer link** with layered access checks (access code, emailed OTP, optional SMS/IDV, Part 11) — comparable to or stronger than Dropbox Sign/Documenso defaults; lockouts and hashed codes are serious touches.
- **Signing order** (group numbers = parallel + sequential in one integer) matches Documenso positions and SignNow steps, with less UI.
- **Roles**: signer/approver/copy-recipient covers most small-team cases; approver-without-fields is cleaner than PandaDoc's silent signer→CC conversion.
- **Decline with reason, reminders (manual + cron), editable expiry, void/copy/correct-email** — full follow-up loop present.
- **Evidence/audit**: hash-chained audit table + CSV, audit appendix inside signed PDF, separate certificate, signed SHA-256, public verify-by-hash with honest self-signed warnings. This is stronger and more transparent than most peers' certificate presentation, and unique in this set (verify page).
- **Templates + send-to-many** exist (mechanics weaker, see below).
- **Accessibility code patterns** (skip link, aria menus, focus rings, 44px targets, reduced-motion, forced-colors, dark/light) exceed what could be verified publicly for PandaDoc/SignNow/Documenso apps.
- **Defaults that prevent dead ends**: signature+date auto-placed if no fields, 30-day deadline, copyable links when email unconfigured, hash-bound summary PDF fallback if stamping fails.

## Where HankoSign is weaker (ranked by user impact)
1. **Signer never sees fields on the document.** Every competitor renders the document with highlighted fields and guided Next/Start/Guide Me progression + remaining count. HankoSign opens the PDF in a separate tab and presents a detached form with "(document N, page P)" labels. This is the single biggest experience gap: signers cannot see what they are signing in context, cannot verify field placement, and get no progress feedback.
2. **Field editor is text-line-first.** Click-to-place only, visible textarea as source of truth, no palette drag, no resize (x/y% only), no snap/guides/alignment, no zoom, no property panel, no keyboard placement, 4-colour cycle, Prepare drops multi-document targeting. All six peers have palette + drag + resize + properties; PandaDoc/SignNow document snapping; Documenso is the cleanest model.
3. **No sender preview-as-signer.** DocuSign/Dropbox Sign/SignNow let sender step through each recipient's view (SignNow also device layouts + completed preview). HankoSign Review is a table. Senders cannot catch misplaced fields or wrong-signer assignment visually before sending.
4. **Signature capture is thin.** Draw/type only, no upload, no font choices, no live typed preview, and saved profile signature is stored but never used. Peers: draw/type/upload (+camera/phone pad at Dropbox/Adobe), style choice, adopt-once-then-one-click, saved reuse.
5. **Emails are bare and incomplete.** No personal message/subject, invite lacks sender name/branding/deadline/access-code warning, richer templates unwired, **signers get no completion email**. Every peer personalises invite and emails completed copy to signers.
6. **No delegate/reassign, no in-person mode.** Peers offer signer-initiated reassignment (DocuSign/Dropbox/Adobe/PandaDoc) and host/kiosk signing (SignNow strongest). HankoSign only sender correct-email and copyable links.
7. **No auto-placement assistance.** Anchor tags (DocuSign/SignNow), placeholders (Documenso), form-field conversion (PandaDoc/SignNow/Adobe), hover/AI detection (Adobe/Dropbox/Documenso) all reduce manual tagging. HankoSign has only fixed default placement.
8. **Templates/bulk mechanics.** Template drops extra documents; bulk is paste-rows without CSV upload/header mapping/preview/per-row results. Documenso CSV bulk + Direct Links and SignNow Invite Links/QR are the peer patterns.
9. **Missing field types**: attachment request (DocuSign/Adobe/PandaDoc/SignNow), formula/calculated (DocuSign/Adobe/SignNow), stamp/note. Conditional logic absent (DocuSign/Dropbox/PandaDoc/SignNow).
10. **No contacts/address book, folders/tags, bulk dashboard actions, signer comments/questions** (PandaDoc comments panel), finish-later beyond link reuse (DocuSign/SignNow draft resume).

## Where HankoSign is simpler/better
- **One-page send** vs multi-screen wizards and invite pages; no plan gating anywhere — every feature in code is available to every install, unlike Dropbox/PandaDoc/SignNow where field types, in-person, reassignment and bulk hide behind tiers.
- **Self-hosted, no per-seat/per-envelope metering**; data stays on the operator's hosting. Only Documenso shares this, with heavier infra (PostgreSQL, Docker, certificate) vs PHP shared hosting + cron.
- **Honest fallbacks** (copyable links, hash-bound summary PDF, self-signed warnings on verify) instead of silent failure or upsell walls. No promotional completion screen (PandaDoc), no usage-credit overage (PandaDoc), no envelope allowance anxiety (DocuSign).
- **Group-number routing and approver kind** express common cases with less concept load than Adobe's role matrix or PandaDoc roles/variables/pricing blocks.
- **Verify-by-hash public page** — no peer in this audit offers an equivalent public check.

---

# Part 5 — Prioritised recommendations

Effort key for HankoSign's PHP shared-hosting stack (server-rendered, no build step, cron only): S = days, M = 1–3 weeks, L = month+ / architectural. No recommendation requires a daemon, paid API, or external CDN.

## (a) Quick wins — presentation / small UX

1. **Wire the rich email templates + personal message.** What: use existing `email_templates.php` invitation/reminder/completion templates; add optional sender message + subject fields on New envelope; include sender name, deadline date, access-code warning in invite. Peer: all six personalise invite. Benefit: trust + completion rate; signers know who/why/when. Effort: S (templates already written).
2. **Email signers on completion** with download link (and optionally signed PDF attachment under size cap). Peer: Documenso/Adobe/Dropbox email all parties. Benefit: signers stop hunting old links; fewer support questions. Effort: S.
3. **Typed-signature font choices + live preview.** What: 3–4 bundled/system script-style options rendered live in browser, choice stored and used at stamping (embed a free font server-side for PDF stamp). Peer: DocuSign Select Style, Adobe style choice, Documenso font style. Benefit: typed signing stops looking like a form field. Effort: S–M (font embedding in stamp path is the work).
4. **Use the saved profile signature.** What: prefill draw/type pad from saved signature for logged-in signers; "use saved signature" one-click. Peer: DocuSign/Dropbox/SignNow/Documenso. Benefit: repeat signers sign in seconds; removes stored-but-unused dead feature. Effort: S.
5. **Upload-a-signature tab.** What: image upload with background-trim preview, validated like drawn PNG. Peer: all six. Benefit: people with existing signature images; accessibility alternative to drawing. Effort: S.
6. **Signer progress + required count.** What: sticky bar on sign page "3 required fields left" updating as form completes, required asterisks, missed-field banner linking to first incomplete field (Dropbox Next req. pattern, form-level). Peer: Dropbox Sign/Adobe/Documenso counters. Benefit: guidance without full document rendering. Effort: S.
7. **Field-count guardrail before send.** What: inline checklist on Review — every signer has ≥1 signature field, unassigned/approver fields flagged, jump-to-problem links. Peer: Documenso hard block, Dropbox non-date guardrail, PandaDoc all-assigned rule. Benefit: prevents unsignable envelopes. Effort: S.
8. **Hide the field textarea behind "Advanced"** in Prepare, keep as power-user fallback. Peer: none expose raw field DSL. Benefit: editor stops looking like a config file. Effort: S.
9. **Recipient name chips on markers** (initials + name on hover/selected) and extend colour palette beyond 4 with name pairing. Peer: Documenso colour+identity, Adobe colour dots. Benefit: multi-signer clarity, colour-blind safety. Effort: S.
10. **Completion screen next steps**: download buttons already exist; add "email me a copy" resend + expected timeline when waiting on others ("2 of 3 signed, we'll email you when complete" — once #2 ships). Peer: Documenso completion copy promise. Effort: S.

## (b) Medium builds

11. **In-page signer document rendering with field overlays.** What: render PDF pages as images server-side (or pdf.js bundled locally, no CDN) in sign page, overlay signer's fields at x/y%, click field scrolls/focuses form control and vice versa, Next Field button + remaining count, zoom/fit, page thumbnails. Peer: all six; Documenso bottom bar + SignNow Guide Me are models. Benefit: closes gap #1, the core signing experience. Effort: M–L depending on renderer choice; overlay math reuses existing x/y% geometry. Shared-hosting note: pdf.js client-side avoids server rendering load; bundle locally.
12. **Real field editor: palette drag + resize + properties panel.** What: left palette (9 types), drag-or-click place, corner resize storing w/h%, right properties (recipient, required, label, options), snap guides, zoom, keyboard nudge/delete, undo. Keep text lines as import/export. Peer: Documenso palette/properties, SignNow three-zone + snapping, PandaDoc auto-snap. Benefit: closes gap #2; prepare becomes visual. Effort: M–L (schema adds w/h with defaults for old envelopes; stamp sizing must honour w/h).
13. **Preview as signer (per recipient, desktop/mobile widths).** What: from Review/Prepare, render signer view read-only per recipient using #11 overlay; device width toggle. Peer: SignNow Open Preview, Dropbox per-signer preview, DocuSign recipient preview. Benefit: catch placement/assignment errors pre-send. Effort: M once #11 exists, S–M as static overlay preview before that.
14. **Delegate/reassign by signer.** What: "Assign to someone else" in signer Other-actions: new name/email + reason, old link revoked, all parties emailed, audit events. Peer: DocuSign/Adobe/Dropbox/PandaDoc. Benefit: wrong-recipient recovery without sender round-trip. Effort: M (reuse correct-email link-rotation machinery).
15. **Anchor/placeholder auto-placement.** What: scan PDF text for tags like `{{signature, r1}}` / `/s1/` on upload, propose fields for sender confirmation. Peer: Documenso placeholders, DocuSign AutoPlace, SignNow anchor tags. Benefit: template authors place fields in Word/PDF once. Effort: M (PDF text extraction with positions is the hard part on shared hosting; pure-PHP parser limits apply).
16. **CSV bulk send with preview + per-row results.** What: upload CSV, header mapping, validation preview table, send, results list with per-envelope status links. Peer: Documenso/SignNow/Adobe CSV bulk. Benefit: send-to-many becomes trustworthy at 100 rows. Effort: M.
17. **Template fidelity + Direct Links.** What: templates keep all documents + doc_index; optional public signing link/QR per template role with rate limiting + optional access code. Peer: Documenso Direct Links, SignNow Invite Links, Dropbox template links. Benefit: self-serve signing (waivers, onboarding) without knowing emails. Effort: M (abuse controls are the design work).
18. **Attachment-request field.** What: signer uploads file(s) at signing, stored with envelope, listed on detail/certificate, size/type limits. Peer: PandaDoc Collect files, SignNow/DocuSign/Adobe attachment. Benefit: ID/proof uploads in same flow. Effort: M (storage/retention/virus-scan honesty on shared hosting).
19. **In-person/host signing mode.** What: sender opens envelope, selects signer, hands device over: signer identity confirm (email entry), guided fields, completion returns to host screen without exposing account. Peer: SignNow kiosk, Adobe Get Signature in Person, PandaDoc in-person. Benefit: counter/reception signing. Effort: M (session isolation is the care point).
20. **Contacts + recipient groups.** What: saved contacts picked by typeahead, groups expand to signer lines. Peer: implicit in all SaaS senders. Benefit: kills text-line typing errors. Effort: M.

## (c) Big bets

21. **Full guided signer tour on rendered document** (depends on #11): Start → Next field auto-scroll/zoom to active field (mobile minimum tap target, avoiding Documenso full-page shrink), inline validation, Finish gated until required complete, review-then-commit step (Adobe Apply → Click to Sign separation). Peer: SignNow Guide Me, Dropbox morphing button. Benefit: completion rate + signer confidence, especially mobile. Effort: L.
22. **Formula + conditional fields.** What: calculated fields over number/date inputs, show/hide logic on answers, server-side evaluation at completion. Peer: DocuSign/SignNow formula+conditional, PandaDoc conditional. Benefit: order forms, totals, branching agreements. Effort: L (expression safety, audit of inputs vs outputs).
23. **AI/heuristic field detection.** What: detect signature/date/name lines in flat PDFs and propose fields for review (start heuristic: text labels "Signature:", "Date:", lines; optional BYO-key AI provider like Documenso self-host). Peer: Adobe hover-detect, Dropbox AI Auto-place beta, Documenso Detect with AI, SignNow Magic Fields. Benefit: zero-tagging send for common contracts. Effort: L; keep human confirmation mandatory (all peers warn accuracy).
24. **Signer comments/questions thread.** What: signer asks question in signing page, sender notified, thread on envelope, signing can continue. Peer: PandaDoc comments panel. Benefit: fewer abandoned envelopes over one clause. Effort: M–L (notifications, privacy between signers).
25. **Help content as product**: 1–2 minute task videos/guides grouped by role (Send / Prepare fields / Sign / Templates), linked contextually in UI. Peer: DocuSign role-grouped micro-videos, Adobe Learn transcripts. Benefit: self-serve onboarding, fewer support questions. Effort: M ongoing; start with written guides + screenshots already in repo.

## What not to copy
- Plan-gating core field types/reassignment/in-person (Dropbox/SignNow/PandaDoc) — HankoSign's no-gating is a differentiator.
- Promotional completion upsell (PandaDoc), usage-credit overage (PandaDoc), envelope allowances (DocuSign).
- PandaDoc document-builder scope creep (pricing tables, variables, content blocks) — HankoSign is a placer/signer like Dropbox Sign/Documenso, not a proposal builder.
- Adobe classic/new dual-surface inconsistency; DocuSign recipient-default field trap (always show active recipient colour/name in editor).
- Colour-only required/optional signalling (PandaDoc red/grey) without asterisk/label redundancy.

---

## Sources index (key pages)
DocuSign: https://www.docusign.com/learn/how-to-use-docusign · https://www.docusign.com/en-au/products/electronic-signature/features · https://www.docusign.com/accessibility · https://www.docusign.com/blog/docusign-plans-and-pricing
Dropbox Sign: https://help.dropbox.com/share/how-to-send-a-dropbox-sign-signature-request · https://help.dropbox.com/view-edit/dropbox-sign-editor · https://help.dropbox.com/share/dropbox-sign-signing-experience · https://help.dropbox.com/view-edit/form-view-signing-dropbox-sign · https://help.dropbox.com/plans/dropbox-sign-free-plan
Adobe: https://helpx.adobe.com/sign/web/using/sending/request-signatures-from-others/new.html · https://helpx.adobe.com/sign/web/form-field-authors/form-field-reference/field-types0.html · https://helpx.adobe.com/au/sign/using/recipient-experience/e-sign/overview.html · https://www.adobe.com/accessibility/compliance/acrobat-sign-2024-acr.html
PandaDoc: https://support.pandadoc.com/en/articles/15030605-fields-classic-experience · https://support.pandadoc.com/en/articles/9714786-sign-a-pandadoc-recipient-s-guide · https://support.pandadoc.com/en/articles/18515687-welcome-to-the-new-document-creation-experience · https://www.pandadoc.com/lp/pricing/
SignNow: https://helpcenter.signnow.com/en/articles/13149477-send-a-document-for-signature · https://www.signnow.com/help/add-edit-fields · https://www.signnow.com/features/get-step-by-step-guided-signing · https://blog.signnow.com/signnow-pricing/
Documenso: https://docs.documenso.com/docs/users/getting-started/send-first-document · https://docs.documenso.com/docs/concepts/field-types · https://docs.documenso.com/docs/users/documents/add-fields · https://docs.documenso.com/docs/concepts/signing-workflow · https://github.com/documenso/documenso
Videos are cited per platform in Part 1. HankoSign findings cite repo files inline in Part 2.
