# HankoSign PHP shared-hosting — QA playbook (v4)

Date: 12 Dec 2026. Sources: GitHub research (live-verified 12 Dec 2026 via
GitHub connector; a 429 rate-limit midway means some licences are
secondary-sourced and marked unverified — re-check LICENSE files before
redistributing) + Ankit's saved Instagram reels (1,749 of 1,948 saved items
scanned read-only; essentially no PHP QA/test-automation content in saves —
usable items are security-audit method, exposure checks, UI/device passes,
cited by reel below).

Baseline: v3 e2e 173/173 local + Colab covers happy paths and many negatives
(signer groups, access code/OTP, token invalid/expired/reused, field
validation, decline/void, member isolation spot-check, API key, webhook HMAC,
signed PDF/certificate, verify genuine/tampered, cron key, audit chain).
This playbook lists what to add **beyond** those 173.

Priority: P0 = run in v4 now, P1 = v4 if time, P2 = later. "Now" = forward
to the running v4 bug-hunt swarm.

## Shortlist: install as dev tools (local/Colab only, never production/shared host, never in customer zip)

Pin versions, prefer official releases/checksums, no `curl | sh`, Composer
dev deps run code at install — sandbox + `--no-scripts` where possible.

| Tool | Repo | Licence | Use |
|---|---|---|---|
| Psalm (taint analysis) | vimeo/psalm 5,950★ | MIT | Track `$_GET/$_POST`/upload data to SQL/HTML/shell sinks — best single security tool for this PHP codebase. P0 now |
| PHPStan | phpstan/phpstan 14,175★ | MIT core | Type/correctness bugs, baseline first, fix new findings. P0 now |
| Playwright + axe-core | microsoft/playwright 102,361★ / dequelabs/axe-core 8,010★ | Apache-2.0 / MPL-2.0 | Real-browser signer journey, canvas signature, mobile, dark/light, WCAG. P0 now |
| OWASP ZAP | zaproxy/zaproxy 16,425★ | Apache-2.0 | Authenticated DAST baseline vs local instance. P0 now |
| Gitleaks | gitleaks/gitleaks 31,741★ | MIT (secondary; maintenance-mode note, verify) | Scan shipped zip/repo for leaked keys before release. P0 now |
| Mailpit | axllent/mailpit 11,176★ | unverified | Assert real invite/OTP/reminder emails, headers, links. P1 |
| Schemathesis | schemathesis/schemathesis 3,887★ | MIT | Fuzz API from OpenAPI spec (write minimal spec first). P1 |
| PHPUnit + Eris | sebastianbergmann/phpunit 20,068★ / giorgiosironi/eris 449★ | BSD-3 / MIT | Unit + property tests for token/HMAC/hash-chain/validators. P1 |
| k6 | grafana/k6 32,531★ | AGPL-3.0 | Smoke load ~20 concurrent signers, local only, never prod host. P1 |
| PHP-Fuzzer | nikic/PHP-Fuzzer 446★ | MIT (secondary) | Fuzz FPDI PDF parser + token parsers, sandboxed. P1 |
| Infection | infection/infection 2,281★ | BSD-3 | Mutation testing, only after PHPUnit exists. P2 |
| Lighthouse | GoogleChrome/lighthouse 31,359★ | Apache-2.0 | Sign-page perf budget on phones. P2 |
| PICT | microsoft/pict 1,485★ | unverified | Pairwise matrix generation (or do by script). P0 method |

Skip for now: pa11y (duplicates axe), pact-php (no API consumers), trufflehog
(phones home, AGPL), prism (P2), semgrep (overlaps Psalm; custom guardrail
rules later, LGPL + rules licence caveat).

## Shortlist: read-only knowledge / skills

| Source | Licence | Use |
|---|---|---|
| OWASP/ASVS 3,886★ | CC BY-SA 4.0 | Level 2 acceptance bar (e-signature = not L1); map 345 reqs to existing 173, gaps = v4 plan. P0 |
| OWASP/wstg 10,652★ | CC BY-SA 4.0 | Test procedure per ASVS requirement. P0 |
| OWASP/CheatSheetSeries 34,428★ | CC BY-SA 4.0 | Auth/session/upload/API/SQLi/logging sheets open while fixing. P0 |
| swisskyrepo/PayloadsAllTheThings 83,426★ | MIT | Negative-test payload design. Read-only, never bundle, own instance only. P0 |
| danielmiessler/SecLists 75,270★ | MIT | Cherry-pick fuzzing/naughty-strings only; never upload to host. P1 |
| TheJambo/awesome-testing 2,439★ | CC0-1.0 | Discovery index only. P2 |
| anthropics/skills 207,206★ | per-skill, mostly Apache-2.0 | webapp-testing skill pattern; read all files/scripts before use. P1 |
| obra/superpowers 336,599★ | MIT | Adopt systematic-debugging + verification-before-completion individually, not whole framework. P1 |
| testobsessed/exploratory-testing-skills 20★ | unverified | Charter templates, idea source. P1 |

Agent SKILL.md warning: a skill is instructions to your agent (prompt-injection
supply chain) and bundled scripts are arbitrary code. Read fully before loading.
No reputable awesome-qa / PHP-security-guide / bug-template repo verified
before GitHub 429 — do not adopt on name alone; write own bug template
(title, severity, PHP/host, steps, expected/actual, evidence, regression test?).

## Checklist by area

### Functional
- [ ] Pairwise matrix: access code × OTP × group order × field types × expiry × reminders [PICT method] P0 now
- [ ] Boundary values: expiry exactly T, max signers, max file size ±1 byte, field length limits [test design] P0 now
- [ ] Equivalence classes: valid/invalid token formats, email formats [test design] P0 now
- [ ] Race: double-sign same token in two tabs, simultaneous group completion, sign while voiding [exploratory charter] P0 now
- [ ] Interrupted upload/signing leaves no half-completed envelope [reel: Cloudflare audit, @princegupta.ai De60ZzgEgru] P0 now
- [ ] Golden-output differential test before refactoring PDF/signing/hashing: captured PDF text+hashes+audit must match after [reel: @archish.dev DgwzwdohKFY] P1

### State machine
- [ ] Exhaustive illegal-transition matrix for envelope/signer/token/template/webhook/download-token states, not samples [state-transition testing + MAPPING.md §11] P0 now
- [ ] Expired envelope revival rules, spent-token reuse shows already-signed not invalid [WSTG/ASVS] P0 now
- [ ] Cron idempotency: reminders/expiry/retention run twice = no duplicates, no reminder storms [exploratory] P0 now
- [ ] Timezone edges on deadline/reminder scheduling [exploratory] P1

### Security (OWASP)
- [ ] ASVS L2 coverage map vs 173 checks; every gap becomes a test or a named exception [OWASP/ASVS] P0 now
- [ ] Psalm taint clean or baselined; PHPStan baseline, zero new findings [psalm/phpstan] P0 now
- [ ] Session fixation, cookie flags Secure/HttpOnly/SameSite, ID rotation on login/privilege change [WSTG; reel @simkhadasamir333 Dc6VzAkoARr] P0 now
- [ ] Brute-force throttling: login, OTP, access code, API key, password reset [WSTG/CheatSheetSeries] P0 now
- [ ] Full IDOR/role matrix: every role × every envelope state, signer A token cannot fetch signer B doc/audit [WSTG; reel Cloudflare audit] P0 now
- [ ] Client-trusted values audit: envelope/signer IDs, role/order, status, completion flags re-derived server-side [reel Cloudflare audit, run twice, independent verifier per finding] P0 now
- [ ] Clickjacking headers on sign pages, CSP/X-Content-Type-Options on PDF download, cache headers on signed PDFs [WSTG] P0 now
- [ ] Token entropy/length, no token leakage via Referer/logs, signer links not in third-party requests [WSTG] P0 now
- [ ] Exposure probes: `/.env`, `/.git/config`, phpinfo, `*.sql/*.zip/*~` backups, directory listing, debug endpoints all 404/403; config + uploads outside web root or deny-ruled [reels @vikasbuildsapp DgHgJgJIhs1, @explivolt DgfiaGYgLBx] P0 now
- [ ] Stored XSS via signer name/document title/template fields in admin views [PayloadsAllTheThings] P0 now
- [ ] CSRF on all state-changing forms (absent from saved reels, added from OWASP) [CheatSheetSeries] P0 now
- [ ] ZAP authenticated baseline scan, local instance only [zaproxy] P0 now
- [ ] Gitleaks scan of release zip + repo [gitleaks] P0 now
- [ ] SSRF: webhook/OIDC/provider/TSA URLs to localhost/169.254.169.254 blocked [PayloadsAllTheThings] P0 now
- [ ] Open redirect in SSO/provider return URLs [WSTG] P1

### API
- [ ] Minimal OpenAPI spec for api.php, then Schemathesis fuzz: malformed JSON, wrong types, oversized payloads, no 500s [schemathesis] P1
- [ ] API key scopes enforced per endpoint, revoked key dead immediately [ASVS REST] P0 now
- [ ] Error responses leak no paths/SQL/stack traces [WSTG] P0 now

### PDF / upload
- [ ] Hostile PDFs: encrypted, corrupt, huge, 1000+ pages, rotated, form-bearing, polyglot PDF/HTML, double extension `file.pdf.php`, SVG script [PayloadsAllTheThings; reel @aiwithbibek ArtexPot DgifWSxptVm lesson: parsers are execution surface] P0 now
- [ ] Decompression bomb / size+page caps enforced before parsing [OWASP File Upload sheet] P0 now
- [ ] Signed output artefact check: text layer present, reading order, signature/audit pages extractable, tagging survives [reel @gittrend.io Dc5BW1NjJPR] P1
- [ ] Fuzz FPDI parser with mutated PDFs, sandboxed [PHP-Fuzzer] P1
- [ ] Uploaded filename CRLF/path traversal in download params [PayloadsAllTheThings] P0 now

### Email / webhook
- [ ] Mailpit assertions: invite/reminder/OTP content, links, headers, right recipient only [mailpit] P1
- [ ] Email header injection via signer name/title [WSTG] P0 now
- [ ] Webhook retry/backoff, dead endpoint, HMAC rotation, replay rejected [ASVS] P1
- [ ] Test inboxes via plus-addressing/catch-all on own domain, never public temp-mail for tokens [reel @sushilprompt DgupgpGtptd + warning] P1

### UI / accessibility / mobile
- [ ] Playwright signer journey: canvas signature mouse+touch, drag markers, keyboard-only completion [playwright] P0 now
- [ ] Device matrix: 320–375px, 200% zoom/largest text, long names/emails, second language, screenshot each step [reel @aiwithbibek DgH_qkHBwh3 adapted to web] P0 now
- [ ] axe-core on sign/dashboard/templates/settings, both dark and light themes, contrast + labels + focus order [axe-core] P0 now
- [ ] Screenshot-diff sign flow, dashboard, empty/error/expired states mobile+desktop before release [reels @aiwithbibek DfMB84QAtoL, @imaginetechz DdshHpFpqdi] P1
- [ ] Modal/popover focus trap, Esc, focus return, aria; prefer native dialog semantics [reel @bitbanter.ig Dfw_8SEsf7G] P1
- [ ] No emojis, no browser dialogues, theme toggle persists [Ankit standing rules] P0 now

### Performance
- [ ] k6 smoke: 20 concurrent signers local, watch SQLite locking/session contention [k6] P1
- [ ] Lighthouse sign page on throttled mobile profile, set budget [lighthouse] P2
- [ ] Slow-endpoint timing: upload/sign under poor network [reel @ai.daily.jam DfTVYymhudn category] P2

### Compatibility: PHP / MySQL / Apache / shared hosting
- [ ] PHP 8.1 syntax/API compat (no 8.2+/8.3-only functions) [phpstan target version] P0 now
- [ ] Every SQL query valid on MySQL and SQLite (quoting, LIMIT, upsert, datetime) — review since no live MySQL [manual + ASVS] P0 now
- [ ] Apache `.htaccess`: storage deny, no directory listing, rewrite fallback if mod_rewrite absent [reel exposure checks] P0 now
- [ ] `mail()` disabled fallback, missing extensions (openssl/gd/mbstring) fail with clear installer message [exploratory shared-hosting charter] P1
- [ ] Backup/restore round-trip incl. storage files + DB, restore on fresh install [ASVS] P1
- [ ] Production alerting plan: PHP fatals, signer-page JS errors, failed webhooks; scrub PII/tokens [reel @git.radar Dd_YyEfibL9 category] P2

### Exploratory charters (timeboxed, screenshot evidence)
1. Break the signer journey on a phone: rotate, background tab mid-sign, poor network. P0 now
2. Be the malicious signer: reuse/forward/tamper tokens, sign as another, race tabs. P0 now
3. Be the malicious member/admin: IDOR, privilege escalation via API. P0 now
4. Hostile document: weird PDFs above. P0 now
5. Time and cron: expiry boundaries, reminder storms, timezone. P1
6. Shared-hosting reality: no rewrite, web-accessible storage, PHP version diffs, mail off. P1
Method: charter + independent verifier per finding, run audit twice and diff
[reels Cloudflare audit x3; testobsessed charters]. P0 now

## Saved-reels verdict
No PHP QA, software-testing or test-automation technique in Ankit's saves
beyond the items cited above. Autonomous pentest-agent reels (Decepticon,
Claude Red, claude-bughunter) are hype for this purpose: authorised staging
copy only, never production or shared-hosting neighbours; the Cloudflare
audit method gets most value at far lower risk. Playwright reels in saves are
mostly stealth/scraping, not QA — ignore for testing own app.

## Standing risk rules
Install dev tools only local/Colab, pinned, never on production host or in
customer zip. Payload/wordlist repos never on web-accessible host. Read any
SKILL.md and its scripts before an agent loads it. Scan only own instances.
Re-verify unverified licences from LICENSE files before redistribution.
