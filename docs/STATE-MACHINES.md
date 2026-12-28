# State machines

HankoSign formalises the state of every long-lived entity in
`state_machines.php`. This document is the reference: one diagram and one
transition table per entity, the terminal states, the race-safety rules,
and the known exceptions that existing behaviour depends on.

## How enforcement works

There are two layers, and they do different jobs:

- **Action guards** (`guards.php` transition tables +
  `v5_guard_mutation()` in `v5_guards_totp.php`) answer "may this actor
  attempt this action from this state?" *before* a mutation. Existing call
  sites keep these pre-checks.
- **Transition executors** (`sm_*_transition()` in `state_machines.php`)
  perform the mutation: re-read the row, validate `from -> to` against the
  maps in `sm_maps()`, run a conditional
  `UPDATE ... WHERE id=? AND status=?` (plus any caller-supplied trusted
  condition), and write the audit row naming the actor. A concurrent
  change therefore loses the race and gets a `409`
  (`SM_STATE_CHANGED`) instead of silently overwriting the winner.

Every helper returns the same shape as `v5_guard_mutation()`:
`['ok', 'code', 'message', 'http', 'entity', 'action', 'from', 'to',
'legacy', 'actor', 'at', 'id']`. Illegal transitions are `ok=false` with
HTTP 409 (422 for an unknown target state, 404 for a missing row, 403 for
a role mismatch). Web call sites show the message as a flash / closed
page; API call sites return it as 409 JSON. Nothing throws for an illegal
transition.

Audit: envelope and signer transitions write the hash-chained `audit`
table (event per transition, detail names the actor, `created_at` is the
timestamp). Direct-link and API-key transitions write `system_audit`.
Where a call site already wrote a specific audit event in a specific
order (for example `consent` then `signed`, or `completed` before the
signed PDF exists), the helper is called with `audit_event=false` and the
call site keeps its audit, so event names, counts and order are
unchanged. The transition and its audit row commit together unless the
caller already holds a transaction.

Persisted vs derived states matter and are stated per entity below. In
short: only envelope and signer statuses are real columns with the values
you would expect; several other "states" are derived from flags and
timestamps, and the helpers say so rather than inventing columns.

---

## Envelope

Persisted in `envelopes.status`: `draft`, `sent`, `completed`,
`declined`, `voided`, `expired`, `deleted`. There is no `cancelled`
envelope status. Deletion scheduling is orthogonal:
`deleted_at`/`delete_after` can be set on an envelope in any non-deleted
state, and cancelling clears them without changing the status.

```mermaid
stateDiagram-v2
    [*] --> draft: create draft
    [*] --> sent: create and send
    draft --> draft: edit / deadline / reminders
    draft --> sent: send
    draft --> voided: void (web/API)
    sent --> sent: deadline / reminders / correction
    sent --> completed: all signers signed
    sent --> declined: a signer declines
    sent --> voided: void
    sent --> expired: deadline passes (cron)
    expired --> sent: extend deadline (revival exception)
    expired --> voided: void (API)
    completed --> deleted: retention / scheduled deletion
    declined --> deleted: scheduled deletion
    voided --> deleted: scheduled deletion
    draft --> deleted: scheduled deletion
    sent --> deleted: scheduled deletion
    expired --> deleted: scheduled deletion
    deleted --> [*]
```

| From | To | Trigger | Actor | Guard | Audit event |
|---|---|---|---|---|---|
| (new) | draft | create with draft option | sender / API key | creation validation in `create_envelope_record()` | `created` |
| (new) | sent | create and send | sender / API key / direct link | creation validation; legacy divergence, see exceptions | `created`, `invite_emailed` |
| draft | sent | send draft | sender / API key | `expected_from=draft`; send-problem checks on web | `sent` |
| draft, sent, expired | voided | void | sender / API key | web: sent/draft; API: sent/draft/expired; session/API void: sent only | `voided` |
| sent | declined | signer declines | signer | signer transition first, group gate | `declined` |
| sent | completed | last signer signs/approves | system (`maybe_complete`) | every signer signed; completion claim CAS on `completed_at` | `completed` |
| sent | expired | deadline passes | cron | conditional on `expires_at` still past | `expired` |
| expired | sent | extend deadline | sender (session/API deadline route) | `via=deadline` required; signing links revived | `deadline_changed` |
| sent, draft | same | change deadline / reminders | sender | action guard; expired is *not* revived by the web page | `deadline_changed` / `reminders_changed` |
| any non-deleted | same | schedule / cancel deletion | sender / API key | `deleted_at IS NULL` / `IS NOT NULL` condition | `deletion_scheduled` / `deletion_cancelled` |
| any non-deleted | deleted | scheduled deletion due | cron | `via=scheduled_delete`, `delete_after` due | `deleted` |
| completed | deleted | retention period elapsed | cron | `via=retention_delete`, completed before cutoff | `retention_deleted` |

Terminal states: `completed`, `declined`, `voided` (no exit to a
different working state; they may only be tombstoned to `deleted` and
carry the deletion-scheduling flag), and `deleted` (tombstone, no exit at
all — see the rollback compensation under exceptions). Voiding a voided
envelope, sending a sent envelope, reminding a completed envelope and
signing a completed/voided/declined envelope are all rejected with 409.

## Signer and approver

Persisted in `signers.status`: only `pending`, `signed`, `declined`.
`notified` (a signing token has been issued: `token_hash` set) and
`viewed` (`viewed_at` set) are derived states of a pending signer.
`delegated` is an event, not a stored state: the person on the row is
replaced (`name`/`email` change, `delegated_from` records the chain,
access code/OTP/viewed state cleared) and the row stays `pending` for
the new person. Approvers are signer rows with `kind='approver'`;
approval persists as `signed` with `sig_type='approved'`. Copy
recipients are a separate table and can only be notified.

Sequential groups: signers share an `ord` group. A signer may act only
when every signer in an earlier group has signed
(`sm_signer_can_act()` / `sm_signer_can_act_db()`); same-group signers
act in any order. Only the active group is issued tokens
(`activate_group()`).

```mermaid
stateDiagram-v2
    [*] --> pending: envelope created
    pending --> notified: token issued / reminded
    notified --> notified: new link / reminder (token rotates)
    notified --> viewed: opens signing link
    viewed --> notified: reminder / new link
    pending --> signed: signs (in person / provider)
    notified --> signed: signs
    viewed --> signed: signs
    pending --> approved: approver approves
    notified --> approved: approver approves
    viewed --> approved: approver approves
    pending --> declined: declines
    notified --> declined: declines
    viewed --> declined: declines
    pending --> delegated: assigned to someone else
    notified --> delegated: assigned to someone else
    viewed --> delegated: assigned to someone else
    delegated --> pending: replacement person
    signed --> [*]
    declined --> [*]
```

| From | To | Trigger | Actor | Guard | Audit event |
|---|---|---|---|---|---|
| pending | notified | group activation, reminder, new link, correction, host start | system / sender / cron | envelope sent (correction on draft excepted); token-state condition on activation claim | `invite_emailed` / `reminded_manual` / `new_link` / `reminder` |
| notified, viewed | viewed | first open of signing link | signer | envelope sent, active group, `viewed_at IS NULL` condition | `viewed` |
| pending, notified, viewed | signed | submit signature; provider return | signer | envelope sent, active group, identity gates; approvers use approve instead | `consent`, `signed` (or `provider_signed`) |
| pending, notified, viewed | approved | approve | approver only | envelope sent, active group, consent | `consent`, `approved` |
| pending, notified, viewed | declined | decline with reason | signer / approver | envelope sent, active group; envelope then declines | `declined` |
| pending, notified, viewed | delegated | assign to someone else | signer or sender/API | delegation allowed, not Part 11 mode, cap of 20, new email not already a signer; web route also conditions on the current token hash | `delegated` |
| pending, notified, viewed | pending | correct email, record consent | sender / signer | correction allowed on draft or sent; consent requires the signing gate | `email_corrected` / `consent` |

Terminal states: `signed`, `declined`. A signed or declined signer
cannot be re-notified, re-signed, delegated or issued a fresh token
(`issue_token()` goes through the transition helper and refuses).

Copy recipients: `pending -> notified` on completion (download token
issued), `notified -> notified` on re-notify. Any other target is
rejected; copy recipients never sign.

## Direct link

No status column. Derived from `enabled`, `expires_at`, `max_uses`,
`use_count`, with precedence **disabled > expired > exhausted > active**
(`sm_direct_link_state()`, also exposed as `p3_direct_link_status()`).
Expiry is `expires_at <= now`.

```mermaid
stateDiagram-v2
    [*] --> active: created (expiry mandatory)
    active --> active: used (use_count + 1)
    active --> disabled: disable
    disabled --> active: enable
    active --> expired: expiry passes
    disabled --> expired: expiry passes
    active --> exhausted: use_count reaches max_uses
    disabled --> exhausted: enabled flag only; still exhausted
    expired --> disabled: disable
    exhausted --> disabled: disable
```

| From | To | Trigger | Actor | Guard | Audit event |
|---|---|---|---|---|---|
| active | active / exhausted | visitor starts an envelope | visitor | atomic claim: enabled, unexpired, `use_count < max_uses`; released again if envelope creation fails | `direct_link`, `direct_link_use` |
| any | disabled | disable | link owner / template owner / admin (web or API) | ownership checked by caller; idempotent | `direct_link_disabled` |
| disabled | active / expired / exhausted | enable | link owner / template owner / admin | idempotent; enabling does not clear expiry or exhaustion | `direct_link_enabled` |
| active, disabled | expired | time passes | — | derived, no write | — |

Use (`sm_direct_link_guard(..., 'use')`) requires `active`; the claim
(`sm_direct_link_claim_use()`) re-checks atomically so concurrent
visitors cannot overshoot `max_uses` or race a disable/expiry. There is
no terminal state: an expired or exhausted link can still be disabled,
but it can never be used again (expiry and `max_uses` are not editable).

## Webhook delivery

Persisted in `webhook_deliveries.status`: `pending`, `delivered`,
`failed`, plus `attempts` and `next_retry_at`. Derived: `retrying` is
`pending` with `attempts > 0`; `dead` is `failed` with
`attempts >= 5` (`SM_WEBHOOK_MAX_ATTEMPTS`). `dead` is deliberately not
written to the column — existing queries, filters and API views expect
`failed` — the helper maps the logical target `dead` onto `failed` and
`retrying` onto `pending`.

```mermaid
stateDiagram-v2
    [*] --> pending: event queued
    pending --> retrying: attempt fails, backoff scheduled
    retrying --> retrying: attempt fails again
    pending --> delivered: 2xx response
    retrying --> delivered: 2xx response
    retrying --> dead: 5th attempt fails
    pending --> dead: 5th attempt fails
    delivered --> pending: manual resend (attempts reset)
    failed --> pending: manual resend (attempts reset)
    dead --> pending: manual resend (attempts reset)
```

| From | To | Trigger | Actor | Guard | Audit event |
|---|---|---|---|---|---|
| (new) | pending | envelope event / test ping | system / admin | endpoint enabled for test pings | — |
| pending, retrying | pending | attempt claim | system / cron | CAS on `attempts`; lease via `next_retry_at` in cron | — |
| pending, retrying | delivered | endpoint returns 2xx | system | conditional on still pending | `webhook_sent` |
| pending, retrying | retrying | attempt fails, attempts < 5 | system | exponential backoff in `next_retry_at` | `webhook_failed` |
| pending, retrying | dead | attempt fails, attempts = 5 | system | helper refuses `dead` before the cap | `webhook_failed` |
| delivered, failed, dead, pending | pending | manual resend | admin | attempts reset to 0, then attempted immediately | — |

No terminal state: even a dead delivery can be manually resent, which
is the existing admin behaviour. Automatic retries stop at `dead`
because cron only picks up `pending` rows that are due.

## API key

No status column. Derived from `revoked_at` and `expires_at`
(`sm_api_key_state()`): revoked wins over expired; expiry is
`expires_at < now` (a key expiring exactly now is still usable, matching
`gap_api_key_authenticate()`). `rotated` means a replacement key was
created and the old row deleted; there is no rotated column. Scope
(`read` / `write` / `admin`) is an authorisation attribute, not a state.

```mermaid
stateDiagram-v2
    [*] --> active: created (shown once, stored hashed)
    active --> active: used (last_used_at)
    active --> expired: expiry passes
    active --> revoked: revoke
    expired --> revoked: revoke
    active --> rotated: rotate (replacement created, old row deleted)
    expired --> rotated: rotate
    revoked --> rotated: rotate (web UI)
    revoked --> revoked: revoke again (idempotent)
    rotated --> [*]
```

| From | To | Trigger | Actor | Guard | Audit event |
|---|---|---|---|---|---|
| (new) | active | create | admin | scope and expiry validated | `api_key_created` |
| active | active | API request | API client | state active + scope (`sm_api_key_guard(..., 'use')`) | — |
| active, expired | revoked | revoke | admin | stamp mode sets `revoked_at` conditionally; web UI deletes the row | `api_key_revoked` |
| revoked | revoked | revoke again | admin | idempotent no-op, not re-audited | — |
| active, expired, revoked | rotated | rotate | admin (web UI) | replacement inserted first, then old row deleted | `api_key_rotated` |
| active | expired | time passes | — | derived, no write | — |

Use of a revoked or expired key is refused with 401, not distinguishable
from an unknown key. Terminal state: `rotated` (the row is gone).

## Fill session, saved fills, details sync

Filling runs in the browser. The client session (`assets/fill.js`)
keeps a phase variable guarded by the same map as
`sm_fill_session_guard()`; the half-filled session is persisted in
IndexedDB for 7 days (passwords are never persisted) and can be resumed
or discarded from the landing screen. Nothing reaches the server until
the user explicitly saves.

```mermaid
stateDiagram-v2
    [*] --> landing: open Fill page
    landing --> filling: open PDF/photo, or resume saved session
    filling --> result: Save (output produced locally)
    result --> filling: keep editing / dismiss result
    result --> result: shrink to size limit
    result --> saved: Save to HankoSign succeeds
    saved --> filling: keep editing
    saved --> result: Save again
    filling --> landing: back
    result --> landing: back
    saved --> landing: back
```

Server side, a saved fill (`self_fills` row) is an immutable record in
state `saved` (`stamped` records whether server stamping succeeded; it
is a variant, not a state). It is never updated: download reads it, and
convert (`sm_fill_convert_guard()`) copies it into a template or an
envelope draft, only from `saved` and only to those two modes.

Profile details sync is a two-state preference on the user
(`details_sync` flag plus the encrypted server copy):

```mermaid
stateDiagram-v2
    [*] --> off
    off --> on: turn sync on (optionally with details)
    on --> on: save updated details
    on --> off: turn sync off (server copy deleted)
    off --> off: clear server copy
    on --> on: clear server copy (preference kept)
```

Saving details to the server requires sync already on, unless the same
request turns it on (`sm_details_sync_guard()`); otherwise 409. Turning
sync off deletes the server copy. Audit events: `form_filled`,
`form_saved`, `details_synced`, `details_cleared` (counts only, never
filled values).

---

## Race safety

- Every executor transition is a conditional update on the state read
  (`WHERE id=? AND status=?`), optionally plus a caller condition
  (deadline still past, `viewed_at IS NULL`, token hash unchanged,
  `attempts` unchanged, `deleted_at IS NULL`, …). Exactly one concurrent
  caller wins; losers get 409 and write no audit row.
- The transition and its audit row commit in one transaction (unless the
  caller already holds one), so the hash-chained audit cannot record a
  transition that did not happen or miss one that did.
- Completion additionally claims via `completed_at` before generating
  files, so two concurrent last-signers cannot both generate PDFs or
  double-fire webhooks.
- Direct-link use and webhook attempts are claimed atomically before
  the expensive/irreversible step (envelope creation, HTTP POST), with a
  compensating release if that step fails before anything exists.
- Cron takes a file lock for the whole run and still uses conditional
  claims per row, so multi-host or overlapping runs cannot double-expire,
  double-remind, double-attempt or double-delete.

## Known exceptions and deliberate divergences

1. **Expired envelope revival.** `expired -> sent` is legal, but only by
   extending the deadline (`via=deadline`, the session/API deadline
   route), which also revives signing links. The web envelope page
   deadline action does not revive; it only applies to sent/draft.
2. **Voiding drafts and expired envelopes.** The web page voids
   sent/draft, the API voids sent/draft/expired, and the session void
   route voids sent only. The helper allows all three from-states and
   each call site restricts with `expected_from`; the result flags
   draft/expired voids as `legacy`.
3. **Creating an envelope already sent.** Creation can land directly in
   `sent` instead of draft-then-send. Kept for compatibility; flagged
   legacy by the action guard.
4. **Deletion is orthogonal, `deleted` is a tombstone.** Scheduling or
   cancelling deletion does not change `status`. The row is kept with
   status `deleted` and file names cleared. The one exit from `deleted`
   is cron's compensation rollback when file removal fails during the
   same run that claimed the deletion (`via=deletion_rollback`).
5. **Signer `notified`/`viewed`/`delegated` are not stored statuses.**
   They are derived/event states over a `pending` row (see above), so
   existing queries on `status='pending'` keep working.
6. **Webhook `dead` is derived, not stored.** Persisted value stays
   `failed`; `dead = failed + attempts >= 5`.
7. **API-key rotate/revoke delete rows in the web UI**, while the
   session API stamps `revoked_at`. Both are the same logical
   transition; `sm_api_key_revoke()` takes a `mode`.
8. **API-key scope quirk.** A write request requires scope exactly
   `write` in `gap_api_key_authenticate()`, so an `admin`-scope key does
   not pass the write check there. The guard preserves this exactly;
   changing it is a behaviour change for a separate change.
9. **Token rotation is not a signer state change by itself.**
   `issue_token()` is the pending/notified/viewed -> notified transition
   and refuses signed/declined signers, but envelope status remains the
   caller's check (email correction on a draft rotates the token so the
   old link dies).
10. **Fill result phase while editing.** Dismissing the result sheet
    without "Keep editing" leaves the client phase at `result` while the
    editor is usable; saving again is legal from `result`. The phase
    guard refuses only impossible moves (for example saving to the
    server from `landing`), it does not try to model every sheet.

## Tests

- `php tests/test_state_machines.php` — standalone, temporary SQLite
  database, exercises every helper directly: valid paths, every invalid
  transition class, terminal immutability, group gating, derived
  states, and conditional-update race losses. No server needed.
- Suggested end-to-end additions for the coordinator (not in
  `tests/test-e2e.py` yet): void an already-voided envelope via API
  expecting 409; send an already-sent envelope expecting 409; open a
  signing link for a completed envelope expecting the closed page;
  extend an expired envelope's deadline via the deadline route and sign
  with the revived link; disable a direct link and confirm redeem is
  refused while re-enable restores it; resend a dead webhook delivery
  and confirm attempts reset; rotate an API key and confirm the old key
  gets 401 while the new key works.
