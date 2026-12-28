<?php
declare(strict_types=1);
/**
 * HankoSign state machines: the single place that defines which state
 * transitions are legal, and the helpers that perform them.
 *
 * Relationship to the older guards: guards.php holds the upstream-derived
 * transition tables and v5_guards_totp.php (v5_guard_mutation()) is an
 * *action* guard — "may this actor attempt action X from state Y?" — used
 * before a mutation. This module is the *transition executor*: it re-reads
 * the row, validates from -> to against the maps below, performs a
 * conditional UPDATE ... WHERE id=? AND status=? (so a concurrent change
 * loses the race instead of being overwritten), and writes the audit row.
 * Call sites keep their v5_guard_mutation() pre-checks where they have
 * them; the maps here are aligned with guards.php for the core states and
 * additionally cover the states this app actually persists (envelope
 * 'expired'/'deleted', derived signer/direct-link/webhook/API-key states).
 * See docs/STATE-MACHINES.md for diagrams and transition tables.
 *
 * Result shape matches v5_guard_mutation():
 *   ['ok'=>bool,'code'=>string,'message'=>string,'http'=>int,
 *    'entity'=>string,'action'=>string,'from'=>?string,'to'=>?string,
 *    'legacy'=>bool,'actor'=>string,'at'=>string,'id'=>?int]
 * Illegal transitions are ok=false with http 409 (422 for an unknown
 * target state, 404 for a missing row, 403 for a role mismatch). Nothing
 * here throws for an illegal transition; callers map ok=false to their
 * existing flash message (web) or 409 JSON (API).
 *
 * This file is standalone (PDO only) so tests/test_state_machines.php can
 * exercise it against a temporary SQLite database. When lib.php is loaded
 * its audit()/system_audit() are used; standalone, audit rows are written
 * directly (same hash-chain formula) if the tables exist.
 *
 * Persisted vs derived states, honestly:
 *  - envelopes.status persists draft/sent/completed/declined/voided/
 *    expired/deleted. There is no 'cancelled' envelope status; deletion
 *    scheduling is the orthogonal deleted_at/delete_after pair.
 *  - signers.status persists only pending/signed/declined. 'notified'
 *    (token_hash issued), 'viewed' (viewed_at set) and 'delegated'
 *    (delegated_from set, person replaced, still pending) are derived /
 *    event states; approver approval persists as signed + sig_type
 *    'approved'. Copy recipients are their own table (notified_at).
 *  - direct_links has no status column: active/disabled/expired/
 *    exhausted are derived from enabled/expires_at/max_uses/use_count.
 *  - webhook_deliveries.status persists pending/delivered/failed.
 *    'retrying' is pending with attempts>0; 'dead' is failed with
 *    attempts>=max. 'dead' is deliberately NOT written to the column:
 *    existing queries, filters and API views expect 'failed'.
 *  - api_keys state is derived from revoked_at/expires_at. 'rotated'
 *    means the old row was deleted after a replacement was created
 *    (index.php rotate); there is no rotated column.
 *  - self_fills rows are immutable saved records; the fill session state
 *    machine lives in the browser (assets/fill.js) + IndexedDB.
 */

/* ------------------------------------------------------------------ */
/* Maps                                                                */
/* ------------------------------------------------------------------ */

/** @return array<string,array<string,list<string>>> machine => from => [to,...] */
function sm_maps(): array
{
    return [
        'envelope' => [
            ''          => ['draft', 'sent'], // creation; 'sent' = created already-sent (legacy divergence, see docs)
            'draft'     => ['draft', 'sent', 'voided', 'deleted'],
            'sent'      => ['sent', 'completed', 'declined', 'voided', 'expired', 'deleted'],
            // expired -> sent is the documented deadline-revival exception
            // (gap_envelope_deadline only; enforced via opts['via']).
            'expired'   => ['sent', 'voided', 'deleted'],
            // Terminal states have no exit to a different state. The
            // self-loop is orthogonal metadata only (deletion scheduling
            // flag); call sites restrict it with expected_from/action.
            'completed' => ['completed', 'deleted'], // deleted: retention/scheduled only (opts['via'])
            'declined'  => ['declined', 'deleted'],
            'voided'    => ['voided', 'deleted'],
            'deleted'   => [],          // tombstone: terminal (cron rollback is a compensation, see docs)
        ],
        'signer' => [
            'pending'   => ['pending', 'notified', 'viewed', 'signed', 'approved', 'declined', 'delegated'],
            'notified'  => ['pending', 'notified', 'viewed', 'signed', 'approved', 'declined', 'delegated'],
            'viewed'    => ['pending', 'notified', 'viewed', 'signed', 'approved', 'declined', 'delegated'],
            'delegated' => ['pending', 'notified'], // the replacement person starts over
            'signed'    => [],
            'declined'  => [],
        ],
        'copy_recipient' => [
            'pending'  => ['notified'],
            'notified' => ['notified'], // re-notify rotates the download token
        ],
        'direct_link' => [
            'active'    => ['active', 'disabled', 'expired', 'exhausted'],
            'disabled'  => ['active', 'disabled', 'expired', 'exhausted'],
            'expired'   => ['disabled', 'expired'],
            'exhausted' => ['disabled', 'exhausted', 'expired'],
        ],
        'webhook_delivery' => [
            'pending'   => ['pending', 'retrying', 'delivered', 'failed', 'dead'],
            'retrying'  => ['pending', 'retrying', 'delivered', 'failed', 'dead'],
            'delivered' => ['pending'], // manual resend only
            'failed'    => ['pending'], // manual resend only
            'dead'      => ['pending'], // manual resend only (resets attempts)
        ],
        'api_key' => [
            'active'  => ['active', 'revoked', 'rotated', 'expired'],
            'expired' => ['revoked', 'rotated'],
            'revoked' => ['revoked', 'rotated'], // revoke is idempotent; rotate of a revoked key exists in the web UI
            'rotated' => [],
        ],
        'fill_session' => [
            'landing' => ['filling'],
            'filling' => ['filling', 'result', 'landing'],
            'result'  => ['filling', 'result', 'saved', 'landing'],
            'saved'   => ['filling', 'result', 'saved', 'landing'],
        ],
        'self_fill' => [
            ''      => ['saved'],
            'saved' => ['saved'], // download / convert; the row itself never changes
        ],
        'details_sync' => [
            'off' => ['off', 'on'],
            'on'  => ['on', 'off'],
        ],
    ];
}

function sm_can(string $machine, ?string $from, string $to): bool
{
    $map = sm_maps()[$machine] ?? null;
    if ($map === null) return false;
    return in_array($to, $map[$from ?? ''] ?? [], true);
}

/**
 * States with no exit to a different working state. Envelope
 * completed/declined/voided may still be tombstoned to 'deleted' by
 * retention/scheduled deletion and carry orthogonal metadata self-loops;
 * they are terminal for signing purposes.
 * @return list<string>
 */
function sm_terminal_states(string $machine): array
{
    return [
        'envelope' => ['completed', 'declined', 'voided', 'deleted'],
        'signer' => ['signed', 'declined'],
        'copy_recipient' => [],
        'direct_link' => [], // expired/exhausted can still be disabled
        'webhook_delivery' => [], // delivered/failed/dead can be manually resent
        'api_key' => ['rotated'],
        'fill_session' => [],
        'self_fill' => ['saved'],
        'details_sync' => [],
    ][$machine] ?? [];
}

/* ------------------------------------------------------------------ */
/* Result + audit plumbing                                             */
/* ------------------------------------------------------------------ */

/** @param array<string,mixed> $extra @return array<string,mixed> */
function sm_result(bool $ok, string $code, string $message, int $http, string $entity,
                   string $action, ?string $from, ?string $to, string $actor,
                   array $extra = []): array
{
    return array_merge([
        'ok' => $ok, 'code' => $code, 'message' => $message,
        'http' => $ok ? 200 : $http, 'entity' => $entity, 'action' => $action,
        'from' => $from, 'to' => $to, 'legacy' => false,
        'actor' => $actor, 'at' => gmdate('Y-m-d H:i:s'), 'id' => null,
    ], $extra);
}

function sm__now(): string { return gmdate('Y-m-d H:i:s'); }

/** Audit detail with the actor named (timestamp is the audit row's created_at). */
function sm__detail(string $detail, string $actor, ?string $from, string $to): string
{
    $detail = trim($detail);
    if ($detail === '') $detail = ($from === null || $from === '' ? '(new)' : $from) . ' -> ' . $to;
    if ($actor !== '' && stripos($detail, $actor) === false) $detail .= ' [actor: ' . $actor . ']';
    return $detail;
}

/**
 * Write an envelope audit row. Uses lib.php audit() when loaded (hash
 * chain, serialisation); standalone, writes the same shape directly.
 * A missing audit table standalone is not an error (unit tests for other
 * entities); in the app the table always exists.
 */
function sm__audit_envelope(PDO $pdo, int $envId, string $event, string $detail): void
{
    if (function_exists('audit')) { audit($envId, $event, $detail); return; }
    try {
        $st = $pdo->prepare('SELECT hash FROM audit WHERE envelope_id=? ORDER BY id DESC LIMIT 1');
        $st->execute([$envId]);
        $prev = ($r = $st->fetch(PDO::FETCH_ASSOC)) ? (string)$r['hash'] : str_repeat('0', 64);
        $ts = sm__now();
        $ip = substr((string)($_SERVER['REMOTE_ADDR'] ?? 'cli'), 0, 64);
        $ua = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 512);
        $hash = hash('sha256', json_encode([$prev, $envId, $event, $detail, $ip, $ua, $ts],
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        $pdo->prepare('INSERT INTO audit (envelope_id,event,detail,ip,ua,created_at,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$envId, substr($event, 0, 64), $detail, $ip, $ua, $ts, $prev, $hash]);
    } catch (Throwable $ex) {
        // No audit table (standalone use): the transition itself stands.
        if (!preg_match('/no such table|doesn\'t exist|not found/i', $ex->getMessage())) throw $ex;
    }
}

function sm__audit_system(PDO $pdo, string $event, string $detail, string $actor): void
{
    if (function_exists('system_audit')) { system_audit($event, $detail, $actor !== '' ? $actor : null); return; }
    try {
        $pdo->prepare('INSERT INTO system_audit (actor,event,detail,ip,created_at) VALUES (?,?,?,?,?)')
            ->execute([$actor !== '' ? substr($actor, 0, 255) : null, substr($event, 0, 128),
                       $detail, substr((string)($_SERVER['REMOTE_ADDR'] ?? 'cli'), 0, 64), sm__now()]);
    } catch (Throwable $ex) {
        if (!preg_match('/no such table|doesn\'t exist|not found/i', $ex->getMessage())) throw $ex;
    }
}

/** Run $fn in a transaction unless the caller already holds one. */
function sm__tx(PDO $pdo, callable $fn): mixed
{
    if ($pdo->inTransaction()) return $fn();
    $pdo->beginTransaction();
    try {
        $r = $fn();
        // A rejected transition must not commit partial writes; helpers
        // validate before writing, but roll back on ok=false anyway.
        if (is_array($r) && array_key_exists('ok', $r) && empty($r['ok'])) $pdo->rollBack();
        else $pdo->commit();
        return $r;
    } catch (Throwable $ex) {
        try { $pdo->rollBack(); } catch (Throwable $ignored) {}
        throw $ex;
    }
}

/**
 * Validate an extra_set against a whitelist. Returns [sets, params, error].
 * @param array<string,mixed> $extraSet @param list<string> $whitelist
 * @return array{0:list<string>,1:list<mixed>,2:?string}
 */
function sm__extra_set(array $extraSet, array $whitelist): array
{
    $sets = []; $params = [];
    foreach ($extraSet as $col => $val) {
        if (!in_array((string)$col, $whitelist, true)) {
            return [[], [], 'Column not allowed in this transition: ' . $col];
        }
        $sets[] = $col . '=?'; $params[] = $val;
    }
    return [$sets, $params, null];
}

/** @param array<string,mixed>|null $row */
function sm__fetch(PDO $pdo, string $table, int $id): ?array
{
    // $table only ever comes from the fixed literals in this file.
    $st = $pdo->prepare("SELECT * FROM $table WHERE id=?");
    $st->execute([$id]);
    $r = $st->fetch(PDO::FETCH_ASSOC);
    return $r ?: null;
}

/* ------------------------------------------------------------------ */
/* Envelope                                                            */
/* ------------------------------------------------------------------ */

/**
 * Transition an envelope. $opts:
 *   extra_set      array column=>value (whitelisted, applied atomically)
 *   expected_from  string|list<string> further restrict allowed from-states
 *                  (e.g. gap void is sent-only while web/API void also
 *                  allows draft/expired)
 *   where_sql / where_params  extra trusted internal condition appended to
 *                  the conditional UPDATE (e.g. cron expiry due-check)
 *   via            string naming the route; required for expired->sent
 *                  ('deadline') and ->deleted ('scheduled_delete'|
 *                  'retention_delete'|'deletion_rollback' compensation)
 *   audit_event    string|false|null  null = default event for the target
 *                  state, false = caller audits itself (preserves existing
 *                  event order/counts at those call sites)
 *   signers / all_signed  when transitioning to completed, validated if given
 * @param array<string,mixed> $opts @return array<string,mixed>
 */
function sm_envelope_transition(PDO $pdo, int $id, string $to, string $actor,
                                string $detail = '', array $opts = []): array
{
    $action = (string)($opts['action'] ?? ('envelope_' . $to));
    $known = ['draft', 'sent', 'completed', 'declined', 'voided', 'expired', 'deleted'];
    if (!in_array($to, $known, true)) {
        return sm_result(false, 'SM_UNKNOWN_STATE', 'Unknown envelope status: ' . $to . '.',
            422, 'envelope', $action, null, $to, $actor, ['id' => $id]);
    }
    return sm__tx($pdo, function () use ($pdo, $id, $to, $actor, $detail, $opts, $action) {
        $env = sm__fetch($pdo, 'envelopes', $id);
        if (!$env) {
            return sm_result(false, 'SM_NOT_FOUND', 'Envelope not found.', 404,
                'envelope', $action, null, $to, $actor, ['id' => $id]);
        }
        $from = (string)$env['status'];
        $via = (string)($opts['via'] ?? '');
        // Cron compensation: a claimed deletion whose files could not be
        // removed is rolled back to the pre-claim status. This is the one
        // way out of the terminal 'deleted' tombstone, and only as an
        // explicit rollback of a claim this same run made.
        $compensation = $from === 'deleted' && $via === 'deletion_rollback'
            && in_array($to, ['draft', 'sent', 'completed', 'declined', 'voided', 'expired'], true);
        if (!$compensation && !sm_can('envelope', $from, $to)) {
            return sm_result(false, 'SM_ILLEGAL_TRANSITION',
                'Cannot move an envelope that is ' . $from . ' to ' . $to . '.',
                409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
        }
        // Terminal self-loops are orthogonal metadata only (deletion
        // scheduling flag): voiding a voided envelope, extending a
        // completed envelope's deadline, etc. stay illegal.
        if ($from === $to && in_array($from, ['completed', 'declined', 'voided'], true)
            && !in_array($action, ['delete_schedule', 'delete_cancel'], true)) {
            return sm_result(false, 'SM_ILLEGAL_TRANSITION',
                'Cannot ' . $action . ' an envelope that is ' . $from . '.',
                409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
        }
        if (isset($opts['expected_from'])) {
            $exp = is_array($opts['expected_from']) ? $opts['expected_from'] : [$opts['expected_from']];
            if (!in_array($from, $exp, true)) {
                return sm_result(false, 'SM_ILLEGAL_TRANSITION',
                    'Cannot ' . $action . ' an envelope that is ' . $from . '.',
                    409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
            }
        }
        if ($from === 'expired' && $to === 'sent' && $via !== 'deadline') {
            return sm_result(false, 'SM_EXPIRED_REVIVAL_ROUTE',
                'An expired envelope can only return to sent by extending its deadline.',
                409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
        }
        if ($to === 'deleted' && !$compensation
            && !in_array($via, ['scheduled_delete', 'retention_delete'], true)) {
            return sm_result(false, 'SM_DELETE_ROUTE',
                'Envelopes are deleted only by scheduled deletion or retention.',
                409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
        }
        if ($to === 'completed') {
            if (isset($opts['signers']) && is_array($opts['signers'])) {
                foreach ($opts['signers'] as $s) {
                    if (($s['status'] ?? '') !== 'signed') {
                        return sm_result(false, 'SM_NOT_ALL_SIGNED',
                            'Envelope cannot complete until every signer has signed.',
                            409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
                    }
                }
                if (!$opts['signers']) {
                    return sm_result(false, 'SM_NOT_ALL_SIGNED',
                        'Envelope cannot complete with no signers.',
                        409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
                }
            } elseif (array_key_exists('all_signed', $opts) && empty($opts['all_signed'])) {
                return sm_result(false, 'SM_NOT_ALL_SIGNED',
                    'Envelope cannot complete until every signer has signed.',
                    409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
            }
        }
        [$sets, $params, $err] = sm__extra_set($opts['extra_set'] ?? [],
            ['completed_at', 'deleted_at', 'delete_after', 'expires_at', 'deadline_days',
             'reminder_days', 'signed_name', 'signed_sha256', 'cert_name', 'cert_sha256',
             'stored_name', 'token_days']);
        if ($err !== null) {
            return sm_result(false, 'SM_BAD_EXTRA_SET', $err, 500,
                'envelope', $action, $from, $to, $actor, ['id' => $id]);
        }
        $sql = 'UPDATE envelopes SET status=?' . ($sets ? ', ' . implode(', ', $sets) : '')
            . ' WHERE id=? AND status=?';
        $args = array_merge([$to], $params, [$id, $from]);
        if (!empty($opts['where_sql'])) {
            $sql .= ' AND (' . $opts['where_sql'] . ')';
            $args = array_merge($args, $opts['where_params'] ?? []);
        }
        $st = $pdo->prepare($sql);
        $st->execute($args);
        if ($st->rowCount() !== 1) {
            // Same-value transition on a driver that counts changed rows:
            // verify the row really is in the target state before failing.
            $won = false;
            if ($from === $to && empty($opts['where_sql'])) {
                $chk = sm__fetch($pdo, 'envelopes', $id);
                $won = $chk !== null && (string)$chk['status'] === $to;
            }
            if (!$won) {
                $nowRow = sm__fetch($pdo, 'envelopes', $id);
                return sm_result(false, 'SM_STATE_CHANGED',
                    'Envelope state changed concurrently (now '
                    . ($nowRow ? (string)$nowRow['status'] : 'gone') . '). Reload and retry.',
                    409, 'envelope', $action, $from, $to, $actor, ['id' => $id]);
            }
        }
        $auditEvent = $opts['audit_event'] ?? null;
        if ($auditEvent === null) {
            $auditEvent = ['sent' => 'sent', 'voided' => 'voided', 'declined' => 'declined',
                           'completed' => 'completed', 'expired' => 'expired',
                           'deleted' => 'deleted', 'draft' => 'draft'][$to] ?? 'state_changed';
        }
        if ($auditEvent !== false) {
            sm__audit_envelope($pdo, $id, (string)$auditEvent,
                sm__detail($detail, $actor, $from, $to));
        }
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'envelope', $action, $from, $to,
            $actor, ['id' => $id,
                     'legacy' => ($to === 'voided' && in_array($from, ['draft', 'expired'], true))
                                 || $compensation]);
    });
}

/* ------------------------------------------------------------------ */
/* Signer / approver / copy recipient                                  */
/* ------------------------------------------------------------------ */

/** Derived signer state from a signers row. */
function sm_signer_state(array $signer): string
{
    $status = (string)($signer['status'] ?? 'pending');
    if ($status === 'signed' || $status === 'declined') return $status;
    if (!empty($signer['viewed_at'])) return 'viewed';
    if (!empty($signer['token_hash'])) return 'notified';
    return 'pending';
}

/**
 * Group gating, pure: may this signer act now, given every signer row?
 * Earlier groups (smaller ord) must all be signed; a declined earlier
 * signer blocks (the envelope is declined in that case anyway).
 * @param array<string,mixed> $signer @param list<array<string,mixed>> $allSigners
 * @return array<string,mixed>
 */
function sm_signer_can_act(array $signer, array $allSigners, ?string $envelopeStatus = null): array
{
    $actor = (string)($signer['email'] ?? '');
    $state = sm_signer_state($signer);
    $fail = fn(string $code, string $msg, int $http = 409) => sm_result(false, $code, $msg,
        $http, 'signer', 'act', $state, 'signed', $actor, ['id' => (int)($signer['id'] ?? 0)]);
    if (($signer['kind'] ?? 'signer') === 'cc') {
        return $fail('SM_CC_CANNOT_ACT', 'Copy recipients cannot sign, approve or decline.', 403);
    }
    if ($envelopeStatus !== null && $envelopeStatus !== 'sent') {
        return $fail('SM_ENVELOPE_NOT_SENT', 'Envelope is ' . $envelopeStatus . ', not sent.');
    }
    if ($state === 'signed' || $state === 'declined') {
        return $fail('SM_SIGNER_ALREADY_ACTED', 'Signer has already ' . $state . '.');
    }
    $ord = (int)($signer['ord'] ?? 1);
    foreach ($allSigners as $s) {
        if ((int)($s['id'] ?? 0) === (int)($signer['id'] ?? -1)) continue;
        if ((int)($s['ord'] ?? 1) < $ord && ($s['status'] ?? '') !== 'signed') {
            return $fail('SM_NOT_ACTIVE_GROUP',
                'It is not this signer\'s turn yet. An earlier signing group must sign first.');
        }
    }
    return sm_result(true, 'SM_OK', 'Allowed.', 200, 'signer', 'act', $state, 'signed',
        $actor, ['id' => (int)($signer['id'] ?? 0)]);
}

/** DB variant of sm_signer_can_act(). @return array<string,mixed> */
function sm_signer_can_act_db(PDO $pdo, int $signerId): array
{
    $signer = sm__fetch($pdo, 'signers', $signerId);
    if (!$signer) {
        return sm_result(false, 'SM_NOT_FOUND', 'Signer not found.', 404,
            'signer', 'act', null, 'signed', '', ['id' => $signerId]);
    }
    $st = $pdo->prepare('SELECT * FROM signers WHERE envelope_id=? ORDER BY ord,id');
    $st->execute([(int)$signer['envelope_id']]);
    $env = sm__fetch($pdo, 'envelopes', (int)$signer['envelope_id']);
    return sm_signer_can_act($signer, $st->fetchAll(PDO::FETCH_ASSOC),
        $env ? (string)$env['status'] : null);
}

/**
 * Transition a signer. Logical targets: pending (correction), notified
 * (token issued / reminded), viewed, signed, approved (approver only,
 * persists signed), declined, delegated (person replaced, stays pending).
 * $opts: extra_set, where_sql/where_params, audit_event (null = default
 * for signed/approved/declined/delegated/viewed, false = caller audits;
 * notified/pending default to no audit because notify_signer()/callers
 * already audit those), require_envelope_status (list|false; default
 * ['sent'] for act/notify/view/delegate targets, none for 'pending'
 * corrections which are also allowed on drafts), check_group (bool:
 * enforce sm_signer_can_act group gating for signed/approved/declined).
 * @param array<string,mixed> $opts @return array<string,mixed>
 */
function sm_signer_transition(PDO $pdo, int $id, string $to, string $actor,
                              string $detail = '', array $opts = []): array
{
    $action = (string)($opts['action'] ?? ('signer_' . $to));
    $known = ['pending', 'notified', 'viewed', 'signed', 'approved', 'declined', 'delegated'];
    if (!in_array($to, $known, true)) {
        return sm_result(false, 'SM_UNKNOWN_STATE', 'Unknown signer state: ' . $to . '.',
            422, 'signer', $action, null, $to, $actor, ['id' => $id]);
    }
    return sm__tx($pdo, function () use ($pdo, $id, $to, $actor, $detail, $opts, $action) {
        $signer = sm__fetch($pdo, 'signers', $id);
        if (!$signer) {
            return sm_result(false, 'SM_NOT_FOUND', 'Signer not found.', 404,
                'signer', $action, null, $to, $actor, ['id' => $id]);
        }
        $envId = (int)$signer['envelope_id'];
        $from = sm_signer_state($signer);
        $kind = (string)($signer['kind'] ?? 'signer');
        if ($kind === 'cc') {
            return sm_result(false, 'SM_CC_CANNOT_ACT',
                'Copy recipients cannot sign, approve or decline.', 403,
                'signer', $action, $from, $to, $actor, ['id' => $id]);
        }
        if ($to === 'approved' && $kind !== 'approver') {
            return sm_result(false, 'SM_ROLE_MISMATCH',
                'Only approvers can approve; signers sign.', 403,
                'signer', $action, $from, $to, $actor, ['id' => $id]);
        }
        if (!sm_can('signer', $from, $to)) {
            return sm_result(false, 'SM_ILLEGAL_TRANSITION',
                'Signer has already ' . $from . '; cannot move to ' . $to . '.',
                409, 'signer', $action, $from, $to, $actor, ['id' => $id]);
        }
        $requireEnv = $opts['require_envelope_status']
            ?? ($to === 'pending' ? false : ['sent']);
        $env = null;
        if ($requireEnv !== false) {
            $env = sm__fetch($pdo, 'envelopes', $envId);
            $allowed = is_array($requireEnv) ? $requireEnv : [$requireEnv];
            if (!$env || !in_array((string)$env['status'], $allowed, true)) {
                return sm_result(false, 'SM_ENVELOPE_NOT_SENT',
                    'Envelope is ' . ($env ? (string)$env['status'] : 'gone') . ', not sent.',
                    409, 'signer', $action, $from, $to, $actor, ['id' => $id]);
            }
        }
        if (!empty($opts['check_group']) && in_array($to, ['signed', 'approved', 'declined'], true)) {
            $st = $pdo->prepare('SELECT * FROM signers WHERE envelope_id=? ORDER BY ord,id');
            $st->execute([$envId]);
            $gate = sm_signer_can_act($signer, $st->fetchAll(PDO::FETCH_ASSOC),
                $env ? (string)$env['status'] : 'sent');
            if (!$gate['ok']) { $gate['action'] = $action; $gate['to'] = $to; return $gate; }
        }
        [$sets, $params, $err] = sm__extra_set($opts['extra_set'] ?? [],
            ['name', 'email', 'phone', 'signed_at', 'viewed_at', 'consent_at',
             'consent_version', 'decline_reason', 'token_hash', 'token_expires',
             'ip', 'ua', 'sig_type', 'sig_text', 'sig_file', 'sig_style', 'meaning',
             'initials_text', 'initials_file', 'initials_style', 'last_reminded_at',
             'access_code_hash', 'otp_hash', 'otp_expires', 'delegated_from']);
        if ($err !== null) {
            return sm_result(false, 'SM_BAD_EXTRA_SET', $err, 500,
                'signer', $action, $from, $to, $actor, ['id' => $id]);
        }
        // Persisted status: only signed/approved/declined change it; every
        // other logical target keeps the row 'pending' (see header).
        $dbTo = in_array($to, ['signed', 'approved'], true) ? 'signed'
            : ($to === 'declined' ? 'declined' : 'pending');
        $sql = 'UPDATE signers SET status=?' . ($sets ? ', ' . implode(', ', $sets) : '')
            . ' WHERE id=? AND status=?';
        $args = array_merge([$dbTo], $params, [$id, (string)$signer['status']]);
        if (!empty($opts['where_sql'])) {
            $sql .= ' AND (' . $opts['where_sql'] . ')';
            $args = array_merge($args, $opts['where_params'] ?? []);
        }
        $st = $pdo->prepare($sql);
        $st->execute($args);
        if ($st->rowCount() !== 1) {
            $won = false;
            if ($dbTo === (string)$signer['status'] && empty($opts['where_sql'])) {
                $chk = sm__fetch($pdo, 'signers', $id);
                $won = $chk !== null && (string)$chk['status'] === $dbTo
                    && sm_signer_state($chk) !== 'signed' && sm_signer_state($chk) !== 'declined';
            }
            if (!$won) {
                return sm_result(false, 'SM_STATE_CHANGED',
                    'Signer state changed concurrently. Reload and retry.',
                    409, 'signer', $action, $from, $to, $actor, ['id' => $id]);
            }
        }
        $auditEvent = $opts['audit_event'] ?? null;
        if ($auditEvent === null) {
            $auditEvent = ['signed' => 'signed', 'approved' => 'approved',
                           'declined' => 'declined', 'delegated' => 'delegated',
                           'viewed' => 'viewed'][$to] ?? false;
        }
        if ($auditEvent !== false) {
            sm__audit_envelope($pdo, $envId, (string)$auditEvent,
                sm__detail($detail, $actor, $from, $to));
        }
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'signer', $action, $from, $to,
            $actor, ['id' => $id, 'envelope_id' => $envId]);
    });
}

/** Derived copy-recipient state: pending until notified_at is set. */
function sm_copy_recipient_state(array $row): string
{
    return !empty($row['notified_at']) ? 'notified' : 'pending';
}

/**
 * Notify (or re-notify) a copy recipient: pending/notified -> notified.
 * Copy recipients never sign; this is their only transition.
 * @param array<string,mixed> $opts @return array<string,mixed>
 */
function sm_copy_recipient_transition(PDO $pdo, int $id, string $to, string $actor,
                                      string $detail = '', array $opts = []): array
{
    $action = (string)($opts['action'] ?? 'copy_notify');
    if ($to !== 'notified') {
        return sm_result(false, 'SM_ILLEGAL_TRANSITION',
            'Copy recipients can only be notified; they cannot ' . $to . '.', 409,
            'copy_recipient', $action, null, $to, $actor, ['id' => $id]);
    }
    return sm__tx($pdo, function () use ($pdo, $id, $actor, $detail, $opts, $action) {
        $row = sm__fetch($pdo, 'copy_recipients', $id);
        if (!$row) {
            return sm_result(false, 'SM_NOT_FOUND', 'Copy recipient not found.', 404,
                'copy_recipient', $action, null, 'notified', $actor, ['id' => $id]);
        }
        $from = sm_copy_recipient_state($row);
        [$sets, $params, $err] = sm__extra_set($opts['extra_set'] ?? [],
            ['token_hash', 'token_expires', 'notified_at']);
        if ($err !== null) {
            return sm_result(false, 'SM_BAD_EXTRA_SET', $err, 500,
                'copy_recipient', $action, $from, 'notified', $actor, ['id' => $id]);
        }
        if (!$sets) { $sets = ['notified_at=?']; $params = [sm__now()]; }
        // Conditional on the notified_at we read, so a concurrent notify
        // (which rotates the token) is not silently overwritten.
        $st = $pdo->prepare('UPDATE copy_recipients SET ' . implode(', ', $sets)
            . ' WHERE id=? AND (notified_at=? OR (notified_at IS NULL AND ? IS NULL))');
        $st->execute(array_merge($params, [$id, $row['notified_at'] ?? null, $row['notified_at'] ?? null]));
        if ($st->rowCount() !== 1) {
            return sm_result(false, 'SM_STATE_CHANGED',
                'Copy recipient was notified concurrently. Reload and retry.', 409,
                'copy_recipient', $action, $from, 'notified', $actor, ['id' => $id]);
        }
        $auditEvent = $opts['audit_event'] ?? false; // caller audits copy_emailed/copy_link_created
        if ($auditEvent !== false) {
            sm__audit_envelope($pdo, (int)$row['envelope_id'], (string)$auditEvent,
                sm__detail($detail, $actor, $from, 'notified'));
        }
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'copy_recipient', $action,
            $from, 'notified', $actor, ['id' => $id, 'envelope_id' => (int)$row['envelope_id']]);
    });
}

/* ------------------------------------------------------------------ */
/* Direct links                                                        */
/* ------------------------------------------------------------------ */

/**
 * Derived direct-link state. Precedence matches the existing
 * p3_direct_link_status(): disabled > expired > exhausted > active.
 * Expiry comparison is <= now (a link expiring exactly now is expired).
 * @param array<string,mixed> $link
 */
function sm_direct_link_state(array $link, ?string $now = null): string
{
    $now = $now ?? sm__now();
    if (empty($link['enabled'])) return 'disabled';
    if ((string)($link['expires_at'] ?? '') <= $now) return 'expired';
    if (!empty($link['max_uses']) && (int)($link['use_count'] ?? 0) >= (int)$link['max_uses']) {
        return 'exhausted';
    }
    return 'active';
}

/**
 * Guard a direct-link action. enable/disable are always allowed (and
 * idempotent; enabling an expired/exhausted link leaves it derived
 * expired/exhausted, as before). use requires active.
 * @param array<string,mixed> $link @return array<string,mixed>
 */
function sm_direct_link_guard(array $link, string $action, string $actor = ''): array
{
    $state = sm_direct_link_state($link);
    $id = isset($link['id']) ? (int)$link['id'] : null;
    if (!in_array($action, ['enable', 'disable', 'use'], true)) {
        return sm_result(false, 'SM_UNKNOWN_ACTION', 'Unknown direct link action: ' . $action . '.',
            422, 'direct_link', $action, $state, null, $actor, ['id' => $id, 'state' => $state]);
    }
    if ($action === 'use' && $state !== 'active') {
        $msg = $state === 'expired' ? 'This signing link has expired.'
            : ($state === 'exhausted' ? 'This signing link has reached its limit.'
            : 'This signing link is not available.');
        return sm_result(false, 'SM_LINK_' . strtoupper($state), $msg, 409,
            'direct_link', $action, $state, 'active', $actor, ['id' => $id, 'state' => $state]);
    }
    $to = $action === 'enable' ? 'active' : ($action === 'disable' ? 'disabled' : 'active');
    return sm_result(true, 'SM_OK', 'Allowed.', 200, 'direct_link', $action, $state, $to,
        $actor, ['id' => $id, 'state' => $state]);
}

/**
 * Enable/disable a direct link (ownership already checked by caller).
 * Conditional on the enabled flag read, idempotent, system-audited.
 * @param array<string,mixed> $opts audit_event string|false (default
 *        direct_link_enabled/disabled, as existing call sites)
 * @return array<string,mixed>
 */
function sm_direct_link_set_enabled(PDO $pdo, int $id, bool $enabled, string $actor,
                                    array $opts = []): array
{
    $action = $enabled ? 'enable' : 'disable';
    return sm__tx($pdo, function () use ($pdo, $id, $enabled, $actor, $opts, $action) {
        $link = sm__fetch($pdo, 'direct_links', $id);
        if (!$link) {
            return sm_result(false, 'SM_NOT_FOUND', 'Direct link not found.', 404,
                'direct_link', $action, null, $enabled ? 'active' : 'disabled', $actor, ['id' => $id]);
        }
        $from = sm_direct_link_state($link);
        $st = $pdo->prepare('UPDATE direct_links SET enabled=? WHERE id=? AND enabled=?');
        $st->execute([$enabled ? 1 : 0, $id, (int)$link['enabled']]);
        if ($st->rowCount() !== 1) {
            $chk = sm__fetch($pdo, 'direct_links', $id);
            if (!$chk || (int)$chk['enabled'] !== ($enabled ? 1 : 0)) {
                return sm_result(false, 'SM_STATE_CHANGED',
                    'Direct link changed concurrently. Reload and retry.', 409,
                    'direct_link', $action, $from, $enabled ? 'active' : 'disabled',
                    $actor, ['id' => $id]);
            }
        }
        $auditEvent = $opts['audit_event'] ?? ($enabled ? 'direct_link_enabled' : 'direct_link_disabled');
        if ($auditEvent !== false) {
            sm__audit_system($pdo, (string)$auditEvent,
                (string)($opts['audit_detail'] ?? ('Link #' . $id)), $actor);
        }
        $fresh = sm__fetch($pdo, 'direct_links', $id);
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'direct_link', $action, $from,
            $fresh ? sm_direct_link_state($fresh) : ($enabled ? 'active' : 'disabled'),
            $actor, ['id' => $id, 'state' => $fresh ? sm_direct_link_state($fresh) : null]);
    });
}

/**
 * Claim one use of a direct link atomically (the existing redeem claim):
 * succeeds only while enabled, unexpired and under max_uses, so
 * concurrent visitors cannot overshoot or race a disable/expiry.
 * @return array<string,mixed>
 */
function sm_direct_link_claim_use(PDO $pdo, int $id, string $actor = ''): array
{
    $now = sm__now();
    $st = $pdo->prepare('UPDATE direct_links SET use_count=use_count+1, last_used_at=?'
        . ' WHERE id=? AND enabled=1 AND expires_at>? AND (max_uses IS NULL OR use_count<max_uses)');
    $st->execute([$now, $id, $now]);
    if ($st->rowCount() === 1) {
        $fresh = sm__fetch($pdo, 'direct_links', $id);
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'direct_link', 'use', 'active',
            $fresh ? sm_direct_link_state($fresh) : 'active', $actor,
            ['id' => $id, 'state' => $fresh ? sm_direct_link_state($fresh) : 'active']);
    }
    $link = sm__fetch($pdo, 'direct_links', $id);
    if (!$link) {
        return sm_result(false, 'SM_NOT_FOUND', 'This signing link is not available.', 404,
            'direct_link', 'use', null, 'active', $actor, ['id' => $id]);
    }
    $guard = sm_direct_link_guard($link, 'use', $actor);
    if ($guard['ok']) { // state looked active but the claim lost a race
        $guard = sm_result(false, 'SM_STATE_CHANGED', 'This signing link is not available.',
            409, 'direct_link', 'use', $guard['from'], 'active', $actor, ['id' => $id]);
    }
    return $guard;
}

/** Release a claimed use when envelope creation failed (compensation). */
function sm_direct_link_release_use(PDO $pdo, int $id): void
{
    $pdo->prepare('UPDATE direct_links SET use_count=CASE WHEN use_count>0 THEN use_count-1 ELSE 0 END WHERE id=?')
        ->execute([$id]);
}

/* ------------------------------------------------------------------ */
/* Webhook deliveries                                                  */
/* ------------------------------------------------------------------ */

const SM_WEBHOOK_MAX_ATTEMPTS = 5;

/** Derived delivery state: pending|retrying|delivered|failed|dead. */
function sm_webhook_state(array $delivery, int $maxAttempts = SM_WEBHOOK_MAX_ATTEMPTS): string
{
    $status = (string)($delivery['status'] ?? 'pending');
    $attempts = (int)($delivery['attempts'] ?? 0);
    if ($status === 'delivered') return 'delivered';
    if ($status === 'failed') return $attempts >= $maxAttempts ? 'dead' : 'failed';
    return $attempts > 0 ? 'retrying' : 'pending';
}

/**
 * Transition a webhook delivery. Logical targets pending/retrying/
 * delivered/failed/dead; dead and retrying map onto the persisted
 * 'failed'/'pending' column values (see header). $opts: extra_set
 * (attempts/next_retry_at/last_error/delivered_at), where_sql/
 * where_params (e.g. the attempts CAS claim), max_attempts,
 * audit_event (default false: webhook_attempt() audits the envelope).
 * @param array<string,mixed> $opts @return array<string,mixed>
 */
function sm_webhook_transition(PDO $pdo, int $id, string $to, string $actor,
                               string $detail = '', array $opts = []): array
{
    $action = (string)($opts['action'] ?? ('webhook_' . $to));
    $max = (int)($opts['max_attempts'] ?? SM_WEBHOOK_MAX_ATTEMPTS);
    if (!in_array($to, ['pending', 'retrying', 'delivered', 'failed', 'dead'], true)) {
        return sm_result(false, 'SM_UNKNOWN_STATE', 'Unknown webhook delivery state: ' . $to . '.',
            422, 'webhook_delivery', $action, null, $to, $actor, ['id' => $id]);
    }
    return sm__tx($pdo, function () use ($pdo, $id, $to, $actor, $detail, $opts, $action, $max) {
        $row = sm__fetch($pdo, 'webhook_deliveries', $id);
        if (!$row) {
            return sm_result(false, 'SM_NOT_FOUND', 'Webhook delivery not found.', 404,
                'webhook_delivery', $action, null, $to, $actor, ['id' => $id]);
        }
        $from = sm_webhook_state($row, $max);
        if (!sm_can('webhook_delivery', $from, $to)) {
            return sm_result(false, 'SM_ILLEGAL_TRANSITION',
                'Cannot move a webhook delivery that is ' . $from . ' to ' . $to . '.',
                409, 'webhook_delivery', $action, $from, $to, $actor, ['id' => $id]);
        }
        $attemptsAfter = isset($opts['extra_set']['attempts'])
            ? (int)$opts['extra_set']['attempts'] : (int)$row['attempts'];
        if ($to === 'dead' && $attemptsAfter < $max) {
            return sm_result(false, 'SM_ATTEMPTS_NOT_EXHAUSTED',
                'Delivery is not dead until ' . $max . ' attempts have failed.', 409,
                'webhook_delivery', $action, $from, $to, $actor, ['id' => $id]);
        }
        [$sets, $params, $err] = sm__extra_set($opts['extra_set'] ?? [],
            ['attempts', 'next_retry_at', 'last_error', 'delivered_at']);
        if ($err !== null) {
            return sm_result(false, 'SM_BAD_EXTRA_SET', $err, 500,
                'webhook_delivery', $action, $from, $to, $actor, ['id' => $id]);
        }
        $dbTo = $to === 'dead' ? 'failed' : ($to === 'retrying' ? 'pending' : $to);
        $sql = 'UPDATE webhook_deliveries SET status=?' . ($sets ? ', ' . implode(', ', $sets) : '')
            . ' WHERE id=? AND status=?';
        $args = array_merge([$dbTo], $params, [$id, (string)$row['status']]);
        if (!empty($opts['where_sql'])) {
            $sql .= ' AND (' . $opts['where_sql'] . ')';
            $args = array_merge($args, $opts['where_params'] ?? []);
        }
        $st = $pdo->prepare($sql);
        $st->execute($args);
        if ($st->rowCount() !== 1) {
            $won = false;
            if ($dbTo === (string)$row['status'] && empty($opts['where_sql'])) {
                $chk = sm__fetch($pdo, 'webhook_deliveries', $id);
                $won = $chk !== null && (string)$chk['status'] === $dbTo;
            }
            if (!$won) {
                return sm_result(false, 'SM_STATE_CHANGED',
                    'Webhook delivery changed concurrently. Reload and retry.', 409,
                    'webhook_delivery', $action, $from, $to, $actor, ['id' => $id]);
            }
        }
        $auditEvent = $opts['audit_event'] ?? false;
        if ($auditEvent !== false && !empty($row['envelope_id'])) {
            sm__audit_envelope($pdo, (int)$row['envelope_id'], (string)$auditEvent,
                sm__detail($detail, $actor, $from, $to));
        }
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'webhook_delivery', $action,
            $from, $to, $actor, ['id' => $id]);
    });
}

/* ------------------------------------------------------------------ */
/* API keys                                                            */
/* ------------------------------------------------------------------ */

/**
 * Derived API-key state. Revoked wins over expired. Expiry uses
 * expires_at < now (a key expiring exactly now is still usable), matching
 * gap_api_key_authenticate().
 * @param array<string,mixed> $key
 */
function sm_api_key_state(array $key, ?string $now = null): string
{
    if (!empty($key['revoked_at'])) return 'revoked';
    $now = $now ?? sm__now();
    if (!empty($key['expires_at']) && (string)$key['expires_at'] < $now) return 'expired';
    return 'active';
}

/**
 * Guard an API-key action: use (active only, plus scope), revoke, rotate.
 * Scope semantics match gap_api_key_authenticate() exactly, including its
 * known quirk that a write request requires scope 'write' (an 'admin'
 * scope key does not pass the write check there); fixing that is a
 * behaviour change for a separate change, not this one.
 * @param array<string,mixed> $key @return array<string,mixed>
 */
function sm_api_key_guard(array $key, string $action, string $actor = '',
                          string $neededScope = 'read'): array
{
    $state = sm_api_key_state($key);
    $id = isset($key['id']) ? (int)$key['id'] : null;
    if (!in_array($action, ['use', 'revoke', 'rotate'], true)) {
        return sm_result(false, 'SM_UNKNOWN_ACTION', 'Unknown API key action: ' . $action . '.',
            422, 'api_key', $action, $state, null, $actor, ['id' => $id, 'state' => $state]);
    }
    if ($action === 'use') {
        if ($state !== 'active') {
            return sm_result(false, 'SM_API_KEY_' . strtoupper($state),
                'API key is ' . $state . '.', 401, 'api_key', $action, $state, $state,
                $actor, ['id' => $id, 'state' => $state]);
        }
        $scope = (string)($key['scope'] ?? 'write');
        if (!in_array($scope, ['read', 'write', 'admin'], true)) $scope = 'read';
        if ($neededScope === 'write' && $scope !== 'write') {
            return sm_result(false, 'SM_API_KEY_SCOPE',
                'This key is read-only. Use a key with write access.', 403,
                'api_key', $action, $state, $state, $actor, ['id' => $id, 'state' => $state]);
        }
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'api_key', $action, $state, $state,
            $actor, ['id' => $id, 'state' => $state]);
    }
    $to = $action === 'revoke' ? 'revoked' : 'rotated';
    if (!sm_can('api_key', $state, $to)) {
        return sm_result(false, 'SM_ILLEGAL_TRANSITION',
            'Cannot ' . $action . ' an API key that is ' . $state . '.', 409,
            'api_key', $action, $state, $to, $actor, ['id' => $id, 'state' => $state]);
    }
    return sm_result(true, 'SM_OK', 'Allowed.', 200, 'api_key', $action, $state, $to,
        $actor, ['id' => $id, 'state' => $state]);
}

/**
 * Revoke an API key. mode 'stamp' sets revoked_at (gap_api_keys_revoke,
 * idempotent: an already-revoked key stays revoked and is not re-audited);
 * mode 'delete' removes the row (web UI revoke). Conditional update, so a
 * concurrent revoke/rotate wins cleanly.
 * @param array<string,mixed> $opts @return array<string,mixed>
 */
function sm_api_key_revoke(PDO $pdo, int $id, string $actor, array $opts = []): array
{
    $mode = (string)($opts['mode'] ?? 'stamp');
    return sm__tx($pdo, function () use ($pdo, $id, $actor, $opts, $mode) {
        $key = sm__fetch($pdo, 'api_keys', $id);
        if (!$key) {
            return sm_result(false, 'SM_NOT_FOUND', 'API key not found.', 404,
                'api_key', 'revoke', null, 'revoked', $actor, ['id' => $id]);
        }
        $from = sm_api_key_state($key);
        $auditEvent = $opts['audit_event'] ?? 'api_key_revoked';
        if ($mode === 'delete') {
            $st = $pdo->prepare('DELETE FROM api_keys WHERE id=?');
            $st->execute([$id]);
            if ($st->rowCount() !== 1) {
                return sm_result(false, 'SM_STATE_CHANGED',
                    'API key changed concurrently. Reload and retry.', 409,
                    'api_key', 'revoke', $from, 'revoked', $actor, ['id' => $id]);
            }
        } else {
            if ($from === 'revoked') {
                return sm_result(true, 'SM_OK', 'Already revoked.', 200, 'api_key', 'revoke',
                    $from, 'revoked', $actor, ['id' => $id, 'state' => 'revoked', 'legacy' => true]);
            }
            $st = $pdo->prepare('UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL');
            $st->execute([sm__now(), $id]);
            if ($st->rowCount() !== 1) {
                return sm_result(false, 'SM_STATE_CHANGED',
                    'API key changed concurrently. Reload and retry.', 409,
                    'api_key', 'revoke', $from, 'revoked', $actor, ['id' => $id]);
            }
        }
        if ($auditEvent !== false) {
            sm__audit_system($pdo, (string)$auditEvent,
                (string)($opts['audit_detail'] ?? (string)($key['name'] ?? ('#' . $id))), $actor);
        }
        return sm_result(true, 'SM_OK', 'Allowed.', 200, 'api_key', 'revoke', $from,
            'revoked', $actor, ['id' => $id, 'state' => 'revoked']);
    });
}

/* ------------------------------------------------------------------ */
/* Fill session / self-fill / details sync                             */
/* ------------------------------------------------------------------ */

/** Client fill-session guard (mirrors the phase variable in assets/fill.js). */
function sm_fill_session_guard(string $from, string $to): array
{
    if (!isset(sm_maps()['fill_session'][$from])) {
        return sm_result(false, 'SM_UNKNOWN_STATE', 'Unknown fill session state: ' . $from . '.',
            422, 'fill_session', 'fill_' . $to, $from, $to, '');
    }
    if (!sm_can('fill_session', $from, $to)) {
        return sm_result(false, 'SM_ILLEGAL_TRANSITION',
            'Cannot move a fill session that is ' . $from . ' to ' . $to . '.', 409,
            'fill_session', 'fill_' . $to, $from, $to, '');
    }
    return sm_result(true, 'SM_OK', 'Allowed.', 200, 'fill_session', 'fill_' . $to, $from, $to, '');
}

/** A self_fills row is always in 'saved'; stamped is a variant, not a state. */
function sm_self_fill_state(array $row): string
{
    return 'saved';
}

/**
 * Guard converting a saved self-fill. Only a saved record can convert,
 * and only to a template or an envelope draft. The row is immutable:
 * conversion copies it, it never transitions the row itself.
 * @param array<string,mixed>|null $row @return array<string,mixed>
 */
function sm_fill_convert_guard(?array $row, string $mode, string $actor = ''): array
{
    if (!$row) {
        return sm_result(false, 'SM_NOT_FOUND', 'Saved form not found', 404,
            'self_fill', 'convert', null, 'saved', $actor);
    }
    if (!in_array($mode, ['template', 'envelope'], true)) {
        return sm_result(false, 'SM_UNKNOWN_MODE', 'Choose template or envelope draft.', 422,
            'self_fill', 'convert', 'saved', 'saved', $actor, ['id' => (int)($row['id'] ?? 0)]);
    }
    return sm_result(true, 'SM_OK', 'Allowed.', 200, 'self_fill', 'convert', 'saved', 'saved',
        $actor, ['id' => (int)($row['id'] ?? 0), 'state' => 'saved']);
}

/**
 * Details-sync guard. Actions: enable, disable, save (write details to
 * the server copy), clear (delete the server copy, keep the preference).
 * Saving requires sync already on, unless the same request enables it —
 * matching p5_fill_details(). Disable/clear are always allowed.
 * @return array<string,mixed>
 */
function sm_details_sync_guard(bool $syncOn, string $action, bool $enabling = false): array
{
    $from = $syncOn ? 'on' : 'off';
    if (!in_array($action, ['enable', 'disable', 'save', 'clear'], true)) {
        return sm_result(false, 'SM_UNKNOWN_ACTION', 'Unknown details sync action: ' . $action . '.',
            422, 'details_sync', $action, $from, null, '');
    }
    if ($action === 'save' && !$syncOn && !$enabling) {
        return sm_result(false, 'SM_SYNC_OFF',
            'Details sync is off. Turn it on before saving details to the server.', 409,
            'details_sync', $action, $from, $from, '');
    }
    $to = $action === 'disable' ? 'off' : (($action === 'enable' || $enabling) ? 'on' : $from);
    return sm_result(true, 'SM_OK', 'Allowed.', 200, 'details_sync', $action, $from, $to, '');
}
