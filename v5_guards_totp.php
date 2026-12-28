<?php
/**
 * HankoSign PHP v5: guard wiring helpers + TOTP replay protection +
 * TOTP secret encryption at rest.
 *
 * Coordinator wiring (see swarm-v5/guards-totp.md for exact call sites):
 *   require_once __DIR__ . '/v5_guards_totp.php';   // after lib.php
 *
 * This module is deliberately standalone: it needs only guards.php
 * (transition tables) and PDO. It does NOT require lib.php, so it can be
 * unit-tested alone; when lib.php IS loaded, cfg() is consulted for the
 * encryption key. No dependencies, PHP 8.1+.
 *
 * Guard contract (fail-closed):
 *   Every helper returns
 *     ['ok'=>bool, 'code'=>string, 'message'=>string, 'http'=>int,
 *      'entity'=>?string, 'action'=>?string, 'from'=>?string,
 *      'to'=>?string, 'legacy'=>bool]
 *   Unknown entity/action/machine/state, missing required context, and
 *   illegal transitions are all ok=false. Nothing here mutates state
 *   except v5_guard_cas_transition() and the TOTP store functions.
 *
 *   Defaults are STRICT upstream (guards.php tables). Existing PHP
 *   behaviour that diverges from upstream (voiding a draft, creating an
 *   envelope already 'sent', cron writing 'expired'/'deleted', retention
 *   without a warning step, ...) is allowed only when the caller passes
 *   ctx ['allow_php_legacy'=>true]; the result then has legacy=true so
 *   the divergence stays visible and auditable. Tightening a call site
 *   later = dropping that one flag.
 */

declare(strict_types=1);

if (!function_exists('sd_transitions')) {
    require_once __DIR__ . '/guards.php';
}

/* ===================================================================== */
/* Exceptions                                                            */
/* ===================================================================== */

/** Thrown by v5_guard_assert_*(); carries the full guard result. */
final class V5GuardException extends RuntimeException
{
    public string $errorCode;
    public int $httpStatus;
    /** @var array<string,mixed> */
    public array $result;

    /** @param array<string,mixed> $result */
    public function __construct(array $result)
    {
        $this->result = $result;
        $this->errorCode = (string)($result['code'] ?? 'GUARD_ILLEGAL_TRANSITION');
        $this->httpStatus = (int)($result['http'] ?? 409);
        parent::__construct((string)($result['message'] ?? 'Illegal state transition.'), $this->httpStatus);
    }
}

/** TOTP config/crypto/store failures. Never carries secret material. */
final class V5TotpException extends RuntimeException
{
    public string $errorCode;
    public int $httpStatus;

    public function __construct(string $errorCode, string $message, int $httpStatus = 500)
    {
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        parent::__construct($message, $httpStatus);
    }
}

/* ===================================================================== */
/* Guard core                                                            */
/* ===================================================================== */

/**
 * @param array<string,mixed> $extra
 * @return array<string,mixed>
 */
function v5_guard_result(bool $ok, string $code, string $message, int $http = 200, array $extra = []): array
{
    return array_merge([
        'ok' => $ok,
        'code' => $code,
        'message' => $message,
        'http' => $ok ? 200 : $http,
        'entity' => null,
        'action' => null,
        'from' => null,
        'to' => null,
        'legacy' => false,
    ], $extra);
}

/** @param array<string,mixed> $extra @return array<string,mixed> */
function v5_guard_ok(string $entity, string $action, ?string $from, ?string $to, bool $legacy = false, array $extra = []): array
{
    return v5_guard_result(true, 'GUARD_OK', 'Allowed.', 200, array_merge([
        'entity' => $entity, 'action' => $action, 'from' => $from, 'to' => $to, 'legacy' => $legacy,
    ], $extra));
}

/** @param array<string,mixed> $extra @return array<string,mixed> */
function v5_guard_fail(string $code, string $message, string $entity, string $action, ?string $from = null, ?string $to = null, int $http = 409, array $extra = []): array
{
    return v5_guard_result(false, $code, $message, $http, array_merge([
        'entity' => $entity, 'action' => $action, 'from' => $from, 'to' => $to,
    ], $extra));
}

/**
 * Raw transition check against the guards.php tables.
 * Unknown machine => GUARD_UNKNOWN_MACHINE (422); anything not in the
 * table (including unknown from/to states) => GUARD_ILLEGAL_TRANSITION.
 *
 * @return array<string,mixed>
 */
function v5_guard_transition(string $machine, ?string $from, string $to, string $action = ''): array
{
    $tables = sd_transitions();
    if (!isset($tables[$machine])) {
        return v5_guard_fail('GUARD_UNKNOWN_MACHINE', 'Unknown state machine: ' . $machine . '.', $machine, $action, $from, $to, 422);
    }
    if (sd_can_transition($machine, $from, $to)) {
        return v5_guard_ok($machine, $action, $from, $to);
    }
    $err = sd_transition_error($machine, $from, $to, $action);
    return v5_guard_fail('GUARD_ILLEGAL_TRANSITION', $err ?? 'Illegal transition.', $machine, $action, $from, $to, 409);
}

/** @param array<string,mixed> $result */
function v5_guard_assert_result(array $result): void
{
    if (empty($result['ok'])) {
        throw new V5GuardException($result);
    }
}

function v5_guard_assert_transition(string $machine, ?string $from, string $to, string $action = ''): void
{
    v5_guard_assert_result(v5_guard_transition($machine, $from, $to, $action));
}

/** Required-context check: missing keys fail closed, never default-allow. */
/** @param array<string,mixed> $ctx @param list<string> $keys @return array<string,mixed>|null */
function v5_guard_require_ctx(array $ctx, array $keys, string $entity, string $action, ?string $from = null): ?array
{
    foreach ($keys as $k) {
        if (!array_key_exists($k, $ctx) || $ctx[$k] === null) {
            return v5_guard_fail('GUARD_CONTEXT_MISSING',
                'Guard context missing "' . $k . '" for ' . $entity . ' ' . $action . '; refusing (fail-closed).',
                $entity, $action, $from, null, 500);
        }
    }
    return null;
}

/**
 * Compare-and-swap transition: guard-check first, then sd_cas_transition().
 * A lost race (row no longer in $from) is GUARD_STATE_CHANGED, not success.
 * Whitelist limits of sd_cas_transition() apply (envelopes, signers,
 * webhook_deliveries, users.role, provider_sessions).
 *
 * @param array<string,mixed> $extraSet
 * @return array<string,mixed>
 */
function v5_guard_cas_transition(PDO $pdo, string $machine, string $table, string $id, string $statusColumn, string $from, string $to, array $extraSet = [], string $action = ''): array
{
    $check = v5_guard_transition($machine, $from, $to, $action !== '' ? $action : $machine . '_cas');
    if (!$check['ok']) {
        return $check;
    }
    try {
        $won = sd_cas_transition($pdo, $table, 'id', $id, $statusColumn, $from, $to, $extraSet);
    } catch (InvalidArgumentException $ex) {
        return v5_guard_fail('GUARD_CAS_NOT_WHITELISTED', $ex->getMessage(), $machine, $action, $from, $to, 500);
    }
    if (!$won) {
        return v5_guard_fail('GUARD_STATE_CHANGED',
            'State changed concurrently: ' . $table . ' #' . $id . ' is no longer "' . $from . '". Reload and retry.',
            $machine, $action, $from, $to, 409);
    }
    return v5_guard_ok($machine, $action, $from, $to);
}

/* ===================================================================== */
/* Envelope                                                              */
/* ===================================================================== */

/**
 * Envelope mutation guard. $status is envelopes.status (''/null = new).
 *
 * ctx: allow_php_legacy bool, signers array (for complete),
 *      all_signed bool (alternative to signers), deletion_scheduled bool,
 *      delete_after_epoch ?int, sender_notified_at_epoch ?int,
 *      deletion_cancelled_at_epoch ?int, finished_at_epoch int,
 *      retention_days int, retention_warned_at_epoch ?int, now_epoch int.
 *
 * @param array<string,mixed> $ctx
 * @return array<string,mixed>
 */
function v5_guard_envelope_action(?string $status, string $action, array $ctx = []): array
{
    $from = $status ?? '';
    $legacy = !empty($ctx['allow_php_legacy']);
    $now = isset($ctx['now_epoch']) ? (int)$ctx['now_epoch'] : time();

    // action => [allowedFrom(strict), to, legacyFrom]
    $map = [
        'create_draft'       => [[''], 'draft', []],
        'create_sent'        => [[], 'sent', ['']],               // PHP creates already-sent; upstream creates draft then sends
        'edit_fields'        => [['draft'], 'draft', []],
        'edit_signers'       => [['draft'], 'draft', []],
        'send'               => [['draft'], 'sent', []],
        'send_draft'         => [['draft'], 'sent', []],
        'void'               => [['sent'], 'voided', ['draft', 'expired']],
        'decline'            => [['sent'], 'declined', []],
        'sign'               => [['sent'], 'sent', []],           // signer guard decides the signer row
        'approve'            => [['sent'], 'sent', []],
        'complete'           => [['sent'], 'completed', []],
        'remind'             => [['sent'], 'sent', []],
        'nudge'              => [['sent'], 'sent', []],
        'nudge_all'          => [['sent'], 'sent', []],
        'new_link'           => [['sent'], 'sent', []],
        'correct_signer'     => [['sent'], 'sent', ['draft']],
        'correct_email'      => [['sent'], 'sent', ['draft']],
        'change_deadline'    => [['sent'], 'sent', ['draft']],
        'deadline'           => [['sent'], 'sent', ['draft']],
        'change_reminders'   => [['sent'], 'sent', ['draft']],
        'reminders_set'      => [['sent'], 'sent', ['draft']],
        'copy'               => [['draft', 'sent', 'completed', 'declined', 'voided'], 'draft', ['expired']],
        'copy_draft'         => [['draft', 'sent', 'completed', 'declined', 'voided'], 'draft', ['expired']],
        'copy_to_draft'      => [['draft', 'sent', 'completed', 'declined', 'voided'], 'draft', ['expired']],
        'save_template'      => [['draft', 'sent', 'completed', 'declined', 'voided'], 'saved', ['expired']],
        'save_as_template'   => [['draft', 'sent', 'completed', 'declined', 'voided'], 'saved', ['expired']],
        'delete_draft'       => [['draft'], 'deleted', []],       // row removal; 'deleted' = gone
        'schedule_deletion'  => [['completed', 'declined', 'voided'], 'scheduled', ['draft', 'sent', 'expired']],
        'delete_schedule'    => [['completed', 'declined', 'voided'], 'scheduled', ['draft', 'sent', 'expired']],
        'cancel_deletion'    => [['draft', 'sent', 'completed', 'declined', 'voided', 'expired'], 'cancelled', []],
        'delete_cancel'      => [['draft', 'sent', 'completed', 'declined', 'voided', 'expired'], 'cancelled', []],
        'expire'             => [[], 'expired', ['sent']],        // PHP cron status; upstream keeps 'sent' + notice
        'scheduled_delete'   => [[], 'deleted', ['draft', 'sent', 'completed', 'declined', 'voided', 'expired']],
        'delete_scheduled'   => [[], 'deleted', ['draft', 'sent', 'completed', 'declined', 'voided', 'expired']],
        'retention_delete'   => [['completed'], 'deleted', []],
        'download_signed'    => [['completed'], 'completed', []],
        'renew_download_links' => [['completed', 'declined', 'voided'], 'live', []],
        'download_token_create' => [['completed'], 'live', []],
    ];
    if (!isset($map[$action])) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown envelope action: ' . $action . '.', 'envelope', $action, $from, null, 422);
    }
    [$strictFrom, $to, $legacyFrom] = $map[$action];

    if ($from === 'deleted') {
        return v5_guard_fail('GUARD_ENVELOPE_DELETED', 'Envelope is deleted; it can no longer be changed.', 'envelope', $action, $from, $to);
    }
    $usedLegacy = false;
    if (in_array($from, $strictFrom, true)) {
        // strict-legal
    } elseif ($legacy && in_array($from, $legacyFrom, true)) {
        $usedLegacy = true;
    } elseif (in_array($from, $legacyFrom, true)) {
        return v5_guard_fail('GUARD_LEGACY_TRANSITION',
            'Cannot ' . $action . ' an envelope that is ' . ($from === '' ? '(new)' : $from)
            . ' under upstream rules; this is PHP-legacy behaviour and needs allow_php_legacy at the call site.',
            'envelope', $action, $from, $to);
    } else {
        // Cross-check with guards.php action table for the message.
        $sdErr = sd_envelope_action_error($from, $action);
        return v5_guard_fail('GUARD_ILLEGAL_TRANSITION',
            $sdErr ?? ('Cannot ' . $action . ' an envelope that is ' . ($from === '' ? '(new)' : $from) . '.'),
            'envelope', $action, $from, $to);
    }

    // Action-specific extra conditions (still fail-closed).
    if ($action === 'complete') {
        if (isset($ctx['signers']) && is_array($ctx['signers'])) {
            $err = sd_envelope_can_complete($from, $ctx['signers']);
            if ($err !== null) {
                return v5_guard_fail('GUARD_NOT_ALL_SIGNED', $err, 'envelope', $action, $from, $to);
            }
        } elseif (array_key_exists('all_signed', $ctx)) {
            if (empty($ctx['all_signed'])) {
                return v5_guard_fail('GUARD_NOT_ALL_SIGNED', 'Envelope cannot complete until every signer has signed.', 'envelope', $action, $from, $to);
            }
        } else {
            return v5_guard_fail('GUARD_CONTEXT_MISSING',
                'Guard context missing "signers" or "all_signed" for envelope complete; refusing (fail-closed).',
                'envelope', $action, $from, $to, 500);
        }
    }
    if (in_array($action, ['schedule_deletion', 'delete_schedule'], true) && !empty($ctx['deletion_scheduled'])) {
        return v5_guard_fail('GUARD_DELETION_ALREADY_SCHEDULED', 'Deletion is already scheduled for this envelope.', 'envelope', $action, $from, $to);
    }
    if (in_array($action, ['cancel_deletion', 'delete_cancel'], true)
        && array_key_exists('deletion_scheduled', $ctx) && empty($ctx['deletion_scheduled'])) {
        return v5_guard_fail('GUARD_NO_DELETION_SCHEDULED', 'No deletion is scheduled for this envelope.', 'envelope', $action, $from, $to);
    }
    if (in_array($action, ['scheduled_delete', 'delete_scheduled'], true)) {
        if (!array_key_exists('delete_after_epoch', $ctx)) {
            return v5_guard_fail('GUARD_CONTEXT_MISSING',
                'Guard context missing "delete_after_epoch" for envelope ' . $action . '; refusing (fail-closed).',
                'envelope', $action, $from, $to, 500);
        }
        // PHP has no sender-notified step; legacy callers pass
        // sender_notified_at_epoch = delete_after_epoch - wait, or set
        // php_no_notice. Without either, the upstream notice rule applies.
        $notified = $ctx['sender_notified_at_epoch'] ?? null;
        if ($notified === null && !empty($ctx['php_no_notice']) && $legacy) {
            $notified = 0;
            $usedLegacy = true;
        }
        $err = sd_deletion_due_error(
            $ctx['delete_after_epoch'] === null ? null : (int)$ctx['delete_after_epoch'],
            $notified === null ? null : (int)$notified,
            isset($ctx['deletion_cancelled_at_epoch']) && $ctx['deletion_cancelled_at_epoch'] !== null
                ? (int)$ctx['deletion_cancelled_at_epoch'] : null,
            $now
        );
        if ($err !== null) {
            return v5_guard_fail('GUARD_DELETION_NOT_DUE', $err, 'envelope', $action, $from, $to);
        }
    }
    if ($action === 'retention_delete') {
        if (!isset($ctx['finished_at_epoch'], $ctx['retention_days'])) {
            return v5_guard_fail('GUARD_CONTEXT_MISSING',
                'Guard context missing "finished_at_epoch"/"retention_days" for envelope retention_delete; refusing (fail-closed).',
                'envelope', $action, $from, $to, 500);
        }
        $warned = $ctx['retention_warned_at_epoch'] ?? null;
        if ($warned === null && !empty($ctx['php_no_warning']) && $legacy) {
            // PHP cron deletes on age alone; synthesise a warning old
            // enough to pass the timing helper, but keep the elapsed-
            // retention check real. Flagged legacy in the result.
            $warned = $now - (sd_limits()['retention_warning_days'] + 1) * 86400;
            $usedLegacy = true;
        }
        $err = sd_retention_due_error((int)$ctx['finished_at_epoch'], (int)$ctx['retention_days'],
            $warned === null ? null : (int)$warned, $now);
        if ($err !== null) {
            return v5_guard_fail('GUARD_RETENTION_NOT_DUE', $err, 'envelope', $action, $from, $to);
        }
    }

    return v5_guard_ok('envelope', $action, $from, $to, $usedLegacy);
}

/* ===================================================================== */
/* Signer                                                                */
/* ===================================================================== */

/**
 * Signer mutation guard. PHP signers stay 'pending' until they act (the
 * 'notified' state is not written), so by default a pending signer in the
 * active step is treated as notified; pass ctx
 * php_pending_means_notified=false once activation writes 'notified'.
 *
 * ctx: token_live bool (required for sign/approve/decline),
 *      is_active_step bool (required for sign/approve/decline),
 *      allow_php_legacy bool (correct/remind on draft envelope),
 *      token_state string (for rotate_token/expire_token).
 *
 * @param array<string,mixed> $ctx
 * @return array<string,mixed>
 */
function v5_guard_signer_action(string $envelopeStatus, string $signerStatus, string $role, string $action, array $ctx = []): array
{
    $legacy = !empty($ctx['allow_php_legacy']);
    $phpPending = !array_key_exists('php_pending_means_notified', $ctx) || !empty($ctx['php_pending_means_notified']);
    $machine = $role === 'approver' ? 'approver' : 'signer';
    $effective = ($signerStatus === 'pending' && $phpPending) ? 'notified' : $signerStatus;

    $known = ['sign', 'approve', 'decline', 'remind', 'new_link', 'correct_email', 'correct_signer',
              'consent', 'otp_issue', 'otp_verify', 'access_unlock', 'activate', 'notify',
              'rotate_token', 'expire_token', 'view'];
    if (!in_array($action, $known, true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown signer action: ' . $action . '.', 'signer', $action, $signerStatus, null, 422);
    }
    if ($role === 'cc') {
        return v5_guard_fail('GUARD_CC_CANNOT_SIGN', 'Copy recipients cannot sign, approve, decline or be reminded as signers.', 'signer', $action, $signerStatus, null, 403);
    }
    if (!in_array($role, ['signer', 'approver'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ROLE', 'Unknown recipient role: ' . $role . '.', 'signer', $action, $signerStatus, null, 422);
    }
    if ($action === 'sign' && $role === 'approver') {
        return v5_guard_fail('GUARD_ROLE_MISMATCH', 'Approvers approve or decline; they do not sign fields.', 'signer', $action, $signerStatus, 'signed', 403);
    }
    if ($action === 'approve' && $role !== 'approver') {
        return v5_guard_fail('GUARD_ROLE_MISMATCH', 'Only approvers can approve; signers sign.', 'signer', $action, $signerStatus, 'signed', 403);
    }

    if (in_array($action, ['sign', 'approve', 'decline'], true)) {
        if ($miss = v5_guard_require_ctx($ctx, ['token_live', 'is_active_step'], 'signer', $action, $signerStatus)) {
            return $miss;
        }
        $err = sd_signer_can_act($envelopeStatus, $signerStatus, $role,
            !empty($ctx['token_live']), !empty($ctx['is_active_step']), $phpPending);
        if ($err !== null) {
            $code = 'GUARD_SIGNER_CANNOT_ACT';
            if ($envelopeStatus !== 'sent') $code = 'GUARD_ENVELOPE_NOT_SENT';
            elseif (empty($ctx['token_live'])) $code = 'GUARD_TOKEN_NOT_LIVE';
            elseif (empty($ctx['is_active_step'])) $code = 'GUARD_NOT_ACTIVE_STEP';
            elseif (in_array($signerStatus, ['signed', 'declined'], true)) $code = 'GUARD_SIGNER_ALREADY_ACTED';
            return v5_guard_fail($code, $err, 'signer', $action, $signerStatus, $action === 'decline' ? 'declined' : 'signed');
        }
        $to = $action === 'decline' ? 'declined' : 'signed';
        $t = v5_guard_transition($machine, $effective, $to, $action);
        if (!$t['ok']) {
            $t['entity'] = 'signer';
            return $t;
        }
        return v5_guard_ok('signer', $action, $signerStatus, $to, $phpPending && $signerStatus === 'pending');
    }

    if (in_array($action, ['remind', 'new_link', 'correct_email', 'correct_signer', 'consent', 'otp_issue', 'otp_verify', 'access_unlock'], true)) {
        if (in_array($signerStatus, ['signed', 'declined'], true)) {
            return v5_guard_fail('GUARD_SIGNER_ALREADY_ACTED', 'Signer has already ' . $signerStatus . '; cannot ' . $action . '.', 'signer', $action, $signerStatus, $signerStatus);
        }
        if (!in_array($signerStatus, ['pending', 'notified'], true)) {
            return v5_guard_fail('GUARD_ILLEGAL_TRANSITION', 'Unknown signer status: ' . $signerStatus . '.', 'signer', $action, $signerStatus, $signerStatus, 422);
        }
        $envOk = $envelopeStatus === 'sent'
            || ($legacy && $envelopeStatus === 'draft' && in_array($action, ['correct_email', 'correct_signer'], true));
        if (!$envOk) {
            return v5_guard_fail('GUARD_ENVELOPE_NOT_SENT',
                'Cannot ' . $action . ' for an envelope that is ' . $envelopeStatus . '.',
                'signer', $action, $signerStatus, $signerStatus);
        }
        return v5_guard_ok('signer', $action, $signerStatus, $signerStatus, $legacy && $envelopeStatus === 'draft');
    }

    if (in_array($action, ['activate', 'notify'], true)) {
        if ($envelopeStatus !== 'sent') {
            return v5_guard_fail('GUARD_ENVELOPE_NOT_SENT', 'Only signers of a sent envelope can be notified; envelope is ' . $envelopeStatus . '.', 'signer', $action, $signerStatus, 'notified');
        }
        $t = v5_guard_transition($machine, $signerStatus, 'notified', $action);
        $t['entity'] = 'signer';
        return $t;
    }

    if (in_array($action, ['rotate_token', 'expire_token'], true)) {
        if ($miss = v5_guard_require_ctx($ctx, ['token_state'], 'signer', $action, $signerStatus)) {
            return $miss;
        }
        if (in_array($signerStatus, ['signed', 'declined'], true)) {
            return v5_guard_fail('GUARD_SIGNER_ALREADY_ACTED', 'Signer has already ' . $signerStatus . '; signing token is spent.', 'signer', $action, $signerStatus, 'spent');
        }
        $to = $action === 'rotate_token' ? 'live' : 'expired';
        $t = v5_guard_transition('signing_token', (string)$ctx['token_state'], $to, $action);
        $t['entity'] = 'signer';
        return $t;
    }

    // view (read, but gated the same way the sign page is)
    if (in_array($signerStatus, ['signed', 'declined'], true)) {
        return v5_guard_ok('signer', $action, $signerStatus, $signerStatus);
    }
    if ($envelopeStatus !== 'sent' || !in_array($signerStatus, ['pending', 'notified'], true)) {
        return v5_guard_fail('GUARD_SIGNER_CANNOT_ACT', 'Signing link is closed (envelope ' . $envelopeStatus . ', signer ' . $signerStatus . ').', 'signer', $action, $signerStatus, $signerStatus);
    }
    return v5_guard_ok('signer', $action, $signerStatus, $signerStatus);
}

/* ===================================================================== */
/* Template / team                                                       */
/* ===================================================================== */

/** ctx: exists bool (required except create). @param array<string,mixed> $ctx @return array<string,mixed> */
function v5_guard_template_action(string $action, array $ctx = []): array
{
    if (!in_array($action, ['create', 'use', 'delete', 'rename', 'edit'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown template action: ' . $action . '.', 'template', $action, null, null, 422);
    }
    if ($action === 'create') {
        if (!empty($ctx['exists'])) {
            return v5_guard_fail('GUARD_ALREADY_EXISTS', 'Template already exists.', 'template', $action, 'saved', 'saved');
        }
        return v5_guard_transition('template', '', 'saved', $action);
    }
    if ($miss = v5_guard_require_ctx($ctx, ['exists'], 'template', $action)) {
        return $miss;
    }
    if (empty($ctx['exists'])) {
        return v5_guard_fail('GUARD_NOT_FOUND', 'Template not found.', 'template', $action, '', null, 404);
    }
    if ($action === 'delete') {
        return v5_guard_ok('template', $action, 'saved', ''); // row removal
    }
    $r = v5_guard_transition('template', 'saved', 'saved', $action);
    $r['entity'] = 'template';
    return $r;
}

/**
 * ctx: exists bool (team row; required except create),
 *      member_exists bool (required for add_member/remove_member).
 * @param array<string,mixed> $ctx @return array<string,mixed>
 */
function v5_guard_team_action(string $action, array $ctx = []): array
{
    if (!in_array($action, ['create', 'rename', 'delete', 'add_member', 'remove_member'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown team action: ' . $action . '.', 'team', $action, null, null, 422);
    }
    if ($action === 'create') {
        if (!empty($ctx['exists'])) {
            return v5_guard_fail('GUARD_ALREADY_EXISTS', 'Team already exists.', 'team', $action, 'exists', 'exists');
        }
        $r = v5_guard_transition('team', '', 'exists', $action);
        $r['entity'] = 'team';
        return $r;
    }
    if ($miss = v5_guard_require_ctx($ctx, ['exists'], 'team', $action)) {
        return $miss;
    }
    if (empty($ctx['exists'])) {
        return v5_guard_fail('GUARD_NOT_FOUND', 'Team not found.', 'team', $action, '', null, 404);
    }
    if ($action === 'rename') {
        $r = v5_guard_transition('team', 'exists', 'exists', $action);
        $r['entity'] = 'team';
        return $r;
    }
    if ($action === 'delete') {
        return v5_guard_ok('team', $action, 'exists', ''); // row removal (+ member/envelope cleanup by caller)
    }
    if ($miss = v5_guard_require_ctx($ctx, ['member_exists'], 'team', $action)) {
        return $miss;
    }
    $from = !empty($ctx['member_exists']) ? 'present' : 'absent';
    $to = $action === 'add_member' ? 'present' : 'absent';
    if ($from === $to) {
        return v5_guard_fail(
            $action === 'add_member' ? 'GUARD_TEAM_MEMBER_EXISTS' : 'GUARD_TEAM_MEMBER_ABSENT',
            $action === 'add_member' ? 'User is already a member of this team.' : 'User is not a member of this team.',
            'team', $action, $from, $to);
    }
    $r = v5_guard_transition('team_member', $from, $to, $action);
    $r['entity'] = 'team';
    return $r;
}

/* ===================================================================== */
/* API key / webhook / download token / retention / user                 */
/* ===================================================================== */

/**
 * ctx: exists bool, revoked_at ?string, expires_at_epoch ?int,
 *      scope string, needed_scope string (use), allow_php_legacy bool
 *      (index.php revoke = DELETE row; already-revoked revoke is a no-op
 *      success in api_gaps, hence legacy/idempotent handling).
 * @param array<string,mixed> $ctx @return array<string,mixed>
 */
function v5_guard_api_key_action(string $action, array $ctx = []): array
{
    if (!in_array($action, ['create', 'revoke', 'delete', 'use'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown API key action: ' . $action . '.', 'api_key', $action, null, null, 422);
    }
    if ($action === 'create') {
        if (!empty($ctx['exists'])) {
            return v5_guard_fail('GUARD_ALREADY_EXISTS', 'API key already exists.', 'api_key', $action, 'active', 'active');
        }
        $scope = (string)($ctx['scope'] ?? '');
        if ($scope !== '' && !sd_valid_enum('api_key_scope', $scope)) {
            return v5_guard_fail('GUARD_UNKNOWN_SCOPE', 'Unknown API key scope: ' . $scope . '.', 'api_key', $action, '', 'active', 422);
        }
        $r = v5_guard_transition('api_key', '', 'active', $action);
        $r['entity'] = 'api_key';
        return $r;
    }
    if ($miss = v5_guard_require_ctx($ctx, ['exists'], 'api_key', $action)) {
        return $miss;
    }
    if (empty($ctx['exists'])) {
        return v5_guard_fail('GUARD_NOT_FOUND', 'API key not found.', 'api_key', $action, '', null, 404);
    }
    $revokedAt = $ctx['revoked_at'] ?? null;
    $expires = isset($ctx['expires_at_epoch']) && $ctx['expires_at_epoch'] !== null ? (int)$ctx['expires_at_epoch'] : null;
    $now = isset($ctx['now_epoch']) ? (int)$ctx['now_epoch'] : time();
    $state = ($revokedAt !== null && $revokedAt !== '') ? 'revoked'
        : (($expires !== null && $expires <= $now) ? 'expired' : 'active');

    if ($action === 'use') {
        $err = sd_api_key_error($revokedAt === null ? null : (string)$revokedAt, $expires,
            (string)($ctx['scope'] ?? ''), (string)($ctx['needed_scope'] ?? 'read'), $now);
        if ($err !== null) {
            $code = $state === 'revoked' ? 'GUARD_API_KEY_REVOKED'
                : ($state === 'expired' ? 'GUARD_API_KEY_EXPIRED' : 'GUARD_API_KEY_SCOPE');
            return v5_guard_fail($code, $err, 'api_key', $action, $state, $state, 403);
        }
        return v5_guard_ok('api_key', $action, $state, $state);
    }
    // revoke / delete
    if ($state === 'revoked') {
        if (!empty($ctx['allow_php_legacy'])) {
            return v5_guard_ok('api_key', $action, 'revoked', 'revoked', true); // idempotent no-op (api_gaps)
        }
        return v5_guard_fail('GUARD_API_KEY_REVOKED', 'API key has already been revoked.', 'api_key', $action, 'revoked', 'revoked');
    }
    $r = v5_guard_transition('api_key', $state, 'revoked', $action);
    $r['entity'] = 'api_key';
    if ($action === 'delete') {
        $r['to'] = '';
        $r['legacy'] = true; // PHP index.php deletes the row instead of stamping revoked_at
    }
    return $r;
}

/**
 * Webhook endpoint. ctx: exists bool, enabled bool,
 * allow_php_legacy bool (test-ping a disabled endpoint).
 * @param array<string,mixed> $ctx @return array<string,mixed>
 */
function v5_guard_webhook_endpoint_action(string $action, array $ctx = []): array
{
    if (!in_array($action, ['create', 'edit', 'patch', 'enable', 'disable', 'rotate_secret', 'delete', 'test'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown webhook endpoint action: ' . $action . '.', 'webhook_endpoint', $action, null, null, 422);
    }
    if ($action === 'create') {
        if (!empty($ctx['exists'])) {
            return v5_guard_fail('GUARD_ALREADY_EXISTS', 'Webhook endpoint already exists.', 'webhook_endpoint', $action, 'enabled', 'enabled');
        }
        $r = v5_guard_transition('webhook_endpoint', '', 'enabled', $action);
        $r['entity'] = 'webhook_endpoint';
        return $r;
    }
    if ($miss = v5_guard_require_ctx($ctx, ['exists', 'enabled'], 'webhook_endpoint', $action)) {
        return $miss;
    }
    if (empty($ctx['exists'])) {
        return v5_guard_fail('GUARD_NOT_FOUND', 'Webhook endpoint not found.', 'webhook_endpoint', $action, '', null, 404);
    }
    $from = !empty($ctx['enabled']) ? 'enabled' : 'disabled';
    if ($action === 'delete') {
        return v5_guard_ok('webhook_endpoint', $action, $from, '');
    }
    if ($action === 'test' && $from === 'disabled' && empty($ctx['allow_php_legacy'])) {
        return v5_guard_fail('GUARD_WEBHOOK_DISABLED', 'Webhook endpoint is disabled; enable it before sending a test ping.', 'webhook_endpoint', $action, $from, $from);
    }
    $to = $action === 'enable' ? 'enabled' : ($action === 'disable' ? 'disabled' : $from);
    $r = v5_guard_transition('webhook_endpoint', $from, $to, $action);
    $r['entity'] = 'webhook_endpoint';
    if ($action === 'test' && $from === 'disabled') {
        $r['legacy'] = true;
    }
    return $r;
}

/**
 * Webhook delivery. ctx: status string, attempts int, max_attempts int,
 * allow_php_legacy bool (resend a still-pending delivery, resetting it).
 * @param array<string,mixed> $ctx @return array<string,mixed>
 */
function v5_guard_webhook_delivery_action(string $action, array $ctx = []): array
{
    if (!in_array($action, ['create', 'attempt', 'delivered', 'failed', 'resend'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown webhook delivery action: ' . $action . '.', 'webhook_delivery', $action, null, null, 422);
    }
    if ($action === 'create') {
        $r = v5_guard_transition('webhook_delivery', '', 'pending', $action);
        $r['entity'] = 'webhook_delivery';
        return $r;
    }
    if ($miss = v5_guard_require_ctx($ctx, ['status'], 'webhook_delivery', $action)) {
        return $miss;
    }
    $status = (string)$ctx['status'];
    $attempts = (int)($ctx['attempts'] ?? 0);
    $max = (int)($ctx['max_attempts'] ?? 5);
    if ($action === 'attempt') {
        $err = sd_webhook_can_attempt($status, $attempts, $max);
        if ($err !== null) {
            return v5_guard_fail($status !== 'pending' ? 'GUARD_DELIVERY_NOT_PENDING' : 'GUARD_DELIVERY_ATTEMPTS_EXHAUSTED',
                $err, 'webhook_delivery', $action, $status, 'pending');
        }
        return v5_guard_ok('webhook_delivery', $action, $status, 'pending');
    }
    if ($action === 'resend' && $status === 'pending') {
        if (!empty($ctx['allow_php_legacy'])) {
            return v5_guard_ok('webhook_delivery', $action, 'pending', 'pending', true);
        }
        return v5_guard_fail('GUARD_DELIVERY_NOT_PENDING', 'Delivery is still pending; it does not need a manual resend.', 'webhook_delivery', $action, $status, 'pending');
    }
    $to = $action === 'resend' ? 'pending' : $action; // delivered|failed
    $r = v5_guard_transition('webhook_delivery', $status, $to, $action);
    $r['entity'] = 'webhook_delivery';
    return $r;
}

/**
 * Download token. ctx: envelope_status string, token_state
 * none|live|expired (or expires_at_epoch + now_epoch), allow_php_legacy
 * bool (renew/issue for declined/voided, as v3 renew has no status check).
 * @param array<string,mixed> $ctx @return array<string,mixed>
 */
function v5_guard_download_token_action(string $action, array $ctx = []): array
{
    if (!in_array($action, ['issue', 'renew', 'use', 'download'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown download token action: ' . $action . '.', 'download_token', $action, null, null, 422);
    }
    if ($miss = v5_guard_require_ctx($ctx, ['envelope_status'], 'download_token', $action)) {
        return $miss;
    }
    $env = (string)$ctx['envelope_status'];
    $legacy = !empty($ctx['allow_php_legacy']);
    $terminal = in_array($env, ['completed', 'declined', 'voided'], true);

    $tokenState = isset($ctx['token_state']) ? (string)$ctx['token_state'] : null;
    if ($tokenState === null && isset($ctx['expires_at_epoch'])) {
        $now = isset($ctx['now_epoch']) ? (int)$ctx['now_epoch'] : time();
        $tokenState = (int)$ctx['expires_at_epoch'] >= $now ? 'live' : 'expired';
    }

    if ($action === 'issue') {
        if ($env === 'completed' || ($legacy && $terminal)) {
            return v5_guard_ok('download_token', $action, 'none', 'live', $env !== 'completed');
        }
        return v5_guard_fail('GUARD_ENVELOPE_NOT_COMPLETED',
            'Download links are available once the envelope is completed; it is ' . $env . '.',
            'download_token', $action, 'none', 'live');
    }
    if ($tokenState === null) {
        return v5_guard_fail('GUARD_CONTEXT_MISSING',
            'Guard context missing "token_state"/"expires_at_epoch" for download_token ' . $action . '; refusing (fail-closed).',
            'download_token', $action, null, null, 500);
    }
    if ($action === 'renew') {
        if ($env === 'completed' || ($legacy && $terminal)) {
            $r = v5_guard_transition('download_token', $tokenState, 'live', $action);
            $r['entity'] = 'download_token';
            $r['legacy'] = $env !== 'completed';
            return $r;
        }
        return v5_guard_fail('GUARD_ENVELOPE_NOT_COMPLETED',
            'Download link cannot be renewed for an envelope that is ' . $env . '.',
            'download_token', $action, $tokenState, 'live');
    }
    // use / download
    if ($tokenState !== 'live') {
        return v5_guard_fail('GUARD_DOWNLOAD_TOKEN_EXPIRED', 'Download link has expired; renew it first.', 'download_token', $action, $tokenState, $tokenState, 403);
    }
    if ($env !== 'completed') {
        return v5_guard_fail('GUARD_ENVELOPE_NOT_COMPLETED', 'Signed file is not ready; envelope is ' . $env . '.', 'download_token', $action, $tokenState, $tokenState, 404);
    }
    return v5_guard_ok('download_token', $action, 'live', 'live');
}

/**
 * Retention / scheduled-deletion lifecycle (envelope_deletion + retention
 * machines). For envelope-status-level checks use
 * v5_guard_envelope_action(); this guards the deletion schedule itself.
 * ctx: deletion_state none|scheduled|cancelled|deleted,
 *      retention_state retained|warned|deleted, plus timing ctx as in
 *      v5_guard_envelope_action().
 * @param array<string,mixed> $ctx @return array<string,mixed>
 */
function v5_guard_retention_action(string $action, array $ctx = []): array
{
    if (!in_array($action, ['schedule', 'cancel', 'delete_due', 'retention_warn', 'retention_delete'], true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown retention action: ' . $action . '.', 'retention', $action, null, null, 422);
    }
    if (in_array($action, ['schedule', 'cancel', 'delete_due'], true)) {
        if ($miss = v5_guard_require_ctx($ctx, ['deletion_state'], 'retention', $action)) {
            return $miss;
        }
        $from = (string)$ctx['deletion_state'];
        // The table allows scheduled->scheduled (late notice pushes
        // delete_after), but a plain second schedule is a product error;
        // callers that mean to reschedule pass allow_reschedule=true.
        if ($action === 'schedule' && $from === 'scheduled' && empty($ctx['allow_reschedule'])) {
            return v5_guard_fail('GUARD_DELETION_ALREADY_SCHEDULED', 'Deletion is already scheduled.', 'retention', $action, $from, 'scheduled');
        }
        $to = $action === 'schedule' ? 'scheduled' : ($action === 'cancel' ? 'cancelled' : 'deleted');
        $r = v5_guard_transition('envelope_deletion', $from, $to, $action);
        $r['entity'] = 'retention';
        if (!$r['ok'] || $action !== 'delete_due') {
            return $r;
        }
        // Timing: reuse the envelope helper's due checks.
        $envCtx = $ctx;
        $envCtx['allow_php_legacy'] = true; // status legality already checked above via deletion_state
        $due = v5_guard_envelope_action((string)($ctx['envelope_status'] ?? 'completed'), 'scheduled_delete', $envCtx);
        if (!$due['ok']) {
            $due['entity'] = 'retention';
            $due['action'] = $action;
            return $due;
        }
        $r['legacy'] = !empty($due['legacy']);
        return $r;
    }
    if ($miss = v5_guard_require_ctx($ctx, ['retention_state'], 'retention', $action)) {
        return $miss;
    }
    $from = (string)$ctx['retention_state'];
    $to = $action === 'retention_warn' ? 'warned' : 'deleted';
    $r = v5_guard_transition('retention', $from, $to, $action);
    $r['entity'] = 'retention';
    if (!$r['ok'] || $action !== 'retention_delete') {
        return $r;
    }
    $due = v5_guard_envelope_action('completed', 'retention_delete', $ctx);
    if (!$due['ok']) {
        $due['entity'] = 'retention';
        $due['action'] = $action;
        return $due;
    }
    $r['legacy'] = !empty($due['legacy']);
    return $r;
}

/**
 * User account / role / two-factor mutations.
 * ctx: role, target_role, other_admin_count int, account_state
 * active|disabled|closure_requested|purged, two_factor_state
 * none|unverified|verified|locked (derive: totp_enabled ? verified : none).
 * @param array<string,mixed> $ctx @return array<string,mixed>
 */
function v5_guard_user_action(string $action, array $ctx = []): array
{
    $known = ['set_role', 'disable', 'enable', 'closure_request', 'closure_cancel', 'purge',
              'two_factor_enrol', 'two_factor_disable', 'two_factor_reset', 'identity_confirm'];
    if (!in_array($action, $known, true)) {
        return v5_guard_fail('GUARD_UNKNOWN_ACTION', 'Unknown user action: ' . $action . '.', 'user', $action, null, null, 422);
    }
    if ($action === 'set_role') {
        if ($miss = v5_guard_require_ctx($ctx, ['role', 'target_role'], 'user', $action)) {
            return $miss;
        }
        $from = (string)$ctx['role'];
        $to = (string)$ctx['target_role'];
        if ($from === $to) {
            return v5_guard_ok('user', $action, $from, $to); // no-op
        }
        if ($to !== 'admin') {
            if ($miss = v5_guard_require_ctx($ctx, ['other_admin_count'], 'user', $action, $from)) {
                return $miss;
            }
            $err = sd_last_admin_guard($from, (int)$ctx['other_admin_count'], 'demote');
            if ($err !== null) {
                return v5_guard_fail('GUARD_LAST_ADMIN', $err, 'user', $action, $from, $to);
            }
        }
        $r = v5_guard_transition('user_role', $from, $to, $action);
        $r['entity'] = 'user';
        return $r;
    }
    if (in_array($action, ['disable', 'enable', 'closure_request', 'closure_cancel', 'purge'], true)) {
        if ($miss = v5_guard_require_ctx($ctx, ['account_state'], 'user', $action)) {
            return $miss;
        }
        $from = (string)$ctx['account_state'];
        $to = ['disable' => 'disabled', 'enable' => 'active', 'closure_request' => 'closure_requested',
               'closure_cancel' => 'active', 'purge' => 'purged'][$action];
        if ($from === $to) {
            return v5_guard_ok('user', $action, $from, $to); // idempotent
        }
        if (in_array($action, ['disable', 'closure_request', 'purge'], true) && ($ctx['role'] ?? '') === 'admin') {
            if ($miss = v5_guard_require_ctx($ctx, ['other_admin_count'], 'user', $action, $from)) {
                return $miss;
            }
            $err = sd_last_admin_guard('admin', (int)$ctx['other_admin_count'], $action);
            if ($err !== null) {
                return v5_guard_fail('GUARD_LAST_ADMIN', $err, 'user', $action, $from, $to);
            }
        }
        $r = v5_guard_transition('user_account', $from, $to, $action);
        $r['entity'] = 'user';
        return $r;
    }
    if ($action === 'identity_confirm') {
        return v5_guard_ok('user', $action, null, null);
    }
    // two-factor
    if ($miss = v5_guard_require_ctx($ctx, ['two_factor_state'], 'user', $action)) {
        return $miss;
    }
    $from = (string)$ctx['two_factor_state'];
    if ($action === 'two_factor_enrol') {
        // Replacing an existing authenticator (verified -> verified with a
        // new secret) is a PHP flow; it still needs a current-code check
        // by the caller, which replay protection now makes single-use.
        if ($from === 'verified') {
            return v5_guard_ok('user', $action, 'verified', 'verified', true);
        }
        $r = v5_guard_transition('two_factor', $from === 'none' ? 'unverified' : $from, 'verified', $action);
        $r['entity'] = 'user';
        $r['from'] = $from;
        return $r;
    }
    // disable / reset
    if ($from === 'none') {
        return v5_guard_ok('user', $action, 'none', 'none', $action === 'two_factor_reset'); // idempotent
    }
    $r = v5_guard_transition('two_factor', $from, 'none', $action);
    $r['entity'] = 'user';
    return $r;
}

/**
 * Single dispatcher the coordinator can call at every mutation path:
 *   $g = v5_guard_mutation('envelope', 'void', ['status' => $env['status'], ...]);
 *   if (!$g['ok']) { flash/api_fail($g['http'], $g['message']); }
 * or v5_guard_assert_result($g) where exceptions are mapped to 409.
 *
 * Entity ctx: envelope needs status; signer needs envelope_status,
 * signer_status, role (+ token_live/is_active_step for act actions).
 *
 * @param array<string,mixed> $ctx
 * @return array<string,mixed>
 */
function v5_guard_mutation(string $entity, string $action, array $ctx = []): array
{
    switch ($entity) {
        case 'envelope':
            if (!array_key_exists('status', $ctx)) {
                return v5_guard_fail('GUARD_CONTEXT_MISSING', 'Guard context missing "status" for envelope ' . $action . '; refusing (fail-closed).', 'envelope', $action, null, null, 500);
            }
            return v5_guard_envelope_action($ctx['status'] === null ? null : (string)$ctx['status'], $action, $ctx);
        case 'signer':
        case 'approver':
            if ($miss = v5_guard_require_ctx($ctx, ['envelope_status', 'signer_status'], 'signer', $action)) {
                return $miss;
            }
            return v5_guard_signer_action((string)$ctx['envelope_status'], (string)$ctx['signer_status'],
                (string)($ctx['role'] ?? ($entity === 'approver' ? 'approver' : 'signer')), $action, $ctx);
        case 'template':
            return v5_guard_template_action($action, $ctx);
        case 'team':
        case 'team_member':
            return v5_guard_team_action($action, $ctx);
        case 'api_key':
            return v5_guard_api_key_action($action, $ctx);
        case 'webhook_endpoint':
        case 'webhook':
            return v5_guard_webhook_endpoint_action($action, $ctx);
        case 'webhook_delivery':
            return v5_guard_webhook_delivery_action($action, $ctx);
        case 'download_token':
            return v5_guard_download_token_action($action, $ctx);
        case 'retention':
        case 'envelope_deletion':
            return v5_guard_retention_action($action, $ctx);
        case 'user':
        case 'two_factor':
            return v5_guard_user_action($action, $ctx);
        default:
            return v5_guard_fail('GUARD_UNKNOWN_ENTITY', 'Unknown guard entity: ' . $entity . '.', $entity, $action, null, null, 422);
    }
}

/* ===================================================================== */
/* TOTP: codes                                                           */
/* ===================================================================== */

const V5_TOTP_STEP_SECONDS = 30;
const V5_TOTP_DEFAULT_WINDOW = 1;      // +/-1 step, matching lib.php totp_verify [-30,0,30]
const V5_TOTP_MAX_WINDOW = 2;          // hard cap: wider windows weaken replay value
const V5_TOTP_USED_RETENTION_SECONDS = 86400; // keep used counters 24h (clock-step safety)

/** Strict base32 decode. lib.php silently skips bad chars; here bad = fail. */
function v5_totp_base32_decode(string $secretB32): ?string
{
    $s = strtoupper(rtrim(trim($secretB32), '='));
    if ($s === '' || !preg_match('/^[A-Z2-7]+$/', $s)) {
        return null;
    }
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($s) as $ch) {
        $bits .= str_pad(decbin((int)strpos($alphabet, $ch)), 5, '0', STR_PAD_LEFT);
    }
    $key = '';
    foreach (str_split($bits, 8) as $b) {
        if (strlen($b) === 8) {
            $key .= chr((int)bindec($b));
        }
    }
    return $key === '' ? null : $key;
}

function v5_totp_counter_for_time(int $time): int
{
    return intdiv($time, V5_TOTP_STEP_SECONDS);
}

/** RFC 4226/6238 code for one counter, or null for an invalid secret. */
function v5_totp_code_for_counter(string $secretB32, int $counter): ?string
{
    $key = v5_totp_base32_decode($secretB32);
    if ($key === null || $counter < 0) {
        return null;
    }
    $binCounter = pack('N*', intdiv($counter, 4294967296)) . pack('N*', $counter % 4294967296);
    $hash = hash_hmac('sha1', $binCounter, $key, true);
    $off = ord($hash[19]) & 0x0f;
    $code = ((ord($hash[$off]) & 0x7f) << 24) | ((ord($hash[$off + 1]) & 0xff) << 16)
        | ((ord($hash[$off + 2]) & 0xff) << 8) | (ord($hash[$off + 3]) & 0xff);
    return str_pad((string)($code % 1000000), 6, '0', STR_PAD_LEFT);
}

function v5_totp_code(string $secretB32, ?int $time = null): ?string
{
    return v5_totp_code_for_counter($secretB32, v5_totp_counter_for_time($time ?? time()));
}

/** 160-bit secret (32 base32 chars). Existing 16-char/80-bit secrets keep working. */
function v5_totp_generate_secret(): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = '';
    for ($i = 0; $i < 32; $i++) {
        $secret .= $alphabet[random_int(0, 31)];
    }
    return $secret;
}

/* ===================================================================== */
/* TOTP: encryption at rest (AES-256-GCM)                                */
/* ===================================================================== */

const V5_TOTP_ENC_PREFIX = 'enc:v1:';
const V5_TOTP_ENC_AAD = 'hankosign:totp_secret:v1';
/** Proposed config.php key (see notes). Env override keeps it out of the web root. */
const V5_TOTP_CONFIG_KEY = 'totp_encryption_key';
const V5_TOTP_CONFIG_KEY_PREVIOUS = 'totp_encryption_key_previous';
const V5_TOTP_ENV_KEY = 'HANKOSIGN_TOTP_ENCRYPTION_KEY';
const V5_TOTP_ENV_KEY_PREVIOUS = 'HANKOSIGN_TOTP_ENCRYPTION_KEY_PREVIOUS';

function v5_totp_secret_is_encrypted(?string $stored): bool
{
    return $stored !== null && str_starts_with($stored, V5_TOTP_ENC_PREFIX);
}

/** Fresh key for config.php: base64 of 32 random bytes. Never auto-written anywhere. */
function v5_totp_generate_key(): string
{
    return base64_encode(random_bytes(32));
}

/**
 * Parse a configured key: base64/base64url (44 chars), hex (64 chars),
 * or raw 32 bytes. Anything else (incl. CHANGE_ME placeholders) is
 * rejected so a misconfigured install fails closed instead of silently
 * using a weak/known key.
 */
function v5_totp_parse_key(?string $key): ?string
{
    if ($key === null) {
        return null;
    }
    if (strlen($key) === 32 && stripos($key, 'CHANGE_ME') === false) {
        return $key; // raw bytes: never trim, edge bytes may be whitespace
    }
    $key = trim($key);
    if ($key === '' || stripos($key, 'CHANGE_ME') !== false) {
        return null;
    }
    if (preg_match('/^[0-9a-fA-F]{64}$/', $key)) {
        $raw = hex2bin($key);
        return $raw !== false && strlen($raw) === 32 ? $raw : null;
    }
    $b64 = strtr($key, '-_', '+/');
    $decoded = base64_decode($b64, true);
    if ($decoded !== false && strlen($decoded) === 32) {
        return $decoded;
    }
    return null;
}

/**
 * Resolve the encryption key: explicit argument > environment >
 * cfg()[totp_encryption_key] (when lib.php is loaded). The environment
 * route lets the key live outside public_html entirely; config.php must
 * otherwise be 0600 and outside the web root where the host allows.
 * Returns raw 32 bytes or null. $previous=true resolves the rotation key.
 */
function v5_totp_resolve_key(?string $explicit = null, bool $previous = false): ?string
{
    if ($explicit !== null) {
        return v5_totp_parse_key($explicit);
    }
    $env = getenv($previous ? V5_TOTP_ENV_KEY_PREVIOUS : V5_TOTP_ENV_KEY);
    if (is_string($env) && trim($env) !== '') {
        return v5_totp_parse_key($env);
    }
    if (function_exists('cfg')) {
        try {
            $cfg = cfg();
            $v = $cfg[$previous ? V5_TOTP_CONFIG_KEY_PREVIOUS : V5_TOTP_CONFIG_KEY] ?? null;
            if (is_string($v) && trim($v) !== '') {
                return v5_totp_parse_key($v);
            }
        } catch (Throwable $ex) {
            return null; // unreadable config = no key = fail closed downstream
        }
    }
    return null;
}

/**
 * Encrypt a plaintext TOTP secret for storage.
 * Format: enc:v1:<base64url(iv[12] || tag[16] || ciphertext)>
 * Throws V5TotpException (TOTP_KEY_MISSING / TOTP_CRYPTO_UNAVAILABLE);
 * it never falls back to returning plaintext.
 */
function v5_totp_encrypt_secret(string $plaintextSecret, ?string $key = null): string
{
    if ($plaintextSecret === '') {
        throw new V5TotpException('TOTP_SECRET_EMPTY', 'Refusing to encrypt an empty TOTP secret.', 422);
    }
    if (v5_totp_secret_is_encrypted($plaintextSecret)) {
        throw new V5TotpException('TOTP_ALREADY_ENCRYPTED', 'TOTP secret is already encrypted; refusing to double-encrypt.', 422);
    }
    $rawKey = v5_totp_resolve_key($key);
    if ($rawKey === null) {
        throw new V5TotpException('TOTP_KEY_MISSING',
            'No valid ' . V5_TOTP_CONFIG_KEY . ' configured (need base64/hex of 32 random bytes); refusing to store a plaintext TOTP secret.', 500);
    }
    if (!function_exists('openssl_encrypt')) {
        throw new V5TotpException('TOTP_CRYPTO_UNAVAILABLE', 'OpenSSL extension is unavailable; cannot encrypt TOTP secret.', 500);
    }
    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintextSecret, 'aes-256-gcm', $rawKey, OPENSSL_RAW_DATA, $iv, $tag, V5_TOTP_ENC_AAD, 16);
    if ($ciphertext === false || strlen($tag) !== 16) {
        throw new V5TotpException('TOTP_CRYPTO_UNAVAILABLE', 'AES-256-GCM encryption failed.', 500);
    }
    return V5_TOTP_ENC_PREFIX . rtrim(strtr(base64_encode($iv . $tag . $ciphertext), '+/', '-_'), '=');
}

/**
 * Decrypt a stored value. Plaintext (legacy, pre-encryption) passes
 * through unchanged so existing installs keep working until migrated.
 * Encrypted value + missing/wrong key or tampered ciphertext throws
 * (fail closed) — it never returns a guessed/empty secret.
 * Tries the current key, then the previous (rotation) key.
 */
function v5_totp_decrypt_secret(string $stored, ?string $key = null): string
{
    if (!v5_totp_secret_is_encrypted($stored)) {
        return $stored;
    }
    if (!function_exists('openssl_decrypt')) {
        throw new V5TotpException('TOTP_CRYPTO_UNAVAILABLE', 'OpenSSL extension is unavailable; cannot decrypt TOTP secret.', 500);
    }
    $payload = substr($stored, strlen(V5_TOTP_ENC_PREFIX));
    $raw = base64_decode(strtr($payload, '-_', '+/'), true);
    if ($raw === false || strlen($raw) < 12 + 16 + 1) {
        throw new V5TotpException('TOTP_SECRET_UNREADABLE', 'Stored TOTP secret is malformed; an administrator must reset two-step verification for this account.', 500);
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);

    $candidates = [];
    $current = v5_totp_resolve_key($key);
    if ($current !== null) {
        $candidates[] = $current;
    }
    if ($key === null) {
        $previous = v5_totp_resolve_key(null, true);
        if ($previous !== null && $previous !== $current) {
            $candidates[] = $previous;
        }
    }
    if ($candidates === []) {
        throw new V5TotpException('TOTP_KEY_MISSING',
            'Stored TOTP secret is encrypted but no valid ' . V5_TOTP_CONFIG_KEY . ' is configured; refusing login (fail-closed). Restore the key or reset two-step verification.', 500);
    }
    foreach ($candidates as $rawKey) {
        $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $rawKey, OPENSSL_RAW_DATA, $iv, $tag, V5_TOTP_ENC_AAD);
        if ($plain !== false && $plain !== '') {
            return $plain;
        }
    }
    throw new V5TotpException('TOTP_SECRET_UNREADABLE',
        'Stored TOTP secret could not be decrypted (wrong key or tampered data); an administrator must reset two-step verification for this account.', 500);
}

/**
 * Value to write to users.totp_secret for a newly enrolled secret:
 * encrypted when a key is configured, plaintext only when no key is
 * configured at all (legacy installs; coordinator should warn admins).
 * A configured-but-invalid key throws instead of silently downgrading.
 */
function v5_totp_store_value(string $plaintextSecret, ?string $key = null): string
{
    $configured = $key;
    if ($configured === null) {
        $env = getenv(V5_TOTP_ENV_KEY);
        if (is_string($env) && trim($env) !== '') {
            $configured = $env;
        } elseif (function_exists('cfg')) {
            try {
                $cfg = cfg();
                $v = $cfg[V5_TOTP_CONFIG_KEY] ?? null;
                if (is_string($v) && trim($v) !== '') {
                    $configured = $v;
                }
            } catch (Throwable $ex) {
                $configured = null;
            }
        }
    }
    if ($configured === null || trim((string)$configured) === '') {
        return $plaintextSecret; // legacy: no key configured anywhere
    }
    return v5_totp_encrypt_secret($plaintextSecret, (string)$configured);
}

/* ===================================================================== */
/* TOTP: used-code (replay) store                                        */
/* ===================================================================== */

/**
 * DDL for the replay store. The primary key IS the replay claim:
 * (user_id, secret_fp, counter) can be inserted exactly once, so two
 * concurrent requests presenting the same code cannot both win — no
 * SELECT-then-INSERT race. secret_fp is an HMAC of the plaintext secret
 * (high-entropy, not reversible) so re-enrolling a new secret does not
 * inherit the old secret's used counters, and no code/secret material
 * is stored.
 */
function v5_totp_used_codes_ddl(string $driver): string
{
    if ($driver === 'mysql') {
        return 'CREATE TABLE IF NOT EXISTS totp_used_codes ('
            . 'user_id INT NOT NULL, secret_fp CHAR(64) NOT NULL, counter BIGINT NOT NULL, used_at INT NOT NULL, '
            . 'PRIMARY KEY (user_id, secret_fp, counter), KEY idx_totp_used_at (used_at)'
            . ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4';
    }
    return 'CREATE TABLE IF NOT EXISTS totp_used_codes ('
        . 'user_id INTEGER NOT NULL, secret_fp TEXT NOT NULL, counter INTEGER NOT NULL, used_at INTEGER NOT NULL, '
        . 'PRIMARY KEY (user_id, secret_fp, counter))';
}

function v5_totp_secret_fingerprint(string $plaintextSecret): string
{
    return hash_hmac('sha256', $plaintextSecret, 'hankosign:totp-used-fp:v1');
}

/**
 * Create the replay table and (MySQL) widen users.totp_secret from
 * VARCHAR(64) — an enc:v1: value is ~90 chars and would truncate,
 * silently destroying the secret. SQLite type affinity needs no change.
 * Safe to call repeatedly; coordinator should call it from init_schema().
 */
/** Registry so init_schema() can pre-create the table and verify need not run DDL per login. */
function &v5_totp_ensured_registry(): array
{
    static $ensured = [];
    return $ensured;
}

function v5_totp_mark_schema_ensured(PDO $pdo): void
{
    $registry = &v5_totp_ensured_registry();
    $registry[spl_object_id($pdo)] = true;
}

function v5_totp_ensure_schema(PDO $pdo): void
{
    $driver = (string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
    $pdo->exec(v5_totp_used_codes_ddl($driver));
    if ($driver === 'sqlite') {
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_totp_used_at ON totp_used_codes (used_at)');
    }
    if ($driver === 'mysql') {
        $st = $pdo->prepare('SELECT CHARACTER_MAXIMUM_LENGTH AS len FROM information_schema.COLUMNS '
            . 'WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?');
        $st->execute(['users', 'totp_secret']);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if ($row && $row['len'] !== null && (int)$row['len'] < 255) {
            $pdo->exec('ALTER TABLE users MODIFY totp_secret VARCHAR(255) NULL');
        }
    }
    v5_totp_mark_schema_ensured($pdo);
}

/** Delete used counters older than the retention window. Returns rows removed. */
function v5_totp_cleanup(PDO $pdo, ?int $now = null, int $retentionSeconds = V5_TOTP_USED_RETENTION_SECONDS): int
{
    $cutoff = ($now ?? time()) - max(300, $retentionSeconds);
    $st = $pdo->prepare('DELETE FROM totp_used_codes WHERE used_at < ?');
    $st->execute([$cutoff]);
    return $st->rowCount();
}

/**
 * Verify a TOTP code AND consume it: the same code (same counter) can
 * never be accepted twice for the same user+secret, including inside
 * the +/-window skew and across purposes (login, disable, enrolment
 * confirmation). A fresh code from the next counter is accepted.
 *
 * $storedSecret may be plaintext (legacy) or enc:v1: (decrypted here;
 * missing key/tamper => TOTP_SECRET_UNREADABLE, fail-closed).
 * opts: now int, window int (default 1, clamped 0..2), key ?string.
 *
 * @param array<string,mixed> $opts
 * @return array{ok:bool,code:string,message:string,http:int,counter:?int}
 */
function v5_totp_verify_and_consume(PDO $pdo, int $userId, ?string $storedSecret, string $code, array $opts = []): array
{
    $fail = static fn(string $c, string $m, int $http = 401): array =>
        ['ok' => false, 'code' => $c, 'message' => $m, 'http' => $http, 'counter' => null];

    if ($userId < 1) {
        return $fail('TOTP_USER_INVALID', 'Invalid user for two-step verification.', 422);
    }
    if ($storedSecret === null || $storedSecret === '') {
        return $fail('TOTP_NOT_ENROLLED', 'Two-step verification is not set up for this account.');
    }
    $code = str_replace([' ', '-'], '', trim($code));
    if (!preg_match('/^\d{6}$/', $code)) {
        return $fail('TOTP_INVALID', 'Enter the 6-digit code from your authenticator app.');
    }
    try {
        $secret = v5_totp_decrypt_secret($storedSecret, isset($opts['key']) ? (string)$opts['key'] : null);
    } catch (V5TotpException $ex) {
        return $fail($ex->errorCode === 'TOTP_KEY_MISSING' ? 'TOTP_KEY_MISSING' : 'TOTP_SECRET_UNREADABLE',
            $ex->getMessage(), 500);
    }
    if (v5_totp_base32_decode($secret) === null) {
        return $fail('TOTP_SECRET_UNREADABLE', 'Stored TOTP secret is invalid; an administrator must reset two-step verification for this account.', 500);
    }

    $now = isset($opts['now']) ? (int)$opts['now'] : time();
    $window = max(0, min(V5_TOTP_MAX_WINDOW, (int)($opts['window'] ?? V5_TOTP_DEFAULT_WINDOW)));
    $current = v5_totp_counter_for_time($now);

    $matchedCounter = null;
    for ($d = -$window; $d <= $window; $d++) {
        $candidate = v5_totp_code_for_counter($secret, $current + $d);
        if ($candidate !== null && hash_equals($candidate, $code)) {
            $matchedCounter = $current + $d;
            break;
        }
    }
    if ($matchedCounter === null) {
        return $fail('TOTP_INVALID', 'Wrong code. Check your authenticator app and try again.');
    }

    // Claim the counter atomically. Duplicate primary key = replay.
    try {
        $registry = &v5_totp_ensured_registry();
        if (empty($registry[spl_object_id($pdo)])) {
            v5_totp_ensure_schema($pdo);
        }
        $st = $pdo->prepare('INSERT INTO totp_used_codes (user_id, secret_fp, counter, used_at) VALUES (?, ?, ?, ?)');
        $st->execute([$userId, v5_totp_secret_fingerprint($secret), $matchedCounter, $now]);
    } catch (PDOException $ex) {
        $sqlState = (string)$ex->getCode();
        $msg = $ex->getMessage();
        $isDuplicate = $sqlState === '23000'
            || stripos($msg, 'unique') !== false
            || stripos($msg, 'duplicate') !== false;
        if ($isDuplicate) {
            return $fail('TOTP_REPLAY', 'That code has already been used. Wait for the next code from your authenticator app and try again.');
        }
        // Store unavailable: fail closed, never fall back to plain verify.
        error_log('HankoSign TOTP replay store: ' . $msg);
        return $fail('TOTP_STORE_UNAVAILABLE', 'Two-step verification is temporarily unavailable. Try again shortly.', 500);
    }

    // Opportunistic cleanup of this user's stale counters (bounded, cheap).
    try {
        $pdo->prepare('DELETE FROM totp_used_codes WHERE user_id = ? AND used_at < ?')
            ->execute([$userId, $now - V5_TOTP_USED_RETENTION_SECONDS]);
    } catch (Throwable $ex) {
        // Cleanup failure must not undo a successful verification.
        error_log('HankoSign TOTP cleanup: ' . $ex->getMessage());
    }

    return ['ok' => true, 'code' => 'TOTP_OK', 'message' => 'Code accepted.', 'http' => 200, 'counter' => $matchedCounter];
}

/* ===================================================================== */
/* TOTP: plaintext -> encrypted migration (idempotent)                   */
/* ===================================================================== */

/**
 * Encrypt every plaintext users.totp_secret in place.
 * - Already-encrypted rows are skipped (idempotent; safe to re-run).
 *   Rows encrypted under the previous key are re-encrypted to the
 *   current key when both are configured (rotation).
 * - Each row is CAS-updated (WHERE totp_secret = <old value>) after a
 *   decrypt round-trip check, so a concurrent enrol/disable is never
 *   clobbered and a bad key cannot destroy secrets.
 * - opts: dry_run bool, limit int (default 1000), key ?string.
 * Throws if no valid key is configured (never migrates to plaintext).
 *
 * @param array<string,mixed> $opts
 * @return array{scanned:int,migrated:int,already_encrypted:int,rotated:int,skipped_empty:int,errors:list<array{user_id:int,code:string,message:string}>,dry_run:bool}
 */
function v5_totp_migrate_secrets(PDO $pdo, array $opts = []): array
{
    $key = isset($opts['key']) ? (string)$opts['key'] : null;
    if (v5_totp_resolve_key($key) === null) {
        throw new V5TotpException('TOTP_KEY_MISSING',
            'No valid ' . V5_TOTP_CONFIG_KEY . ' configured; migration refused (secrets left untouched).', 500);
    }
    $dryRun = !empty($opts['dry_run']);
    $limit = max(1, min(100000, (int)($opts['limit'] ?? 1000)));

    if (!$dryRun) {
        v5_totp_ensure_schema($pdo); // includes MySQL VARCHAR widening
    }

    $result = ['scanned' => 0, 'migrated' => 0, 'already_encrypted' => 0, 'rotated' => 0,
               'skipped_empty' => 0, 'errors' => [], 'dry_run' => $dryRun];

    $st = $pdo->prepare('SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret <> ? ORDER BY id LIMIT ' . $limit);
    $st->execute(['']);
    $rows = $st->fetchAll(PDO::FETCH_ASSOC);

    $update = $pdo->prepare('UPDATE users SET totp_secret = ? WHERE id = ? AND totp_secret = ?');
    foreach ($rows as $row) {
        $result['scanned']++;
        $userId = (int)$row['id'];
        $stored = (string)$row['totp_secret'];
        if ($stored === '') {
            $result['skipped_empty']++;
            continue;
        }
        try {
            if (v5_totp_secret_is_encrypted($stored)) {
                $currentRaw = v5_totp_resolve_key($key);
                $plain = null;
                $needsRotation = false;
                try {
                    // Current key only (explicit string form disables the
                    // previous-key fallback inside decrypt).
                    $plain = v5_totp_decrypt_secret($stored, base64_encode((string)$currentRaw));
                } catch (V5TotpException $ex) {
                    $previousRaw = isset($opts['previous_key'])
                        ? v5_totp_parse_key((string)$opts['previous_key'])
                        : v5_totp_resolve_key(null, true);
                    if ($previousRaw !== null && $previousRaw !== $currentRaw) {
                        try {
                            $plain = v5_totp_decrypt_secret($stored, base64_encode($previousRaw));
                            $needsRotation = true;
                        } catch (V5TotpException $ex2) {
                            $plain = null;
                        }
                    }
                }
                if ($plain === null) {
                    // Undecryptable encrypted row: report, never overwrite.
                    $result['errors'][] = ['user_id' => $userId, 'code' => 'TOTP_SECRET_UNREADABLE',
                        'message' => 'Encrypted secret could not be decrypted with the configured key(s); left untouched.'];
                    continue;
                }
                if (!$needsRotation) {
                    $result['already_encrypted']++;
                    continue;
                }
                if (!$dryRun) {
                    $newValue = v5_totp_encrypt_secret($plain, $key);
                    if (v5_totp_decrypt_secret($newValue, $key) !== $plain) {
                        throw new V5TotpException('TOTP_SECRET_UNREADABLE', 'Rotation round-trip check failed; row left untouched.', 500);
                    }
                    $update->execute([$newValue, $userId, $stored]);
                    if ($update->rowCount() !== 1) {
                        throw new V5TotpException('TOTP_MIGRATION_CONFLICT', 'Secret changed concurrently; row left for next run.', 409);
                    }
                }
                $result['rotated']++;
                continue;
            }
            // Plaintext legacy row.
            $newValue = v5_totp_encrypt_secret($stored, $key);
            if (v5_totp_decrypt_secret($newValue, $key) !== $stored) {
                throw new V5TotpException('TOTP_SECRET_UNREADABLE', 'Encryption round-trip check failed; row left untouched.', 500);
            }
            if (!$dryRun) {
                $update->execute([$newValue, $userId, $stored]);
                if ($update->rowCount() !== 1) {
                    throw new V5TotpException('TOTP_MIGRATION_CONFLICT', 'Secret changed concurrently; row left for next run.', 409);
                }
            }
            $result['migrated']++;
        } catch (V5TotpException $ex) {
            $result['errors'][] = ['user_id' => $userId, 'code' => $ex->errorCode, 'message' => $ex->getMessage()];
        } catch (PDOException $ex) {
            $result['errors'][] = ['user_id' => $userId, 'code' => 'TOTP_STORE_UNAVAILABLE', 'message' => 'Database error during migration; row may be unchanged.'];
            error_log('HankoSign TOTP migration user ' . $userId . ': ' . $ex->getMessage());
        }
    }
    return $result;
}
