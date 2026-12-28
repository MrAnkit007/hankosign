<?php
/**
 * Illegal-transition guards for HankoSign PHP v3, derived from the upstream
 * state machines audited in lib-mapping.md (same directory).
 *
 * Include once:  require_once __DIR__ . '/guards.php';
 * No dependencies. Pure helpers + one PDO compare-and-swap updater.
 *
 * Upstream statuses are canonical here. PHP v3 currently also writes
 * envelope statuses 'expired' and 'deleted', which upstream rejects
 * (expiry is a notice on a still-'sent' envelope; deletion removes the
 * row). Those two are listed under 'envelope_php_legacy' so existing rows
 * can be recognised, but new code should not transition into them.
 */

declare(strict_types=1);

/** Transition tables: machine => [from => [allowed to, ...]]. '' = does not exist yet. */
function sd_transitions(): array
{
    return [
        // envelopes.status (types/domain.ts envelopeStatuses)
        'envelope' => [
            ''          => ['draft'],
            'draft'     => ['draft', 'sent'],          // edit in place, then send; delete = row removal
            'sent'      => ['sent', 'completed', 'declined', 'voided'], // sent->sent: deadline/reminder/correction/expiry-notice
            'completed' => [],                          // terminal; retention/deletion removes row
            'declined'  => [],
            'voided'    => [],
        ],
        // PHP v3 only, do not adopt: cron.php writes these.
        'envelope_php_legacy' => [
            // (was two 'sent' keys: PHP kept only the second, so
            // sent->expired was silently illegal)
            'sent'    => ['expired', 'deleted'],
            'expired' => ['sent', 'voided'],
            'draft'   => ['deleted'],
            'completed' => ['deleted'],
            'declined'  => ['deleted'],
            'voided'    => ['deleted'],
        ],
        // signers.status; role cc never enters this machine.
        'signer' => [
            ''         => ['pending'],
            'pending'  => ['pending', 'notified'],      // pending->pending: correction before turn
            'notified' => ['notified', 'signed', 'declined', 'pending'], // notified->pending: envelope voided/declined by another
            'signed'   => [],
            'declined' => [],
        ],
        // Approver is signer machine with role=approver; 'signed' means approved.
        'approver' => [
            ''         => ['pending'],
            'pending'  => ['notified'],
            'notified' => ['notified', 'signed', 'declined', 'pending'],
            'signed'   => [],
            'declined' => [],
        ],
        // Signing token (signing_token_hash / spent_signing_token_hash)
        'signing_token' => [
            'none'    => ['live'],
            'live'    => ['live', 'spent', 'expired'],  // live->live: rotation on reminder/correction
            'expired' => ['live'],                      // reissue by reminder
            'spent'   => [],                            // terminal; retained for "already signed" page
        ],
        // Email OTP (email_code_hash); burned = attempt cap hit, hash cleared
        'email_code' => [
            'none'    => ['issued'],
            'issued'  => ['issued', 'verified', 'burned', 'expired'], // issued->issued: throttled resend
            'verified' => ['none'],
            'burned'  => ['issued'],                    // only via a fresh send after throttle
            'expired' => ['issued'],
        ],
        // Access code: sender-set, failure budget is rate-limit state, not status
        'access_code' => [
            'unset' => ['set'],
            'set'   => ['set', 'unset', 'locked'],
            'locked' => ['set'],                        // window passes / sender resets code
        ],
        // Consent (consented_at): set once, idempotent
        'consent' => [
            'none' => ['consented'],
            'consented' => ['consented'],
        ],
        // Template: no status column upstream
        'template' => [
            '' => ['saved'],
            'saved' => ['saved'],                       // use creates a draft envelope; delete removes row
        ],
        // bulk_send_batch_rows.status
        'bulk_row' => [
            '' => ['processing'],
            'processing' => ['sent', 'failed', 'skipped'],
            'sent' => [],
            'failed' => [],
            'skipped' => [],
        ],
        // users.role (upstream user|admin; PHP member|admin) + disabled flag
        'user_role' => [
            'user' => ['admin'], 'member' => ['admin'],
            'admin' => ['user', 'member'],              // guard: never demote last admin (sd_last_admin_guard)
        ],
        'user_account' => [
            'active' => ['disabled', 'closure_requested'],
            'disabled' => ['active', 'closure_requested'],
            'closure_requested' => ['active', 'purged'], // cancel before purge_after_at
            'purged' => [],
        ],
        'team' => ['' => ['exists'], 'exists' => ['exists']],
        'team_member' => ['absent' => ['present'], 'present' => ['absent']],
        // api_keys: revoked_at / expires_at; row retained after revoke
        'api_key' => [
            '' => ['active'],
            'active' => ['active', 'revoked', 'expired'], // active->active: last_used_at touch
            'revoked' => [],
            'expired' => ['revoked'],
        ],
        // webhook_endpoints.enabled + secret rotation overlap
        'webhook_endpoint' => [
            '' => ['enabled'],
            'enabled' => ['enabled', 'disabled'],       // enabled->enabled: edit / rotate secret
            'disabled' => ['enabled', 'disabled'],
        ],
        // webhook_deliveries.status
        'webhook_delivery' => [
            '' => ['pending'],
            'pending' => ['pending', 'delivered', 'failed'], // pending->pending: retry scheduled / lease claim
            'delivered' => ['pending'],                 // manual resend resets attempts
            'failed' => ['pending'],                    // manual resend
        ],
        // recipient_download_tokens: rotation on renew kills old hash
        'download_token' => [
            'none' => ['live'],
            'live' => ['live', 'expired'],              // live->live: renew (rotate hash, extend)
            'expired' => ['live'],                      // renew after expiry, terminal envelopes only
        ],
        // Scheduled envelope deletion / retention
        'envelope_deletion' => [
            'none' => ['scheduled'],
            'scheduled' => ['scheduled', 'cancelled', 'deleted'], // scheduled->scheduled: late notice pushes delete_after
            'cancelled' => ['none', 'scheduled'],       // none once cancel notice sent; reschedule allowed
            'deleted' => [],
        ],
        'retention' => [
            'retained' => ['warned', 'deleted'],        // deleted direct only if warning already >=30d old (warned state)
            'warned' => ['deleted'],
            'deleted' => [],
        ],
        'pending_file_deletion' => [
            'queued' => ['queued', 'done'],             // queued->queued: retry failed
            'done' => [],
        ],
        // Install setup
        'setup' => [
            'uninstalled' => ['in_progress', 'complete'],
            'in_progress' => ['complete'],
            'complete' => [],                           // one-way
        ],
        // provider_signing_sessions.state
        'provider_session' => [
            '' => ['pending'],
            'pending' => ['signing', 'failed'],
            'signing' => ['pending', 'completed', 'failed'], // signing->pending: retry with new secret
            'completed' => [],
            'failed' => [],
        ],
        // Part 11 signing credential lock (signing_failed_attempts / signing_locked_at)
        'part11_credential' => [
            'unlocked' => ['unlocked', 'locked'],       // unlocked->unlocked: wrong password below cap / success resets
            'locked' => ['unlocked'],                   // admin unlock only
        ],
        // 2FA enrolment (twoFactor.verified / lockedUntil)
        'two_factor' => [
            'none' => ['unverified'],
            'unverified' => ['verified', 'none'],
            'verified' => ['none', 'locked'],
            'locked' => ['verified', 'none'],
        ],
        // Field value lifecycle (fields.value / submitted_at)
        'field_value' => [
            'draft' => ['draft', 'awaiting'],           // draft->draft: replace fields; awaiting: envelope sent
            'awaiting' => ['submitted'],
            'submitted' => [],                          // immutable after signer signs
        ],
        // API idempotency record
        'idempotency' => [
            'absent' => ['stored'],
            'stored' => ['stored'],                     // replay; different request_hash must be rejected, not stored
        ],
        // Backup run / restore
        'backup' => [
            'idle' => ['running'],
            'running' => ['complete', 'failed'],
            'complete' => ['running'],
            'failed' => ['running'],
        ],
    ];
}

/** Canonical value sets (for validating input before it reaches the DB). */
function sd_enums(): array
{
    return [
        'envelope_status' => ['draft', 'sent', 'completed', 'declined', 'voided'],
        'signer_status' => ['pending', 'notified', 'signed', 'declined'],
        'recipient_role' => ['signer', 'approver', 'cc'],
        'field_type' => ['signature', 'initials', 'date', 'name', 'text', 'checkbox', 'number', 'dropdown', 'radio'],
        'always_required_field_type' => ['signature', 'initials', 'date', 'name'],
        'input_method' => ['typed', 'drawn', 'auto'],
        'signature_meaning' => ['approval', 'review', 'responsibility', 'authorship'],
        'signature_level' => ['simple', 'advanced', 'qualified'],
        'provider_state' => ['pending', 'signing', 'completed', 'failed'],
        'bulk_row_status' => ['processing', 'sent', 'failed', 'skipped'],
        'webhook_delivery_status' => ['pending', 'delivered', 'failed'],
        'download_file_type' => ['signed', 'evidence'],
        'user_role_upstream' => ['user', 'admin'],
        'user_role_php' => ['member', 'admin'],
        'api_key_scope' => ['read', 'write'],
        'audit_actor_type' => ['sender', 'signer', 'system'],
    ];
}

/** Upstream numeric guards (types/domain.ts, signer-checks.ts, signing.ts, part11.ts...). */
function sd_limits(): array
{
    return [
        'max_signers_ceiling' => 100,
        'default_max_signers_per_envelope' => 25,
        'max_copy_recipients' => 10,
        'max_upload_bytes' => 20 * 1024 * 1024,
        'max_pdf_pages' => 1000,
        'signing_link_ttl_seconds' => 7 * 86400,
        'download_link_ttl_seconds' => 7 * 86400,   // PHP v3 uses 14d: divergence
        'manual_nudge_cooldown_seconds' => 86400,
        'envelope_deadline_days_max' => 365,        // PHP v3 clamps 3..90: divergence
        'envelope_reminder_days_max' => 30,
        'email_code_max_attempts' => 5,
        'access_code_max_failures' => 10,
        'access_code_failure_window_seconds' => 7 * 86400,
        'part11_max_password_attempts' => 5,
        'provider_session_seconds' => 1800,
        'embed_session_seconds' => 4 * 3600,
        'envelope_deletion_wait_days' => 14,
        'retention_warning_days' => 30,
        'max_webhook_endpoints' => 10,
        'webhook_secret_overlap_seconds' => 86400,
    ];
}

function sd_can_transition(string $machine, ?string $from, string $to): bool
{
    $table = sd_transitions()[$machine] ?? null;
    if ($table === null) {
        return false;
    }
    return in_array($to, $table[$from ?? ''] ?? [], true);
}

/** @return string|null error message, or null when the transition is legal */
function sd_transition_error(string $machine, ?string $from, string $to, string $action = ''): ?string
{
    if (sd_can_transition($machine, $from, $to)) {
        return null;
    }
    $label = $action !== '' ? $action : ($machine . ' ' . ($from ?? '(none)') . ' -> ' . $to);
    return 'Illegal transition: cannot ' . $label . ' from state ' . ($from ?? '(none)') . '.';
}

/** Throwing variant for API handlers that map InvalidArgumentException to 409. */
function sd_assert_transition(string $machine, ?string $from, string $to, string $action = ''): void
{
    $err = sd_transition_error($machine, $from, $to, $action);
    if ($err !== null) {
        throw new InvalidArgumentException($err, 409);
    }
}

function sd_is_terminal(string $machine, string $state): bool
{
    $table = sd_transitions()[$machine] ?? [];
    return array_key_exists($state, $table) && $table[$state] === [];
}

function sd_valid_enum(string $enum, string $value): bool
{
    return in_array($value, sd_enums()[$enum] ?? [], true);
}

/**
 * Compare-and-swap status update: the PHP equivalent of upstream's
 * UPDATE ... WHERE status = <from> + rowCount check. Prevents the
 * double-sign / double-void / double-complete races that read-then-write
 * allows. Table/column are whitelisted; values are bound.
 *
 * @param array<string,mixed> $extraSet additional column => value assignments
 * @return bool true when this caller won the transition
 */
function sd_cas_transition(PDO $pdo, string $table, string $idColumn, $id, string $statusColumn, string $from, string $to, array $extraSet = []): bool
{
    // table => [status column, allowed extra columns]. The old list named
    // tables/columns that do not exist in this schema (api_keys.status,
    // provider_signing_sessions, bulk_send_batch_rows) and missed the real
    // provider_sessions; extraSet accepted ANY column (pass_hash,
    // created_by, token_hash...) which defeats the whitelist entirely.
    $allowed = [
        'envelopes' => ['status', ['completed_at','deleted_at','delete_after','expires_at','deadline_days','reminder_days','signed_name','signed_sha256','cert_name','cert_sha256','token_days']],
        'signers' => ['status', ['signed_at','viewed_at','consent_at','decline_reason','token_hash','token_expires','ip','ua','sig_type','sig_text','sig_file','sig_style','meaning','last_reminded_at']],
        'webhook_deliveries' => ['status', ['attempts','next_retry_at','last_error','delivered_at']],
        'users' => ['role', ['disabled','failed_logins','locked_until','closure_requested_at']],
        'provider_sessions' => ['state', ['secret_data','evidence','completed_at']],
    ];
    if (($allowed[$table][0] ?? null) !== $statusColumn || $idColumn !== 'id') {
        throw new InvalidArgumentException('sd_cas_transition: table/column not whitelisted: ' . $table . '.' . $statusColumn);
    }
    $sets = [$statusColumn . ' = ?'];
    $params = [$to];
    foreach ($extraSet as $col => $val) {
        if (!in_array((string) $col, $allowed[$table][1], true)) {
            throw new InvalidArgumentException('sd_cas_transition: extra column not whitelisted: ' . $table . '.' . $col);
        }
        $sets[] = $col . ' = ?';
        $params[] = $val;
    }
    $params[] = $id;
    $params[] = $from;
    $stmt = $pdo->prepare(
        'UPDATE ' . $table . ' SET ' . implode(', ', $sets)
        . ' WHERE ' . $idColumn . ' = ? AND ' . $statusColumn . ' = ?'
    );
    $stmt->execute($params);
    if ($stmt->rowCount() === 1) return true;
    if ($from === $to && $stmt->rowCount() === 0) {
        // MySQL rowCount() counts CHANGED rows by default, so a same-value
        // CAS (sent->sent) reports 0 even when it matched. lib.php sets
        // MYSQL_ATTR_FOUND_ROWS, but guards.php is standalone: verify.
        $chk = $pdo->prepare('SELECT 1 FROM ' . $table . ' WHERE ' . $idColumn . ' = ? AND ' . $statusColumn . ' = ?');
        $chk->execute([$id, $to]);
        return (bool) $chk->fetch();
    }
    return false;
}

/** Envelope action guard: returns error string or null. Mirrors upstream action rules. */
function sd_envelope_action_error(string $status, string $action): ?string
{
    $allowedFrom = [
        'edit_fields' => ['draft'],
        'edit_signers' => ['draft'],
        'delete_draft' => ['draft'],
        'send' => ['draft'],
        'void' => ['sent'],                       // upstream: draft cannot be voided, delete it instead
        'remind' => ['sent'],
        'nudge' => ['sent'],
        'correct_signer' => ['sent'],
        'change_deadline' => ['sent'],
        'change_reminders' => ['sent'],
        'sign' => ['sent'],
        'approve' => ['sent'],
        'decline' => ['sent'],
        'complete' => ['sent'],
        'copy_to_draft' => ['draft', 'sent', 'completed', 'declined', 'voided'],
        'save_as_template' => ['draft', 'sent', 'completed', 'declined', 'voided'],
        'schedule_deletion' => ['completed', 'declined', 'voided'], // finished only, admin only (check separately)
        'download_signed' => ['completed'],
        'renew_download_links' => ['completed', 'declined', 'voided'],
    ];
    if (!isset($allowedFrom[$action])) {
        return 'Unknown envelope action: ' . $action;
    }
    return in_array($status, $allowedFrom[$action], true)
        ? null
        : 'Cannot ' . $action . ' an envelope that is ' . $status . '.';
}

/**
 * Signer may act only when notified (their step is active), the envelope is
 * sent, and the presented token is live. PHP v3 note: signers stay 'pending'
 * until signed, so pass $phpPendingMeansNotified=true until 'notified' is
 * written on activation; the step check then carries the guard.
 */
function sd_signer_can_act(string $envelopeStatus, string $signerStatus, string $role, bool $tokenLive, bool $isActiveStep, bool $phpPendingMeansNotified = false): ?string
{
    if ($role === 'cc') {
        return 'Copy recipients cannot sign.';
    }
    if (!in_array($role, ['signer', 'approver'], true)) {
        return 'Unknown recipient role: ' . $role . '.';
    }
    if ($envelopeStatus !== 'sent') {
        return 'Envelope is ' . $envelopeStatus . ', not sent.';
    }
    $active = $signerStatus === 'notified'
        || ($phpPendingMeansNotified && $signerStatus === 'pending' && $isActiveStep);
    if (!$active) {
        return $signerStatus === 'pending'
            ? 'It is not this signer\'s turn yet.'
            : 'Signer has already ' . $signerStatus . '.';
    }
    if (!$isActiveStep) {
        return 'An earlier signing step has not finished.';
    }
    if (!$tokenLive) {
        return 'Signing link is expired or already used.';
    }
    return null;
}

/** Next step may be notified only when every signer/approver in earlier steps has signed. */
function sd_step_is_active(array $signers, int $step): bool
{
    foreach ($signers as $s) {
        $role = $s['role'] ?? $s['kind'] ?? 'signer';
        if ($role === 'cc') {
            continue;
        }
        $sStep = (int) ($s['signing_step'] ?? $s['ord'] ?? 1);
        if ($sStep < $step && ($s['status'] ?? '') !== 'signed') {
            return false;
        }
    }
    return true;
}

/** Envelope may complete only from sent with every non-cc recipient signed. */
function sd_envelope_can_complete(string $envelopeStatus, array $signers): ?string
{
    if ($envelopeStatus !== 'sent') {
        return 'Only a sent envelope can complete; this one is ' . $envelopeStatus . '.';
    }
    $actors = 0;
    foreach ($signers as $s) {
        $role = $s['role'] ?? $s['kind'] ?? 'signer';
        if ($role === 'cc') continue;
        $actors++;
        if (($s['status'] ?? '') !== 'signed') {
            return 'Waiting on ' . ($s['email'] ?? 'a signer') . ' (' . ($s['status'] ?? '?') . ').';
        }
    }
    if ($actors === 0) return 'Envelope has no signers; it cannot complete.';
    return null;
}

/** Attempt-budget helper for OTP / access code / Part 11 password / 2FA. */
function sd_attempts_left(int $attemptsUsed, int $maxAttempts): int
{
    return max(0, $maxAttempts - $attemptsUsed);
}

function sd_attempt_allowed(int $attemptsUsed, int $maxAttempts): bool
{
    return $maxAttempts > 0 && max(0, $attemptsUsed) < $maxAttempts;
}

/** Last-admin guard for demote/disable/closure. $otherAdminCount excludes the target. */
function sd_last_admin_guard(string $targetRole, int $otherAdminCount, string $action): ?string
{
    if ($targetRole === 'admin' && $otherAdminCount < 1) {
        return 'Cannot ' . $action . ' the only administrator. Promote another administrator first.';
    }
    return null;
}

/** API key usability: active, not revoked, not expired, scope sufficient. */
function sd_api_key_error(?string $revokedAt, ?int $expiresAtEpoch, string $grantedScope, string $neededScope, ?int $nowEpoch = null): ?string
{
    $nowEpoch = $nowEpoch ?? time();
    if ($revokedAt !== null && $revokedAt !== '') {
        return 'API key has been revoked.';
    }
    if ($expiresAtEpoch !== null && $expiresAtEpoch <= $nowEpoch) {
        return 'API key has expired.';
    }
    if (!in_array($grantedScope, ['read', 'write'], true)) {
        return 'API key has an unknown scope.';
    }
    if (!in_array($neededScope, ['read', 'write'], true)) {
        return 'Unknown required scope: ' . $neededScope . '.';
    }
    if ($neededScope === 'write' && $grantedScope !== 'write') {
        return 'API key scope ' . $grantedScope . ' does not allow write.';
    }
    return null;
}

/** Webhook delivery: may claim/retry only while pending and under the attempt cap. */
function sd_webhook_can_attempt(string $status, int $attempts, int $maxAttempts = 5): ?string
{
    if ($status !== 'pending') {
        return 'Delivery is ' . $status . ', not pending.';
    }
    if ($attempts >= $maxAttempts) {
        return 'Delivery has reached the maximum of ' . $maxAttempts . ' attempts.';
    }
    return null;
}

/** Deletion/retention timing guards. Epoch seconds. */
function sd_deletion_due_error(?int $deleteAfterEpoch, ?int $senderNotifiedAtEpoch, ?int $cancelledAtEpoch, ?int $nowEpoch = null): ?string
{
    $nowEpoch = $nowEpoch ?? time();
    if ($cancelledAtEpoch !== null) {
        return 'Deletion was cancelled.';
    }
    if ($deleteAfterEpoch === null) {
        return 'No deletion is scheduled.';
    }
    if ($senderNotifiedAtEpoch === null) {
        return 'Sender has not been notified; nothing is deleted before its notice.';
    }
    if ($deleteAfterEpoch > $nowEpoch) {
        return 'Deletion wait has not finished.';
    }
    return null;
}

function sd_retention_due_error(int $finishedAtEpoch, int $retentionDays, ?int $warnedAtEpoch, ?int $nowEpoch = null): ?string
{
    $nowEpoch = $nowEpoch ?? time();
    if ($retentionDays < 0) return 'Invalid retention period.';
    $warningDays = sd_limits()['retention_warning_days'];
    if ($warnedAtEpoch === null) {
        return 'Retention warning has not been sent.';
    }
    if ($warnedAtEpoch > $nowEpoch - $warningDays * 86400) {
        return 'Retention warning is less than ' . $warningDays . ' days old.';
    }
    if ($finishedAtEpoch + $retentionDays * 86400 > $nowEpoch) {
        return 'Retention period has not elapsed.';
    }
    return null;
}
