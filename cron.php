<?php
declare(strict_types=1);
// Optional cPanel cron (daily): php /home/USER/public_html/sign/cron.php KEY
// or POST https://example.com/sign/cron.php with header X-Cron-Key: KEY
// (set cron_key in config.php; use a long random value). ?key=KEY in the
// URL still works for compatibility but leaks into server/proxy logs and
// browser history, so prefer CLI, POST or the header.
require __DIR__ . '/lib.php';
if (PHP_SAPI !== 'cli') { header('Content-Type: text/plain; charset=UTF-8');
    header("Content-Security-Policy: default-src 'none'; sandbox");
    header('X-Content-Type-Options: nosniff'); header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()'); }
$key = '';
foreach ([$_SERVER['HTTP_X_CRON_KEY'] ?? null, $_POST['key'] ?? null, $_GET['key'] ?? null, $argv[1] ?? null] as $cand) {
    if (is_string($cand) && $cand !== '') { $key = $cand; break; }
}
$configuredKey = cfg()['cron_key'] ?? '';
if (!is_string($configuredKey) || $configuredKey === '' || !hash_equals($configuredKey, $key)) {
    // Slow online guessing a little; there is deliberately no lockout,
    // which would let an attacker disable the real cron.
    usleep(250000);
    http_response_code(403); exit("Forbidden\n");
}

// One run at a time on this host: a second concurrent run would
// otherwise re-issue signing tokens (killing the link the first run
// just emailed), double-send reminders/webhooks and double-audit
// deletions. The atomic claims below also protect multi-host setups
// where flock is not shared. The handle stays open until exit.
$cronLock = @fopen(storage_dir() . '/cron.lock', 'c');
if ($cronLock && !flock($cronLock, LOCK_EX | LOCK_NB)) {
    http_response_code(409); exit("already running\n");
}

$pdo = db();
$nowTs = time(); // single UTC snapshot for every comparison below
$now = gmdate('Y-m-d H:i:s', $nowTs);

/**
 * Delete an envelope's PDF files. Only plain *.pdf basenames inside
 * storage are ever unlinked (a stored_name of ../../config.php or
 * app.sqlite must not delete the app or its database), and a file
 * still referenced by another live envelope, a template or a pending
 * upload is kept. Returns false if a file that should go is still
 * there, so the caller can leave the envelope undeleted and retry on
 * the next run instead of tombstoning it with files orphaned.
 */
function cron_delete_files(PDO $pdo, array $env): bool
{
    $ok = true;
    $names = [];
    foreach (['stored_name', 'signed_name', 'cert_name'] as $col) $names[] = (string) ($env[$col] ?? '');
    try { $dst = $pdo->prepare('SELECT stored_name FROM envelope_documents WHERE envelope_id=?');
        $dst->execute([(int)$env['id']]); foreach ($dst->fetchAll() as $d) $names[] = (string)$d['stored_name'];
    } catch (Throwable $ex) { /* pre-v5 schema */ }
    foreach ($names as $rawName) {
        $name = basename($rawName);
        if ($name === '' || !preg_match('/\.pdf$/i', $name)) continue;
        $refs = $pdo->prepare(
            "SELECT (SELECT COUNT(*) FROM envelopes WHERE id<>? AND status<>'deleted'"
            . " AND (stored_name=? OR signed_name=? OR cert_name=?))"
            . " + (SELECT COUNT(*) FROM templates WHERE stored_name=?)"
            . " + (SELECT COUNT(*) FROM pending_uploads WHERE stored_name=?)"
        );
        $refs->execute([(int) $env['id'], $name, $name, $name, $name, $name]);
        if ((int) $refs->fetchColumn() > 0) continue; // shared file: keep
        $path = storage_dir() . '/' . $name;
        if ((is_file($path) || is_link($path)) && !@unlink($path) && file_exists($path)) $ok = false;
    }
    return $ok;
}

// Expire overdue envelopes: claim each one, audit it, tell the owner
// (expiry_notice) and fire envelope.expired. Bounded per run; the
// rest are picked up by the next run.
$expired = 0;
$dueExp = $pdo->prepare("SELECT * FROM envelopes WHERE status='sent' AND expires_at IS NOT NULL AND expires_at<? ORDER BY expires_at,id LIMIT 50");
$dueExp->execute([$now]);
foreach ($dueExp->fetchAll() as $env) {
    // sent -> expired, conditional on the deadline still being past.
    $claim = sm_envelope_transition($pdo, (int)$env['id'], 'expired', 'cron',
        'deadline ' . $env['expires_at'] . ' UTC passed',
        ['action' => 'expire', 'expected_from' => 'sent',
         'where_sql' => 'expires_at IS NOT NULL AND expires_at<?', 'where_params' => [$now]]);
    if (!$claim['ok']) continue; // deadline moved / already handled
    $expired++;
    $ownerSt = $pdo->prepare('SELECT name,email FROM users WHERE id=?');
    $ownerSt->execute([$env['created_by']]);
    $owner = $ownerSt->fetch();
    if ($owner) {
        require_once __DIR__ . '/email_templates.php';
        $waiting = array_map(fn($s) => $s['name'], waiting_on((int) $env['id']));
        $tpl = email_tpl_expiry_notice([
            'owner_name' => $owner['name'] ?: 'there',
            'title' => $env['title'],
            'expires_on' => $env['expires_at'] . ' UTC',
            'waiting_on' => implode(', ', $waiting),
            'product' => org_name(),
            // Only link when app_url is configured: under CLI cron the
            // auto-detected URL would be a broken localhost link.
            'envelope_url' => !empty(cfg()['app_url']) ? app_url() . '/index.php?page=envelope&id=' . (int) $env['id'] : '',
        ]);
        send_mail($owner['email'], $tpl['subject'], $tpl['body']);
    }
    $fresh = get_envelope((int) $env['id']);
    if ($fresh) webhook_notify($fresh, 'envelope.expired');
}

// Reminders: active-group pending signers, per-envelope reminder_days
// (0 = never). Bounded per run. Each signer is claimed by advancing
// last_reminded_at only if it still holds the value we read, so two
// runs (or a run racing itself) cannot both email the same signer.
$reminded = 0;
$reminderAttempts = 0;
$envs = $pdo->prepare("SELECT * FROM envelopes WHERE status='sent' AND reminder_days>0"
    . " AND (expires_at IS NULL OR expires_at>?) ORDER BY id LIMIT 100");
$envs->execute([$now]);
foreach ($envs->fetchAll() as $env) {
    if ($reminderAttempts >= 100) break;
    $interval = max(1, min(30, (int) $env['reminder_days'])) * 86400;
    foreach (waiting_on((int) $env['id']) as $s) {
        if ($reminderAttempts >= 100) break;
        // Age from the last reminder, else from when this signer's link
        // was issued (token_expires minus the envelope's token_days), else envelope
        // creation. Using creation alone would remind a sequential
        // signer immediately after their group is activated.
        $lastTs = $s['last_reminded_at'] ? strtotime($s['last_reminded_at'] . ' UTC') : false;
        if ($lastTs === false && !empty($s['token_hash']) && !empty($s['token_expires'])) {
            $issued = strtotime($s['token_expires'] . ' UTC');
            if ($issued !== false) $lastTs = $issued - envelope_token_days($env) * 86400;
        }
        if ($lastTs === false) $lastTs = strtotime($env['created_at'] . ' UTC') ?: $nowTs;
        $lastTs = max($lastTs, strtotime($env['created_at'] . ' UTC') ?: $lastTs);
        if ($lastTs > $nowTs - $interval) continue;
        $claim = sm_signer_transition($pdo, (int)$s['id'], 'notified', 'cron', '',
            ['action' => 'reminder_claim', 'audit_event' => false,
             'extra_set' => ['last_reminded_at' => $now],
             'where_sql' => '(last_reminded_at=? OR (last_reminded_at IS NULL AND ? IS NULL))',
             'where_params' => [$s['last_reminded_at'], $s['last_reminded_at']]]);
        if (!$claim['ok']) continue; // signed, or another run claimed them
        $reminderAttempts++;
        $token = issue_token((int) $s['id']); // new link; old one stops working
        if (notify_signer($env, $s, $token, 'reminder', true)) {
            $reminded++;
            audit((int) $env['id'], 'reminder', $s['email']);
        } else {
            // Mail did not go out: put the previous link back so the
            // signer is not stranded, and keep last_reminded_at as the
            // attempt time so a broken mail setup is retried after the
            // interval, not on every cron run.
            // Compensation: restore the previous link (still pending ->
            // notified; the token values are the pre-claim ones).
            sm_signer_transition($pdo, (int)$s['id'], 'notified', 'cron', '',
                ['action' => 'reminder_token_restore', 'audit_event' => false,
                 'extra_set' => ['token_hash' => $s['token_hash'],
                                 'token_expires' => $s['token_expires']]]);
            audit((int) $env['id'], 'reminder_failed', $s['email']);
        }
    }
}

// Webhook retries due. Each delivery is leased by pushing
// next_retry_at 10 minutes out before attempting it, so a concurrent
// run cannot attempt the same delivery twice; if this run dies
// mid-attempt the delivery simply becomes due again after the lease.
$retried = 0;
$due = $pdo->prepare("SELECT id FROM webhook_deliveries WHERE status='pending' AND next_retry_at IS NOT NULL AND next_retry_at<=? ORDER BY id LIMIT 50");
$due->execute([$now]);
foreach ($due->fetchAll() as $d) {
    $lease = sm_webhook_transition($pdo, (int)$d['id'], 'retrying', 'cron', '',
        ['action' => 'webhook_lease',
         'extra_set' => ['next_retry_at' => gmdate('Y-m-d H:i:s', $nowTs + 600)],
         'where_sql' => 'next_retry_at IS NOT NULL AND next_retry_at<=?',
         'where_params' => [$now]]);
    if (!$lease['ok']) continue;
    webhook_attempt((int) $d['id']);
    $retried++;
}

// Scheduled deletions due (14-day grace): claim first (so a cancel
// racing this run wins and no files are touched), remove files, keep
// tombstone row + audit. If a file cannot be removed the claim is
// rolled back so the next run retries instead of orphaning it.
$deleted = 0;
$dueDel = $pdo->prepare("SELECT * FROM envelopes WHERE delete_after IS NOT NULL AND delete_after<=? AND status<>'deleted' ORDER BY delete_after,id LIMIT 100");
$dueDel->execute([$now]);
foreach ($dueDel->fetchAll() as $env) {
    $claim = sm_envelope_transition($pdo, (int)$env['id'], 'deleted', 'cron', '',
        ['action' => 'scheduled_delete', 'via' => 'scheduled_delete', 'audit_event' => false,
         'extra_set' => ['deleted_at' => $now],
         'where_sql' => 'delete_after IS NOT NULL AND delete_after<=?',
         'where_params' => [$now]]);
    if (!$claim['ok']) continue; // cancelled or already deleted
    if (!cron_delete_files($pdo, $env)) {
        // Compensation rollback of this run's claim (only exit from deleted).
        sm_envelope_transition($pdo, (int)$env['id'], (string)$env['status'], 'cron', '',
            ['action' => 'deletion_rollback', 'via' => 'deletion_rollback', 'audit_event' => false,
             'extra_set' => ['deleted_at' => $env['deleted_at']],
             'where_sql' => 'delete_after=?', 'where_params' => [$env['delete_after']]]);
        audit((int) $env['id'], 'deletion_failed', 'scheduled deletion could not remove files; will retry');
        continue;
    }
    $pdo->prepare("UPDATE envelopes SET stored_name='', signed_name=NULL, cert_name=NULL WHERE id=?")
        ->execute([$env['id']]);
    audit((int) $env['id'], 'deleted', 'scheduled deletion completed by cron');
    $deleted++;
}

// Retention: completed envelopes older than the retention_days setting.
// 0, empty, negative or non-numeric means keep forever: cron never
// deletes on those values (hankosign_retention_days() in
// v6_sbom_update.php is the shared definition Settings also uses).
// Only 1 or more enables timer deletion. Part 11 retention lock: no
// timer deletion while Part 11 mode is on (re-checked per envelope in
// case it is switched on mid-run). Same claim/rollback pattern as
// scheduled deletions.
$retentionDeleted = 0;
$retDays = hankosign_retention_days(setting('retention_days', '0'));
if ($retDays >= 1) {
    $cutoff = gmdate('Y-m-d H:i:s', $nowTs - min($retDays, 36500) * 86400);
    $old = $pdo->prepare("SELECT * FROM envelopes WHERE status='completed' AND completed_at IS NOT NULL AND completed_at<? ORDER BY completed_at,id LIMIT 100");
    $old->execute([$cutoff]);
    foreach ($old->fetchAll() as $env) {
        if (setting('part11_mode') === '1') break;
        $claim = sm_envelope_transition($pdo, (int)$env['id'], 'deleted', 'cron', '',
            ['action' => 'retention_delete', 'via' => 'retention_delete', 'audit_event' => false,
             'expected_from' => 'completed',
             'extra_set' => ['deleted_at' => $now],
             'where_sql' => 'completed_at IS NOT NULL AND completed_at<?',
             'where_params' => [$cutoff]]);
        if (!$claim['ok']) continue;
        if (!cron_delete_files($pdo, $env)) {
            sm_envelope_transition($pdo, (int)$env['id'], 'completed', 'cron', '',
                ['action' => 'deletion_rollback', 'via' => 'deletion_rollback',
                 'audit_event' => false,
                 'extra_set' => ['deleted_at' => $env['deleted_at']]]);
            audit((int) $env['id'], 'deletion_failed', 'retention deletion could not remove files; will retry');
            continue;
        }
        $pdo->prepare("UPDATE envelopes SET stored_name='', signed_name=NULL, cert_name=NULL WHERE id=?")
            ->execute([$env['id']]);
        audit((int) $env['id'], 'retention_deleted', 'completed more than ' . $retDays . ' days ago');
        $retentionDeleted++;
    }
}
// v5 cleanup + scheduled cloud backup (failures never fail the whole cron)
$v5Notes = [];
try { v5_totp_cleanup($pdo); } catch (Throwable $ex) { $v5Notes[] = 'totp_cleanup_failed'; }
try { $v5Notes[] = 'sessions_pruned=' . v6_session_prune($pdo); } catch (Throwable $ex) { $v5Notes[] = 'session_prune_failed'; }
try { v5doc_thumbnail_prune(90); } catch (Throwable $ex) { $v5Notes[] = 'thumb_prune_failed'; }
try { $pdo->prepare('DELETE FROM saml_assertion_replay WHERE expires_at<?')->execute([$nowTs]); } catch (Throwable $ex) {}
if (!empty(cfg()['sms_enabled']) || !empty(cfg()['idv_enabled'])) {
    try { require_once __DIR__ . '/v5_backup_sms.php'; (new V5VerificationService(cfg(), $pdo))->pruneExpired(); }
    catch (Throwable $ex) { $v5Notes[] = 'verification_prune_failed'; }
}
$backupInterval = (int)(cfg()['backup_interval_days'] ?? 0);
if ($backupInterval > 0 && !empty(cfg()['backup_enabled'])) {
    $last = (int) setting('last_cloud_backup_at', '0');
    if ($last <= $nowTs - $backupInterval * 86400) {
        try {
            require_once __DIR__ . '/v5_backup_sms.php';
            $r = v5_backup_upload(cfg());
            v5_backup_prune(max(1,(int)cfg()['backup_keep']), cfg());
            set_setting('last_cloud_backup_at', (string)$nowTs);
            $v5Notes[] = 'cloud_backup=' . ($r['key'] ?? 'ok');
        } catch (Throwable $ex) { $v5Notes[] = 'cloud_backup_failed'; error_log('HankoSign cloud backup: ' . $ex->getMessage()); }
    }
}
// GitHub Releases update check: at most daily, emails admins about a new
// version, applies only if an admin enabled auto-apply (default off).
try { $v5Notes[] = gh_update_cron_daily(); }
catch (Throwable $ex) { $v5Notes[] = 'github_update_failed'; error_log('HankoSign github update cron: ' . $ex->getMessage()); }
echo "expired=$expired reminded=$reminded webhook_retried=$retried deleted=$deleted retention_deleted=$retentionDeleted" . ($v5Notes ? ' ' . implode(' ', $v5Notes) : '') . "\n";
