<?php
declare(strict_types=1);
/**
 * Phase 3 helpers: preview-as-signer + in-person/host signing
 * (docs/IMPROVEMENT-PLAN.md Phase 3 items 1 and 5), plus the
 * signers_edit field-preservation fix.
 *
 * ISOLATED MODULE: including this file has no side effects (no routes,
 * no output, no session writes). Nothing here runs until index.php /
 * v3_pages.php call it — see docs/PHASE3-PREVIEW-HOST-NOTES.md for the
 * exact integration patches. Requires lib.php to be loaded first
 * (db(), e(), audit(), issue_token(), get_envelope(), get_signers(),
 * field_size(), active_group(), csrf_field()); every dependency is
 * feature-checked so the pure functions also work standalone in tests.
 *
 * Security posture:
 *  - Preview data is sender-side only. Callers MUST can_access() the
 *    envelope first (or pass opts['authorize']); preview never issues
 *    a signing token and never writes viewed_at/audit 'viewed'.
 *  - Host mode keeps the host's login session (so return is instant)
 *    but flags it in $_SESSION['p3_host']; p3_host_guard() + a
 *    nav-less layout() are what stop the signer reaching the
 *    dashboard. The flag alone does nothing — wire the guard.
 *  - Host start issues a FRESH signing token via issue_token(). Only
 *    the token hash is stored, so the emailed link cannot be reused
 *    and stops working. Callers must say so in the UI.
 */

if (!function_exists('p3_e')) {

/* ------------------------------------------------------------------ */
/* Small shared helpers                                                */
/* ------------------------------------------------------------------ */

function p3_e($v): string
{
    return function_exists('e')
        ? e($v)
        : htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function p3_icon(string $name): string
{
    return function_exists('icon') ? icon($name) : '';
}

function p3_csrf_field(): string
{
    return function_exists('csrf_field') ? csrf_field() : '';
}

/** Audit if the app audit() exists; never let auditing break the flow. */
function p3_audit(int $envId, string $event, string $detail = ''): void
{
    if ($envId > 0 && function_exists('audit')) {
        try { audit($envId, $event, $detail); }
        catch (Throwable $ex) { error_log('HankoSign p3 audit: ' . $ex->getMessage()); }
    }
}

/** Initials exactly as the sign page auto-derives them (index.php). */
function p3_initials(string $name): string
{
    $out = '';
    foreach (preg_split('/\s+/', trim($name)) ?: [] as $pt) {
        if ($pt !== '') $out .= strtoupper(mb_substr($pt, 0, 1, 'UTF-8')) . '.';
    }
    return $out;
}

/* ------------------------------------------------------------------ */
/* 1. Preview as signer (Phase 3 item 1)                               */
/* ------------------------------------------------------------------ */

/**
 * Sample fill for one field in the completed-document preview.
 * A sender-set default_value always wins (that is what the signer
 * would actually see pre-filled); otherwise an obviously-sample
 * value per type, using the recipient's real name/initials/date so
 * placement and box size can be judged. Checkbox sample is '1'
 * (sign.js renders other-signer checkbox values as Yes/No).
 */
function p3_preview_sample_value(array $field, array $signer): string
{
    $default = trim((string)($field['default_value'] ?? $field['default'] ?? ''));
    if ($default !== '') return $default;
    $name = trim((string)($signer['name'] ?? '')) ?: 'Sample Signer';
    switch ((string)($field['type'] ?? 'text')) {
        case 'signature': return $name;
        case 'initials':  return p3_initials($name);
        case 'name':      return $name;
        case 'date':      return date('d/m/Y'); // DD/MM/YYYY, same prefill as sign page
        case 'checkbox':  return '1';
        case 'number':    return '123';
        case 'dropdown':
        case 'radio':
            foreach (array_map('trim', explode(',', (string)($field['options'] ?? ''))) as $o) {
                if ($o !== '') return $o; // first real option, fits the box like a real answer
            }
            return 'Sample choice';
        default:          return 'Sample text';
    }
}

/**
 * Field list in the exact shape assets/sign.js consumes from
 * window.HANKO_SIGN (index.php $signConfig['fields']), plus preview
 * extras. Pure: arrays in, array out.
 *
 * own/muted mirrors the live sign page: own = this recipient's fields
 * (approvers own none — they approve, they do not sign fields);
 * everyone else's are muted (.is-other in sign.js/theme.css).
 *
 * Values: normal preview shows a value only where the live page
 * would (another signer who already signed); own fields are empty,
 * as the recipient would first see them. Completed preview fills
 * EVERY field with p3_preview_sample_value() (keeping a real value
 * where one is already stored) so the sender sees the finished
 * document. 'sample' flags which values are invented.
 *
 * $signers rows need id/name/kind/status; $fields rows are DB rows
 * (signer_id,type,label,page,x,y,w,h,required,options,doc_index,
 * default_value,value) optionally with signer_name/signer_status
 * from the JOIN the sign page uses.
 */
function p3_preview_fields(array $fields, array $signers, int $recipientId, bool $completed = false): array
{
    $byId = []; $idx = [];
    foreach (array_values($signers) as $i => $s) { $byId[(int)$s['id']] = $s; $idx[(int)$s['id']] = $i; }
    $recipient = $byId[$recipientId] ?? null;
    $isApprover = (($recipient['kind'] ?? 'signer') === 'approver');
    $out = [];
    foreach ($fields as $f) {
        $ownerId = (int)($f['signer_id'] ?? 0);
        $owner = $byId[$ownerId] ?? [];
        $own = $recipient !== null && $ownerId === $recipientId && !$isApprover;
        $stored = (string)($f['value'] ?? '');
        $ownerStatus = (string)($f['signer_status'] ?? $owner['status'] ?? '');
        $value = ''; $sample = false;
        if ($completed) {
            if ($stored !== '' && $ownerStatus === 'signed') {
                $value = $stored;
            } else {
                $value = p3_preview_sample_value($f, $owner ?: ['name' => (string)($f['signer_name'] ?? '')]);
                $sample = true;
            }
        } elseif (!$own && $ownerStatus === 'signed') {
            $value = $stored; // exactly what the live sign page reveals
        }
        [$w, $h] = function_exists('field_size')
            ? field_size($f)
            : [(float)($f['w'] ?? 24), (float)($f['h'] ?? 2.4)];
        $out[] = [
            'id' => (int)($f['id'] ?? 0),
            'doc' => (int)($f['doc_index'] ?? 0),
            'page' => (int)($f['page'] ?? 1),
            'x' => (float)($f['x'] ?? 0), 'y' => (float)($f['y'] ?? 0),
            'w' => $w, 'h' => $h,
            'type' => (string)($f['type'] ?? 'text'),
            'label' => (string)($f['label'] ?? ''),
            'required' => !empty($f['required']),
            'own' => $own,
            'muted' => !$own,
            'signerName' => (string)($f['signer_name'] ?? $owner['name'] ?? ''),
            'signerIdx' => $idx[$ownerId] ?? 0,
            'value' => $value,
            'sample' => $sample,
        ];
    }
    return $out;
}

/** Normalise the width toggle; anything unknown is desktop. */
function p3_preview_width($width): string
{
    return $width === 'mobile' ? 'mobile' : 'desktop';
}

/**
 * Full preview payload: a window.HANKO_SIGN-compatible config
 * (docs/fields/signerName/approver/pdfjs, same keys as index.php)
 * plus a 'preview' block for the toolbar/banner. Returns null when
 * $recipientId is not a signer of this envelope.
 *
 * Document URLs default to page=prepare_doc (sender-authenticated,
 * can_access-checked, works for drafts). Do NOT point preview at
 * page=sign_original: it needs a live token, a sent envelope and
 * the recipient's turn, so draft/later-group preview would 403.
 * opts: width ('desktop'|'mobile'), completed (bool),
 *       docs (rows from v5doc_list_documents), doc_url (callable
 *       fn(array $doc, array $env): string).
 */
function p3_preview_data(array $env, array $signers, array $fields, int $recipientId, array $opts = []): ?array
{
    $recipient = null;
    foreach ($signers as $s) if ((int)$s['id'] === $recipientId) { $recipient = $s; break; }
    if ($recipient === null) return null;
    $completed = !empty($opts['completed']);
    $width = p3_preview_width($opts['width'] ?? 'desktop');
    $docs = $opts['docs'] ?? [['doc_index' => 0, 'original_name' => (string)($env['original_name'] ?? 'document.pdf'), 'page_count' => 0]];
    $docUrl = $opts['doc_url'] ?? null;
    $previewFields = p3_preview_fields($fields, $signers, $recipientId, $completed);
    $own = array_filter($previewFields, fn($f) => $f['own']);
    return [
        'docs' => array_map(fn($d) => [
            'index' => (int)($d['doc_index'] ?? 0),
            'name' => (string)($d['original_name'] ?? ''),
            'url' => is_callable($docUrl)
                ? (string)$docUrl($d, $env)
                : 'index.php?page=prepare_doc&id=' . (int)$env['id'] . '&doc=' . (int)($d['doc_index'] ?? 0),
        ], array_values($docs)),
        'fields' => $previewFields,
        'signerName' => (string)$recipient['name'],
        'approver' => (($recipient['kind'] ?? 'signer') === 'approver'),
        'pdfjs' => ['worker' => 'assets/pdfjs/pdf.worker.min.js',
                    'cmaps' => 'assets/pdfjs/cmaps/',
                    'fonts' => 'assets/pdfjs/standard_fonts/'],
        'preview' => [
            'read_only' => true,
            'envelope_id' => (int)$env['id'],
            'envelope_status' => (string)($env['status'] ?? ''),
            'recipient_id' => $recipientId,
            'recipient_name' => (string)$recipient['name'],
            'recipient_email' => (string)($recipient['email'] ?? ''),
            'width' => $width,
            'completed' => $completed,
            'counts' => [
                'own' => count($own),
                'muted' => count($previewFields) - count($own),
                'required_own' => count(array_filter($own, fn($f) => $f['required'])),
            ],
            'recipients' => array_map(fn($s) => [
                'id' => (int)$s['id'], 'name' => (string)$s['name'],
                'email' => (string)($s['email'] ?? ''),
                'kind' => (string)($s['kind'] ?? 'signer'),
                'group' => (int)($s['ord'] ?? 1),
                'status' => (string)($s['status'] ?? 'pending'),
            ], array_values($signers)),
        ],
    ];
}

/**
 * DB wrapper for p3_preview_data(). Caller MUST have authorised the
 * envelope (can_access) or pass opts['authorize'] = fn(array $env): bool;
 * without one of those this still loads — authorisation is the
 * route's job, stated here so it is never assumed. Read-only: no
 * token issued, no viewed_at, no audit row (previewing is not the
 * signer viewing).
 */
function p3_preview_load(int $envId, int $recipientId, array $opts = []): ?array
{
    if (!function_exists('get_envelope') || !function_exists('get_signers') || !function_exists('db')) return null;
    $env = get_envelope($envId);
    if (!$env) return null;
    if (isset($opts['authorize']) && is_callable($opts['authorize']) && !$opts['authorize']($env)) return null;
    $signers = get_signers($envId);
    if ($recipientId <= 0 && $signers) $recipientId = (int)$signers[0]['id'];
    $st = db()->prepare('SELECT f.*, s.name AS signer_name, s.status AS signer_status
        FROM fields f JOIN signers s ON s.id=f.signer_id
        WHERE f.envelope_id=? ORDER BY f.doc_index, f.page, f.y, f.x, f.id');
    $st->execute([$envId]);
    if (!isset($opts['docs']) && function_exists('v5doc_list_documents')) {
        $docs = v5doc_list_documents(db(), $envId);
        if ($docs) $opts['docs'] = $docs;
    }
    return p3_preview_data($env, $signers, $st->fetchAll(), $recipientId, $opts);
}

/**
 * Preview toolbar: recipient switch, desktop/mobile width toggle,
 * completed-document toggle, back to editing. A plain GET form, so
 * it works with no JS; data-p3-* hooks let a later script enhance
 * it to in-place switching. opts: action (form action URL, default
 * the preview route), page (hidden page value, default
 * 'preview_as_signer'), width, completed, back_url (default:
 * prepare for drafts, envelope otherwise), back_label.
 * Uses existing .btn classes; .sd-p3-* classes are new (CSS patch
 * in the notes) but the toolbar is usable before that lands.
 */
function p3_preview_toolbar_html(array $env, array $signers, int $recipientId, array $opts = []): string
{
    $width = p3_preview_width($opts['width'] ?? 'desktop');
    $completed = !empty($opts['completed']);
    $action = (string)($opts['action'] ?? 'index.php');
    $page = (string)($opts['page'] ?? 'preview_as_signer');
    $backUrl = (string)($opts['back_url'] ?? ((($env['status'] ?? '') === 'draft')
        ? 'index.php?page=prepare&id=' . (int)$env['id']
        : 'index.php?page=envelope&id=' . (int)$env['id']));
    $backLabel = (string)($opts['back_label'] ?? ((($env['status'] ?? '') === 'draft') ? 'Back to editing' : 'Back to envelope'));
    $options = '';
    foreach ($signers as $s) {
        $label = (string)$s['name'] . ' <' . (string)($s['email'] ?? '') . '>'
            . ((($s['kind'] ?? 'signer') === 'approver') ? ' (approver)' : '')
            . ' — group ' . (int)($s['ord'] ?? 1);
        $options .= '<option value="' . (int)$s['id'] . '"'
            . ((int)$s['id'] === $recipientId ? ' selected' : '') . '>' . p3_e($label) . '</option>';
    }
    $seg = function (string $value, string $label) use ($width): string {
        return '<label class="sd-p3-seg"><input type="radio" name="width" value="' . $value . '"'
            . ($width === $value ? ' checked' : '') . '> ' . p3_e($label) . '</label>';
    };
    return '<form method="get" action="' . p3_e($action) . '" class="sd-p3-toolbar" data-p3-preview-toolbar>'
        . '<input type="hidden" name="page" value="' . p3_e($page) . '">'
        . '<input type="hidden" name="id" value="' . (int)$env['id'] . '">'
        . '<label class="sd-p3-field">Preview as <select name="signer" data-p3-recipient>' . $options . '</select></label>'
        . '<fieldset class="sd-p3-field sd-p3-width"><legend>Width</legend>'
        . $seg('desktop', 'Desktop') . $seg('mobile', 'Mobile') . '</fieldset>'
        . '<label class="check sd-p3-field"><input type="checkbox" name="completed" value="1" data-p3-completed'
        . ($completed ? ' checked' : '') . '> Completed document (sample fills)</label>'
        . '<button class="btn-secondary btn-sm">Apply</button>'
        . '<span class="sd-spacer"></span>'
        . '<a class="btn btn-secondary btn-sm" href="' . p3_e($backUrl) . '">'
        . p3_icon('arrow-left') . p3_e($backLabel) . '</a></form>';
}

/** Honest banner: this is a preview, nothing here signs anything. */
function p3_preview_banner_html(array $data): string
{
    $p = $data['preview'] ?? [];
    $who = p3_e($p['recipient_name'] ?? '') . ' &lt;' . p3_e($p['recipient_email'] ?? '') . '&gt;';
    $counts = $p['counts'] ?? ['own' => 0, 'muted' => 0, 'required_own' => 0];
    $text = !empty($p['completed'])
        ? 'Completed-document preview for ' . $who . ': every field shows a sample fill. '
          . 'This is not a signed copy and nothing has been sent.'
        : 'Previewing exactly what ' . $who . ' will see: '
          . (int)$counts['own'] . ' of their field(s) active (' . (int)$counts['required_own'] . ' required), '
          . (int)$counts['muted'] . ' other field(s) muted. Read-only — nothing here signs or sends.';
    return '<div class="sd-banner sd-p3-banner" role="status">' . p3_icon('eye') . '<span>' . $text . '</span></div>';
}

/**
 * No-JS / viewer-failed fallback: the recipient's fields as a
 * disabled list (own first-class, others muted), so preview still
 * answers "what will they be asked?" without PDF.js. Disabled
 * inputs have no name, so they can never be submitted as signing.
 */
function p3_preview_field_list_html(array $data): string
{
    $rows = '';
    foreach (($data['fields'] ?? []) as $f) {
        $value = (string)($f['value'] ?? '');
        if (($f['type'] ?? '') === 'checkbox' && $value !== '') $value = $value === '1' ? 'Yes' : 'No';
        $rows .= '<li class="sd-p3-field-row' . (!empty($f['own']) ? ' is-own' : ' is-other') . '">'
            . '<span class="sd-p3-field-label">' . p3_e($f['label'])
            . (!empty($f['required']) ? ' <span class="req-star" aria-hidden="true">*</span>' : '')
            . '</span> <span class="muted">' . p3_e($f['type'])
            . ' · document ' . ((int)$f['doc'] + 1) . ', page ' . (int)$f['page']
            . (!empty($f['own']) ? '' : ' · for ' . p3_e($f['signerName']))
            . '</span>'
            . ($value !== '' ? ' <span class="sd-p3-field-value">' . p3_e($value)
                . (!empty($f['sample']) ? ' <span class="muted">(sample)</span>' : '') . '</span>' : '')
            . '</li>';
    }
    if ($rows === '') $rows = '<li class="muted">No fields placed yet.</li>';
    return '<section class="sd-p3-field-list" aria-label="Fields in this preview"><h2>Fields</h2><ul>' . $rows . '</ul></section>';
}

/**
 * Wrap toolbar + banner + caller-rendered viewer in the width
 * shell. Mobile width is an inline max-width so the toggle works
 * before the theme.css patch; desktop is unconstrained.
 */
function p3_preview_shell_html(array $env, array $signers, array $data, string $innerHtml, array $opts = []): string
{
    $p = $data['preview'] ?? [];
    $opts += ['width' => $p['width'] ?? 'desktop', 'completed' => !empty($p['completed'])];
    $mobile = p3_preview_width($opts['width']) === 'mobile';
    return '<div class="sd-p3-preview' . ($mobile ? ' is-mobile' : ' is-desktop') . '" data-p3-preview'
        . ($mobile ? ' style="max-width:420px;margin-inline:auto"' : '') . '>'
        . p3_preview_toolbar_html($env, $signers, (int)($p['recipient_id'] ?? 0), $opts)
        . p3_preview_banner_html($data)
        . $innerHtml
        . '</div>';
}

/** window.HANKO_SIGN script tag for the preview page (sign.js input). */
function p3_preview_config_script(array $data): string
{
    return '<script>window.HANKO_SIGN='
        . json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)
        . ';</script>';
}

/* ------------------------------------------------------------------ */
/* 2. In-person / host mode (Phase 3 item 5)                           */
/* ------------------------------------------------------------------ */

define('P3_HOST_SESSION_KEY', 'p3_host');
/** Pages reachable while a host session is active. Everything else
 *  (dashboard, envelope, templates, settings, ...) is redirected. */
define('P3_HOST_ALLOWED_PAGES', ['sign', 'sign_original', 'sign_download', 'host_done', 'host_end']);

/** Current host session array, or null. Expired sessions are cleared. */
function p3_host_session(): ?array
{
    $s = $_SESSION[P3_HOST_SESSION_KEY] ?? null;
    if (!is_array($s) || empty($s['envelope_id']) || empty($s['signer_id'])) return null;
    if (!empty($s['expires_at']) && (int)$s['expires_at'] < time()) {
        unset($_SESSION[P3_HOST_SESSION_KEY]);
        return null;
    }
    return $s;
}

function p3_host_active(?int $envId = null, ?int $signerId = null): bool
{
    $s = p3_host_session();
    if ($s === null) return false;
    if ($envId !== null && (int)$s['envelope_id'] !== $envId) return false;
    if ($signerId !== null && (int)$s['signer_id'] !== $signerId) return false;
    return true;
}

function p3_host_identity_confirmed(): bool
{
    $s = p3_host_session();
    return $s !== null && !empty($s['identity_confirmed']);
}

/**
 * Dashboard-exposure guard. Call at the top of index.php, right
 * after $page is parsed and BEFORE any private page runs:
 *   $r = p3_host_guard($page); if ($r !== null) { header('Location: '.$r); exit; }
 * Returns the redirect URL when the page is not allowed during a
 * host session, null when the request may proceed. This is the
 * load-bearing isolation: the host login is still in the session,
 * so without this (and a nav-less layout) the signer could open
 * the dashboard with the back button or a typed URL.
 */
function p3_host_guard(string $page, array $allowed = P3_HOST_ALLOWED_PAGES): ?string
{
    if (!p3_host_active()) return null;
    if (in_array($page, $allowed, true)) return null;
    return 'index.php?page=host_done';
}

/**
 * Start hosting: validate, issue a fresh signing token for the
 * signer, flag the session, audit. Caller MUST have authorised the
 * host for this envelope (can_access) or pass opts['authorize'].
 * opts: ttl_minutes (default 30, capped 5–120), return_url
 * (default envelope page), authorize (callable fn(env,signer,host):bool).
 * Returns ['ok'=>bool,'error'=>string,'token'=>?string,
 *          'sign_url'=>?string,'session'=>?array].
 * The token is returned once for the redirect and never stored in
 * the session or audit detail. Issuing it kills the emailed link.
 */
function p3_host_start(array $env, array $signer, array $hostUser, array $opts = []): array
{
    $fail = fn(string $msg): array => ['ok' => false, 'error' => $msg, 'token' => null, 'sign_url' => null, 'session' => null];
    if (isset($opts['authorize']) && is_callable($opts['authorize']) && !$opts['authorize']($env, $signer, $hostUser)) {
        return $fail('You do not have access to this envelope.');
    }
    if (p3_host_active()) return $fail('A hosted signing is already in progress on this device. Finish or end it first.');
    if (($env['status'] ?? '') !== 'sent') return $fail('Only a sent envelope can be signed in person. Send it first.');
    if (!empty($env['expires_at']) && (string)$env['expires_at'] < gmdate('Y-m-d H:i:s')) {
        return $fail('This envelope has expired.');
    }
    if ((int)($signer['envelope_id'] ?? 0) !== (int)$env['id']) return $fail('That signer is not on this envelope.');
    if (($signer['status'] ?? '') !== 'pending') return $fail('That signer has already acted on this envelope.');
    if (function_exists('active_group')) {
        $active = active_group((int)$env['id']);
        if ($active === null || (int)($signer['ord'] ?? 0) !== $active) {
            return $fail('It is not this signer\'s turn yet. An earlier group must sign first.');
        }
    }
    if (!function_exists('issue_token')) return $fail('Signing links are unavailable (lib.php not loaded).');
    $token = issue_token((int)$signer['id']);
    $ttl = max(5, min(120, (int)($opts['ttl_minutes'] ?? 30)));
    $session = [
        'envelope_id' => (int)$env['id'],
        'signer_id' => (int)$signer['id'],
        'signer_name' => (string)($signer['name'] ?? ''),
        'signer_email' => (string)($signer['email'] ?? ''),
        'host_uid' => (int)($hostUser['id'] ?? 0),
        'host_email' => (string)($hostUser['email'] ?? ''),
        'started_at' => time(),
        'expires_at' => time() + $ttl * 60,
        'identity_confirmed' => false,
        'identity_method' => null,
        'return_url' => (string)($opts['return_url'] ?? ('index.php?page=envelope&id=' . (int)$env['id'])),
    ];
    $_SESSION[P3_HOST_SESSION_KEY] = $session;
    // A previous signer's gate passes must not carry into this session.
    unset($_SESSION['unlocked'][(int)$signer['id']],
          $_SESSION['otp_ok'][(int)$signer['id']],
          $_SESSION['sms_ok'][(int)$signer['id']]);
    p3_audit((int)$env['id'], 'host_signing_started',
        'host ' . $session['host_email'] . ' handed the device to '
        . $session['signer_name'] . ' <' . $session['signer_email'] . '> (in person; fresh link issued)');
    return [
        'ok' => true, 'error' => '', 'token' => $token,
        'sign_url' => function_exists('sign_link')
            ? sign_link($token)
            : 'index.php?page=sign&token=' . urlencode($token),
        'session' => $session,
    ];
}

/**
 * Record the signer's in-person identity confirmation: they type
 * their full name and tick the acknowledgement. This is an
 * attestation recorded in the audit trail, not ID verification —
 * access code / OTP / SMS / IDV gates on the sign page still apply
 * afterwards and are not bypassed by hosting.
 */
function p3_host_confirm_identity(string $typedName, bool $acknowledged): array
{
    $s = p3_host_session();
    if ($s === null) return ['ok' => false, 'error' => 'No hosted signing is in progress.'];
    if (!$acknowledged) return ['ok' => false, 'error' => 'Please tick the confirmation box to continue.'];
    $norm = fn(string $v): string => mb_strtolower(preg_replace('/\s+/', ' ', trim($v)) ?? '', 'UTF-8');
    if ($norm($typedName) === '' || $norm($typedName) !== $norm((string)$s['signer_name'])) {
        return ['ok' => false, 'error' => 'Type your full name exactly as shown to continue.'];
    }
    $s['identity_confirmed'] = true;
    $s['identity_method'] = 'typed_name_in_person';
    $s['identity_confirmed_at'] = time();
    $_SESSION[P3_HOST_SESSION_KEY] = $s;
    p3_audit((int)$s['envelope_id'], 'host_identity_confirmed',
        $s['signer_name'] . ' <' . $s['signer_email'] . '> confirmed their identity in person (typed name)');
    return ['ok' => true, 'error' => ''];
}

/**
 * End hosting and hand the device back. Clears the flag and this
 * signer's gate passes, audits, returns where to send the browser.
 * opts:
 *  - reason: 'returned' | 'completed' | 'cancelled' (audit wording)
 *  - host_password + host_user: when given, the host must re-enter
 *    their password before the flag clears — this is what stops the
 *    signer tapping "return" and landing in the dashboard. On a
 *    wrong password nothing is cleared. Recommended for every
 *    return path; the host_done page is the place to ask.
 *  - invalidate_token: rotate the signer token so the hosted link
 *    dies (back-button/history). Only sensible while the signer is
 *    still pending, and it also kills any emailed link — the host
 *    then uses Remind/new link. Default false; never rotate after
 *    completion (the signer needs the link for their copy).
 */
function p3_host_end(array $opts = []): array
{
    $s = p3_host_session();
    if ($s === null) return ['ok' => false, 'ended' => false, 'error' => 'No hosted signing is in progress.', 'return_url' => 'index.php'];
    if (isset($opts['host_password'])) {
        $hash = (string)($opts['host_user']['pass_hash'] ?? '');
        if ($hash === '' || !password_verify((string)$opts['host_password'], $hash)) {
            p3_audit((int)$s['envelope_id'], 'host_return_failed',
                'host password check failed on return from hosted signing for ' . $s['signer_email']);
            return ['ok' => false, 'ended' => false, 'error' => 'That password is not correct. The hosted session is still active.',
                    'return_url' => 'index.php?page=host_done'];
        }
    }
    $reason = in_array($opts['reason'] ?? '', ['returned', 'completed', 'cancelled'], true) ? $opts['reason'] : 'returned';
    $envId = (int)$s['envelope_id']; $signerId = (int)$s['signer_id'];
    unset($_SESSION[P3_HOST_SESSION_KEY],
          $_SESSION['unlocked'][$signerId],
          $_SESSION['otp_ok'][$signerId],
          $_SESSION['sms_ok'][$signerId]);
    if (!empty($opts['invalidate_token']) && function_exists('issue_token') && function_exists('db')) {
        $st = db()->prepare('SELECT status FROM signers WHERE id=? AND envelope_id=?');
        $st->execute([$signerId, $envId]);
        if (($st->fetch()['status'] ?? '') === 'pending') issue_token($signerId);
    }
    p3_audit($envId, $reason === 'completed' ? 'host_signing_completed' : 'host_signing_ended',
        'hosted signing for ' . $s['signer_name'] . ' <' . $s['signer_email'] . '> ' . $reason
        . '; device returned to host ' . $s['host_email']);
    return ['ok' => true, 'ended' => true, 'error' => '',
            'envelope_id' => $envId, 'signer_id' => $signerId,
            'return_url' => (string)($s['return_url'] ?? 'index.php')];
}

/**
 * Host picker (envelope page / host page): one Start button per
 * signer whose turn it is, with the token-rotation warning stated
 * before the host commits. $actionUrl receives POST signer_id.
 */
function p3_host_picker_html(array $env, array $signers, string $actionUrl): string
{
    if (($env['status'] ?? '') !== 'sent') {
        return '<p class="muted">In-person signing is available once the envelope is sent.</p>';
    }
    $active = function_exists('active_group') ? active_group((int)$env['id']) : null;
    $rows = '';
    foreach ($signers as $s) {
        $ready = ($s['status'] ?? '') === 'pending' && ($active === null || (int)($s['ord'] ?? 0) === $active);
        $rows .= '<li class="sd-p3-host-row"><span>' . p3_e($s['name']) . ' &lt;' . p3_e($s['email'] ?? '') . '&gt;'
            . ' <span class="muted">group ' . (int)($s['ord'] ?? 1) . ' · ' . p3_e($s['status'] ?? 'pending') . '</span></span>';
        if ($ready) {
            $rows .= '<form method="post" action="' . p3_e($actionUrl) . '">' . p3_csrf_field()
                . '<input type="hidden" name="action" value="host_start">'
                . '<input type="hidden" name="signer_id" value="' . (int)$s['id'] . '">'
                . '<button class="btn-secondary btn-sm">' . p3_icon('pen') . 'Sign in person</button></form>';
        } elseif (($s['status'] ?? '') === 'pending') {
            $rows .= ' <span class="muted">waiting for an earlier group</span>';
        }
        $rows .= '</li>';
    }
    return '<section class="sd-p3-host-picker" aria-label="In-person signing"><h2>Sign in person</h2>'
        . '<p>Hand this device to the signer. They will confirm who they are and sign here; '
        . 'your account stays hidden until you enter your password to take the device back. '
        . 'Starting issues a fresh signing link, so any link already emailed to that signer stops working.</p>'
        . '<ul>' . $rows . '</ul></section>';
}

/** Identity-confirm screen shown before the hosted sign page. */
function p3_host_identity_html(array $env, array $signer, string $actionUrl, string $error = ''): string
{
    return '<section class="sd-p3-host-identity"><h1>Sign in person: ' . p3_e($env['title'] ?? '') . '</h1>'
        . '<p>Hello ' . p3_e($signer['name'] ?? '') . '. You are signing on the sender\'s device. '
        . 'Confirm who you are, then you will be guided through the document.</p>'
        . ($error !== '' ? '<div class="err" role="alert">' . p3_e($error) . '</div>' : '')
        . '<form method="post" action="' . p3_e($actionUrl) . '">' . p3_csrf_field()
        . '<input type="hidden" name="action" value="host_identity">'
        . '<label>Type your full name<input name="host_identity_name" autocomplete="name" required '
        . 'placeholder="' . p3_e($signer['name'] ?? '') . '"></label>'
        . '<label class="check"><input type="checkbox" name="host_identity_ack" value="1" required> '
        . 'I am ' . p3_e($signer['name'] ?? '') . ' (' . p3_e($signer['email'] ?? '') . ') and I am signing for myself.</label>'
        . '<div class="sd-actions"><button>' . p3_icon('check') . 'Continue to sign</button></div></form></section>';
}

/**
 * Host-return screen (page=host_done): what the signer/host sees
 * instead of the dashboard. Ending requires the host password.
 * $signerStatus lets the copy say signed vs not finished.
 */
function p3_host_done_html(string $actionUrl, string $signerStatus = '', string $error = ''): string
{
    $s = p3_host_session();
    if ($s === null) return '<h1>No hosted signing in progress</h1><p><a href="index.php">Go to the dashboard</a></p>';
    $done = $signerStatus === 'signed' || $signerStatus === 'approved';
    $headline = $done ? 'Thank you — signing complete' : 'Hosted signing paused';
    $body = $done
        ? 'Please hand the device back to ' . p3_e($s['host_email']) . '.'
        : 'This signing is not finished. Please hand the device back to ' . p3_e($s['host_email'])
          . '; they can resume it or send you a link to finish on your own device.';
    return '<section class="sd-p3-host-done"><h1>' . $headline . '</h1><p>' . $body . '</p>'
        . ($error !== '' ? '<div class="err" role="alert">' . p3_e($error) . '</div>' : '')
        . '<form method="post" action="' . p3_e($actionUrl) . '">' . p3_csrf_field()
        . '<input type="hidden" name="action" value="host_end">'
        . '<input type="hidden" name="reason" value="' . ($done ? 'completed' : 'returned') . '">'
        . '<label>Host password<input type="password" name="host_password" autocomplete="current-password" required></label>'
        . '<div class="sd-actions"><button>Return to host view</button></div></form></section>';
}

/* ------------------------------------------------------------------ */
/* 3. signers_edit field preservation                                  */
/* ------------------------------------------------------------------ */

/**
 * Match edited signers to existing signers. Pure.
 * Pass 1: exact email (case-insensitive) — the identity key the
 *   rest of the app already treats as unique per envelope.
 * Pass 2 (only when the signer COUNT is unchanged): remaining
 *   old/new pairs in order — this is the "fix a typo'd email/name
 *   in the same slot" case, and the slot's fields follow the slot.
 * When the count changes, order-matching would guess wrong (a
 * removed signer + an added signer are not the same person), so
 * unmatched old signers' fields are reported as dropped and
 * unmatched new signers start with no fields.
 * Returns ['map'=>[oldId=>newIndex], 'matches'=>[['old_id','new_index','by']],
 *          'dropped_old_ids'=>[], 'added_new_indexes'=>[]].
 */
function p3_signers_edit_remap_plan(array $oldSigners, array $newSigners): array
{
    $oldSigners = array_values($oldSigners); $newSigners = array_values($newSigners);
    $map = []; $matches = []; $usedNew = [];
    $newByEmail = [];
    foreach ($newSigners as $i => $n) {
        $key = mb_strtolower(trim((string)($n['email'] ?? '')), 'UTF-8');
        if ($key !== '' && !isset($newByEmail[$key])) $newByEmail[$key] = $i;
    }
    foreach ($oldSigners as $o) {
        $key = mb_strtolower(trim((string)($o['email'] ?? '')), 'UTF-8');
        if ($key !== '' && isset($newByEmail[$key]) && !isset($usedNew[$newByEmail[$key]])) {
            $i = $newByEmail[$key];
            $map[(int)$o['id']] = $i; $usedNew[$i] = true;
            $matches[] = ['old_id' => (int)$o['id'], 'new_index' => $i, 'by' => 'email'];
        }
    }
    if (count($oldSigners) === count($newSigners)) {
        $freeNew = [];
        foreach ($newSigners as $i => $n) if (!isset($usedNew[$i])) $freeNew[] = $i;
        foreach ($oldSigners as $o) {
            if (isset($map[(int)$o['id']])) continue;
            $i = array_shift($freeNew);
            if ($i === null) break;
            $map[(int)$o['id']] = $i; $usedNew[$i] = true;
            $matches[] = ['old_id' => (int)$o['id'], 'new_index' => $i, 'by' => 'order'];
        }
    }
    $dropped = [];
    foreach ($oldSigners as $o) if (!isset($map[(int)$o['id']])) $dropped[] = (int)$o['id'];
    $added = [];
    foreach ($newSigners as $i => $n) if (!isset($usedNew[$i])) $added[] = $i;
    return ['map' => $map, 'matches' => $matches,
            'dropped_old_ids' => $dropped, 'added_new_indexes' => $added];
}

/**
 * Apply a signer edit WITHOUT clearing fields. Matched signers are
 * updated in place, so their signer id — and therefore every field
 * pointing at it — survives untouched (geometry, doc_index, w/h,
 * options, defaults all preserved by construction). Added signers
 * are inserted; removed signers are deleted with only their own
 * fields. A blank access code keeps the existing hash (the old
 * delete-and-reinsert silently cleared codes too).
 *
 * $newSigners rows are parse_signers()/parse_signers_json() shape:
 * group,name,email,role,access_code,kind. Draft envelopes only,
 * same validation as v3_pages signers_edit. opts: dry_run (plan +
 * field counts, no writes). Returns ['ok','error','plan',
 * 'fields_preserved','fields_dropped','signers_kept',
 * 'signers_added','signers_removed'].
 * Caller MUST can_access() first (or opts['authorize']).
 */
function p3_signers_edit_apply(int $envId, array $newSigners, array $opts = []): array
{
    $fail = fn(string $msg): array => ['ok' => false, 'error' => $msg, 'plan' => null,
        'fields_preserved' => 0, 'fields_dropped' => 0,
        'signers_kept' => 0, 'signers_added' => 0, 'signers_removed' => 0];
    if (!function_exists('db') || !function_exists('get_envelope') || !function_exists('get_signers')) {
        return $fail('Database helpers unavailable (lib.php not loaded).');
    }
    $env = get_envelope($envId);
    if (!$env) return $fail('Envelope not found.');
    if (isset($opts['authorize']) && is_callable($opts['authorize']) && !$opts['authorize']($env)) {
        return $fail('You do not have access to this envelope.');
    }
    if (($env['status'] ?? '') !== 'draft') return $fail('Signers can only be edited while the envelope is a draft.');
    $newSigners = array_values($newSigners);
    if (!$newSigners) return $fail('Add at least one signer.');
    $seen = [];
    foreach ($newSigners as $s) {
        if (trim((string)($s['name'] ?? '')) === '') return $fail('Every signer needs a name.');
        if (!filter_var($s['email'] ?? '', FILTER_VALIDATE_EMAIL)) return $fail('Bad email: ' . (string)($s['email'] ?? ''));
        if ((int)($s['group'] ?? 0) < 1 || (int)($s['group'] ?? 0) > 20) return $fail('Group must be between 1 and 20.');
        if (!in_array($s['kind'] ?? 'signer', ['signer', 'approver'], true)) return $fail('Kind must be signer or approver.');
        $key = mb_strtolower((string)$s['email'], 'UTF-8');
        if (isset($seen[$key])) return $fail('Duplicate signer email: ' . (string)$s['email']);
        $seen[$key] = true;
    }
    $oldSigners = get_signers($envId);
    $plan = p3_signers_edit_remap_plan($oldSigners, $newSigners);
    $fieldCounts = [];
    $st = db()->prepare('SELECT signer_id, COUNT(*) c FROM fields WHERE envelope_id=? GROUP BY signer_id');
    $st->execute([$envId]);
    foreach ($st->fetchAll() as $r) $fieldCounts[(int)$r['signer_id']] = (int)$r['c'];
    $preserved = 0;
    foreach (array_keys($plan['map']) as $oldId) $preserved += $fieldCounts[(int)$oldId] ?? 0;
    $droppedFields = 0;
    foreach ($plan['dropped_old_ids'] as $oldId) $droppedFields += $fieldCounts[(int)$oldId] ?? 0;
    $result = ['ok' => true, 'error' => '', 'plan' => $plan,
        'fields_preserved' => $preserved, 'fields_dropped' => $droppedFields,
        'signers_kept' => count($plan['map']),
        'signers_added' => count($plan['added_new_indexes']),
        'signers_removed' => count($plan['dropped_old_ids'])];
    if (!empty($opts['dry_run'])) return $result;

    $oldById = [];
    foreach ($oldSigners as $o) $oldById[(int)$o['id']] = $o;
    $pdo = db();
    $pdo->beginTransaction();
    try {
        foreach ($plan['matches'] as $m) {
            $old = $oldById[$m['old_id']];
            $new = $newSigners[$m['new_index']];
            $emailChanged = mb_strtolower((string)$old['email'], 'UTF-8')
                !== mb_strtolower((string)$new['email'], 'UTF-8');
            $codeHash = !empty($new['access_code'])
                ? hash('sha256', (string)$new['access_code'])
                : ($old['access_code_hash'] ?? null); // blank = keep, never silently clear
            // Token/OTP/viewed belong to the old address; a corrected
            // email must not inherit a live link. (Drafts normally
            // have none, but correct_email on sent envelopes shows
            // the pattern matters.)
            $pdo->prepare('UPDATE signers SET name=?, email=?, ord=?, role_label=?, access_code_hash=?, kind=?'
                . ($emailChanged ? ', token_hash=NULL, token_expires=NULL, otp_hash=NULL, otp_expires=NULL, viewed_at=NULL' : '')
                . ' WHERE id=? AND envelope_id=?')
                ->execute([trim((string)$new['name']), trim((string)$new['email']),
                    max(1, (int)$new['group']), $new['role'] ?? null, $codeHash,
                    in_array($new['kind'] ?? 'signer', ['signer', 'approver'], true) ? $new['kind'] : 'signer',
                    $m['old_id'], $envId]);
        }
        foreach ($plan['added_new_indexes'] as $i) {
            $new = $newSigners[$i];
            $pdo->prepare('INSERT INTO signers (envelope_id,name,email,ord,role_label,access_code_hash,kind) VALUES (?,?,?,?,?,?,?)')
                ->execute([$envId, trim((string)$new['name']), trim((string)$new['email']),
                    max(1, (int)$new['group']), $new['role'] ?? null,
                    !empty($new['access_code']) ? hash('sha256', (string)$new['access_code']) : null,
                    in_array($new['kind'] ?? 'signer', ['signer', 'approver'], true) ? $new['kind'] : 'signer']);
        }
        foreach ($plan['dropped_old_ids'] as $oldId) {
            $pdo->prepare('DELETE FROM fields WHERE envelope_id=? AND signer_id=?')->execute([$envId, $oldId]);
            $pdo->prepare('DELETE FROM signers WHERE id=? AND envelope_id=?')->execute([$oldId, $envId]);
        }
        $pdo->commit();
    } catch (Throwable $ex) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        return $fail('Could not save signers: ' . $ex->getMessage());
    }
    p3_audit($envId, 'signers_edited',
        count($newSigners) . ' signer(s); ' . $preserved . ' field(s) preserved'
        . ($droppedFields ? ', ' . $droppedFields . ' field(s) removed with removed signer(s)' : ''));
    return $result;
}

} // function_exists guard
