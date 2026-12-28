<?php
declare(strict_types=1);
/* Phase 3 routes: preview-as-signer, in-person host, Direct Links,
   attachment download. Included from index.php; uses layout()/can_access()
   defined there. Returns true when it handled the page. */

function p3_viewer_html(): string {
    return '<section class="sd-viewer" id="doc-viewer" aria-label="Document" hidden>'
        . '<div class="sd-viewer-bar">'
        . '<button type="button" class="btn-secondary btn-sm" id="page-prev" aria-label="Previous page">' . icon('arrow-left') . '</button>'
        . '<span class="sd-viewer-page" id="page-label" aria-live="polite">Loading document</span>'
        . '<button type="button" class="btn-secondary btn-sm" id="page-next" aria-label="Next page">' . icon('arrow-right') . '</button>'
        . '<span class="sd-spacer"></span><span class="sd-viewer-doc" id="doc-label"></span>'
        . '<button type="button" class="btn-secondary btn-sm" id="zoom-out" aria-label="Zoom out">' . icon('minus') . '</button>'
        . '<span class="sd-viewer-zoom" id="zoom-label">100%</span>'
        . '<button type="button" class="btn-secondary btn-sm" id="zoom-in" aria-label="Zoom in">' . icon('plus') . '</button>'
        . '<button type="button" class="btn-secondary btn-sm" id="zoom-fit">' . icon('fit') . 'Fit width</button></div>'
        . '<div class="sd-viewer-body"><aside class="sd-thumbs" id="doc-thumbs" aria-label="Pages"></aside>'
        . '<div class="sd-pages" id="doc-pages" tabindex="0" aria-label="Document pages"></div></div>'
        . '<p class="sd-viewer-status muted" id="viewer-status" role="status"></p></section>';
}

/** Public routes (no login): direct link landing + host hand-back. */
function p3_public_routes(string $page): bool {
    if ($page === 'direct') {
        $token = (string)($_GET['token'] ?? ($_POST['token'] ?? ''));
        $link = $token !== '' ? p3_direct_link_lookup($token) : null;
        if (!$link || ($link['status'] ?? '') !== 'active') {
            layout('Signing link', '<div class="sd-auth"><h1>This signing link is not available</h1>'
                . '<p class="sd-lede">It may have expired or been turned off. Ask the sender for a new link.</p></div>');
            return true;
        }
        $err = '';
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            $res = p3_direct_link_start($token, input_string($_POST['name'] ?? ''),
                input_string($_POST['email'] ?? ''), input_string($_POST['access_code'] ?? ''));
            if (!empty($res['ok']) && !empty($res['sign_link'])) {
                header('Location: ' . $res['sign_link']); exit;
            }
            if (!empty($res['ok'])) {
                layout('Started', '<div class="sd-auth"><h1>You are in the queue</h1>'
                    . '<p class="sd-lede">An earlier signer must sign first. We will email you when it is your turn.</p></div>');
                return true;
            }
            $err = (string)($res['error'] ?? 'Could not start. Please try again.');
        }
        $needsCode = !empty($link['access_code_required']);
        layout('Sign a document', '<div class="sd-auth"><h1>' . e($link['template_name'] ?? 'Sign a document') . '</h1>'
            . '<p class="sd-lede">Enter your details to start signing as ' . e($link['role_name'] ?? 'signer') . '. No account needed.</p>'
            . '<div class="sd-auth-card">'
            . ($err ? '<div class="err" role="alert">' . e($err) . '</div>' : '')
            . '<form method="post">' . csrf_field()
            . '<input type="hidden" name="token" value="' . e($token) . '">'
            . '<label>Full name<input name="name" autocomplete="name" required maxlength="255" value="' . e(input_string($_POST['name'] ?? '')) . '"></label>'
            . '<label>Email<input name="email" type="email" autocomplete="email" required maxlength="255" value="' . e(input_string($_POST['email'] ?? '')) . '"></label>'
            . ($needsCode ? '<label>Access code<input name="access_code" autocomplete="off" required></label>' : '')
            . '<button>Start signing</button></form></div></div>');
        return true;
    }
    if ($page === 'host_done' || $page === 'host_end') {
        $sess = p3_host_session();
        if (!$sess) { header('Location: index.php'); exit; }
        $err = '';
        $status = '';
        $st = db()->prepare('SELECT status FROM signers WHERE id=?');
        $st->execute([(int)$sess['signer_id']]); $row = $st->fetch();
        if ($row) $status = (string)$row['status'];
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            $res = p3_host_end([
                'reason' => input_string($_POST['reason'] ?? 'returned'),
                'host_password' => input_string($_POST['host_password'] ?? ''),
                'host_user' => current_user(),
            ]);
            if (!empty($res['ok'])) { header('Location: ' . ($res['return_url'] ?? 'index.php')); exit; }
            $err = (string)($res['error'] ?? 'Could not return to host view.');
        }
        layout('Hand the device back', p3_host_done_html('index.php?page=host_done', $status, $err));
        return true;
    }
    return false;
}

/** Private routes (login required; caller ran require_login()). */
function p3_private_routes(string $page): bool {
    if ($page === 'preview_as_signer') {
        $id = (int)($_GET['id'] ?? 0); $env = get_envelope($id);
        if (!$env || !can_access($env)) { layout('Not found', '<h1>Envelope not found</h1>'); return true; }
        $signers = get_signers($id);
        $data = p3_preview_load($id, (int)($_GET['signer'] ?? 0), [
            'width' => $_GET['width'] ?? 'desktop',
            'completed' => !empty($_GET['completed']),
            'authorize' => fn($e) => can_access($e),
        ]);
        if (!$data) {
            layout('Preview', '<h1>Preview as signer</h1><p>Add a signer first, then preview what they will see.</p>'
                . '<p><a href="index.php?page=envelope&id=' . $id . '">Back to envelope</a></p>');
            return true;
        }
        $inner = p3_viewer_html()
            . '<div id="fallback-panel" hidden><p class="muted" id="fallback-note">Document preview could not be shown here; fields are listed below.</p></div>'
            . p3_preview_field_list_html($data);
        layout('Preview as signer', '<h1>Preview: ' . e($env['title']) . '</h1>'
            . p3_preview_shell_html($env, $signers, $data, $inner)
            . p3_preview_config_script($data)
            . '<script src="'.asset_url('assets/pdfjs/pdf.min.js').'" defer></script>'
            . '<script src="'.asset_url('assets/sigpad.js').'" defer></script><script src="'.asset_url('assets/sign.js').'" defer></script>');
        return true;
    }
    if ($page === 'host') {
        $id = (int)($_GET['id'] ?? ($_POST['id'] ?? 0)); $env = get_envelope($id);
        if (!$env || !can_access($env)) { layout('Not found', '<h1>Envelope not found</h1>'); return true; }
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            $sid = (int)($_POST['signer_id'] ?? 0);
            $signer = null;
            foreach (get_signers($id) as $s) if ((int)$s['id'] === $sid) $signer = $s;
            if (!$signer) { flash('Signer not found.'); header('Location: index.php?page=host&id=' . $id); exit; }
            $res = p3_host_start($env, $signer, current_user(), ['authorize' => fn() => can_access($env)]);
            if (!empty($res['ok'])) { header('Location: ' . $res['sign_url']); exit; }
            flash((string)($res['error'] ?? 'Could not start in-person signing.'));
            header('Location: index.php?page=host&id=' . $id); exit;
        }
        layout('Sign in person', '<h1>Sign in person: ' . e($env['title']) . '</h1>'
            . '<p>Choose who is signing on this device. They confirm their identity, sign with the guided flow, '
            . 'then hand the device back. Your dashboard stays locked until you enter your password.</p>'
            . p3_host_picker_html($env, get_signers($id), 'index.php?page=host&id=' . $id)
            . '<p><a href="index.php?page=envelope&id=' . $id . '">Back to envelope</a></p>');
        return true;
    }
    if ($page === 'attachment_download') {
        $aid = (int)($_GET['id'] ?? 0);
        $att = p3_attachment_get($aid);
        if (!$att) { http_response_code(404); exit('Not found'); }
        $env = get_envelope((int)$att['envelope_id']);
        if (!$env || !can_access($env)) { http_response_code(403); exit('Forbidden'); }
        $res = p3_attachment_download_data($aid);
        if (empty($res['ok'])) { http_response_code(404); exit('Not found'); }
        $data = $res['data'];
        $bytes = isset($data['bytes']) ? (string)$data['bytes']
            : (isset($data['path']) && is_file($data['path']) ? (string)file_get_contents($data['path']) : '');
        if ($bytes === '') { http_response_code(404); exit('Not found'); }
        header('Content-Type: ' . $data['mime']);
        header('X-Content-Type-Options: nosniff');
        header("Content-Security-Policy: default-src 'none'; sandbox");
        header('Content-Disposition: attachment; filename="' . str_replace('"', '', (string)$data['filename']) . '"');
        header('Cache-Control: no-store, private');
        header('Content-Length: ' . strlen($bytes));
        echo $bytes; exit;
    }
    if ($page === 'direct_links') {
        $tid = (int)($_GET['template'] ?? ($_POST['template'] ?? 0));
        $st = db()->prepare('SELECT * FROM templates WHERE id=?'); $st->execute([$tid]); $tpl = $st->fetch();
        if (!$tpl || (!is_admin() && (int)$tpl['created_by'] !== (int)current_user()['id'])) {
            layout('Not found', '<h1>Template not found</h1>'); return true;
        }
        $roles = p3_template_roles($tpl);
        $newLinkHtml = '';
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            $action = (string)($_POST['action'] ?? '');
            if ($action === 'create_direct_link') {
                try {
                    $fallback = [];
                    foreach (parse_signers(input_string($_POST['fallback_signers'] ?? '')) as $i => $f) {
                        $fallback[$i] = ['name' => $f['name'], 'email' => $f['email']];
                    }
                    // Fallback lines are for roles other than the link role, in order.
                    $roleIndex = (int)($_POST['role_index'] ?? 0);
                    $mapped = []; $fi = 0;
                    foreach ($roles as $i => $r) {
                        if ($i === $roleIndex) continue;
                        if (isset($fallback[$fi])) $mapped[$i] = $fallback[$fi];
                        $fi++;
                    }
                    $res = p3_direct_link_create((int)current_user()['id'], $tpl, $roleIndex, [
                        'access_code' => input_string($_POST['access_code'] ?? ''),
                        'expires_days' => (int)($_POST['expires_days'] ?? 30),
                        'max_uses' => (int)($_POST['max_uses'] ?? 0),
                        'label' => input_string($_POST['label'] ?? ''),
                        'envelope_title' => input_string($_POST['envelope_title'] ?? ''),
                        'fallback_signers' => $mapped,
                        'deadline_days' => (int)($_POST['deadline_days'] ?? 30),
                    ]);
                    $url = (string)$res['url'];
                    $newLinkHtml = '<div class="sd-banner sd-banner-success" role="status"><strong>Direct link created.</strong> '
                        . 'Copy it now; for security it is shown only once.<br>' . masked_link_html('Direct link', $url)
                        . (function_exists('p3_qr_svg') ? '<br>' . p3_qr_svg($url) : '')
                        . '<br>Expires ' . e($res['expires_at']) . ' UTC.'
                        . (!empty($res['warnings']) ? '<br>' . e(implode(' ', $res['warnings'])) : '')
                        . '</div>';
                } catch (Throwable $ex) {
                    $newLinkHtml = '<div class="err" role="alert">' . e($ex->getMessage()) . '</div>';
                }
            } elseif ($action === 'toggle_direct_link') {
                $lid = (int)($_POST['link_id'] ?? 0);
                $enable = !empty($_POST['enable']);
                if (p3_direct_link_set_enabled($lid, is_admin() ? null : (int)current_user()['id'], $enable, is_admin())) {
                    flash($enable ? 'Direct link enabled.' : 'Direct link disabled. It now refuses new signers.');
                } else flash('Direct link not found.');
                header('Location: index.php?page=direct_links&template=' . $tid); exit;
            }
        }
        $links = p3_direct_link_list(is_admin() ? null : (int)current_user()['id'], $tid);
        $roleOptions = '';
        foreach ($roles as $i => $r) $roleOptions .= '<option value="' . $i . '">' . e($r['name']) . ' (group ' . (int)$r['group'] . ')</option>';
        $body = '<h1>Direct Links: ' . e($tpl['name']) . '</h1>'
            . '<p class="muted">A reusable signing link for one template role. Anyone with the link (and access code, if set) '
            . 'can start their own envelope. Links expire, can be disabled instantly, and every use is audited.</p>'
            . $newLinkHtml
            . '<h2>Create a link</h2><form method="post">' . csrf_field()
            . '<input type="hidden" name="action" value="create_direct_link">'
            . '<label>Role who uses the link<select name="role_index">' . $roleOptions . '</select></label>'
            . '<label>Access code <span class="sd-optional">(recommended)</span><input name="access_code" autocomplete="off" minlength="4"></label>'
            . '<label>Link expires in (days)<input type="number" name="expires_days" value="30" min="1" max="365" required></label>'
            . '<label>Max uses <span class="sd-optional">(0 = unlimited until expiry)</span><input type="number" name="max_uses" value="0" min="0"></label>'
            . '<label>Label <span class="sd-optional">(optional)</span><input name="label" maxlength="255"></label>'
            . '<label>Envelope title <span class="sd-optional">(optional; {name} is replaced)</span><input name="envelope_title" maxlength="255" placeholder="' . e($tpl['name']) . ' - {name}"></label>'
            . (count($roles) > 1 ? '<label>Other roles, one line each: Name | email<textarea name="fallback_signers" rows="2" required></textarea></label>' : '')
            . '<label>Signing deadline (days)<input type="number" name="deadline_days" value="30" min="3" max="90"></label>'
            . '<p><button>Create direct link</button></p></form>'
            . '<h2>Existing links</h2>';
        if (!$links) $body .= '<p>No direct links yet.</p>';
        else {
            $body .= '<div class="sd-table-wrap"><table><tr><th scope="col">Label</th><th scope="col">Role</th><th scope="col">Status</th><th scope="col">Uses</th><th scope="col">Expires (UTC)</th><th scope="col">Access code</th><th scope="col">Action</th></tr>';
            foreach ($links as $l) {
                $body .= '<tr><td class="sd-cell-wrap">' . e(trim((string)($l['label'] ?? '')) !== '' ? $l['label'] : '(no label)') . '</td>'
                    . '<td class="sd-cell-wrap">' . e($l['role_name'] ?? ('Role ' . ((int)$l['role_index'] + 1))) . '</td>'
                    . '<td>' . e($l['status'] ?? '') . '</td><td>' . (int)$l['use_count'] . ($l['max_uses'] ? ' / ' . (int)$l['max_uses'] : '') . '</td>'
                    . '<td>' . e($l['expires_at']) . '</td><td>' . (!empty($l['access_code_required']) ? 'Yes' : 'No') . '</td>'
                    . '<td><form method="post">' . csrf_field() . '<input type="hidden" name="action" value="toggle_direct_link">'
                    . '<input type="hidden" name="link_id" value="' . (int)$l['id'] . '">'
                    . (!empty($l['enabled'])
                        ? '<button class="btn-danger" name="enable" value="0">Disable</button>'
                        : '<button class="btn-secondary" name="enable" value="1">Enable</button>')
                    . '</form></td></tr>';
            }
            $body .= '</table></div>';
        }
        $body .= '<p><a href="index.php?page=templates">Back to templates</a></p>';
        layout('Direct Links', $body);
        return true;
    }
    return false;
}
