<?php
declare(strict_types=1);
// v3 pages: static/legal, download tokens, signup/2FA, prepare/review,
// teams, webhooks, signer-data, audit log, profile. Included from index.php
// twice: once public ($v3_scope='public'), once after login ('private').

if (($v3_scope ?? '') === 'public') {

if (in_array($page, ['landing','terms','privacy','electronic_signatures','accessibility','signer_privacy'], true)) {
    $org = e(org_name());
    $supportEmail = setting('support_email');
    $support = filter_var($supportEmail, FILTER_VALIDATE_EMAIL)
        ? '<a href="mailto:' . e($supportEmail) . '">' . e($supportEmail) . '</a>'
        : 'the organisation that sent you the document';
    // Landing: who it is for, one action, the security objection answered
    // above the fold, honest limit stated plainly. No invented claims.
    $landing = '<section class="sd-hero">' . seal_svg(56)
      . "<h1>Sign documents online with $org</h1>"
      . '<p class="sd-lede">For small teams who send agreements to sign and keep the sealed copy. Upload a PDF, place fields, send signing links. Signers need no account, and the documents stay on this organisation\'s own hosting.</p>'
      . '<div class="sd-actions"><a class="btn" href="index.php?page=login">' . icon('pen') . 'Log in to send a document</a>'
      . '<a class="btn btn-secondary" href="index.php?page=verify">' . icon('shield') . 'Verify a signed PDF</a></div>'
      . (setting('allow_signup') === '1' ? '<p class="sd-hero-note">New here? <a href="index.php?page=signup">Create an account</a>.</p>' : '')
      . '<p class="sd-hero-note">Every step is recorded in a hash-chained audit trail with a certificate, so a signed copy can be checked later. This is a simple electronic signature for everyday agreements, not a qualified/PAdES trusted seal.</p>'
      . '</section>'
      . '<div class="sd-points">'
      . '<div class="sd-point">' . icon('document') . '<h2>Send in minutes</h2><p>Upload a PDF, place signature, date and text fields, and email each signer their own link.</p></div>'
      . '<div class="sd-point">' . icon('shield') . '<h2>Evidence kept</h2><p>The sealed signed copy, audit certificate and hash chain show who signed, when, and that the file has not changed since.</p></div>'
      . '<div class="sd-point">' . icon('key') . '<h2>Your data, your server</h2><p>Documents and signer details are stored on this organisation\'s hosting, under its retention setting. Questions: ' . $support . '.</p></div>'
      . '</div>';
    $pages = [
      'landing' => ['Sign documents online', $landing],
      'terms' => ['Terms', "<h1>Terms of use</h1><p>This service is provided by $org for simple electronic signatures on everyday agreements. By using it you agree to use electronic records and signatures, keep your signing links private, and only sign documents you have read. It is not a qualified/PAdES trusted seal and is not legal advice. Questions: $support.</p>"],
      'privacy' => ['Privacy', "<h1>Privacy policy</h1><p>$org stores the documents you send, signer names and emails, IP addresses, browser details, timestamps and signature images, to provide the signing service and its audit trail. Data is kept on this organisation's hosting and deleted under its retention setting. To request export or erasure of signer data, contact $support.</p>"],
      'electronic_signatures' => ['Electronic signatures', "<h1>About electronic signatures here</h1><p>Signers consent to electronic records, prove access to their email link (and access code / one-time code when set), and sign with a typed or drawn signature. Every step is recorded in a hash-chained audit trail with a certificate. This records a simple electronic signature; documents needing advanced/qualified signatures, wills, court orders or protected health information should not be signed here. Ask a lawyer when it matters.</p>"],
      'accessibility' => ['Accessibility', "<h1>Accessibility</h1><p>Pages work with keyboard navigation, screen readers and mobile browsers. Signing fields are labelled, and the document can be opened as a PDF. If you cannot use this service, contact $support for an alternative way to sign.</p>"],
      'signer_privacy' => ['Signer privacy', "<h1>Signer privacy notice</h1><p>When you sign, $org records your name, email, IP address, browser, timestamps and signature to evidence the agreement. You may request an export or erasure of your signer data via $support; completed agreements may be retained where the law requires.</p>"],
    ];
    layout($pages[$page][0], $pages[$page][1]); exit;
}
if ($page === 'contact') {
    $done = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check();
        $email = trim((string)($_POST['email'] ?? '')); $msg = trim((string)($_POST['message'] ?? ''));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $msg === '' || strlen($msg) > 5000) $done = '<div class="err" role="alert">Enter your email and a message (up to 5000 characters).</div>';
        else {
            system_audit('contact_message', $email . ': ' . substr($msg, 0, 500), $email);
            $to = setting('support_email');
            $sent = $to && filter_var($to, FILTER_VALIDATE_EMAIL) && send_mail($to, 'Contact form: ' . org_name(), "From $email\n\n$msg");
            $done = $sent ? '<div class="flash" role="status">Message sent. Thank you.</div>'
                : '<div class="err" role="alert">Your message was recorded, but email delivery is not configured on this site. Please contact the organisation directly.</div>';
        }
    }
    layout('Contact', '<h1>Contact ' . e(org_name()) . '</h1>' . $done
      . '<form method="post">' . csrf_field() . '<label>Your email<input name="email" type="email" autocomplete="email" maxlength="255" required></label>'
      . '<label>Message<textarea name="message" rows="5" maxlength="5000" required></textarea></label><button>Send message</button></form>');
    exit;
}
if ($page === 'download_token') {
    $token = (string)($_GET['token'] ?? '');
    $st = db()->prepare('SELECT dt.*, e.title, e.status, e.signed_name, e.cert_name FROM download_tokens dt JOIN envelopes e ON e.id=dt.envelope_id WHERE dt.token_hash=?');
    $st->execute([hash('sha256', $token)]); $dt = $st->fetch();
    if (!$dt) { layout('Download', '<h1>Link not valid</h1>'); exit; }
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'renew') {
        csrf_check();
        $g=v5_guard_mutation('download_token','renew',['envelope_status'=>$dt['status'],'expires_at_epoch'=>strtotime($dt['expires_at'].' UTC'),'allow_php_legacy'=>true]);
        if(!$g['ok']){ layout('Download','<h1>'.e($g['message']).'</h1>'); exit; }
        db()->prepare('UPDATE download_tokens SET expires_at=?, renewals=renewals+1 WHERE id=?')
            ->execute([gmdate('Y-m-d H:i:s', time() + 14 * 86400), $dt['id']]);
        audit((int)$dt['envelope_id'], 'download_renewed', (string)($dt['email'] ?? ''));
        header('Location: index.php?page=download_token&token=' . urlencode($token)); exit;
    }
    $expired = $dt['expires_at'] < now();
    if (!$expired && in_array($_GET['kind'] ?? '', ['signed','cert'], true)) {
        $name = $_GET['kind'] === 'cert' ? $dt['cert_name'] : $dt['signed_name'];
        $name = $name ? basename((string)$name) : '';
        if ($dt['status'] !== 'completed' || !$name || !is_file(storage_dir() . '/' . $name)) { http_response_code(404); exit('Not ready'); }
        header('Content-Type: application/pdf'); header('Content-Disposition: attachment; filename="' . $name . '"');
        readfile(storage_dir() . '/' . $name); exit;
    }
    layout('Download', '<h1>Download: ' . e($dt['title']) . '</h1>'
      . ($expired ? '<div class="err" role="alert">This download link has expired. Renew it below to get another 14 days.</div>' : '<p>Link expires ' . e($dt['expires_at']) . ' UTC (renewed ' . (int)$dt['renewals'] . ' time(s)).</p>'
        . '<p><a href="index.php?page=download_token&amp;kind=signed&amp;token=' . e(urlencode($token)) . '">Download signed PDF</a> &middot; '
        . '<a href="index.php?page=download_token&amp;kind=cert&amp;token=' . e(urlencode($token)) . '">Download audit certificate</a></p>')
      . '<form method="post">' . csrf_field() . '<input type="hidden" name="action" value="renew"><button>Renew link for 14 days</button></form>');
    exit;
}
if ($page === 'signup') {
    if (setting('allow_signup') !== '1') { layout('Sign up', '<h1>Sign up is closed</h1><p>Accounts are created by an administrator. <a href="index.php?page=login">Log in</a></p>'); exit; }
    $err = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check();
        $email = strtolower(trim((string)($_POST['email'] ?? ''))); $pass = (string)($_POST['password'] ?? '');
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($pass) < 10) $err = 'Valid email and 10+ character password needed.';
        else {
            try {
                db()->prepare("INSERT INTO users (email,pass_hash,created_at,role,name) VALUES (?,?,?,'member',?)")
                    ->execute([$email, password_hash($pass, PASSWORD_DEFAULT), now(), trim((string)($_POST['name'] ?? ''))]);
                $_SESSION['uid'] = (int)db()->lastInsertId(); session_regenerate_id(true); v6_register_current_session((int)$_SESSION['uid']);
                system_audit('signup', $email, $email); header('Location: index.php'); exit;
            } catch (Throwable $ex) { $err = 'Could not create account (email may already exist).'; }
        }
    }
    layout('Sign up', '<h1>Create account</h1>' . ($err ? '<div class="err" role="alert">' . e($err) . '</div>' : '')
      . '<form method="post">' . csrf_field() . '<label>Name<input name="name" autocomplete="name" maxlength="255" value="' . e($_POST['name'] ?? '') . '"></label>'
      . '<label>Email<input name="email" type="email" autocomplete="email" maxlength="255" required value="' . e($_POST['email'] ?? '') . '"></label>'
      . '<label>Password (10+ characters)<input name="password" type="password" autocomplete="new-password" required minlength="10"></label><button>Create account</button></form>'
      . '<p>Already have an account? <a href="index.php?page=login">Log in</a></p>');
    exit;
}
if ($page === 'two_step') {
    if (empty($_SESSION['pending_2fa'])) { header('Location: index.php?page=login'); exit; }
    $err = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check();
        $st = db()->prepare('SELECT * FROM users WHERE id=?'); $st->execute([$_SESSION['pending_2fa']]); $u = $st->fetch();
        if ($u && !empty($u['totp_secret']) && totp_verify_user($u, (string)($_POST['code'] ?? ''))) {
            $_SESSION['uid'] = (int)$u['id']; unset($_SESSION['pending_2fa'], $_SESSION['pending_2fa_fails']); session_regenerate_id(true); v6_register_current_session((int)$u['id']);
            header('Location: index.php'); exit;
        }
        $_SESSION['pending_2fa_fails'] = (int)($_SESSION['pending_2fa_fails'] ?? 0) + 1;
        if ($_SESSION['pending_2fa_fails'] >= 5) {
            unset($_SESSION['pending_2fa'], $_SESSION['pending_2fa_fails']);
            header('Location: index.php?page=login'); exit;
        }
        $err = 'Wrong code. Try again.';
    }
    layout('Two-step verification', '<h1>Two-step verification</h1><p>Enter the 6-digit code from your authenticator app.</p>'
      . ($err ? '<div class="err">' . e($err) . '</div>' : '')
      . '<form method="post">' . csrf_field() . '<label>Code<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button>Verify</button></form>');
    exit;
}
    $oidcCfg = static function (): ?array {
        $c = cfg();
        if (empty($c['oidc_issuer']) || empty($c['oidc_client_id'])) return null;
        return ['issuer'=>$c['oidc_issuer'],'client_id'=>$c['oidc_client_id'],
            'client_secret'=>$c['oidc_client_secret'] ?? '',
            'redirect_uri'=>app_url().'/index.php?page=oidc_callback',
            'allowed_domains'=>array_filter(array_map('trim',explode(',',(string)($c['oidc_allowed_domains']??'')))),
            'cache_dir'=>storage_dir().'/oidc-cache'];
    };
    if ($page === 'oidc_login') {
        $oc = $oidcCfg();
        if (!$oc) { layout('SSO','<h1>SSO not configured</h1><p>Set oidc_issuer and oidc_client_id in config.php (needs an identity provider tenant).</p>'); exit; }
        require_once __DIR__.'/oidc.php';
        try {
            $oidc = new OidcClient($oc);
            $_SESSION['oidc'] = ['state'=>OidcClient::randomToken(),'nonce'=>OidcClient::randomToken(),'verifier'=>OidcClient::randomToken(64)];
            header('Location: '.$oidc->authorizeUrl($_SESSION['oidc']['state'],$_SESSION['oidc']['nonce'],$_SESSION['oidc']['verifier']));
        } catch (Throwable $ex) { layout('SSO','<h1>SSO error</h1><div class="err">'.e($ex->getMessage()).'</div>'); }
        exit;
    }
    if ($page === 'oidc_callback') {
        $oc = $oidcCfg();
        if (!$oc || empty($_SESSION['oidc'])) { header('Location: index.php?page=login'); exit; }
        require_once __DIR__.'/oidc.php';
        try {
            $oidc = new OidcClient($oc);
            $identity = $oidc->handleCallback($_GET,$_SESSION['oidc']['state'],$_SESSION['oidc']['nonce'],$_SESSION['oidc']['verifier']);
            unset($_SESSION['oidc']);
            $result = oidc_link_or_create_user(db(),$identity,['issuer'=>$oidc->issuer()]);
            if (!empty($result['requires_totp'])) { $_SESSION['pending_2fa']=(int)$result['user']['id']; unset($_SESSION['pending_2fa_fails']); session_regenerate_id(true); header('Location: index.php?page=two_step'); exit; }
            $_SESSION['uid']=(int)$result['user']['id']; $_SESSION['last_activity']=time();
            session_regenerate_id(true); v6_register_current_session((int)$result['user']['id']);
            system_audit('sso_login',$result['user']['email'] ?? '',$oidc->issuer());
            header('Location: index.php');
        } catch (Throwable $ex) { layout('SSO','<h1>SSO sign-in failed</h1><div class="err">'.e($ex->getMessage()).'</div><p><a href="index.php?page=login">Back to log in</a></p>'); }
        exit;
    }
    // Provider (QES) return: config-gated, off by default
    
if ($page === 'provider_start') {
    $c = cfg();
    if (empty($c['provider'])) { layout('Provider signing','<h1>Provider signing is not enabled</h1>'); exit; }
    $token=(string)($_GET['token']??'');
    $st=db()->prepare('SELECT s.*, e.title, e.status AS env_status, e.sha256 FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE s.token_hash=?');
    $st->execute([hash('sha256',$token)]); $signer=$st->fetch();
    if(!$signer || $signer['status']!=='pending' || $signer['env_status']!=='sent'
       || ($signer['token_expires'] && $signer['token_expires']<now())
       || (int)$signer['ord']!==active_group((int)$signer['envelope_id'])) {
        layout('Provider signing','<h1>Link not valid</h1><p>This signing link cannot be used now.</p>'); exit;
    }
    $idOk=(empty($signer['access_code_hash']) || !empty($_SESSION['unlocked'][$signer['id']]));
    $envSt=db()->prepare('SELECT require_otp FROM envelopes WHERE id=?'); $envSt->execute([$signer['envelope_id']]); $envRow=$envSt->fetch();
    $otpOk=(empty($envRow['require_otp']) || !empty($_SESSION['otp_ok'][$signer['id']]));
    if(!$idOk || !$otpOk){ layout('Provider signing','<h1>Verification needed</h1><p>Open your signing link and complete the access code / email code check first, then choose provider signing.</p>'); exit; }
    require_once __DIR__.'/provider.php';
    try {
        $store = provider_store();
        $prov = provider_client($store);
        $res = $prov->start(['envelope_id'=>(string)$signer['envelope_id'],'signer_id'=>(string)$signer['id'],
            'signer_name'=>$signer['name'],'signer_email'=>$signer['email'],
            'content_digest'=>$signer['sha256'],'level'=>'qualified']);
        audit((int)$signer['envelope_id'],'provider_started',$signer['email']);
        header('Location: '.$res['redirect_url']);
    } catch (Throwable $ex) {
        layout('Provider signing','<h1>Provider signing failed</h1><div class="err">'.e($ex->getMessage()).'</div>');
    }
    exit;
}

if ($page === 'provider_return') {
        $c = cfg();
        if (empty($c['provider'])) { layout('Provider signing','<h1>Provider signing is not enabled</h1><p>Qualified signatures need a Qualified Trust Service Provider account; set provider in config.php.</p>'); exit; }
        require_once __DIR__.'/provider.php';
        try {
            $store = provider_store();
            $prov = provider_client($store);
            $res = $prov->handleReturn($_GET);
            if (($res['kind']??'')==='redirect') { header('Location: '.$res['redirect_url']); exit; }
            $sess = $store->get((string)($res['session_id']??''));
            if ($sess && !empty($sess['signer_id'])) {
                $sid=(int)$sess['signer_id'];
                $st=db()->prepare('SELECT s.*, e.id env_id FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE s.id=?');
                $st->execute([$sid]); $signer=$st->fetch();
                if ($signer && $signer['status']==='pending') {
                    db()->prepare("UPDATE signers SET status='signed', signed_at=?, sig_type='provider', sig_text=? WHERE id=?")
                      ->execute([now(),$signer['name'],$sid]);
                    audit((int)$signer['env_id'],'provider_signed',provider_audit_detail(is_array($sess['evidence'])?$sess['evidence']:[]));
                    maybe_complete((int)$signer['env_id']);
                }
            }
            layout('Provider signing','<h1>Thank you</h1><p>Your provider signature has been recorded.</p>');
        } catch (Throwable $ex) {
            layout('Provider signing','<h1>Provider signing failed</h1><div class="err">'.e($ex->getMessage()).'</div>');
        }
        exit;
    }
return;
}

/* ---------------- private pages (after login) ---------------- */

if ($page === 'admin_api') {
    require_admin();
    require_once __DIR__.'/api_gaps.php';
    $actor=current_user(); $act=(string)($_GET['action']??''); $in=$_POST;
    $json=json_decode((string)file_get_contents('php://input'),true);
    if(is_array($json)) $in=array_merge($in,$json);
    if($_SERVER['REQUEST_METHOD']==='POST') csrf_check();
    $res=null;
    switch($act){
        case 'embed_origins':
            $res = $_SERVER['REQUEST_METHOD']==='POST'
                ? (($_POST['op']??'')==='remove' ? gap_embed_origins_remove($actor,$in['origin']??null) : gap_embed_origins_add($actor,$in['origin']??null))
                : gap_embed_origins_list(); break;
        case 'part11':
            $res = $_SERVER['REQUEST_METHOD']==='POST' ? gap_part11_mode_put($actor,$in['enabled']??null) : gap_part11_mode_get(); break;
        case 'security':
            $res = $_SERVER['REQUEST_METHOD']==='POST' ? gap_security_settings_put($actor,$in) : gap_security_settings_get(); break;
        case 'updates': $res=gap_updates_check(); break;
        case 'people_reset_2fa': $res=gap_people_reset_two_factor($actor,(int)($in['user_id']??0)); break;
        case 'people_part11': $res=gap_people_part11($actor,(int)($in['user_id']??0),$in); break;
        case 'team_rename': $res=gap_team_rename($actor,(int)($in['team_id']??0),$in['name']??null); break;
        case 'delete_draft': $res=gap_envelope_delete_draft($actor,(int)($in['envelope_id']??0)); break;
        case 'embed_link': $res=gap_embed_link_issue((int)($in['envelope_id']??0),(int)($in['signer_id']??0),$in['origin']??null); break;
        case 'due_summary': $res=gap_internal_due_summary(); break;
        default: $res=gap_err(404,'Unknown admin_api action');
    }
    gap_send_result($res);
}


if ($page === 'prepare' || $page === 'signers_edit' || $page === 'review') {
    $id = (int)($_GET['id'] ?? 0); $env = get_envelope($id);
    if (!$env || !can_access($env)) { layout('Not found', '<h1>Envelope not found</h1>'); exit; }
    if ($page === 'review') {
        $signers = get_signers($id);
        $st = db()->prepare('SELECT * FROM fields WHERE envelope_id=? ORDER BY id'); $st->execute([$id]); $fields = $st->fetchAll();
        $body = '<h1>Review: ' . e($env['title']) . '</h1><p>Status <strong>' . e($env['status']) . '</strong> &middot; Document ' . e($env['original_name'])
          . ' &middot; Deadline ' . (int)$env['deadline_days'] . ' days &middot; Reminders every ' . (int)$env['reminder_days'] . ' days'
          . ($env['require_otp'] ? ' &middot; One-time code required' : '') . '</p><h2>Signers</h2>'
          . ($signers ? '<div class="sd-table-wrap"><table><tr><th scope="col">Group</th><th scope="col">Name</th><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Kind</th><th scope="col">Status</th></tr>' : '<p class="muted">No signers yet.</p>');
        foreach ($signers as $s) $body .= '<tr><td>' . (int)$s['ord'] . '</td><td>' . e($s['name']) . '</td><td>' . e($s['email']) . '</td><td>' . e($s['role_label'] ?? '') . '</td><td>' . e($s['kind'] ?? 'signer') . '</td><td><span class="badge badge-' . e($s['status']) . '">' . e($s['status']) . '</span></td></tr>';
        $body .= ($signers ? '</table></div>' : '') . '<h2>Fields (' . count($fields) . ')</h2>'
          . ($fields ? '<div class="sd-table-wrap"><table><tr><th scope="col">Signer</th><th scope="col">Type</th><th scope="col">Label</th><th scope="col">Page</th><th scope="col">Position</th><th scope="col">Required</th></tr>' : '<p class="muted">No fields placed yet.</p>');
        $names = []; foreach ($signers as $s) $names[$s['id']] = $s['name'];
        foreach ($fields as $f) $body .= '<tr><td>' . e($names[$f['signer_id']] ?? '') . '</td><td>' . e($f['type']) . '</td><td>' . e($f['label']) . '</td><td>' . (int)$f['page'] . '</td><td>' . e($f['x']) . '%, ' . e($f['y']) . '%</td><td>' . (!empty($f['required']) ? 'yes' : 'no') . '</td></tr>';
        $body .= ($fields ? '</table></div>' : '') . '<p><a href="index.php?page=envelope&id=' . $id . '">Back to envelope</a>'
          . ($env['status'] === 'draft' ? ' &middot; <a href="index.php?page=prepare&id=' . $id . '">Prepare fields</a> &middot; <a href="index.php?page=signers_edit&id=' . $id . '">Edit signers</a>' : '') . '</p>';
        if ($env['status'] === 'draft') {
            if (!$signers || !$fields) $body .= '<div class="err" role="alert">Add at least one signer and place at least one field before sending.</div>';
            else $body .= '<form method="post" action="index.php?page=envelope&id=' . $id . '">' . csrf_field() . '<input type="hidden" name="action" value="send_draft"><button>Send envelope</button></form>';
        }
        layout('Review', $body); exit;
    }
    if ($env['status'] !== 'draft') {
        layout('Locked', '<h1>Cannot edit a ' . e($env['status']) . ' envelope</h1><p>Fields and signers can only be edited while the envelope is a draft. Copy it to a new draft to make changes.</p><p><a href="index.php?page=envelope&id=' . $id . '">Back to envelope</a></p>'); exit;
    }
    if ($page === 'signers_edit') {
        $err = '';
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            $signers = parse_signers((string)($_POST['signers'] ?? ''));
            if (!$signers) $err = 'Add at least one signer.';
            else {
                $seen = [];
                foreach ($signers as $s) {
                    if (trim((string)$s['name']) === '') { $err = 'Every signer needs a name.'; break; }
                    if (!filter_var($s['email'], FILTER_VALIDATE_EMAIL)) { $err = 'Bad email: ' . $s['email']; break; }
                    if ((int)$s['group'] < 1 || (int)$s['group'] > 20) { $err = 'Group must be between 1 and 20.'; break; }
                    if (!in_array($s['kind'] ?? 'signer', ['signer','approver'], true)) { $err = 'Kind must be signer or approver.'; break; }
                    $key = strtolower($s['email']);
                    if (isset($seen[$key])) { $err = 'Duplicate signer email: ' . $s['email']; break; }
                    $seen[$key] = true;
                }
            }
            if (!$err) {
                db()->beginTransaction();
                db()->prepare('DELETE FROM fields WHERE envelope_id=?')->execute([$id]);
                db()->prepare('DELETE FROM signers WHERE envelope_id=?')->execute([$id]);
                $ids = [];
                foreach ($signers as $i => $sg) {
                    db()->prepare('INSERT INTO signers (envelope_id,name,email,ord,role_label,access_code_hash,kind) VALUES (?,?,?,?,?,?,?)')
                        ->execute([$id, $sg['name'], $sg['email'], max(1, (int)$sg['group']), $sg['role'] ?? null,
                          !empty($sg['access_code']) ? hash('sha256', (string)$sg['access_code']) : null,
                          in_array($sg['kind'] ?? 'signer', ['signer','approver'], true) ? $sg['kind'] : 'signer']);
                    $ids[] = (int)db()->lastInsertId();
                }
                db()->commit();
                audit($id, 'signers_edited', count($ids) . ' signer(s)');
                flash('Signers saved. Fields were cleared, place them again in Prepare.');
                header('Location: index.php?page=prepare&id=' . $id); exit;
            }
        }
        $lines = '';
        foreach (get_signers($id) as $s) $lines .= (int)$s['ord'] . ' | ' . $s['name'] . ' | ' . $s['email'] . ' | ' . ($s['role_label'] ?? '') . ' | | ' . ($s['kind'] ?? 'signer') . "\n";
        layout('Edit signers', '<h1>Edit signers: ' . e($env['title']) . '</h1>' . ($err ? '<div class="err" role="alert">' . e($err) . '</div>' : '')
          . '<p class="muted">Saving clears placed fields (place them again in Prepare) and any access codes left blank below.</p>'
          . '<form method="post">' . csrf_field() . '<label>One per line: group | Name | email | role | access code | kind (signer/approver)<textarea name="signers" rows="5" required>' . e($lines) . '</textarea></label>'
          . '<button class="btn-secondary">Save signers</button></form>'); exit;
    }
    // prepare: multi-page preview, click to place, drag markers, save fields
    $err = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check();
        $fields = parse_fields((string)($_POST['fields'] ?? ''));
        $signers = get_signers($id);
        if (!$signers) $err = 'Add signers first (Edit signers), then place fields.';
        elseif (!$fields) $err = 'Place at least one field.';
        else foreach ($fields as $f) {
            if ((int)$f['signer'] < 1 || (int)$f['signer'] > count($signers)) { $err = 'Field "' . $f['label'] . '" points at signer ' . (int)$f['signer'] . ', but there are only ' . count($signers) . ' signer(s).'; break; }
            if (!in_array($f['type'], FIELD_TYPES, true)) { $err = 'Unknown field type: ' . $f['type'] . '. Use one of: ' . implode(', ', FIELD_TYPES) . '.'; break; }
            if (trim((string)$f['label']) === '') { $err = 'Every field needs a label.'; break; }
            if ((int)$f['page'] < 1 || (int)$f['page'] > 500) { $err = 'Field page must be between 1 and 500.'; break; }
        }
        if (!$err) {
            db()->beginTransaction();
            db()->prepare('DELETE FROM fields WHERE envelope_id=?')->execute([$id]);
            foreach ($fields as $f) {
                db()->prepare('INSERT INTO fields (envelope_id,signer_id,type,label,page,x,y,required,options) VALUES (?,?,?,?,?,?,?,?,?)')
                    ->execute([$id, $signers[(int)$f['signer'] - 1]['id'], $f['type'], substr(trim((string)$f['label']), 0, 255), (int)$f['page'],
                      max(0, min(95, (float)$f['x'])), max(0, min(95, (float)$f['y'])), !empty($f['required']) ? 1 : 0, $f['options'] ?? null]);
            }
            db()->commit();
            audit($id, 'fields_edited', count($fields) . ' field(s)');
            flash('Fields saved.');
            header('Location: index.php?page=review&id=' . $id); exit;
        }
    }
    $signers = get_signers($id); $index = []; foreach ($signers as $i => $s) $index[$s['id']] = $i + 1;
    $st = db()->prepare('SELECT * FROM fields WHERE envelope_id=? ORDER BY id'); $st->execute([$id]);
    $lines = '';
    foreach ($st->fetchAll() as $f) $lines .= ($index[$f['signer_id']] ?? 1) . '; ' . $f['type'] . '; ' . $f['label'] . '; ' . (int)$f['page'] . '; ' . $f['x'] . '; ' . $f['y'] . '; ' . (!empty($f['required']) ? '1' : '0') . '; ' . ($f['options'] ?? '') . "\n";
    $signerOpts = ''; foreach ($signers as $i => $s) $signerOpts .= '<option value="' . ($i + 1) . '">' . e($s['name']) . ' (group ' . (int)$s['ord'] . ')</option>';
    layout('Prepare', '<h1>Prepare: ' . e($env['title']) . '</h1>' . ($err ? '<div class="err">' . e($err) . '</div>' : '')
      . '<p>Choose signer and field type, pick a page, then click the document to place the field. Drag a marker to move it, double-click a marker to remove it.</p>'
      . '<label>Signer<select id="psigner">' . $signerOpts . '</select></label>'
      . '<label>Field type<select id="ptype"><option>signature</option><option>initials</option><option>date</option><option>name</option><option>text</option><option>number</option><option>checkbox</option><option>dropdown</option><option>radio</option></select></label>'
      . '<label>Page <input type="number" id="ppage" value="1" min="1" max="500" style="width:6rem"></label>'
      . '<p><button type="button" class="secondary" id="prevpage">Previous page</button> <button type="button" class="secondary" id="nextpage">Next page</button></p>'
      . '<div class="preview" id="preview"><embed id="embed" title="Document preview" type="application/pdf" src="index.php?page=download&id=' . $id . '&amp;kind=original#page=1"><div class="overlay" id="overlay" aria-label="Click to place a field on this page"></div></div>'
      . '<form method="post">' . csrf_field() . '<label>Fields (signer#; type; label; page; x%; y%; required; options)<textarea name="fields" id="fields" rows="7">' . e($lines) . '</textarea></label>'
      . '<button>Save fields and review</button></form>'
      . '<script>const embed=document.getElementById("embed"),page=document.getElementById("ppage"),fields=document.getElementById("fields"),overlay=document.getElementById("overlay");'
      . 'function showPage(){page.value=Math.max(1,Math.min(500,+page.value||1));embed.src="index.php?page=download&id=' . $id . '&kind=original#page="+page.value;renderMarkers();}'
      . 'document.getElementById("prevpage").onclick=()=>{page.value=Math.max(1,+page.value-1);showPage()};'
      . 'document.getElementById("nextpage").onclick=()=>{page.value=+page.value+1;showPage()};page.onchange=showPage;'
      . 'function renderMarkers(){overlay.innerHTML="";fields.value.split("\\n").forEach((ln,i)=>{const p=ln.split(";").map(s=>s.trim());if(p.length<6||+p[3]!==+page.value)return;'
      . 'const m=document.createElement("div");m.className="sd-marker signer-"+((+p[0]-1)%4+1);m.textContent=p[2]||p[1];m.title="Drag to move, double-click to remove";m.style.left=Math.max(0,Math.min(95,+p[4]||0))+"%";m.style.top=Math.max(0,Math.min(95,+p[5]||0))+"%";'
      . 'm.ondblclick=()=>{const lines=fields.value.split("\n");lines.splice(i,1);fields.value=lines.join("\n");renderMarkers()};'
      . 'm.onpointerdown=e=>{e.preventDefault();const move=ev=>{const r=overlay.getBoundingClientRect();const x=Math.max(0,Math.min(95,Math.round((ev.clientX-r.left)/r.width*100))),y=Math.max(0,Math.min(95,Math.round((ev.clientY-r.top)/r.height*100)));'
      . 'const lines=fields.value.split("\\n");const q=lines[i].split(";").map(s=>s.trim());q[4]=x;q[5]=y;lines[i]=q.join("; ");fields.value=lines.join("\\n");m.style.left=x+"%";m.style.top=y+"%"};'
      . 'addEventListener("pointermove",move);addEventListener("pointerup",()=>removeEventListener("pointermove",move),{once:true})};overlay.appendChild(m)});}'
      . 'overlay.onclick=e=>{if(e.target!==overlay)return;const r=overlay.getBoundingClientRect();const x=Math.max(0,Math.min(95,Math.round((e.clientX-r.left)/r.width*100))),y=Math.max(0,Math.min(95,Math.round((e.clientY-r.top)/r.height*100)));'
      . 'const t=document.getElementById("ptype").value;fields.value+=document.getElementById("psigner").value+"; "+t+"; "+t+"; "+page.value+"; "+x+"; "+y+"; 1;\\n";renderMarkers();};'
      . 'fields.oninput=renderMarkers;renderMarkers();</script>');
    exit;
}
if ($page === 'teams') {
    require_admin();
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check(); $action = (string)($_POST['action'] ?? '');
        if ($action === 'create_team') {
            $name = trim((string)($_POST['name'] ?? ''));
            $st = db()->prepare('SELECT COUNT(*) c FROM teams WHERE lower(name)=lower(?)'); $st->execute([$name]);
            if ($name === '') flash('Team name cannot be empty.');
            elseif ((int)$st->fetch()['c'] > 0) flash('A team with that name already exists.');
            else { db()->prepare('INSERT INTO teams (name,created_at) VALUES (?,?)')->execute([substr($name,0,255), now()]); system_audit('team_created', $name, current_user()['email']); flash('Team created: ' . $name); }
        } elseif ($action === 'add_member') {
            $st = db()->prepare('SELECT (SELECT COUNT(*) FROM teams WHERE id=?) + (SELECT COUNT(*) FROM users WHERE id=?) c');
            $st->execute([(int)($_POST['team_id'] ?? 0), (int)($_POST['user_id'] ?? 0)]);
            if ((int)$st->fetch()['c'] !== 2) flash('That team or user no longer exists.');
            else try { db()->prepare('INSERT INTO team_members (team_id,user_id) VALUES (?,?)')->execute([(int)$_POST['team_id'], (int)$_POST['user_id']]); flash('Member added to team.'); }
            catch (Throwable $ex) { flash('That user is already in the team.'); }
        } elseif ($action === 'remove_member') {
            db()->prepare('DELETE FROM team_members WHERE team_id=? AND user_id=?')->execute([(int)$_POST['team_id'], (int)$_POST['user_id']]); flash('Member removed from team.');
        } elseif ($action === 'delete_team') {
            db()->prepare('DELETE FROM team_members WHERE team_id=?')->execute([(int)$_POST['team_id']]);
            db()->prepare('UPDATE envelopes SET team_id=NULL WHERE team_id=?')->execute([(int)$_POST['team_id']]);
            db()->prepare('DELETE FROM teams WHERE id=?')->execute([(int)$_POST['team_id']]); flash('Team deleted.');
        } else flash('Unknown action.');
        // (delete_team has no confirmation step; see report)
        header('Location: index.php?page=teams'); exit;
    }
    $teams = db()->query('SELECT * FROM teams ORDER BY name')->fetchAll();
    $users = db()->query('SELECT * FROM users ORDER BY email')->fetchAll();
    $body = '<h1>Teams</h1><p class="muted">Team members can see envelopes assigned to their team. Admins see all.</p>'
      . ($teams ? '' : '<div class="sd-empty"><p>No teams yet. Create the first one below.</p></div>');
    foreach ($teams as $t) {
        $st = db()->prepare('SELECT u.* FROM users u JOIN team_members tm ON tm.user_id=u.id WHERE tm.team_id=?'); $st->execute([$t['id']]);
        $members = $st->fetchAll();
        $body .= '<h2>' . e($t['name']) . '</h2>' . ($members ? '<ul>' : '<p class="muted">No members yet.</p>');
        foreach ($members as $u) $body .= '<li>' . e($u['name'] ?? '') . ' &lt;' . e($u['email']) . '&gt; <form method="post" >' . csrf_field()
          . '<input type="hidden" name="action" value="remove_member"><input type="hidden" name="team_id" value="' . (int)$t['id'] . '"><input type="hidden" name="user_id" value="' . (int)$u['id'] . '"><button class="btn-secondary">Remove</button></form></li>';
        $body .= ($members ? '</ul>' : '') . '<form method="post">' . csrf_field() . '<input type="hidden" name="action" value="add_member"><input type="hidden" name="team_id" value="' . (int)$t['id'] . '"><label>Add user<select name="user_id">';
        foreach ($users as $u) $body .= '<option value="' . (int)$u['id'] . '">' . e($u['email']) . '</option>';
        $body .= '</select></label><button class="btn-secondary">Add to team</button></form>'
          . '<form method="post">' . csrf_field() . '<input type="hidden" name="action" value="delete_team"><input type="hidden" name="team_id" value="' . (int)$t['id'] . '"><button class="danger">Delete team</button></form>';
    }
    $body .= '<h2>New team</h2><form method="post">' . csrf_field() . '<input type="hidden" name="action" value="create_team"><label>Team name<input name="name" maxlength="255" required></label><button>Create team</button></form>';
    layout('Teams', $body); exit;
}
if ($page === 'webhooks') {
    require_admin();
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check(); $action = (string)($_POST['action'] ?? '');
        if ($action === 'save_endpoint') {
            $url = trim((string)($_POST['webhook_url'] ?? ''));
            $parts = $url === '' ? null : parse_url($url);
            if ($url !== '' && (!$parts || !in_array(strtolower($parts['scheme'] ?? ''), ['http','https'], true) || empty($parts['host']))) {
                flash('Webhook URL must start with http:// or https:// (leave blank to turn webhooks off). Nothing was saved.');
            } else {
                set_setting('webhook_url', $url);
                if (!empty($_POST['webhook_secret'])) set_setting('webhook_secret', v6_secret_store_value(trim((string)$_POST['webhook_secret'])));
                flash('Webhook endpoint saved.');
            }
        } elseif ($action === 'rotate_secret') {
            $secret = 'whsec_' . bin2hex(random_bytes(16)); set_setting('webhook_secret', v6_secret_store_value($secret));
            system_audit('webhook_secret_rotated', '', current_user()['email']);
            flash('New webhook secret (copy it now): ' . $secret);
        } elseif ($action === 'test_ping') {
            $url = setting('webhook_url');
            if (!$url) flash('Set a webhook URL first.');
            else {
                $payload = json_encode(['event' => 'webhook.test', 'at' => now()]);
                db()->prepare('INSERT INTO webhook_deliveries (envelope_id,url,event,payload,secret,status,created_at) VALUES (NULL,?,?,?,?,?,?)')
                    ->execute([$url, 'webhook.test', $payload, setting('webhook_secret')!==''?v6_secret_store_value(setting('webhook_secret')):null, 'pending', now()]);
                $ok = webhook_attempt((int)db()->lastInsertId());
                flash($ok ? 'Test ping delivered.' : 'Test ping failed, see deliveries log. It will retry via cron.');
            }
        } elseif ($action === 'resend') {
            $ok = webhook_attempt((int)$_POST['delivery_id']);
            flash($ok ? 'Delivery resent successfully.' : 'Resend failed, will retry via cron.');
        }
        header('Location: index.php?page=webhooks'); exit;
    }
    $rows = db()->query('SELECT * FROM webhook_deliveries ORDER BY id DESC LIMIT 50')->fetchAll();
    $body = '<h1>Webhooks</h1><form method="post">' . csrf_field() . '<input type="hidden" name="action" value="save_endpoint">'
      . '<label>Endpoint URL<input name="webhook_url" type="url" inputmode="url" value="' . e(setting('webhook_url')) . '" placeholder="https://example.com/hook"></label>'
      . '<p class="sd-hint">Use https in production. Blank turns webhooks off.</p>'
      . '<label>Secret (blank keeps current)<input name="webhook_secret" type="password" autocomplete="off"></label><button>Save endpoint</button></form>'
      . '<form method="post" >' . csrf_field() . '<input type="hidden" name="action" value="test_ping"><button class="btn-secondary">Send test ping</button></form> '
      . '<form method="post" >' . csrf_field() . '<input type="hidden" name="action" value="rotate_secret"><button class="btn-secondary">Rotate secret</button></form>'
      . '<h2>Deliveries (latest 50)</h2>'
      . ($rows ? '<div class="sd-table-wrap"><table><tr><th scope="col">Event</th><th scope="col">Envelope</th><th scope="col">Status</th><th scope="col">Attempts</th><th scope="col">Created</th><th scope="col">Next retry</th><th scope="col">Last error</th><th scope="col"><span class="sd-sr-only">Action</span></th></tr>' : '<div class="sd-empty"><p>No deliveries yet. Send a test ping to check the endpoint.</p></div>');
    foreach ($rows as $r) $body .= '<tr><td>' . e($r['event']) . '</td><td>' . e($r['envelope_id'] ?? '-') . '</td><td>' . status_badge((string)$r['status']) . '</td><td>' . (int)$r['attempts'] . '</td><td>' . e($r['created_at']) . '</td><td>' . e($r['next_retry_at'] ?? '-') . '</td><td>' . e($r['last_error'] ?? '-') . '</td>'
      . '<td><form method="post">' . csrf_field() . '<input type="hidden" name="action" value="resend"><input type="hidden" name="delivery_id" value="' . (int)$r['id'] . '"><button class="secondary">Resend</button></form></td></tr>';
    layout('Webhooks', $body . ($rows ? '</table></div>' : '')); exit;
}
if ($page === 'signer_data') {
    require_admin();
    $email = trim((string)($_REQUEST['email'] ?? ''));
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'erase') {
        csrf_check();
        if (filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $anon = 'erased-' . substr(hash('sha256', strtolower($email)), 0, 12) . '@erased.invalid';
            db()->prepare("UPDATE fields SET value=NULL WHERE signer_id IN (SELECT id FROM signers WHERE lower(email)=lower(?))")->execute([$email]);
            db()->prepare("UPDATE signers SET name='Erased signer', email=?, sig_text=NULL, sig_file=NULL, ip=NULL, ua=NULL, token_hash=NULL, access_code_hash=NULL, otp_hash=NULL, decline_reason=NULL, meaning=NULL WHERE lower(email)=lower(?)")->execute([$anon, $email]);
            db()->prepare("UPDATE copy_recipients SET name='Erased recipient', email=?, token_hash=NULL WHERE lower(email)=lower(?)")->execute([$anon, $email]);
            db()->prepare("UPDATE download_tokens SET email=? WHERE lower(email)=lower(?)")->execute([$anon, $email]);
            system_audit('signer_data_erased', $email, current_user()['email']);
            flash('Signer data erased for ' . $email . '. Completed PDFs already issued are unchanged.');
        } else flash('Enter a valid email to erase.');
        header('Location: index.php?page=signer_data'); exit;
    }
    if ($email !== '' && isset($_GET['export'])) {
        $st = db()->prepare('SELECT s.name,s.email,s.status,s.signed_at,s.ip,e.title,e.status AS envelope_status FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE lower(s.email)=lower(?)');
        $st->execute([$email]); $rows = $st->fetchAll();
        header('X-Content-Type-Options: nosniff');
        if ($_GET['export'] === 'json') { header('Content-Type: application/json'); header('Content-Disposition: attachment; filename="signer-data.json"'); echo json_encode(['email' => $email, 'signer_records' => $rows], JSON_PRETTY_PRINT); exit; }
        header('Content-Type: text/csv'); header('Content-Disposition: attachment; filename="signer-data.csv"');
        $out = fopen('php://output', 'w'); fputcsv($out, ['name','email','status','signed_at','ip','envelope','envelope_status']);
        foreach ($rows as $r) { // neutralise spreadsheet formula injection (=, +, -, @, tab, CR)
            foreach ($r as $k => $v) if (is_string($v) && $v !== '' && strpos("=+-@\t\r", $v[0]) !== false) $r[$k] = "'" . $v;
            fputcsv($out, $r);
        }
        fclose($out); exit;
    }
    $body = '<h1>Signer data</h1><p>Export or erase everything held about a signer email address.</p>'
      . '<form method="get"><input type="hidden" name="page" value="signer_data"><label>Signer email<input name="email" type="email" value="' . e($email) . '" required></label><button class="btn-secondary">Look up</button></form>';
    if ($email !== '') {
        $st = db()->prepare('SELECT s.*, e.title FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE lower(s.email)=lower(?)');
        $st->execute([$email]); $rows = $st->fetchAll();
        $body .= '<p>' . count($rows) . ' signer record(s) for ' . e($email) . '. '
          . '<a href="index.php?page=signer_data&email=' . urlencode($email) . '&export=csv">Export CSV</a> &middot; '
          . '<a href="index.php?page=signer_data&email=' . urlencode($email) . '&export=json">Export JSON</a></p><ul>';
        foreach ($rows as $r) $body .= '<li>' . e($r['title']) . ' - ' . e($r['status']) . ($r['signed_at'] ? ' at ' . e($r['signed_at']) . ' UTC' : '') . '</li>';
        $body .= '</ul>' . ($rows ? '' : '<p class="muted">Nothing held for this email.</p>')
          . '<p class="muted">Erasing anonymises signer and copy-recipient records, field values and download links for this email. Completed PDFs and the hash-chained audit trail are unchanged.</p>'
          . '<form method="post">' . csrf_field() . '<input type="hidden" name="action" value="erase"><input type="hidden" name="email" value="' . e($email) . '"><button class="danger">Erase signer data</button></form>';
    }
    layout('Signer data', $body); exit;
}
if ($page === 'audit_log') {
    require_admin();
    $q = trim((string)($_GET['q'] ?? ''));
    $per = 50; $off = max(0, (int)($_GET['offset'] ?? 0));
    $like = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $q) . '%';
    if ($q !== '') {
        $st = db()->prepare("SELECT * FROM system_audit WHERE actor LIKE ? ESCAPE '\\' OR event LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT $per OFFSET $off");
        $st->execute([$like, $like, $like]); $sys = $st->fetchAll();
        $st = db()->prepare("SELECT a.*, e.title FROM audit a JOIN envelopes e ON e.id=a.envelope_id WHERE a.event LIKE ? ESCAPE '\\' OR a.detail LIKE ? ESCAPE '\\' OR e.title LIKE ? ESCAPE '\\' ORDER BY a.id DESC LIMIT $per OFFSET $off");
        $st->execute([$like, $like, $like]); $env = $st->fetchAll();
    } else {
        $sys = db()->query("SELECT * FROM system_audit ORDER BY id DESC LIMIT $per OFFSET $off")->fetchAll();
        $env = db()->query("SELECT a.*, e.title FROM audit a JOIN envelopes e ON e.id=a.envelope_id ORDER BY a.id DESC LIMIT $per OFFSET $off")->fetchAll();
    }
    $body = '<h1>Admin audit log</h1>'
      . '<form method="get" class="sd-search"><input type="hidden" name="page" value="audit_log"><label class="sd-sr-only" for="audit-q">Search audit log</label>'
      . '<input id="audit-q" name="q" type="search" value="' . e($q) . '" placeholder="Search actor, event or detail"><button class="btn-secondary">Search</button></form>'
      . '<h2>System events</h2>'
      . ($sys ? '<div class="sd-table-wrap"><table><tr><th scope="col">When (UTC)</th><th scope="col">Actor</th><th scope="col">Event</th><th scope="col">Detail</th></tr>' : '<p class="muted">No system events' . ($q !== '' ? ' match that search' : '') . '.</p>');
    foreach ($sys as $r) $body .= '<tr><td>' . e($r['created_at']) . '</td><td>' . e($r['actor'] ?? '') . '</td><td>' . e($r['event']) . '</td><td>' . e($r['detail'] ?? '') . '</td></tr>';
    $body .= ($sys ? '</table></div>' : '') . '<h2>Envelope events</h2>'
      . ($env ? '<div class="sd-table-wrap"><table><tr><th scope="col">When (UTC)</th><th scope="col">Envelope</th><th scope="col">Event</th><th scope="col">Detail</th></tr>' : '<p class="muted">No envelope events' . ($q !== '' ? ' match that search' : '') . '.</p>');
    foreach ($env as $r) $body .= '<tr><td>' . e($r['created_at']) . '</td><td>' . e($r['title']) . '</td><td>' . e($r['event']) . '</td><td>' . e($r['detail'] ?? '') . '</td></tr>';
    $body .= $env ? '</table></div>' : '';
    $qs = $q !== '' ? '&amp;q=' . e(urlencode($q)) : '';
    $body .= '<p class="sd-actions">'
      . ($off > 0 ? '<a class="btn btn-secondary" href="index.php?page=audit_log&amp;offset=' . max(0, $off - $per) . $qs . '">Newer</a>' : '')
      . ((count($sys) === $per || count($env) === $per) ? '<a class="btn btn-secondary" href="index.php?page=audit_log&amp;offset=' . ($off + $per) . $qs . '">Older</a>' : '')
      . '</p>';
    layout('Audit log', $body); exit;
}
if ($page === 'profile') {
    $u = current_user(); $err = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check(); $action = (string)($_POST['action'] ?? $_POST['v6_action'] ?? '');
        if ($action === 'revoke_session') {
            $ok = v6_session_revoke(db(), (int)$u['id'], (int)($_POST['session_row_id'] ?? 0));
            if ($ok) system_audit('session_revoked', (string)(int)($_POST['session_row_id'] ?? 0), $u['email']);
            flash($ok ? 'Session revoked.' : 'Session not found.');
        } elseif ($action === 'revoke_other_sessions') {
            $n = v6_session_revoke_others(db(), (int)$u['id'], session_id());
            system_audit('sessions_revoked_others', (string)$n, $u['email']);
            flash($n . ' other session(s) signed out.');
        } elseif ($action === 'profile') {
            if (!empty($_POST['password'])) {
                if (strlen((string)$_POST['password']) < 10) $err = 'Password must be 10+ characters. Nothing was saved.';
                elseif (!password_verify((string)($_POST['current_password'] ?? ''), $u['pass_hash'])) $err = 'Current password is wrong. Nothing was saved.';
            }
            if (!$err) {
                db()->prepare('UPDATE users SET name=? WHERE id=?')->execute([substr(trim((string)($_POST['name'] ?? '')), 0, 255), $u['id']]);
                if (!empty($_POST['password'])) {
                    db()->prepare('UPDATE users SET pass_hash=? WHERE id=?')->execute([password_hash((string)$_POST['password'], PASSWORD_DEFAULT), $u['id']]);
                    $oldSid=session_id(); session_regenerate_id(true);
                    try{v6_session_revoke_by_session_id(db(),$oldSid);}catch(Throwable $ex){}
                    v6_register_current_session((int)$u['id']);
                }
                flash('Profile saved.');
            }
        } elseif ($action === 'saved_signature') {
            $text = trim((string)($_POST['saved_sig_text'] ?? '')); $file = null;
            $png = (string)($_POST['sig_png'] ?? '');
            if (strpos($png, 'data:image/png;base64,') === 0) {
                $raw = base64_decode(substr($png, 22), true);
                if ($raw !== false && strlen($raw) > 100 && strlen($raw) <= 524288 && substr($raw, 0, 8) === "\x89PNG\r\n\x1a\n") {
                    $file = 'saved-sig-' . (int)$u['id'] . '-' . bin2hex(random_bytes(6)) . '.png';
                    file_put_contents(storage_dir() . '/' . $file, $raw);
                    if (!empty($u['saved_sig_file'])) @unlink(storage_dir() . '/' . basename((string)$u['saved_sig_file']));
                } else $err = 'Drawn signature was not a valid PNG under 512 KB, so it was not saved.';
            }
            if (!$err) {
                db()->prepare('UPDATE users SET saved_sig_text=?, saved_sig_file=COALESCE(?,saved_sig_file) WHERE id=?')->execute([substr($text, 0, 255) ?: null, $file, $u['id']]);
                flash('Saved signature updated.');
            }
        } elseif ($action === 'clear_signature') {
            if (!empty($u['saved_sig_file'])) @unlink(storage_dir() . '/' . basename((string)$u['saved_sig_file']));
            db()->prepare('UPDATE users SET saved_sig_text=NULL, saved_sig_file=NULL WHERE id=?')->execute([$u['id']]);
            flash('Saved signature removed.');
        } elseif ($action === 'closure') {
            db()->prepare('UPDATE users SET closure_requested_at=? WHERE id=?')->execute([now(), $u['id']]);
            system_audit('account_closure_requested', $u['email'], $u['email']);
            flash('Account closure requested. An administrator will review it.');
        }
        if (!$err) { header('Location: index.php?page=profile'); exit; }
    }
    $u = current_user();
    layout('Profile', '<h1>Your profile</h1>' . ($err ? '<div class="err">' . e($err) . '</div>' : '')
      . '<form method="post">' . csrf_field() . '<input type="hidden" name="action" value="profile">'
      . '<label>Name<input name="name" autocomplete="name" maxlength="255" value="' . e($u['name'] ?? '') . '"></label><p>Email: ' . e($u['email']) . ' &middot; Role: ' . e($u['role'] ?? 'member') . '</p>'
      . '<label>Current password (only to change password)<input type="password" name="current_password" autocomplete="current-password"></label>'
      . '<label>New password (10+ characters, blank keeps current)<input type="password" name="password" autocomplete="new-password" minlength="10"></label><button>Save profile</button></form>'
      . '<h2>Saved signature</h2><p class="muted">Current: ' . e($u['saved_sig_text'] ?? '(none)') . '</p>'
      . '<form method="post" id="sigform">' . csrf_field() . '<input type="hidden" name="action" value="saved_signature">'
      . '<label>Type your signature<input name="saved_sig_text" maxlength="255" value="' . e($u['saved_sig_text'] ?? '') . '"></label>'
      . '<p class="muted" id="pad-label">Or draw it:</p><canvas id="pad" width="700" height="160" role="img" aria-labelledby="pad-label"></canvas><input type="hidden" name="sig_png" id="sig_png">'
      . '<p class="sd-actions"><button>Save signature</button> <button type="button" class="secondary" id="pad-clear">Clear drawing</button></p></form>'
      . (($u['saved_sig_text'] ?? '') !== '' && ($u['saved_sig_text'] ?? null) !== null || !empty($u['saved_sig_file'])
          ? '<form method="post">' . csrf_field() . '<input type="hidden" name="action" value="clear_signature"><button class="danger">Remove saved signature</button></form>' : '')
      . '<h2>Two-step verification</h2><p>' . (!empty($u['totp_enabled']) ? 'Enabled.' : 'Not enabled.') . ' <a href="index.php?page=two_step_setup">Set up two-step verification</a></p>'
      . v6_sessions_profile_html(db(), $u, session_id())
      . '<h2>Close account</h2>' . (!empty($u['closure_requested_at']) ? '<p>Closure requested ' . e($u['closure_requested_at']) . ' UTC.</p>'
        : '<p class="muted">An administrator reviews closure requests; your envelopes are not deleted immediately.</p><form method="post">' . csrf_field() . '<input type="hidden" name="action" value="closure"><button class="danger">Request account closure</button></form>')
      . '<script>const c=document.getElementById("pad"),x=c.getContext("2d");let d=false,dirty=false;x.lineWidth=2.5;'
      . 'function pos(e){const r=c.getBoundingClientRect();return[(e.clientX-r.left)*c.width/r.width,(e.clientY-r.top)*c.height/r.height]}'
      . 'c.addEventListener("pointerdown",e=>{d=true;dirty=true;const[a,b]=pos(e);x.beginPath();x.moveTo(a,b)});'
      . 'c.addEventListener("pointermove",e=>{if(!d)return;const[a,b]=pos(e);x.lineTo(a,b);x.stroke()});addEventListener("pointerup",()=>d=false);'
      . 'document.getElementById("pad-clear").onclick=()=>{x.clearRect(0,0,c.width,c.height);dirty=false;document.getElementById("sig_png").value=""};'
      . 'document.getElementById("sigform").onsubmit=()=>{if(dirty)document.getElementById("sig_png").value=c.toDataURL("image/png")};</script>');
    exit;
}
if ($page === 'two_step_setup') {
    $u = current_user(); $err = '';
    if (empty($_SESSION['totp_pending_secret'])) {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $secret = '';
        // 80-bit secret; lengthen only with test/coordinator agreement.
        for ($i=0;$i<16;$i++) $secret .= $alphabet[random_int(0,31)];
        $_SESSION['totp_pending_secret'] = $secret;
    }
    $secret = $_SESSION['totp_pending_secret'];
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check();
        // Replacing or disabling an active authenticator needs a code from it,
        // so a borrowed session alone cannot switch two-step verification off.
        if (!empty($u['totp_enabled']) && !totp_verify_user($u, (string)($_POST['current_code'] ?? ''))) {
            $err = 'Enter a current code from your existing authenticator to change or disable two-step verification.';
        } elseif (($_POST['action'] ?? '') === 'disable') {
            db()->prepare('UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?')->execute([$u['id']]);
            unset($_SESSION['totp_pending_secret']); system_audit('two_step_disabled', $u['email'], $u['email']);
            flash('Two-step verification disabled.');
            header('Location: index.php?page=profile'); exit;
        } elseif (!empty(v5_totp_verify_and_consume(db(), (int)$u['id'], $secret, (string)($_POST['code'] ?? ''))['ok'])) {
            db()->prepare('UPDATE users SET totp_secret=?, totp_enabled=1 WHERE id=?')->execute([v5_totp_store_value($secret), $u['id']]);
            unset($_SESSION['totp_pending_secret']); system_audit('two_step_enabled', $u['email'], $u['email']);
            flash('Two-step verification enabled.');
            header('Location: index.php?page=profile'); exit;
        }
        elseif (!$err) $err = 'Wrong code. Check your authenticator app and try again.';
    }
    $uri = 'otpauth://totp/' . urlencode(org_name() . ':' . $u['email']) . '?secret=' . $secret . '&issuer=' . urlencode(org_name());
    layout('Two-step setup', '<h1>Two-step verification setup</h1>'
      . ($err ? '<div class="err">' . e($err) . '</div>' : '')
      . '<p>Add this secret to your authenticator app, then enter a code to confirm:</p><p><code>' . e($secret) . '</code></p><p class="muted">' . e($uri) . '</p>'
      . '<form method="post">' . csrf_field()
      . (!empty($u['totp_enabled']) ? '<label>Current code (from your existing authenticator)<input name="current_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>' : '')
      . '<label>Code from the new secret<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button>Enable two-step verification</button></form>'
      . (!empty($u['totp_enabled']) ? '<h2>Disable</h2><form method="post">' . csrf_field() . '<input type="hidden" name="action" value="disable"><label>Current code<input name="current_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button class="danger">Disable two-step verification</button></form>' : ''));
    exit;
}

