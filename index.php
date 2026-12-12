<?php
declare(strict_types=1);
$__cfgFile=__DIR__.'/config.php'; $__cfg=is_file($__cfgFile)?(require $__cfgFile):[];
$__https=(!empty($_SERVER['HTTPS'])&&$_SERVER['HTTPS']!=='off')||(!empty($__cfg['trust_proxy_https'])&&($_SERVER['HTTP_X_FORWARDED_PROTO']??'')==='https');
session_set_cookie_params(['httponly'=>true,'samesite'=>'Lax','secure'=>$__https||!empty($__cfg['force_secure_cookie'])]);
session_start();
require __DIR__ . '/lib.php';
require __DIR__ . '/icons.php';
foreach(array_merge($_GET,$_POST) as $v) if(is_array($v)){http_response_code(400);exit('Bad request');}
$page = is_string($_GET['page'] ?? null) ? $_GET['page'] : 'home';
if($page==='embed_sign') $page='sign';
if($page==='home' && empty($_SESSION['uid']) && user_count()) $page='landing';
function current_user(): ?array {
    if (empty($_SESSION['uid'])) return null;
    $timeout=(int)setting('session_timeout_minutes','0');
    if($timeout>0 && !empty($_SESSION['last_activity']) && $_SESSION['last_activity']<time()-$timeout*60){ session_destroy(); return null; }
    $_SESSION['last_activity']=time();
    $st=db()->prepare('SELECT * FROM users WHERE id=?'); $st->execute([$_SESSION['uid']]);
    $u=$st->fetch(); if(!$u||!empty($u['disabled'])){unset($_SESSION['uid']);return null;}
    if(!v6_session_touch_and_check(db(),session_id(),(int)$u['id'])){unset($_SESSION['uid']);session_destroy();return null;}
    return $u;
}
function is_admin(): bool { $u=current_user(); return $u && ($u['role']??'')==='admin'; }
function can_access(array $env): bool {
    $u=current_user(); if(!$u) return false;
    if(is_admin() || (int)$env['created_by']===(int)$u['id']) return true;
    if(!empty($env['team_id'])){ $st=db()->prepare('SELECT 1 FROM team_members WHERE team_id=? AND user_id=?'); $st->execute([$env['team_id'],$u['id']]); return (bool)$st->fetch(); }
    return false;
}
/** Inline vermillion hanko seal mark (docs/logo.svg geometry). */
function seal_svg(int $size=32): string {
    return '<svg class="sd-seal" width="'.$size.'" height="'.$size.'" viewBox="0 0 512 512" aria-hidden="true" focusable="false">'
      .'<rect x="36" y="36" width="440" height="440" rx="110" fill="#c82027"/>'
      .'<g fill="none" stroke="#fff" stroke-linecap="round">'
      .'<path d="M170 140 V372" stroke-width="48"/><path d="M342 140 V372" stroke-width="48"/>'
      .'<path d="M170 278 C240 314 312 300 394 202" stroke-width="42"/></g></svg>';
}
/** Status badge: semantic colour + human label (raw status stays in class). */
function status_badge(string $status): string {
    $labels=['draft'=>'Draft','sent'=>'Waiting','completed'=>'Completed','declined'=>'Declined',
      'voided'=>'Voided','expired'=>'Expired','signed'=>'Signed','pending'=>'Pending',
      'approved'=>'Approved','rejected'=>'Rejected'];
    $key=preg_replace('/[^a-z0-9_-]/','',strtolower($status));
    return '<span class="badge badge-'.$key.'">'.e($labels[$key]??ucfirst(str_replace('_',' ',$status))).'</span>';
}
/** Human date for people; raw UTC stays in title attribute where needed. */
function human_date(?string $utc): string {
    $t=$utc?strtotime($utc.' UTC'):false;
    return $t?gmdate('j M Y',$t):(string)$utc;
}
function layout(string $title, string $body): void {
    global $page;
    $flashes='';
    foreach (take_flashes() as $f) $flashes.='<div class="flash" role="status">'.e($f).'</div>';
    $u=current_user();
    $toggle='<button type="button" id="theme-toggle" class="sd-theme-toggle" aria-label="Toggle dark mode" aria-pressed="false"><span class="icon-moon">'.icon('moon').'</span><span class="icon-sun">'.icon('sun').'</span></button>';
    $link=function(string $href,string $label,string $icon,string $for) use ($page): string {
        $cur=in_array($page,(array)$for,true)?' aria-current="page"':'';
        return '<a href="'.$href.'"'.$cur.'>'.icon($icon).e($label).'</a>';
    };
    if ($u) {
        // Grouped nav: work | account | admin. One quiet row, active marked.
        $nav=$link('index.php','Dashboard','home','home')
          .$link('index.php?page=new','New envelope','plus','new')
          .$link('index.php?page=templates','Templates','template','templates')
          .$link('index.php?page=verify','Verify','shield','verify')
          .'<span class="sd-nav-sep" aria-hidden="true"></span>'
          .$link('index.php?page=profile','Profile','users','profile');
        if (is_admin()) {
            $nav.='<span class="sd-nav-sep" aria-hidden="true"></span>'
              .$link('index.php?page=settings','Settings','settings','settings')
              .$link('index.php?page=members','People','users','members')
              .$link('index.php?page=teams','Teams','team','teams')
              .$link('index.php?page=webhooks','Webhooks','webhook','webhooks')
              .$link('index.php?page=signer_data','Signer data','document','signer_data')
              .$link('index.php?page=audit_log','Audit log','eye','audit_log')
              .$link('index.php?page=api_keys','API keys','key','api_keys')
              .$link('index.php?page=sending_domains','Sending domains','mail','sending_domains')
              .$link('index.php?page=service_tests','Service tests','check','service_tests');
        }
        $nav.='<span class="sd-user">'.e($u['email']).' ('.e($u['role']??'member').')</span>'
          .'<form method="post" action="index.php?page=logout">'.csrf_field()
          .'<button type="submit" class="btn-ghost">Log out</button></form>'.$toggle;
    } else {
        $nav=$link('index.php?page=verify','Verify a signed PDF','shield','verify')
          .$link('index.php?page=login','Log in','key','login').$toggle;
    }
    $logo=setting('logo_name')
        ? '<img src="index.php?page=logo" alt="">'
        : seal_svg(32);
    // Brand override: only restyle when an admin actually set a colour;
    // --on-brand follows luminance so pale brands keep readable text.
    $brand=brand_color(); $brandCss='';
    if (setting('brand_color')!=='' && strcasecmp($brand,'#c82027')!==0) {
        $r=hexdec(substr($brand,1,2))/255; $g=hexdec(substr($brand,3,2))/255; $b=hexdec(substr($brand,5,2))/255;
        $lum=0.2126*$r+0.7152*$g+0.0722*$b;
        $brandCss='<style>:root{--brand:'.$brand.';--accent:'.$brand
          .';--on-brand:'.($lum>0.6?'#1f1b16':'#fff').'}</style>';
    }
    if (!headers_sent()) { header('X-Content-Type-Options: nosniff'); header('Referrer-Policy: no-referrer'); header('X-Frame-Options: SAMEORIGIN');
        header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; object-src 'self' blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'");
        header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
        header('Cross-Origin-Opener-Policy: same-origin-allow-popups'); }
    $favicon='data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 512 512%27%3E%3Crect x=%2736%27 y=%2736%27 width=%27440%27 height=%27440%27 rx=%27110%27 fill=%27%23C82027%27/%3E%3Cg fill=%27none%27 stroke=%27white%27 stroke-linecap=%27round%27%3E%3Cpath d=%27M170 140 V372%27 stroke-width=%2748%27/%3E%3Cpath d=%27M342 140 V372%27 stroke-width=%2748%27/%3E%3Cpath d=%27M170 278 C240 314 312 300 394 202%27 stroke-width=%2742%27/%3E%3C/g%3E%3C/svg%3E';
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
       .'<link rel="icon" href="'.$favicon.'">'
       .'<title>'.e($title).' - '.e(org_name()).'</title><link rel="stylesheet" href="theme.css">'
       .'<script>try{var t=localStorage.getItem("sd-theme");if(t)document.documentElement.dataset.theme=t;}catch(e){}</script>'
       .$brandCss.'</head><body>'
       .'<a class="sd-skip" href="#main">Skip to content</a>'
       .'<header class="sd-header"><a class="sd-brand" href="index.php">'.$logo.'<span>'.e(org_name()).'</span></a>'
       .'<nav class="sd-nav" aria-label="Main">'.$nav.'</nav></header>'
       .$flashes.'<main id="main">'.$body.'</main>'
       .'<footer class="sd-footer"><p>Simple electronic signatures for everyday agreements. Not a qualified/PAdES trusted seal; not legal advice.'
       .(setting('support_email')?' Support: '.e(setting('support_email')):'').'</p>'
       .'<nav aria-label="Legal"><a href="index.php?page=terms">Terms</a><a href="index.php?page=privacy">Privacy</a>'
       .'<a href="index.php?page=electronic_signatures">Electronic signatures</a><a href="index.php?page=accessibility">Accessibility</a>'
       .'<a href="index.php?page=signer_privacy">Signer privacy</a><a href="index.php?page=contact">Contact</a></nav></footer>'
       // Doherty feedback: instant loading state on submit, no dialogues.
       // Capture-phase listener runs before page handlers; never blocks submit.
       .'<script>(function(){var b=document.getElementById("theme-toggle");'
       .'if(b){b.setAttribute("aria-pressed",document.documentElement.dataset.theme==="dark"?"true":"false");'
       .'b.onclick=function(){var d=document.documentElement,t=d.dataset.theme==="dark"?"light":"dark";d.dataset.theme=t;'
       .'try{localStorage.setItem("sd-theme",t)}catch(e){}this.setAttribute("aria-pressed",t==="dark"?"true":"false")};}'
       .'document.addEventListener("submit",function(ev){var f=ev.target;if(!f||f.dataset.loading)return;'
       .'var btn=ev.submitter||f.querySelector("button:not([type=button])");'
       .'setTimeout(function(){if(ev.defaultPrevented)return;f.dataset.loading="1";'
       .'if(btn){btn.classList.add("is-loading");btn.setAttribute("aria-busy","true");}},0);},true);})();</script>'
       .'</body></html>';
}
function require_login(): void { if(!current_user()){header('Location: index.php?page=login');exit;} }
function require_admin(): void { require_login(); if(!is_admin()){http_response_code(403);layout('Forbidden','<h1>Admins only</h1>');exit;} }
function user_count(): int { return (int)db()->query('SELECT COUNT(*) c FROM users')->fetch()['c']; }
function remember_links(int $envId, array $links): void { foreach($links as $email=>$link) $_SESSION['links'][$envId][$email]=$link; }
function links_flash(array $links): void { foreach($links as $email=>$link) flash('Signing link for '.$email.': '.$link); }
function storage_file(?string $name): ?string { if(!$name) return null; $f=storage_dir().'/'.basename($name); return is_file($f)?$f:null; }
function send_pdf_file(?string $name, bool $inline=false): void {
    $f=storage_file($name); if(!$f){http_response_code(404);exit('Not found');}
    header('Content-Type: application/pdf'); header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'none'; sandbox");
    header('Content-Disposition: '.($inline?'inline':'attachment').'; filename="'.basename((string)$name).'"');
    readfile($f); exit;
}
function form_token_field(): string { $t=bin2hex(random_bytes(16)); $_SESSION['form_tokens'][$t]=time();
    if(count($_SESSION['form_tokens'])>20) $_SESSION['form_tokens']=array_slice($_SESSION['form_tokens'],-20,null,true);
    return '<input type="hidden" name="form_token" value="'.$t.'">'; }
function form_token_valid(): bool { $t=(string)($_POST['form_token']??''); return $t===''||isset($_SESSION['form_tokens'][$t]); }
function form_token_consume(): void { unset($_SESSION['form_tokens'][(string)($_POST['form_token']??'')]); }
function gate_failures(int $envId,string $event,string $email,int $mins=15): int {
    $st=db()->prepare('SELECT COUNT(*) c FROM audit WHERE envelope_id=? AND event=? AND detail=? AND created_at>=?');
    $st->execute([$envId,$event,$email,gmdate('Y-m-d H:i:s',time()-$mins*60)]); return (int)$st->fetch()['c'];
}
function clear_auth_session(): void { unset($_SESSION['csrf'],$_SESSION['unlocked'],$_SESSION['otp_ok'],$_SESSION['pending_2fa'],$_SESSION['links'],$_SESSION['copy_links']); }

if ($page==='setup') {
    if (user_count()>0){header('Location: index.php?page=login');exit;}
    $err='';
    if ($_SERVER['REQUEST_METHOD']==='POST') {
        csrf_check();
        $email=strtolower(trim((string)($_POST['email']??''))); $pass=(string)($_POST['password']??'');
        $org=trim((string)($_POST['org_name']??''));
        if (!filter_var($email,FILTER_VALIDATE_EMAIL)||strlen($pass)<10) $err='Enter a valid email and a password of at least 10 characters.';
        else {
            $ins=db()->prepare("INSERT INTO users (email,pass_hash,created_at,role,name) SELECT ?,?,?,'admin',? WHERE NOT EXISTS (SELECT 1 FROM users)");
            $ins->execute([$email,password_hash($pass,PASSWORD_DEFAULT),now(),trim((string)($_POST['name']??''))]);
            if($ins->rowCount()<1){header('Location: index.php?page=login');exit;}
            if($org!=='') set_setting('org_name',$org);
            clear_auth_session(); $_SESSION['uid']=(int)db()->lastInsertId(); session_regenerate_id(true); v6_register_current_session((int)$_SESSION['uid']);
            flash('Admin account created.'); header('Location: index.php'); exit;
        }
    }
    layout('Set up','<h1>First-time setup</h1>'.($err?'<div class="err">'.e($err).'</div>':'')
        .'<form method="post">'.csrf_field()
        .'<label>Organisation name<input name="org_name" placeholder="Acme Pty Ltd"></label>'
        .'<label>Your name<input name="name"></label>'
        .'<label>Admin email<input name="email" type="email" required></label>'
        .'<label>Password (10+ characters)<input name="password" type="password" required minlength="10"></label>'
        .'<button>Create admin account</button></form>');
    exit;
}
if ($page==='login') {
    if (user_count()===0){header('Location: index.php?page=setup');exit;}
    $err='';
    if ($_SERVER['REQUEST_METHOD']==='POST') {
        csrf_check();
        $cfgAll=cfg(); if((!empty($cfgAll['oidc_disable_password'])&&!empty($cfgAll['oidc_issuer']))||(!empty($cfgAll['saml_disable_password'])&&!empty($cfgAll['saml_idp_entity_id']))){ $err='Password login is disabled; use SSO.'; goto login_render; }
        $st=db()->prepare('SELECT * FROM users WHERE LOWER(email)=LOWER(?)'); $st->execute([trim((string)($_POST['email']??''))]); $u=$st->fetch();
        if ($u && password_verify((string)($_POST['password']??''),$u['pass_hash'])
            && !empty($u['locked_until']) && $u['locked_until']>=now()) { $err='Account temporarily locked after failed logins. Try again later.'; }
        elseif ($u && password_verify((string)($_POST['password']??''),$u['pass_hash']) && !empty($u['disabled'])) { $err='This account has been disabled by an administrator.'; }
        elseif ($u && password_verify((string)($_POST['password']??''),$u['pass_hash'])) {
            if(!empty($u['totp_enabled'])){ $_SESSION['pending_2fa']=(int)$u['id']; header('Location: index.php?page=two_step'); exit; }
            db()->prepare('UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?')->execute([$u['id']]);
            clear_auth_session(); $_SESSION['uid']=(int)$u['id']; $_SESSION['last_activity']=time(); session_regenerate_id(true); v6_register_current_session((int)$u['id']); header('Location: index.php'); exit;
        } else { if(!$u) password_verify((string)($_POST['password']??''),'$2y$10$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG'); $err='Wrong email or password.';
            if($u){ $fails=(int)($u['failed_logins']??0)+1;
                db()->prepare('UPDATE users SET failed_logins=?, locked_until=? WHERE id=?')
                  ->execute([$fails,$fails>=5?gmdate('Y-m-d H:i:s',time()+900):null,$u['id']]); } }
    }
    login_render:
    $cfgAll=cfg(); $ssoOn=!empty($cfgAll['oidc_issuer'])&&!empty($cfgAll['oidc_client_id']);
    $samlOn=!empty($cfgAll['saml_idp_entity_id'])&&!empty($cfgAll['saml_idp_sso_url']);
    $pwOff=($ssoOn&&!empty($cfgAll['oidc_disable_password']))||($samlOn&&!empty($cfgAll['saml_disable_password']));
    layout('Log in','<h1>Log in</h1>'.($err?'<div class="err">'.e($err).'</div>':'')
        .($ssoOn?'<p><a href="index.php?page=oidc_login"><button type="button" class="btn-secondary">Sign in with SSO</button></a></p>':'')
        .($samlOn?'<p><a href="index.php?page=saml_login"><button type="button" class="btn-secondary">Sign in with SAML SSO</button></a></p>':'')
        .($pwOff?'<p class="muted">Password login is disabled; use SSO.</p>'
        :'<form method="post">'.csrf_field().'<label>Email<input name="email" type="email" required></label>'
        .'<label>Password<input name="password" type="password" required></label><button>Log in</button></form>'));
    exit;
}
if ($page==='logout'){
    if($_SERVER['REQUEST_METHOD']==='POST'){csrf_check();try{v6_session_revoke_by_session_id(db(),session_id());}catch(Throwable $ex){}session_destroy();header('Location: index.php?page=login');exit;}
    layout('Log out','<h1>Log out</h1><form method="post">'.csrf_field().'<button class="btn-ghost">Log out</button></form>');exit;
}
if ($page==='logo') {
    $f=storage_file(setting('logo_name'));
    $mime=$f&&function_exists('mime_content_type')?mime_content_type($f):'';
    if($f && in_array($mime,['image/png','image/jpeg','image/gif','image/webp'],true)){
        header('Content-Type: '.$mime); header('X-Content-Type-Options: nosniff');
        header("Content-Security-Policy: default-src 'none'; sandbox"); readfile($f);
    } else http_response_code(404);
    exit;
}
if ($page==='verify') {
    $result=''; $hash=strtolower(trim((string)($_REQUEST['hash']??'')));
    $sealNote='';
    if ($_SERVER['REQUEST_METHOD']==='POST') csrf_check();
    if ($_SERVER['REQUEST_METHOD']==='POST' && !empty($_FILES['pdf']['tmp_name']) && is_string($_FILES['pdf']['tmp_name'])
        && is_uploaded_file($_FILES['pdf']['tmp_name']) && (int)($_FILES['pdf']['size']??0)<=(int)cfg()['max_upload_mb']*1024*1024) { $hash=hash_file('sha256',$_FILES['pdf']['tmp_name']);
        try{ require_once __DIR__.'/seal.php'; require_once __DIR__.'/v5_pades_lt.php'; $sv=hankosign_pades_lt_verify_file($_FILES['pdf']['tmp_name']);
            if(($sv['signature_count']??0)>0){ $who=''; foreach($sv['signatures']??[] as $sg){ $subj=is_array($sg['signer_subject']??null)?($sg['signer_subject']['CN']??json_encode($sg['signer_subject'])):(string)($sg['signer_subject']??'unknown'); $who.='<br>Signer certificate: '.e((string)$subj).(!empty($sg['self_signed'])?' (self-signed: identity NOT verified by any authority)':'').(!empty($sg['chain_trusted'])?' (chain matches configured CA bundle)':''); } $sealNote='<div class="'.(!empty($sv['valid'])?'flash':'err').'">PAdES seal: '.(!empty($sv['valid'])?'cryptographically valid':'INVALID / tampered').' ('.(int)$sv['signature_count'].' signature(s)).'.$who.(!empty($sv['level'])?'<br>PAdES level: '.e((string)$sv['level']).' (evidence structure; trust depends on the certificate chain).':'').'<br>Cryptographic validity proves the file was not changed after sealing; it does not prove who sealed it unless the certificate chains to a trusted authority.</div>'; }
        }catch(Throwable $ex){}
    }
    if ($hash!=='') {
        if (!preg_match('/^[0-9a-f]{64}$/',$hash)) $result='<div class="err">That is not a SHA-256 hash.</div>';
        else {
            $st=db()->prepare('SELECT * FROM envelopes WHERE signed_sha256=? OR cert_sha256=? OR sha256=?');
            $st->execute([$hash,$hash,$hash]); $env=$st->fetch();
            if ($env) {
                $kind=$hash===$env['signed_sha256']?'signed PDF':($hash===$env['cert_sha256']?'audit certificate':'original PDF');
                $chain=audit_chain_ok((int)$env['id'])?'audit chain intact':'AUDIT CHAIN BROKEN';
                $result='<div class="flash">Match: this is the '.e($kind).' for envelope #'.(int)$env['id'].' "'.e($env['title']).'" (status '.e($env['status']).', '.$chain.').<br>SHA-256: '.e($hash).'</div>';
            } else $result='<div class="err">No match. This file is not a document this site produced, or it has been changed since signing.<br>SHA-256: '.e($hash).'</div>';
        }
    }
    layout('Verify','<h1>Verify a signed PDF</h1>'.$result.$sealNote
        .'<form method="post" enctype="multipart/form-data">'.csrf_field()
        .'<label>Upload the PDF<input type="file" name="pdf" accept="application/pdf"></label>'
        .'<label>or paste its SHA-256<input name="hash" pattern="[0-9a-fA-F]{64}"></label>'
        .'<button>Verify</button></form><p class="muted">The file is hashed on the server and not kept.</p>');
    exit;
}
if ($page==='copy_download') {
    $token=(string)($_GET['token']??'');
    $st=db()->prepare('SELECT cr.*, e.title, e.status, e.signed_name, e.cert_name FROM copy_recipients cr JOIN envelopes e ON e.id=cr.envelope_id WHERE cr.token_hash=?');
    $st->execute([hash('sha256',$token)]); $cr=$st->fetch();
    if(!$cr || (!empty($cr['token_expires']) && $cr['token_expires']<now())){layout('Copy','<h1>Link not valid or expired</h1>');exit;}
    if(in_array($_GET['kind']??'',['signed','cert'],true)){
        $name=$_GET['kind']==='cert'?$cr['cert_name']:$cr['signed_name'];
        if($cr['status']!=='completed'||!$name){http_response_code(404);exit('Not ready');}
        send_pdf_file($name);
    }
    layout('Completed copy','<h1>Completed copy: '.e($cr['title']).'</h1>'
        .'<p><a href="index.php?page=copy_download&kind=signed&token='.e($token).'">Download signed PDF</a> &middot; '
        .'<a href="index.php?page=copy_download&kind=cert&token='.e($token).'">Download audit certificate</a></p>');
    exit;
}

if ($page==='backup') {
    require_admin();
    require_once __DIR__.'/v5_backup_sms.php';
    $cloudMsg='';
    if ($_SERVER['REQUEST_METHOD']==='POST') {
        csrf_check(); $act=(string)($_POST['action']??'export');
        if ($act==='export') { require_once __DIR__.'/v4_features.php'; backup_export(); exit; }
        try {
            if ($act==='cloud_upload') { $r=v5_backup_upload(cfg()); $cloudMsg='Cloud backup uploaded: '.e($r['key']??'').' ('.(int)($r['size']??0).' bytes).'; }
            elseif ($act==='cloud_list') { $rows=v5_backup_list(cfg()); $cloudMsg='Cloud backups: '.e(implode(', ',array_map(fn($x)=>($x['key']??'').' ('.($x['size']??0).' bytes)',$rows))?:'none'); }
            elseif ($act==='cloud_prune') { $r=v5_backup_prune(max(1,(int)cfg()['backup_keep']),cfg()); $cloudMsg='Pruned '.count($r['deleted']??[]).' old cloud backup(s).'; }
            elseif ($act==='cloud_restore_dry' || $act==='cloud_restore') {
                $key=trim((string)($_POST['backup_key']??''));
                $staging=storage_dir().'/restore-'.gmdate('YmdHis');
                $r=v5_backup_restore(['key'=>$key],$staging,cfg(),['dry_run'=>$act==='cloud_restore_dry','overwrite'=>false]);
                $cloudMsg=($act==='cloud_restore_dry'?'Restore dry-run OK. Files: ':'Restored to staging folder '.e($staging).'. Files: ')
                    .e(implode(', ',array_map(fn($x)=>is_array($x)?($x['name']??''): (string)$x, $r['files']??[])))
                    .(!empty($r['conflicts'])?' Conflicts: '.e(json_encode($r['conflicts'])):'');
            } else $cloudMsg='Unknown backup action.';
        } catch (Throwable $ex) { $cloudMsg='Cloud backup failed: '.e($ex->getMessage()); }
    }
    $st=v5_feature_status(cfg());
    layout('Backup','<h1>Backup export</h1>'.($cloudMsg?'<div class="flash">'.$cloudMsg.'</div>':'')
      .'<p>Download a ZIP with the database (SQLite installs), stored PDFs and a manifest with SHA-256 hashes. config.php is not included because it contains secrets; keep your own copy. MySQL installs: also dump the database with your host tools.</p>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="export"><button>Download backup ZIP</button></form>'
      .'<h2>Cloud backup (S3-compatible / WebDAV)</h2><p>Status: '.(!empty($st['backup']['enabled'])?'enabled ('.e((string)cfg()['backup_driver']).')':'not configured: '.e((string)($st['backup']['reason']??''))).'. Encrypted archive; config/secrets excluded; restore goes to a staging folder, never over the live install.</p>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="cloud_upload"><button class="btn-secondary">Upload cloud backup now</button></form>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="cloud_list"><button class="btn-secondary">List cloud backups</button></form>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="cloud_prune"><button class="btn-secondary">Prune old cloud backups</button></form>'
      .'<form method="post">'.csrf_field().'<label>Backup key<input name="backup_key" required></label>'
      .'<button name="action" value="cloud_restore_dry" class="btn-secondary">Restore dry-run</button> <button name="action" value="cloud_restore" class="btn-secondary">Restore to staging</button></form>');
    exit;
}
if ($page==='thumb') {
    $env=get_envelope((int)($_GET['env']??0));
    if(!$env||!can_access($env)){http_response_code(404);exit('Not found');}
    $docs=v5doc_list_documents(db(),(int)$env['id']);
    if(!$docs) $docs=[['stored_name'=>$env['stored_name'],'original_name'=>$env['original_name'],'sha256'=>$env['sha256'],'page_count'=>0]];
    $doc=$docs[max(0,min(count($docs)-1,(int)($_GET['doc']??0)))] ?? null;
    if(!$doc||!storage_file($doc['stored_name'])){http_response_code(404);exit('Not found');}
    $t=v5doc_thumbnail_for_pdf(storage_path($doc['stored_name']),['title'=>$doc['original_name'],'sha256'=>$doc['sha256'],'page_count'=>(int)($doc['page_count']??0)]);
    v5doc_thumbnail_serve($t['name']); exit;
}
if ($page==='saml_metadata' || $page==='saml_login' || $page==='saml_acs') {
    require_once __DIR__.'/v5_saml.php';
    if (!SamlSp::configured(cfg())) { http_response_code(404); layout('SAML','<h1>SAML SSO is not configured</h1>'); exit; }
    $saml=SamlSp::fromAppConfig(cfg());
    if ($page==='saml_metadata') { header('Content-Type: application/samlmetadata+xml'); echo $saml->metadata(); exit; }
    if ($page==='saml_login') {
        $req=$saml->authnRequestUrl();
        $_SESSION['saml']=['id'=>$req['id'],'relay_state'=>$req['relay_state']];
        header('Location: '.$req['url']); exit;
    }
    // ACS: cross-site POST from IdP; signature + RelayState are the auth, no CSRF token.
    $saml->setReplayPdo(db());
    try {
        $identity=$saml->handleAcs($_POST,$_SESSION['saml']['id']??null,$_SESSION['saml']['relay_state']??null);
        unset($_SESSION['saml']);
        $result=saml_link_or_create_user(db(),$identity,['idp_entity_id'=>$saml->idpEntityId()]);
        system_audit('saml_login',(string)($identity['email']??$identity['name_id']??''),(string)($identity['email']??''));
        clear_auth_session();
        if (!empty($result['requires_totp'])) { $_SESSION['pending_2fa']=(int)$result['user']['id']; session_regenerate_id(true); header('Location: index.php?page=two_step'); exit; }
        $_SESSION['uid']=(int)$result['user']['id']; $_SESSION['last_activity']=time(); session_regenerate_id(true); csrf_rotate(); v6_register_current_session((int)$result['user']['id']);
        header('Location: index.php'); exit;
    } catch (Throwable $ex) {
        unset($_SESSION['saml']);
        system_audit('saml_login_failed',$ex->getMessage());
        layout('SAML sign-in failed','<h1>SAML sign-in failed</h1><p>Your identity provider response could not be verified. Ask your administrator to check the SAML configuration.</p><p><a href="index.php?page=login">Back to log in</a></p>'); exit;
    }
}
if ($page==='idv_webhook') {
    require_once __DIR__.'/v5_backup_sms.php';
    $raw=(string)file_get_contents('php://input');
    $sig=(string)($_SERVER['HTTP_X_SIGNATURE']??$_SERVER['HTTP_X_WEBHOOK_SIGNATURE']??'');
    try {
        $r=(new V5VerificationService(cfg(),db()))->idvWebhook($raw,$sig);
        http_response_code(!empty($r['ok'])?200:409);
        header('Content-Type: application/json'); echo json_encode(['ok'=>!empty($r['ok']),'reason'=>$r['reason']??null]); exit;
    } catch (Throwable $ex) {
        http_response_code(str_contains($ex->getMessage(),'signature')?401:400);
        header('Content-Type: application/json'); echo json_encode(['ok'=>false,'error'=>'verification webhook rejected']); exit;
    }
}
if ($page==='idv_return') {
    layout('Identity verification','<h1>Identity verification</h1><p>Return to your signing link. Verification completes only when the provider confirms it to this site; this page alone does not verify you.</p>'); exit;
}
$v3_scope='public'; require __DIR__ . '/v3_pages.php';
/* signing (public, token) */
if ($page==='sign' || $page==='sign_download' || $page==='sign_original') {
    $token=(string)($_GET['token']??'');
    $st=db()->prepare('SELECT s.*, e.title, e.status AS env_status, e.require_otp, e.expires_at AS env_expires, e.original_name, e.stored_name, e.signed_name, e.cert_name FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE s.token_hash=?');
    $st->execute([hash('sha256',$token)]); $signer=$st->fetch();
    if(!$signer){layout('Sign','<h1>Link not valid</h1><p>This signing link is invalid or has been replaced. Ask the sender for a new one.</p>');exit;}
    $envId=(int)$signer['envelope_id'];
    $idOk=(empty($signer['access_code_hash']) || !empty($_SESSION['unlocked'][$signer['id']]))
        && (empty($signer['require_otp']) || !empty($_SESSION['otp_ok'][$signer['id']]));
    if($page==='sign_original'){
        $gateOk = $idOk && (($signer['status']==='signed' && in_array($signer['env_status'],['sent','completed'],true))
            || ($signer['status']==='pending' && $signer['env_status']==='sent'
            && !($signer['token_expires'] && $signer['token_expires']<now())
            && !($signer['env_expires'] && $signer['env_expires']<now())
            && (int)$signer['ord']===active_group($envId)));
        if(!$gateOk){http_response_code(403);exit('Complete the signing checks first');}
        $docs=v5doc_list_documents(db(),$envId);
        $docIdx=max(0,(int)($_GET['doc']??0));
        send_pdf_file($docs[$docIdx]['stored_name']??$signer['stored_name'],true);
    }
    if($page==='sign_download'){
        $kind=$_GET['kind']??'signed';
        $name=$kind==='cert'?$signer['cert_name']:$signer['signed_name'];
        if(!$idOk){http_response_code(403);exit('Complete the signing checks first');}
        if($signer['status']!=='signed'||$signer['env_status']!=='completed'||!$name){http_response_code(404);exit('Not ready');}
        send_pdf_file($name);
    }
    if($signer['status']==='pending'){
        if($signer['env_status']!=='sent'){
            layout('Closed','<h1>This envelope is '.e($signer['env_status']).'</h1><p>It can no longer be signed.</p>');exit;
        }
        if(($signer['token_expires'] && $signer['token_expires']<now()) || ($signer['env_expires'] && $signer['env_expires']<now())){
            layout('Expired','<h1>Link expired</h1><p>Ask the sender for a new signing link.</p>');exit;
        }
        $active=active_group($envId);
        if($active===null || (int)$signer['ord']!==$active){
            layout('Waiting','<h1>Not your turn yet</h1><p>An earlier signing group must sign first. You will be notified.</p>');exit;
        }
    } elseif(!in_array($signer['status'],['signed','declined'],true)){
        layout('Closed','<h1>This signing link is closed</h1><p>It can no longer be signed.</p>');exit;
    }
    // identity gates: access code, then OTP
    $err='';
    $action=(string)($_POST['action']??'');
    if(!empty($signer['access_code_hash']) && empty($_SESSION['unlocked'][$signer['id']])){
        if($_SERVER['REQUEST_METHOD']==='POST' && $action==='unlock'){
            csrf_check();
            if(gate_failures($envId,'access_code_failed',$signer['email'])>=10){ $err='Too many wrong access codes. Try again in 15 minutes.'; }
            elseif(hash_equals($signer['access_code_hash'],hash('sha256',trim((string)($_POST['access_code']??''))))){
                $_SESSION['unlocked'][$signer['id']]=1; audit($envId,'access_code_ok',$signer['email']);
                header('Location: index.php?page=sign&token='.urlencode($token));exit;
            }
            elseif(!$err){ $err='Wrong access code.'; audit($envId,'access_code_failed',$signer['email']); }
        }
        layout('Access code','<h1>Access code required</h1><p>The sender set an access code for "'.e($signer['title']).'".</p>'
            .($err?'<div class="err">'.e($err).'</div>':'')
            .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="unlock">'
            .'<label>Access code<input name="access_code" required></label><button>Continue</button></form>');
        exit;
    }
    if(!empty($signer['require_otp']) && empty($_SESSION['otp_ok'][$signer['id']])){
        if($_SERVER['REQUEST_METHOD']==='POST' && $action==='otp_verify'){
            csrf_check();
            $code=trim((string)($_POST['otp']??''));
            if(gate_failures($envId,'otp_failed',$signer['email'])>=10){ $err='Too many wrong codes. Try again in 15 minutes.'; }
            elseif($signer['otp_hash'] && $signer['otp_expires']>=now() && hash_equals($signer['otp_hash'],hash('sha256',$code))){
                db()->prepare('UPDATE signers SET otp_hash=NULL, otp_expires=NULL WHERE id=?')->execute([$signer['id']]);
                $_SESSION['otp_ok'][$signer['id']]=1; audit($envId,'otp_ok',$signer['email']);
                header('Location: index.php?page=sign&token='.urlencode($token));exit;
            } else { $err='Wrong or expired one-time code.'; audit($envId,'otp_failed',$signer['email']); }
        } elseif(($_SERVER['REQUEST_METHOD']==='GET' && (empty($signer['otp_hash']) || $signer['otp_expires']<now())) || $action==='otp_resend'){
            if($action==='otp_resend') csrf_check();
            if(!empty($signer['otp_hash']) && $signer['otp_expires']>gmdate('Y-m-d H:i:s',time()+840)){
                $err='A code was just emailed. Wait a minute before resending.';
            } elseif(gate_failures($envId,'otp_emailed',$signer['email'],60)>=5){
                $err='Too many codes emailed. Try again later.';
            } else {
            $code=str_pad((string)random_int(0,999999),6,'0',STR_PAD_LEFT);
            db()->prepare('UPDATE signers SET otp_hash=?, otp_expires=? WHERE id=?')
                ->execute([hash('sha256',$code),gmdate('Y-m-d H:i:s',time()+900),$signer['id']]);
            $sent=send_mail($signer['email'],'Your signing code: '.$signer['title'],
                "Hello {$signer['name']},\n\nYour one-time code to sign \"{$signer['title']}\" is: $code\nIt expires in 15 minutes.\n");
            audit($envId,$sent?'otp_emailed':'otp_send_failed',$signer['email']);
            if(!$sent) $err='We could not email your code. Ask the sender to check email settings.';
            }
        }
        layout('One-time code','<h1>Check your email</h1><p>We emailed a 6-digit code to '.e($signer['email']).'.</p>'
            .($err?'<div class="err">'.e($err).'</div>':'')
            .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="otp_verify">'
            .'<label>One-time code<input name="otp" inputmode="numeric" required></label><button>Continue</button></form>'
            .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="otp_resend"><button class="btn-secondary">Resend code</button></form>');
        exit;
    }
    if($signer['status']==='pending' && (!empty(cfg()['require_sms']) || !empty(cfg()['require_idv']))) {
        require_once __DIR__.'/v5_backup_sms.php';
        $svc=new V5VerificationService(cfg(),db());
        $signerKey='signer:'.(int)$signer['id'];
        $smsOk=empty(cfg()['require_sms']) || !empty($_SESSION['sms_ok'][$signer['id']]);
        $idvOk=true;
        if (!empty(cfg()['require_idv'])) { try { $idvOk=$svc->idvIsVerified($signerKey); } catch (Throwable $ex) { $idvOk=false; } }
        if (!$smsOk || !$idvOk) {
            $gateErr='';
            if ($_SERVER['REQUEST_METHOD']==='POST' && in_array($action,['sms_send','sms_verify','idv_start'],true)) {
                csrf_check();
                try {
                    if ($action==='sms_send') {
                        $phone=trim((string)($_POST['phone']??($signer['phone']??'')));
                        $_SESSION['sms_phone'][$signer['id']]=$phone;
                        $svc->smsSend($signerKey,$phone,ip());
                        $gateErr='Code sent by SMS. Enter it below.';
                    } elseif ($action==='sms_verify') {
                        $phone=(string)($_SESSION['sms_phone'][$signer['id']]??($signer['phone']??''));
                        $r=$svc->smsVerify($signerKey,$phone,(string)($_POST['sms_code']??''));
                        if (!empty($r['ok'])) { $_SESSION['sms_ok'][$signer['id']]=1; audit($envId,'sms_verified',$signer['email']); header('Location: index.php?page=sign&token='.urlencode($token)); exit; }
                        $gateErr='That code could not be verified.';
                    } elseif ($action==='idv_start') {
                        $r=$svc->idvCreate($signerKey,(string)$signer['name'],(string)$signer['email']);
                        $_SESSION['idv_session'][$signer['id']]=$r['session_id']??null;
                        if (!empty($r['redirect_url'])) { header('Location: '.$r['redirect_url']); exit; }
                        $gateErr='Identity verification could not be started.';
                    }
                } catch (Throwable $ex) { $gateErr='Verification is unavailable right now. Ask the sender to check verification settings.'; error_log('HankoSign verification gate: '.$ex->getMessage()); }
            }
            $body='<h1>Verify before signing</h1><p>"'.e($signer['title']).'" requires extra verification.</p>'
                .($gateErr?'<div class="err">'.e($gateErr).'</div>':'');
            if (!$smsOk) $body.='<h2>SMS code</h2><form method="post">'.csrf_field().'<input type="hidden" name="action" value="sms_send">'
                .'<label>Mobile number (international format)<input name="phone" type="tel" value="'.e($signer['phone']??'').'" required></label><button>Send SMS code</button></form>'
                .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="sms_verify">'
                .'<label>SMS code<input name="sms_code" inputmode="numeric" required></label><button>Verify code</button></form>';
            if (!$idvOk) $body.='<h2>Identity verification</h2><p>Complete identity verification with the provider, then return to this link.</p>'
                .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="idv_start"><button>Start identity verification</button></form>';
            layout('Verify before signing',$body); exit;
        }
    }
    if($signer['status']==='signed'){
        $dl=$signer['env_status']==='completed'
            ?'<div class="sd-actions"><a class="btn" href="index.php?page=sign_download&kind=signed&token='.e($token).'">'.icon('download').'Download signed PDF</a><a class="btn btn-secondary" href="index.php?page=sign_download&kind=cert&token='.e($token).'">Download audit certificate</a></div>'
            :'<p>Waiting for the other signers.</p>';
        layout('Signed','<div class="sd-stamp">'.seal_svg(72).'<div><h1>Thank you, '.e($signer['name']).'</h1><p>You have signed "'.e($signer['title']).'".</p>'.$dl.'</div></div>');exit;
    }
    if($signer['status']==='declined'){layout('Declined','<h1>You declined this document</h1><p>Reason: '.e($signer['decline_reason']??'').'</p>');exit;}
    $st=db()->prepare('SELECT * FROM fields WHERE signer_id=? ORDER BY id');$st->execute([$signer['id']]);$fields=$st->fetchAll();
    if($_SERVER['REQUEST_METHOD']==='POST' && ($signer['kind']??'signer')==='approver' && !in_array($action,['approve','decline'],true)) $err='Approvers approve or decline; they do not sign fields.';
    if($_SERVER['REQUEST_METHOD']==='POST' && ($signer['kind']??'signer')!=='approver' && in_array($action,['approve','unlock','otp_verify','otp_resend'],true)) $err='Unknown action.';
    if($_SERVER['REQUEST_METHOD']==='POST' && $action==='approve' && ($signer['kind']??'signer')==='approver'){
        csrf_check();
        $g=v5_guard_mutation('signer','approve',['envelope_status'=>$signer['env_status'],'signer_status'=>$signer['status'],'role'=>'approver','token_live'=>true,'is_active_step'=>true]);
        if(!$g['ok']) $err=$g['message'];
        if(setting('part11_mode')==='1'){
            $cu=current_user();
            if(!$cu || strtolower($cu['email'])!==strtolower($signer['email']) || empty($cu['identity_confirmed']))
                $err='Part 11 mode: sign in with your own identity-confirmed account matching the signer email.';
            elseif(!password_verify((string)($_POST['part11_password']??''),$cu['pass_hash']))
                $err='Part 11 mode: re-enter your account password to sign.';
            elseif(!in_array($_POST['meaning']??'',['approval','review','responsibility','authorship'],true))
                $err='Part 11 mode: choose the meaning of your signature.';
        }
        if(!$err && empty($_POST['consent'])){ $err='Please tick the consent box.'; }
        if(!$err) {
            $upd=db()->prepare("UPDATE signers SET status='signed', signed_at=?, ip=?, ua=?, sig_type='approved', sig_text=?, consent_at=?, meaning=? WHERE id=? AND status='pending'");
            $upd->execute([now(),ip(),ua(),$signer['name'],now(),setting('part11_mode')==='1'?($_POST['meaning']??null):null,$signer['id']]);
            if($upd->rowCount()<1){header('Location: index.php?page=sign&token='.urlencode($token));exit;}
            audit($envId,'approved',$signer['name'].' <'.$signer['email'].'> (approver, group '.$signer['ord'].')');
            maybe_complete($envId);
            header('Location: index.php?page=sign&token='.urlencode($token));exit;
        }
    }
    if($_SERVER['REQUEST_METHOD']==='POST' && $action==='decline'){
        csrf_check();
        $g=v5_guard_mutation('envelope','decline',['status'=>$signer['env_status']]);
        if(!$g['ok']){ layout('Closed','<h1>'.e($g['message']).'</h1>'); exit; }
        $reason=substr(trim((string)($_POST['decline_reason']??'')),0,1000);
        $upd=db()->prepare("UPDATE signers SET status='declined', decline_reason=? WHERE id=? AND status='pending'");
        $upd->execute([$reason,$signer['id']]);
        if($upd->rowCount()<1){header('Location: index.php?page=sign&token='.urlencode($token));exit;}
        db()->prepare("UPDATE envelopes SET status='declined' WHERE id=? AND status='sent'")->execute([$envId]);
        audit($envId,'declined',$signer['name'].' <'.$signer['email'].'>: '.$reason);
        require_once __DIR__.'/email_templates.php';
        $envRow=get_envelope($envId);
        $cst=db()->prepare('SELECT name,email FROM users WHERE id=?'); $cst->execute([$envRow['created_by']]); $creator=$cst->fetch();
        if($creator){ $tpl=email_tpl_decline_notification(['title'=>$envRow['title'],'sender_name'=>$creator['name']?:'there','signer_name'=>$signer['name'],'reason'=>$reason,'product'=>org_name(),'envelope_url'=>app_url().'/index.php?page=envelope&id='.$envId]);
            send_mail($creator['email'],$tpl['subject'],$tpl['body']); }
        webhook_notify(get_envelope($envId),'envelope.declined');
        header('Location: index.php?page=sign&token='.urlencode($token));exit;
    }
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        if(setting('part11_mode')==='1'){
            $cu=current_user();
            if(!$cu || strtolower($cu['email'])!==strtolower($signer['email']) || empty($cu['identity_confirmed']))
                $err='Part 11 mode: sign in with your own identity-confirmed account matching the signer email.';
            elseif(!password_verify((string)($_POST['part11_password']??''),$cu['pass_hash']))
                $err='Part 11 mode: re-enter your account password to sign.';
            elseif(!in_array($_POST['meaning']??'',['approval','review','responsibility','authorship'],true))
                $err='Part 11 mode: choose the meaning of your signature.';
        }
        if(!$err && empty($_POST['consent'])) $err='Please tick the consent box.';
        $sigText=substr(trim((string)($_POST['sig_text']??'')),0,255);
        $sigPng=(string)($_POST['sig_png']??'');
        $hasSigField=false; foreach($fields as $f) if($f['type']==='signature') $hasSigField=true;
        if(!$err && $hasSigField && $sigText==='' && strpos($sigPng,'data:image/png;base64,')!==0) $err='Type your name as your signature, or draw it.';
        $values=[];
        if(!$err) foreach($fields as $f){
            if($f['type']==='signature') continue;
            $val=trim((string)($_POST['field_'.$f['id']]??''));
            if($f['type']==='checkbox') $val=!empty($_POST['field_'.$f['id']])?'1':'0';
            if($f['type']==='date' && $val==='' && !empty($f['required'])) $val=gmdate('Y-m-d');
            if($f['type']==='name' && $val==='') $val=$signer['name'];
            if($f['type']==='initials' && $val===''){
                $parts=preg_split('/\s+/',$signer['name']); $val='';
                foreach($parts as $pt) if($pt!=='') $val.=strtoupper($pt[0]).'.';
            }
            if(!empty($f['required']) && $f['type']==='checkbox' && $val!=='1'){ $err='Please complete: '.$f['label']; break; }
            if(!empty($f['required']) && $f['type']!=='checkbox' && $val===''){ $err='Please complete: '.$f['label']; break; }
            if(strlen($val)>2000){ $err=$f['label'].' is too long.'; break; }
            if($f['type']==='date' && $val!=='' && !preg_match('/^\d{4}-\d{2}-\d{2}$/',$val)){ $err=$f['label'].' must be a date.'; break; }
            if($f['type']==='number' && $val!=='' && !is_numeric($val)){ $err=$f['label'].' must be a number.'; break; }
            if(in_array($f['type'],['dropdown','radio'],true) && $val!==''){
                $opts=array_map('trim',explode(',',(string)($f['options']??'')));
                if($opts && !in_array($val,$opts,true)){ $err='Choose a valid option for '.$f['label'].'.'; break; }
            }
            $values[$f['id']]=$val;
        }
        if(!$err){
            $sigFile=null;$sigType='typed';
            if($sigPng!==''){
                $raw=strpos($sigPng,'data:image/png;base64,')===0?base64_decode(substr($sigPng,22),true):false;
                if($raw===false || strlen($raw)<=100 || strlen($raw)>=2000000 || substr($raw,0,8)!=="\x89PNG\r\n\x1a\n"){
                    layout('Sign','<ol class="sd-steps"><li class="is-done"><span class="sd-step-n">'.icon('check').'</span>Review</li><li aria-current="step"><span class="sd-step-n">2</span>Sign</li><li><span class="sd-step-n">3</span>Done</li></ol><h1>Sign: '.e($signer['title']).'</h1><div class="err">That drawn signature could not be read. Clear it and draw again, or type your name.</div><p><a href="index.php?page=sign&token='.e($token).'">Back to signing</a></p>');exit;
                }
                $sigFile='sig-'.$signer['id'].'-'.bin2hex(random_bytes(6)).'.png';
                file_put_contents(storage_dir().'/'.$sigFile,$raw);$sigType='drawn';
                if($sigText==='') $sigText=$signer['name'];
            }
            if($sigText==='') $sigText=$signer['name'];
            $upd=db()->prepare("UPDATE signers SET status='signed', signed_at=?, ip=?, ua=?, sig_type=?, sig_text=?, sig_file=?, meaning=?, consent_at=? WHERE id=? AND status='pending'");
            $upd->execute([now(),ip(),ua(),$sigType,$sigText,$sigFile,setting('part11_mode')==='1'?($_POST['meaning']??null):null,now(),$signer['id']]);
            if($upd->rowCount()<1){ if($sigFile) @unlink(storage_dir().'/'.$sigFile);
                header('Location: index.php?page=sign&token='.urlencode($token));exit; }
            foreach($values as $fid=>$val) db()->prepare('UPDATE fields SET value=? WHERE id=? AND signer_id=?')->execute([$val,$fid,$signer['id']]);
            audit($envId,'consent',$signer['name'].' <'.$signer['email'].'> agreed to electronic records');
            audit($envId,'signed',$signer['name'].' <'.$signer['email'].'> ('.$sigType.', group '.$signer['ord'].')');
            maybe_complete($envId);
            header('Location: index.php?page=sign&token='.urlencode($token));exit;
        }
    } else {
        if(empty($signer['viewed_at'])){ db()->prepare('UPDATE signers SET viewed_at=? WHERE id=?')->execute([now(),$signer['id']]);
            audit($envId,'viewed',$signer['name'].' <'.$signer['email'].'>'); }
    }
    $inputs='';
    foreach($fields as $f){
        if($f['type']==='signature') continue;
        $req=!empty($f['required'])?' required':'';
        $label=e($f['label']).' (document '.((int)($f['doc_index']??0)+1).', page '.(int)$f['page'].')'.(!empty($f['required'])?' *':'');
        if($f['type']==='checkbox'){
            $inputs.='<label class="check"><input type="checkbox" name="field_'.(int)$f['id'].'" value="1"> '.$label.'</label><br>';
        } elseif($f['type']==='dropdown'){
            $inputs.='<label>'.$label.'<select name="field_'.(int)$f['id'].'"'.$req.'><option value="">Choose...</option>';
            foreach(array_map('trim',explode(',',(string)($f['options']??''))) as $o) if($o!=='') $inputs.='<option value="'.e($o).'">'.e($o).'</option>';
            $inputs.='</select></label>';
        } elseif($f['type']==='radio'){
            $inputs.='<p>'.$label.'<br>';
            foreach(array_map('trim',explode(',',(string)($f['options']??''))) as $o) if($o!=='')
                $inputs.='<label class="radio"><input type="radio" name="field_'.(int)$f['id'].'" value="'.e($o).'"'.$req.'> '.e($o).'</label>';
            $inputs.='</p>';
        } else {
            $type=$f['type']==='date'?'date':($f['type']==='number'?'number':'text');
            $step=$f['type']==='number'?' step="any"':'';
            $inputs.='<label>'.$label.'<input type="'.$type.'"'.$step.' name="field_'.(int)$f['id'].'"'.$req.'></label>';
        }
    }
    if(($signer['kind']??'signer')==='approver'){
        layout('Approve','<h1>Approve: '.e($signer['title']).'</h1><p>Hello '.e($signer['name']).', you are an approver for this document.</p>'
        .($err?'<div class="err">'.e($err).'</div>':'')
        .'<p><a href="index.php?page=sign_original&token='.e($token).'" target="_blank">Open the document (PDF)</a></p>'
        .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="approve">'
        .(setting('part11_mode')==='1'
            ? '<p><strong>Part 11 mode:</strong> sign in with your own identity-confirmed account first.</p>'
              .'<label>Re-enter your account password<input type="password" name="part11_password" required></label>'
              .'<label>Meaning of signature<select name="meaning" required><option value="">Choose...</option><option value="approval">Approval</option><option value="review">Review</option><option value="responsibility">Responsibility</option><option value="authorship">Authorship</option></select></label>' : '')
        .'<label class="check"><input type="checkbox" name="consent" value="1"> I agree to use electronic records and approve this document.</label>'
        .'<div class="sd-sign-bar"><button>'.icon('check').'Approve document</button></div></form>'
        .'<hr><h2>Decline</h2><form method="post">'.csrf_field().'<input type="hidden" name="action" value="decline">'
        .'<label>Reason (optional)<input name="decline_reason"></label><button class="btn-danger">Decline</button></form>');exit;
    }
    layout('Sign','<ol class="sd-steps"><li class="is-done"><span class="sd-step-n">'.icon('check').'</span>Review</li><li aria-current="step"><span class="sd-step-n">2</span>Sign</li><li><span class="sd-step-n">3</span>Done</li></ol><h1>Sign: '.e($signer['title']).'</h1><p>Hello '.e($signer['name']).', please review the document, then sign below. No account needed.</p>'
        .($err?'<div class="err">'.e($err).'</div>':'')
        .'<p>'.implode(' &middot; ',array_map(fn($d)=>'<a href="index.php?page=sign_original&doc='.(int)$d['doc_index'].'&token='.e($token).'" target="_blank">Open '.e($d['original_name']).' (PDF)</a>', v5doc_list_documents(db(),$envId) ?: [['doc_index'=>0,'original_name'=>$signer['original_name']]])).'</p>'
        .'<form method="post" id="signform">'.csrf_field().$inputs
        .'<label>Type your full name as your signature<input name="sig_text" placeholder="'.e($signer['name']).'"></label>'
        .'<p>or draw your signature:</p><canvas id="pad" width="700" height="160"></canvas>'
        .'<p><button type="button" id="clear" class="btn-secondary">Clear drawing</button></p><input type="hidden" name="sig_png" id="sig_png">'
        .(setting('part11_mode')==='1'
            ? '<p><strong>Part 11 mode:</strong> sign in with your own identity-confirmed account first.</p>'
              .'<label>Re-enter your account password<input type="password" name="part11_password" required></label>'
              .'<label>Meaning of signature<select name="meaning" required><option value="">Choose...</option><option value="approval">Approval</option><option value="review">Review</option><option value="responsibility">Responsibility</option><option value="authorship">Authorship</option></select></label>' : '')
        .'<label class="check"><input type="checkbox" name="consent" value="1"> I agree to use electronic records and signatures for this document.</label>'
        .'<div class="sd-sign-bar"><button>'.icon('pen').'Sign document</button></div></form>'
        .(!empty(cfg()['provider'])?'<p><a href="index.php?page=provider_start&token='.e($token).'">Sign with provider (qualified signature)</a></p>':'')
        .'<hr><h2>Decline</h2><form method="post">'.csrf_field().'<input type="hidden" name="action" value="decline">'
        .'<label>Reason (optional)<input name="decline_reason"></label><button class="btn-danger">Decline to sign</button></form>'
        .'<script>const c=document.getElementById("pad"),x=c.getContext("2d");let d=false,dirty=false;'
        .'x.lineWidth=2.5;x.lineCap="round";function pos(e){const r=c.getBoundingClientRect();return[(e.clientX-r.left)*c.width/r.width,(e.clientY-r.top)*c.height/r.height]}'
        .'c.addEventListener("pointerdown",e=>{d=true;dirty=true;const[a,b]=pos(e);x.beginPath();x.moveTo(a,b)});'
        .'c.addEventListener("pointermove",e=>{if(!d)return;const[a,b]=pos(e);x.lineTo(a,b);x.stroke()});'
        .'addEventListener("pointerup",()=>d=false);'
        .'document.getElementById("clear").onclick=()=>{x.clearRect(0,0,c.width,c.height);dirty=false};'
        .'document.getElementById("signform").onsubmit=()=>{if(dirty)document.getElementById("sig_png").value=c.toDataURL("image/png")};</script>');
    exit;
}

/* admin / member */
require_login();
function validate_pdf_upload(array $file): string {
    if(($file['error']??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_OK || empty($file['tmp_name']) || !is_string($file['tmp_name'])
        || !is_uploaded_file($file['tmp_name'])) return 'Upload a PDF.';
    if((int)($file['size']??0)>(int)cfg()['max_upload_mb']*1024*1024) return 'PDF is too large (max '.cfg()['max_upload_mb'].' MB).';
    $head=file_get_contents($file['tmp_name'],false,null,0,5);
    $mime=function_exists('mime_content_type')?mime_content_type($file['tmp_name']):'';
    if($head!=='%PDF-'||($mime&&strpos($mime,'pdf')===false)) return 'That file is not a PDF.';
    return pdf_structure_error($file['tmp_name']);
}
function collect_upload_documents(): array {
    // Returns [docs, error]. Accepts pdf (single or multiple) + documents[] extra files.
    $files=[];
    foreach (['pdf','documents'] as $key) {
        $f=$_FILES[$key]??null; if(!$f) continue;
        if (is_array($f['name']??null)) {
            foreach ($f['name'] as $i=>$name) if (($f['error'][$i]??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_NO_FILE)
                $files[]=['name'=>$name,'tmp_name'=>$f['tmp_name'][$i],'error'=>$f['error'][$i],'size'=>$f['size'][$i]];
        } elseif (($f['error']??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_NO_FILE) $files[]=$f;
    }
    if (!$files) return [[],'Upload a PDF or Word .docx document.'];
    if (count($files)>10) return [[],'Too many documents (10 max).'];
    $docs=[]; $storedPaths=[];
    foreach ($files as $i=>$file) {
        $orig=basename((string)($file['name']??'document'));
        $ext=strtolower(pathinfo($orig,PATHINFO_EXTENSION));
        if (($file['error']??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_OK || empty($file['tmp_name']) || !is_uploaded_file($file['tmp_name']))
            { foreach($storedPaths as $sp) @unlink($sp); return [[],'Upload failed for '.$orig.'.']; }
        if ((int)($file['size']??0)>(int)cfg()['max_upload_mb']*1024*1024)
            { foreach($storedPaths as $sp) @unlink($sp); return [[],$orig.' is too large (max '.cfg()['max_upload_mb'].' MB).']; }
        $stored='doc-'.bin2hex(random_bytes(10)).'.pdf'; $dest=storage_dir().'/'.$stored;
        if ($ext==='docx' || $ext==='doc' || $ext==='docm') {
            $rej=v5doc_word_rejection($file['tmp_name'],$orig);
            if ($rej!=='') { foreach($storedPaths as $sp) @unlink($sp); return [[],$rej]; }
            try { $res=v5doc_convert_docx_to_pdf($file['tmp_name'],$dest,['original_name'=>$orig,'max_bytes'=>(int)cfg()['max_upload_mb']*1048576]); }
            catch (Throwable $ex) { foreach($storedPaths as $sp) @unlink($sp); @unlink($dest); return [[],'Could not convert '.$orig.': '.$ex->getMessage()]; }
            $kind='docx';
        } else {
            $e2=validate_pdf_upload($file);
            if ($e2!=='') { foreach($storedPaths as $sp) @unlink($sp); return [[],$orig.': '.$e2]; }
            if (!move_uploaded_file($file['tmp_name'],$dest)) { foreach($storedPaths as $sp) @unlink($sp); return [[],'Could not save the upload. Check storage folder permissions.']; }
            $kind='pdf';
        }
        $storedPaths[]=$dest;
        $docs[]=['doc_index'=>$i,'stored_name'=>$stored,'original_name'=>$orig,'sha256'=>hash_file('sha256',$dest),
                 'page_count'=>v5doc_pdf_page_count($dest),'source_kind'=>$kind];
    }
    $err=v5doc_validate_documents($docs);
    if ($err!=='') { foreach($storedPaths as $sp) @unlink($sp); return [[],$err]; }
    return [$docs,''];
}
if($page==='new'){
    $err='';
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $title=trim((string)($_POST['title']??''));
        $signers=parse_signers((string)($_POST['signers']??''));
        $fields=parse_fields((string)($_POST['fields']??''));
        $file=$_FILES['pdf']??[];
        $copyRecips=parse_copy_recipients((string)($_POST['copy_recipients']??''));
        $copyLines=count(array_filter(array_map('trim',explode("\n",(string)($_POST['copy_recipients']??'')))));
        $fieldLines=count(array_filter(array_map('trim',explode("\n",(string)($_POST['fields']??'')))));
        if(!form_token_valid()) $err='This form was already submitted. Check the dashboard before creating another envelope.';
        elseif($title===''||!$signers) $err='Give a title and at least one signer.';
        elseif(strlen($title)>255) $err='Title is too long (255 characters max).';
        elseif(count($signers)>50) $err='Too many signers (50 max).';
        elseif($copyLines!==count($copyRecips)) $err='A copy recipient line is invalid. Use: Name | email';
        elseif($fieldLines && $fieldLines!==count($fields)) $err='A field line is invalid. Use: signer#; type; label; page; x%; y%; required; options; doc#';
        else {
            $seen=[];
            foreach($signers as $s){
                if(!filter_var($s['email'],FILTER_VALIDATE_EMAIL)){$err='Bad signer email: '.$s['email'];break;}
                if(isset($seen[strtolower($s['email'])])){$err='Duplicate signer email: '.$s['email'];break;}
                $seen[strtolower($s['email'])]=1;
            }
            if(!$err) foreach($fields as $f){
                if((int)$f['signer']<1||(int)$f['signer']>count($signers)){$err='Field "'.($f['label']??'').'" points at signer #'.$f['signer'].', but there are '.count($signers).' signer(s).';break;}
                if(!in_array($f['type'],FIELD_TYPES,true)){$err='Unknown field type: '.$f['type'];break;}
            }
        }
        if(!$err){
            [$docs,$docErr]=collect_upload_documents();
            if($docErr) $err=$docErr;
            elseif($ferr=v5doc_validate_fields_for_documents($fields,$docs)) { $err=$ferr; foreach($docs as $d) @unlink(storage_path($d['stored_name'])); }
            else{
                $stored=$docs[0]['stored_name'];
                if(!$fields) $fields=[['signer'=>1,'type'=>'signature','label'=>'Signature','page'=>1,'x'=>10,'y'=>78,'required'=>true],
                                       ['signer'=>1,'type'=>'date','label'=>'Date','page'=>1,'x'=>60,'y'=>78,'required'=>true]];
                $envId=create_envelope_record((int)current_user()['id'],$title,$stored,$docs[0]['original_name'],$signers,$fields,['documents'=>$docs,
                    'deadline_days'=>(int)($_POST['deadline_days']??30),'reminder_days'=>max(0,min(30,(int)($_POST['reminder_days']??0))),
                    'require_otp'=>!empty($_POST['require_otp']),'draft'=>!empty($_POST['draft']),
                    'copy_recipients'=>$copyRecips,'team_id'=>((int)($_POST['team_id']??0)>0&&in_array((int)$_POST['team_id'],array_map(fn($t)=>(int)$t['id'],is_admin()?db()->query('SELECT id FROM teams')->fetchAll():user_teams((int)current_user()['id'])),true))?(int)$_POST['team_id']:null]);
                form_token_consume();
                if(empty($_POST['draft'])){
                    $links=activate_group($envId); remember_links($envId,$links);
                    flash('Envelope sent to group '.(active_group($envId)??'-').'. If email is not configured, copy the signing links from the envelope page.');
                } else flash('Draft saved. Send it from the envelope page when ready.');
                header('Location: index.php?page=envelope&id='.$envId);exit;
            }
        }
    }
    layout('New envelope','<h1>New envelope</h1>'.($err?'<div class="err">'.e($err).'</div>':'')
      .'<form method="post" enctype="multipart/form-data">'.csrf_field().form_token_field()
      .'<label>Title<input name="title" required maxlength="255" placeholder="Consulting agreement"></label>'
      .'<label>Document (PDF or Word .docx)<input type="file" name="pdf" id="pdf" accept="application/pdf,.docx" required></label>'
      .'<label>Extra documents (optional, PDF or .docx, up to 9 more)<input type="file" name="documents[]" accept="application/pdf,.docx" multiple></label>'
      .'<div class="preview" id="preview" style="display:none"><embed id="embed" type="application/pdf"><div class="overlay" id="overlay" title="Click to place a field"></div></div>'
      .'<p class="muted">Click the preview to add a signature field at that spot (page 1).</p>'
      .'<label>Signers, one per line: group | Name | email | role | access code | kind signer/approver (optional). Same group = sign in any order (parallel). Later groups wait (sequential).'
      .'<textarea name="signers" rows="4" required placeholder="1 | Jane Smith | jane@example.com | Client&#10;1 | Bob Lee | bob@example.com | Witness&#10;2 | Acme Ltd | sign@acme.example | Company"></textarea></label>'
      .'<label>Fields, one per line: signer#; type; label; page; x%; y%; required 1/0; options (dropdown/radio, comma separated); doc# (optional, for multi-document). Types: signature, initials, date, name, text, number, checkbox, dropdown, radio.'
      .'<textarea name="fields" id="fields" rows="6">1; signature; Signature; 1; 10; 78; 1;'."\n".'1; date; Date; 1; 60; 78; 1;</textarea></label>'
      .'<label>Copy recipients (get the completed copy), one per line: Name | email<textarea name="copy_recipients" rows="2"></textarea></label>'
      .'<label>Team (team members can see this envelope)<select name="team_id"><option value="0">No team</option>'
      .implode('',array_map(fn($t)=>'<option value="'.(int)$t['id'].'">'.e($t['name']).'</option>', is_admin()?db()->query('SELECT * FROM teams ORDER BY name')->fetchAll():user_teams((int)current_user()['id'])))
      .'</select></label>'
      .'<label>Deadline (days, 3-90)<input type="number" name="deadline_days" value="30" min="3" max="90"></label>'
      .'<label>Remind every (days, 0 = never)<input type="number" name="reminder_days" value="0" min="0" max="30"></label>'
      .'<label class="check"><input type="checkbox" name="require_otp" value="1"> Require emailed one-time code</label><br>'
      .'<label class="check"><input type="checkbox" name="draft" value="1"> Save as draft (do not send yet)</label>'
      .'<p><button>Create envelope</button></p></form>'
      .'<script>const pdf=document.getElementById("pdf");pdf.onchange=()=>{if(pdf.files[0]){document.getElementById("embed").src=URL.createObjectURL(pdf.files[0]);document.getElementById("preview").style.display="block"}};'
      .'document.getElementById("overlay").onclick=e=>{const r=e.currentTarget.getBoundingClientRect();const x=Math.round((e.clientX-r.left)/r.width*100),y=Math.round((e.clientY-r.top)/r.height*100);const f=document.getElementById("fields");f.value+="\n1; signature; Signature; 1; "+x+"; "+y+"; 1;";};</script>');
    exit;
}
if($page==='envelope'){
    $id=(int)($_GET['id']??0);
    $env=get_envelope($id);
    if(!$env||!can_access($env)){layout('Not found','<h1>Envelope not found</h1>');exit;}
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check(); $action=(string)($_POST['action']??'');
        if($action==='new_link'||$action==='reminder'){
            $sid=(int)($_POST['signer_id']??0);
            $st=db()->prepare('SELECT * FROM signers WHERE id=? AND envelope_id=?');$st->execute([$sid,$id]);$s=$st->fetch();
            if($s&&$s['status']==='pending'&&$env['status']==='sent'&&!($env['expires_at']&&$env['expires_at']<now())){
                $token=issue_token($sid);
                db()->prepare('UPDATE signers SET last_reminded_at=? WHERE id=?')->execute([now(),$sid]);
                $sent=notify_signer($env,$s,$token);
                audit($id,$action==='reminder'?'reminded_manual':'new_link',$s['email']);
                remember_links($id,[$s['email']=>sign_link($token)]);
                flash($sent?'Link emailed to '.$s['email'].'.':'Signing link for '.$s['name'].': '.sign_link($token));
            }
        } elseif($action==='correct_email'){
            $sid=(int)($_POST['signer_id']??0); $email=trim((string)($_POST['email']??''));
            $st=db()->prepare('SELECT * FROM signers WHERE id=? AND envelope_id=?');$st->execute([$sid,$id]);$s=$st->fetch();
            $g=v5_guard_mutation('envelope','correct_email',['status'=>$env['status'],'allow_php_legacy'=>true]);
            if(!$g['ok']){ flash($g['message']); }
            elseif(!$s||$s['status']!=='pending'){ flash('Signer not found or already acted.'); }
            elseif(filter_var($email,FILTER_VALIDATE_EMAIL)){
                db()->prepare("UPDATE signers SET email=?, otp_hash=NULL, otp_expires=NULL WHERE id=? AND envelope_id=? AND status='pending'")->execute([$email,$sid,$id]);
                $s['email']=$email;
                audit($id,'email_corrected',$s['name'].' -> '.$email);
                if($env['status']==='sent'&&!($env['expires_at']&&$env['expires_at']<now())&&(int)$s['ord']===active_group($id)){
                    $token=issue_token($sid); $sent=notify_signer($env,$s,$token);
                    remember_links($id,[$email=>sign_link($token)]);
                    flash($sent?'Corrected and emailed to '.$email.'. Old link no longer works.':'Corrected. New signing link for '.$email.': '.sign_link($token).' Old link no longer works.');
                } else { if(!empty($s['token_hash'])) issue_token($sid); flash('Email corrected to '.$email.'.'); }
            } else flash('That email is not valid.');
        } elseif($action==='void'){
            $g=v5_guard_mutation('envelope','void',['status'=>$env['status'],'allow_php_legacy'=>true]);
            if(!$g['ok']) flash($g['message']);
            elseif(in_array($env['status'],['sent','draft'],true)){
                $upd=db()->prepare("UPDATE envelopes SET status='voided' WHERE id=? AND status IN ('sent','draft')"); $upd->execute([$id]);
                if($upd->rowCount()<1){flash('Envelope already changed state.');header('Location: index.php?page=envelope&id='.$id);exit;}
                audit($id,'voided',current_user()['email']);
                webhook_notify(get_envelope($id),'envelope.voided');
                flash('Envelope voided. Signing links no longer work.');
            } else flash('Cannot void an envelope that is '.$env['status'].'.');
        } elseif($action==='send_draft'){
            $g=v5_guard_mutation('envelope','send',['status'=>$env['status']]);
            if(!$g['ok']) flash($g['message']);
            elseif($env['status']==='draft'){
                $deadline=max(3,min(90,(int)$env['deadline_days']));
                $upd=db()->prepare("UPDATE envelopes SET status='sent', expires_at=? WHERE id=? AND status='draft'");
                $upd->execute([gmdate('Y-m-d H:i:s',time()+$deadline*86400),$id]);
                if($upd->rowCount()<1){flash('Envelope already changed state.');header('Location: index.php?page=envelope&id='.$id);exit;}
                audit($id,'sent',current_user()['email']);
                $links=activate_group($id); remember_links($id,$links); links_flash($links);
                flash('Draft sent.');
            } else flash('Cannot send an envelope that is '.$env['status'].'. Only drafts can be sent.');
        } elseif($action==='copy_draft'){
            if(!storage_file($env['stored_name'])){flash('Original PDF file is missing; cannot copy.');header('Location: index.php?page=envelope&id='.$id);exit;}
            $srcDocs=v5doc_list_documents(db(),$id) ?: [['stored_name'=>$env['stored_name'],'original_name'=>$env['original_name'],'sha256'=>$env['sha256'],'source_kind'=>'pdf','page_count'=>0]];
            $newDocs=[];
            foreach($srcDocs as $d){ if(!storage_file($d['stored_name'])){flash('A document file is missing; cannot copy.');header('Location: index.php?page=envelope&id='.$id);exit;}
                $ns='doc-'.bin2hex(random_bytes(10)).'.pdf'; copy(storage_file($d['stored_name']),storage_dir().'/'.$ns);
                $newDocs[]=['doc_index'=>(int)($d['doc_index']??count($newDocs)),'stored_name'=>$ns,'original_name'=>$d['original_name'],'sha256'=>$d['sha256'],'source_kind'=>$d['source_kind']??'pdf','page_count'=>(int)($d['page_count']??0)]; }
            $newStored=$newDocs[0]['stored_name'];
            $signers=[]; foreach(get_signers($id) as $i=>$s) $signers[]=['name'=>$s['name'],'email'=>$s['email'],'group'=>(int)$s['ord'],'role'=>$s['role_label'],'kind'=>$s['kind']??'signer','phone'=>$s['phone']??null];
            $signerIndex=[]; foreach(get_signers($id) as $i=>$s) $signerIndex[$s['id']]=$i+1;
            $st=db()->prepare('SELECT * FROM fields WHERE envelope_id=? ORDER BY id');$st->execute([$id]);$fields=[];
            foreach($st->fetchAll() as $f) $fields[]=['signer'=>$signerIndex[$f['signer_id']]??1,'type'=>$f['type'],'label'=>$f['label'],'page'=>(int)$f['page'],'x'=>(float)$f['x'],'y'=>(float)$f['y'],'required'=>(bool)$f['required'],'options'=>$f['options'],'doc_index'=>(int)($f['doc_index']??0)];
            $st=db()->prepare('SELECT * FROM copy_recipients WHERE envelope_id=?');$st->execute([$id]);$crs=$st->fetchAll();
            $newId=create_envelope_record((int)current_user()['id'],$env['title'].' (copy)',$newStored,$env['original_name'],$signers,$fields,
                ['documents'=>$newDocs,'draft'=>true,'deadline_days'=>(int)$env['deadline_days'],'reminder_days'=>(int)$env['reminder_days'],'require_otp'=>(bool)$env['require_otp'],'copy_recipients'=>$crs,'team_id'=>$env['team_id']??null]);
            audit($id,'copied','to draft #'.$newId);
            flash('Copied to a new draft.'); header('Location: index.php?page=envelope&id='.$newId);exit;
        } elseif($action==='delete_schedule'){
            if(!empty($env['deleted_at'])) flash('Deletion is already scheduled.');
            else { db()->prepare('UPDATE envelopes SET deleted_at=?, delete_after=? WHERE id=?')->execute([now(),gmdate('Y-m-d H:i:s',time()+14*86400),$id]);
                   audit($id,'deletion_scheduled',current_user()['email'].' (14 day grace)'); flash('Deletion scheduled in 14 days. You can cancel it before then.'); }
        } elseif($action==='delete_cancel'){
            if(empty($env['deleted_at'])) flash('No deletion is scheduled.');
            else { db()->prepare('UPDATE envelopes SET deleted_at=NULL, delete_after=NULL WHERE id=?')->execute([$id]);
            audit($id,'deletion_cancelled',current_user()['email']); flash('Scheduled deletion cancelled.'); }
        } elseif($action==='deadline'){
            $gr=v5_guard_mutation('envelope','deadline',['status'=>$env['status'],'allow_php_legacy'=>true]); $g=$gr['ok']?null:$gr['message'];
            if($g) flash($g); else { $d=max(3,min(90,(int)($_POST['deadline_days']??30)));
                db()->prepare('UPDATE envelopes SET deadline_days=?, expires_at=? WHERE id=?')->execute([$d,gmdate('Y-m-d H:i:s',time()+$d*86400),$id]);
                audit($id,'deadline_changed',$d.' days'); flash('Deadline updated to '.$d.' days from now.'); }
        } elseif($action==='reminders_set'){
            $gr=v5_guard_mutation('envelope','reminders_set',['status'=>$env['status'],'allow_php_legacy'=>true]); $g=$gr['ok']?null:$gr['message'];
            if($g) flash($g); else { $d=max(0,min(30,(int)($_POST['reminder_days']??0)));
                db()->prepare('UPDATE envelopes SET reminder_days=? WHERE id=?')->execute([$d,$id]);
                audit($id,'reminders_changed','every '.$d.' days'); flash('Reminders updated.'); }
        } elseif($action==='nudge_all'){
            if($env['status']!=='sent'||($env['expires_at']&&$env['expires_at']<now())) flash('Cannot remind signers of a '.$env['status'].' envelope.');
            else { $links=activate_group($id,true); remember_links($id,$links); links_flash($links);
                   audit($id,'nudged_all',current_user()['email']); flash('Reminders sent to everyone waiting.'); }
        } elseif($action==='download_token_create'){
            if($env['status']!=='completed') flash('Download links are available once the envelope is completed.');
            else { $tok=issue_download_token($id,current_user()['email']);
                   flash('Download link (14 days, renewable): '.app_url().'/index.php?page=download_token&token='.$tok); }
        } elseif($action==='save_template'){
            $name=trim((string)($_POST['template_name']??''))?:$env['title'];
            $roles=[];$signerIndex=[];
            foreach(get_signers($id) as $i=>$s){$roles[]=['name'=>$s['role_label']?:('Signer '.($i+1)),'group'=>(int)$s['ord'],'kind'=>$s['kind']??'signer'];$signerIndex[$s['id']]=$i+1;}
            $st=db()->prepare('SELECT * FROM fields WHERE envelope_id=? ORDER BY id');$st->execute([$id]);$fields=[];
            foreach($st->fetchAll() as $f) $fields[]=['signer'=>$signerIndex[$f['signer_id']]??1,'type'=>$f['type'],'label'=>$f['label'],'page'=>(int)$f['page'],'x'=>(float)$f['x'],'y'=>(float)$f['y'],'required'=>(bool)$f['required'],'options'=>$f['options']];
            if(!storage_file($env['stored_name'])){flash('Original PDF file is missing; cannot save template.');header('Location: index.php?page=envelope&id='.$id);exit;}
            $newStored='tpl-'.bin2hex(random_bytes(10)).'.pdf';
            copy(storage_file($env['stored_name']),storage_dir().'/'.$newStored);
            db()->prepare('INSERT INTO templates (name,created_by,original_name,stored_name,sha256,roles_json,fields_json,created_at) VALUES (?,?,?,?,?,?,?,?)')
                ->execute([$name,(int)current_user()['id'],$env['original_name'],$newStored,$env['sha256'],json_encode($roles),json_encode($fields),now()]);
            flash('Template saved: '.$name); header('Location: index.php?page=templates');exit;
        } else flash('Unknown action.');
        header('Location: index.php?page=envelope&id='.$id);exit;
    }
    $env=get_envelope($id); $signers=get_signers($id);
    $st=db()->prepare('SELECT * FROM copy_recipients WHERE envelope_id=?');$st->execute([$id]);$crs=$st->fetchAll();
    $st=db()->prepare('SELECT * FROM audit WHERE envelope_id=? ORDER BY id');$st->execute([$id]);$auditRows=$st->fetchAll();
    $waiting=waiting_on($id);
    $body='<h1>'.e($env['title']).'</h1><p>'.status_badge((string)$env['status']).' <span class="muted">Created '.e(human_date((string)$env['created_at']))
      .($env['expires_at']?' &middot; Expires '.e(human_date((string)$env['expires_at'])):'').'</span>'
      .'<br>Original: '.e($env['original_name']).' &middot; SHA-256 <code>'.e($env['sha256']).'</code></p>';
    $envDocs=v5doc_list_documents(db(),$id);
    if($envDocs){ $body.='<h2>Documents</h2><div class="sd-doc-figs">';
        foreach($envDocs as $d) $body.='<figure><img src="index.php?page=thumb&env='.$id.'&doc='.(int)$d['doc_index'].'" alt="" width="160"><figcaption>'.e($d['original_name']).'<br><span class="muted">'.(int)($d['page_count']??0).' page'.((int)($d['page_count']??0)===1?'':'s').' &middot; SHA-256 '.e(substr((string)$d['sha256'],0,16)).'...</span></figcaption></figure>';
        $body.='</div>'; }
    if($env['status']==='sent'&&$waiting) $body.='<div class="flash">Waiting on group '.(int)$waiting[0]['ord'].': '.e(implode(', ',array_map(fn($s)=>$s['name'].' <'.$s['email'].'>',$waiting))).'</div>';
    foreach(($_SESSION['links'][$id]??[]) as $email=>$link) $body.='<div class="flash">Signing link for '.e($email).': '.e($link).'</div>';
    foreach(($_SESSION['copy_links'][$id]??[]) as $email=>$link) $body.='<div class="flash">Completed-copy link for '.e($email).': '.e($link).'</div>';
    if($env['status']==='completed') $body.='<div class="sd-actions"><a class="btn" href="index.php?page=download&id='.$id.'&kind=signed">'.icon('download').'Download signed PDF</a><a class="btn btn-secondary" href="index.php?page=download&id='.$id.'&kind=cert">Download audit certificate</a></div><p class="muted">Signed SHA-256 <code>'.e($env['signed_sha256']).'</code></p>';
    $body.='<h2>Signers</h2><table><tr><th>Group</th><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Signed</th><th>Actions</th></tr>';
    foreach($signers as $s){
        $actions='';
        if($s['status']==='pending'&&$env['status']==='sent'){
            $actions.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="reminder"><input type="hidden" name="signer_id" value="'.(int)$s['id'].'"><button class="btn-ghost">Remind / new link</button></form> '
              .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="correct_email"><input type="hidden" name="signer_id" value="'.(int)$s['id'].'"><input name="email" type="email" placeholder="Correct email" required><button class="btn-secondary">Correct email and resend</button></form>';
        }
        $body.='<tr><td>'.(int)$s['ord'].'</td><td>'.e($s['name']).'</td><td>'.e($s['email']).'</td><td>'.e($s['role_label']??'').'</td><td>'.status_badge((string)$s['status'])
          .($s['decline_reason']?'<br><span class="muted">'.e($s['decline_reason']).'</span>':'').'</td><td>'.e($s['signed_at']??'-').'</td><td>'.$actions.'</td></tr>';
    }
    $body.='</table>';
    if($crs){$body.='<h2>Copy recipients</h2><ul>';foreach($crs as $cr)$body.='<li>'.e($cr['name']).' &lt;'.e($cr['email']).'&gt;'.($cr['notified_at']?' (notified '.e($cr['notified_at']).' UTC)':'').'</li>';$body.='</ul>';}
    $body.='<h2>Envelope actions</h2><div class="sd-actions">';
    if($env['status']==='draft') $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="send_draft"><button>Send draft</button></form> ';
    if(in_array($env['status'],['sent','draft'],true)) $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="void"><button class="btn-danger">Void envelope</button></form> ';
    $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="copy_draft"><button class="btn-secondary">Copy to new draft</button></form> '
      .'</div><form method="post">'.csrf_field().'<input type="hidden" name="action" value="save_template"><label>Template name<input name="template_name" value="'.e($env['title']).'"></label><button class="btn-secondary">Save as template</button></form>';
    $body.='<p><a href="index.php?page=review&id='.$id.'">Review</a>'
      .($env['status']==='draft'?' &middot; <a href="index.php?page=prepare&id='.$id.'">Prepare fields</a> &middot; <a href="index.php?page=signers_edit&id='.$id.'">Edit signers</a>':'')
      .' &middot; <a href="index.php?page=audit_export&id='.$id.'">Export audit CSV</a></p>';
    if(!empty($env['deleted_at'])) $body.='<div class="err">Deletion scheduled for '.e($env['delete_after']).' UTC. <form method="post">'.csrf_field().'<input type="hidden" name="action" value="delete_cancel"><button class="btn-secondary">Cancel deletion</button></form></div>';
    $body.='<h2>More actions</h2><div class="sd-actions">'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="nudge_all"><button class="btn-secondary">Remind everyone waiting</button></form> '
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="download_token_create"><button class="btn-secondary">Create download link</button></form> '
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="delete_schedule"><button class="btn-danger">Schedule deletion (14 day grace)</button></form></div>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="deadline"><label>New deadline (days from now, 3-90)<input type="number" name="deadline_days" value="'.(int)$env['deadline_days'].'" min="3" max="90"></label><button class="btn-secondary">Update deadline</button></form>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="reminders_set"><label>Remind every (days, 0=never)<input type="number" name="reminder_days" value="'.(int)$env['reminder_days'].'" min="0" max="30"></label><button class="btn-secondary">Update reminders</button></form>';
    $body.='<h2>Audit trail</h2><p class="muted">Hash chain: '.(audit_chain_ok($id)?'intact':'BROKEN').'</p><table><tr><th>When (UTC)</th><th>Event</th><th>Detail</th><th>IP</th></tr>';
    foreach($auditRows as $r) $body.='<tr><td>'.e($r['created_at']).'</td><td>'.e($r['event']).'</td><td>'.e($r['detail']).'</td><td>'.e($r['ip']).'</td></tr>';
    $body.='</table>';
    layout($env['title'],$body);exit;
}
if($page==='audit_export'){
    $id=(int)($_GET['id']??0); $env=get_envelope($id);
    if(!$env||!can_access($env)){http_response_code(404);exit('Not found');}
    header('Content-Type: text/csv'); header('Content-Disposition: attachment; filename="audit-'.$id.'.csv"');
    $out=fopen('php://output','w'); fputcsv($out,['created_at','event','detail','ip','prev_hash','hash']);
    $st=db()->prepare('SELECT * FROM audit WHERE envelope_id=? ORDER BY id'); $st->execute([$id]);
    foreach($st->fetchAll() as $r) fputcsv($out,array_map(fn($v)=>is_string($v)&&$v!==''&&str_contains("=+-@\t\r",$v[0])?"'".$v:$v,
        [$r['created_at'],$r['event'],$r['detail'],$r['ip'],$r['prev_hash'],$r['hash']]));
    fclose($out); exit;
}
if($page==='download'){
    $id=(int)($_GET['id']??0);$kind=$_GET['kind']??'signed';
    $env=get_envelope($id);
    if(!$env||!can_access($env)){http_response_code(404);exit('Not found');}
    if(!in_array($kind,['signed','cert','original'],true)){http_response_code(404);exit('Not found');}
    $name=$kind==='cert'?$env['cert_name']:($kind==='original'?$env['stored_name']:$env['signed_name']);
    send_pdf_file($name);
}

if($page==='template_send_many'){ $_GET['id']=$_GET['id']??0; $page='template_use'; }
if($page==='templates'||$page==='template_use'){
    if($page==='templates' && $_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        if(($_POST['action']??'')!=='delete_template'){header('Location: index.php?page=templates');exit;} $tid=(int)($_POST['template_id']??0);
        $st=db()->prepare('SELECT * FROM templates WHERE id=?');$st->execute([$tid]);$tpl=$st->fetch();
        if($tpl&&(is_admin()||(int)$tpl['created_by']===(int)current_user()['id'])){
            db()->prepare('DELETE FROM templates WHERE id=?')->execute([$tid]);
            system_audit('template_deleted',$tpl['name'],current_user()['email']); flash('Template deleted: '.$tpl['name']);
        } else flash('Template not found.');
        header('Location: index.php?page=templates');exit;
    }
    if($page==='template_use'){
        $tid=(int)($_GET['id']??0);
        $st=db()->prepare('SELECT * FROM templates WHERE id=?');$st->execute([$tid]);$tpl=$st->fetch();
        if(!$tpl||(!is_admin()&&(int)$tpl['created_by']!==(int)current_user()['id'])){layout('Not found','<h1>Template not found</h1>');exit;}
        $roles=json_decode($tpl['roles_json'],true)?:[]; $fields=json_decode($tpl['fields_json'],true)?:[];
        $err='';
        if($_SERVER['REQUEST_METHOD']==='POST'){
            csrf_check();
            if(!form_token_valid()){ flash('This form was already submitted. Check the dashboard before sending again.'); header('Location: index.php'); exit; }
            if(!storage_file($tpl['stored_name'])) $err='Template PDF file is missing.';
            $mode=(string)($_POST['mode']??'single');
            if($mode==='csv' && !$err){
                // Send to many: Title | Name | Email per row (first role; other roles use the fallback lines if given)
                $rows=array_filter(array_map('trim',explode("\n",(string)($_POST['csv']??''))));
                if(count($rows)>100){ flash('Send-to-many is limited to 100 rows at a time.'); header('Location: index.php?page=template_use&id='.$tid); exit; }
                $created=0;$skipped=0;$allLinks=[];
                foreach($rows as $row){
                    $p=array_map('trim',explode('|',$row));
                    if(count($p)<3||$p[0]===''||$p[1]===''||!filter_var($p[2],FILTER_VALIDATE_EMAIL)){ $skipped++; continue; }
                    $signers=[];
                    foreach($roles as $i=>$role){
                        if($i===0) $signers[]=['name'=>$p[1],'email'=>$p[2],'group'=>(int)($role['group']??1),'role'=>$role['name']??null,'kind'=>$role['kind']??'signer'];
                        else {
                            $fb=parse_signers((string)($_POST['fallback_signers']??''));
                            $f=$fb[$i-1]??['name'=>$role['name']??'Signer','email'=>''];
                            if(!filter_var($f['email'],FILTER_VALIDATE_EMAIL)){ $skipped++; continue 2; }
                            $signers[]=['name'=>$f['name'],'email'=>$f['email'],'group'=>(int)($role['group']??($i+1)),'role'=>$role['name']??null,'kind'=>$role['kind']??'signer'];
                        }
                    }
                    $stored='doc-'.bin2hex(random_bytes(10)).'.pdf';
                    copy(storage_file($tpl['stored_name']),storage_dir().'/'.$stored);
                    $envId=create_envelope_record((int)current_user()['id'],substr($p[0],0,255),$stored,$tpl['original_name'],$signers,$fields,
                        ['deadline_days'=>(int)($_POST['deadline_days']??30),'template_id'=>$tid]);
                    $links=activate_group($envId);remember_links($envId,$links);
                    foreach($links as $em=>$lk) $allLinks[]='Signing link for '.$em.': '.$lk;
                    $created++;
                }
                form_token_consume();
                flash('Send-to-many created '.$created.' envelope(s) from template '.$tpl['name'].'.'.($skipped?' Skipped '.$skipped.' invalid row(s).':''));
                foreach($allLinks as $lk) flash($lk);
                header('Location: index.php');exit;
            }
            $title=trim((string)($_POST['title']??''))?:$tpl['name'];
            $people=parse_signers((string)($_POST['signers']??''));
            if(!$err && count($people)!==count($roles)) $err='Fill in every role exactly ('.count($roles).' signer line(s) needed, '.count($people).' given).';
            else foreach($people as $s) if(!filter_var($s['email'],FILTER_VALIDATE_EMAIL)){$err='Bad email: '.$s['email'];break;}
            if(!$err){
                $signers=[];
                foreach($roles as $i=>$role) $signers[]=['name'=>$people[$i]['name'],'email'=>$people[$i]['email'],
                    'group'=>(int)($role['group']??($i+1)),'role'=>$role['name']??null,'access_code'=>$people[$i]['access_code']??null,'kind'=>$role['kind']??'signer'];
                $stored='doc-'.bin2hex(random_bytes(10)).'.pdf';
                copy(storage_file($tpl['stored_name']),storage_dir().'/'.$stored);
                $envId=create_envelope_record((int)current_user()['id'],$title,$stored,$tpl['original_name'],$signers,$fields,[
                    'deadline_days'=>(int)($_POST['deadline_days']??30),'reminder_days'=>max(0,min(30,(int)($_POST['reminder_days']??0))),
                    'require_otp'=>!empty($_POST['require_otp']),'template_id'=>$tid,
                    'copy_recipients'=>parse_copy_recipients((string)($_POST['copy_recipients']??''))]);
                form_token_consume();
                $links=activate_group($envId);remember_links($envId,$links);
                flash('Envelope created from template '.$tpl['name'].'.');
                header('Location: index.php?page=envelope&id='.$envId);exit;
            }
        }
        $roleLines='';
        foreach($roles as $i=>$role) $roleLines.='<p class="muted">Role '.($i+1).' (group '.(int)($role['group']??($i+1)).'): '.e($role['name']??'').'</p>';
        layout('Use template','<h1>Use template: '.e($tpl['name']).'</h1>'.($err?'<div class="err">'.e($err).'</div>':'').$roleLines
          .'<h2>Send to one</h2><form method="post">'.csrf_field().form_token_field().'<input type="hidden" name="mode" value="single">'
          .'<label>Title<input name="title" value="'.e($tpl['name']).'"></label>'
          .'<label>People, one line per role in order: Name | email (group is taken from the template)<textarea name="signers" rows="3" required></textarea></label>'
          .'<label>Copy recipients: Name | email<textarea name="copy_recipients" rows="2"></textarea></label>'
          .'<label>Deadline (days)<input type="number" name="deadline_days" value="30" min="3" max="90"></label>'
          .'<label>Remind every (days, 0=never)<input type="number" name="reminder_days" value="0" min="0" max="30"></label>'
          .'<label class="check"><input type="checkbox" name="require_otp" value="1"> Require emailed one-time code</label>'
          .'<p><button>Create and send</button></p></form>'
          .'<h2>Send to many (CSV-style)</h2><p class="muted">One envelope per row for the first role: Title | Name | Email</p>'
          .'<form method="post">'.csrf_field().form_token_field().'<input type="hidden" name="mode" value="csv">'
          .'<label>Rows<textarea name="csv" rows="4" placeholder="Agreement for Jane | Jane Smith | jane@example.com"></textarea></label>'
          .'<label>Other roles (if template has more than one), one line each: Name | email<textarea name="fallback_signers" rows="2"></textarea></label>'
          .'<label>Deadline (days)<input type="number" name="deadline_days" value="30" min="3" max="90"></label>'
          .'<p><button>Send to many</button></p></form>');
        exit;
    }
    $sql=is_admin()?'SELECT * FROM templates ORDER BY id DESC':'SELECT * FROM templates WHERE created_by=? ORDER BY id DESC';
    $st=db()->prepare($sql); $st->execute(is_admin()?[]:[current_user()['id']]); $tpls=$st->fetchAll();
    $body='<h1>Templates</h1><p class="muted">Save any envelope as a template from its envelope page, then reuse it here.</p>';
    if(!$tpls) $body.='<p>No templates yet.</p>';
    else{
        $body.='<table><tr><th>Name</th><th>Roles</th><th>Created (UTC)</th><th></th></tr>';
        foreach($tpls as $t){
            $roles=json_decode($t['roles_json'],true)?:[];
            $body.='<tr><td>'.e($t['name']).'</td><td>'.e(implode(', ',array_map(fn($r)=>($r['name']??'').' (group '.($r['group']??1).')',$roles))).'</td><td>'.e($t['created_at']).'</td>'
              .'<td><a href="index.php?page=template_use&id='.(int)$t['id'].'">Use template</a> <a href="index.php?page=template_send_many&id='.(int)$t['id'].'">Send to many</a> '
              .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="delete_template"><input type="hidden" name="template_id" value="'.(int)$t['id'].'"><button class="btn-danger">Delete template</button></form></td></tr>';
        }
        $body.='</table>';
    }
    layout('Templates',$body);exit;
}
if($page==='sending_domains'){
    require_admin();
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        try{ flash(v6_dkim_handle_admin_post(db())); }
        catch(Throwable $ex){ flash($ex->getMessage()); }
        header('Location: index.php?page=sending_domains'); exit;
    }
    layout('Sending domains', v6_dkim_admin_html(db())); exit;
}
if($page==='service_tests'){
    require_admin(); require_once __DIR__.'/v6_service_tests.php';
    $results=[];
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $service=(string)($_GET['service']??'');
        $results[$service]=v6_service_tests_run($service,cfg(),[
            'test_to'=>trim((string)($_POST['test_to']??'')),
            'send_test'=>!empty($_POST['send_test']),
            'metadata_xml'=>(string)($_POST['metadata_xml']??'')]);
        system_audit('service_test',$service.' '.($results[$service]['ok']?'pass':'fail'),current_user()['email']);
    }
    layout('Service tests', v6_service_tests_admin_html($results)); exit;
}
if($page==='sbom_download'){
    require_admin(); v6_sbom_handle_download((string)($_GET['format']??'cyclonedx')); exit;
}
if($page==='update_check'){
    require_admin(); $result=null;
    if($_SERVER['REQUEST_METHOD']==='POST'){ csrf_check(); $result=v6_update_check(); }
    layout('Updates','<h1>Updates</h1>'.v6_update_admin_html($result).v6_sbom_admin_html()); exit;
}
if($page==='webhook_secrets_migrate'){
    require_admin();
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        try{ $counts=v6_webhook_secrets_migrate(db());
            system_audit('webhook_secrets_migrated',json_encode($counts),current_user()['email']);
            flash('Webhook secrets encrypted at rest: '.json_encode($counts)); }
        catch(Throwable $ex){ flash('Migration failed: '.$ex->getMessage()); }
    }
    header('Location: index.php?page=settings'); exit;
}
if($page==='settings'){
    require_admin(); $err='';
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $color=trim((string)($_POST['brand_color']??'#c82027'));
        $support=trim((string)($_POST['support_email']??'')); $hook=trim((string)($_POST['webhook_url']??''));
        if(!preg_match('/^#[0-9a-fA-F]{6}$/',$color)) $err='Brand colour must look like #c82027.';
        elseif($support!==''&&!filter_var($support,FILTER_VALIDATE_EMAIL)) $err='Support email is not valid.';
        elseif($hook!==''&&!preg_match('#^https?://#i',$hook)) $err='Webhook URL must start with http:// or https://.';
        else{
            set_setting('org_name',trim((string)($_POST['org_name']??''))?:(string)cfg()['app_name']);
            set_setting('brand_color',$color);
            set_setting('support_email',trim((string)($_POST['support_email']??'')));
            set_setting('sender_name',trim((string)($_POST['sender_name']??'')));
            set_setting('webhook_url',trim((string)($_POST['webhook_url']??'')));
            if(!empty($_POST['webhook_secret'])) set_setting('webhook_secret',v6_secret_store_value(trim((string)$_POST['webhook_secret'])));
            if(isset($_POST['retention_days'])) set_setting('retention_days',(string)max(0,min(3650,(int)$_POST['retention_days'])));
            if(isset($_POST['part11_present'])) set_setting('part11_mode',!empty($_POST['part11_mode'])?'1':'0');
            if(isset($_POST['session_timeout_minutes'])) set_setting('session_timeout_minutes',(string)max(0,min(10080,(int)$_POST['session_timeout_minutes'])));
            if(isset($_POST['allow_signup_present'])) set_setting('allow_signup',!empty($_POST['allow_signup'])?'1':'0');
            if(!empty($_POST['email_test_to']) && filter_var($_POST['email_test_to'],FILTER_VALIDATE_EMAIL)){
                $ok=send_mail(trim((string)$_POST['email_test_to']),'Test email from '.org_name(),'This is a test email from your signing site. Email is working.');
                system_audit('email_test',$_POST['email_test_to'].' '.($ok?'sent':'failed'),current_user()['email']);
                flash($ok?'Test email sent to '.$_POST['email_test_to'].'.':'Test email failed. Check mail_from/SMTP in config.php.');
            }
            if(!empty($_FILES['logo']['tmp_name']) && is_string($_FILES['logo']['tmp_name']) && is_uploaded_file($_FILES['logo']['tmp_name']) && $_FILES['logo']['error']===UPLOAD_ERR_OK){
                $mime=function_exists('mime_content_type')?mime_content_type($_FILES['logo']['tmp_name']):'';
                if(in_array($mime,['image/png','image/jpeg','image/gif','image/webp'],true) && $_FILES['logo']['size']<2*1024*1024){
                    $ext=['image/png'=>'png','image/jpeg'=>'jpg','image/gif'=>'gif','image/webp'=>'webp'][$mime];
                    $name='logo-'.bin2hex(random_bytes(6)).'.'.$ext;
                    if(move_uploaded_file($_FILES['logo']['tmp_name'],storage_dir().'/'.$name)) set_setting('logo_name',$name);
                } else $err='Logo must be a PNG/JPG/GIF/WebP under 2 MB.';
            }
            if(!$err) flash('Settings saved.');
        }
    }
    layout('Settings','<h1>Settings and branding</h1>'.($err?'<div class="err">'.e($err).'</div>':'')
      .'<form method="post" enctype="multipart/form-data">'.csrf_field()
      .'<label>Organisation name<input name="org_name" value="'.e(org_name()).'"></label>'
      .'<label>Brand colour<input type="color" name="brand_color" value="'.e(brand_color()).'"></label>'
      .'<label>Support email<input name="support_email" type="email" value="'.e(setting('support_email')).'"></label>'
      .'<label>Sender name<input name="sender_name" value="'.e(setting('sender_name')).'"></label>'
      .'<label>Logo (PNG/JPG, under 2 MB)<input type="file" name="logo" accept="image/*"></label>'
      .'<label>Webhook URL (POSTed on completed/declined/voided)<input name="webhook_url" value="'.e(setting('webhook_url')).'" placeholder="https://example.com/hook"></label>'
      .'<label>Webhook secret (leave blank to keep current; sent as X-Signature HMAC-SHA256)<input name="webhook_secret" type="password"></label>'
      .'<label>Retention: delete completed envelopes after (days, 0 = keep forever)<input type="number" name="retention_days" value="'.e(setting('retention_days','0')).'" min="0"></label>'
      .'<input type="hidden" name="allow_signup_present" value="1"><label class="check"><input type="checkbox" name="allow_signup" value="1"'.(setting('allow_signup')==='1'?' checked':'').'> Allow public sign-up (member accounts)</label>'
      .'<label>Send a test email to<input name="email_test_to" type="email" placeholder="you@example.com"></label>'
      .'<input type="hidden" name="part11_present" value="1"><label class="check"><input type="checkbox" name="part11_mode" value="1"'.(setting('part11_mode')==='1'?' checked':'').'> Part 11 mode (own identity-confirmed accounts, password re-entry, signature meaning, retention lock)</label>'
      .'<label>Session timeout (minutes, 0 = never)<input type="number" name="session_timeout_minutes" value="'.e(setting('session_timeout_minutes','0')).'" min="0"></label>'
      .'<button>Save settings</button></form>'
      .'<h2>Security</h2><p>Two-step verification is per user under Profile. SSO/OIDC is available when oidc_issuer/oidc_client_id are set in config.php (needs an identity provider). SMS/ID verification needs an external provider and is not built in.</p>'
      .'<p><a href="index.php?page=webhooks">Webhook endpoint and deliveries</a> &middot; <a href="index.php?page=audit_log">Admin audit log</a> &middot; <a href="index.php?page=sending_domains">Sending domains (DKIM)</a> &middot; <a href="index.php?page=service_tests">Service tests</a></p>'
      .'<form method="post" action="index.php?page=webhook_secrets_migrate">'.csrf_field().'<button class="btn-secondary">Encrypt existing webhook secrets at rest</button></form>'
      .v6_sbom_admin_html().v6_update_admin_html());
    exit;
}
if($page==='members'){
    require_admin(); $err='';
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        if(in_array($_POST['action']??'',['disable','enable','set_role','confirm_identity'],true)){
            $uid=(int)($_POST['user_id']??0);
            $st=db()->prepare('SELECT * FROM users WHERE id=?');$st->execute([$uid]);$target=$st->fetch();
            if(!$target){ flash('Account not found.'); header('Location: index.php?page=members'); exit; }
            if($_POST['action']==='disable'){
                $admins=(int)db()->query("SELECT COUNT(*) c FROM users WHERE role='admin' AND disabled=0")->fetch()['c'];
                if($target['role']==='admin'&&empty($target['disabled'])&&$admins<=1) flash('Cannot disable the last admin.');
                else { db()->prepare('UPDATE users SET disabled=1 WHERE id=?')->execute([$uid]); v6_session_revoke_all_for_user(db(),$uid); system_audit('user_disabled',(string)$uid,current_user()['email']); flash('Account disabled.'); }
            } elseif($_POST['action']==='confirm_identity'){ db()->prepare('UPDATE users SET identity_confirmed=1 WHERE id=?')->execute([$uid]); system_audit('identity_confirmed',(string)$uid,current_user()['email']); flash('Identity confirmed for Part 11 signing.'); }
            elseif($_POST['action']==='enable'){ db()->prepare('UPDATE users SET disabled=0 WHERE id=?')->execute([$uid]); flash('Account enabled.'); }
            else { $role=($_POST['role']??'member')==='admin'?'admin':'member';
                   $admins=(int)db()->query("SELECT COUNT(*) c FROM users WHERE role='admin' AND disabled=0")->fetch()['c'];
                   if($role==='member'&&$target['role']==='admin'&&empty($target['disabled'])&&$admins<=1) flash('Cannot demote the last admin.');
                   else { db()->prepare('UPDATE users SET role=? WHERE id=?')->execute([$role,$uid]);
                          system_audit('user_role',$target['email'].' -> '.$role,current_user()['email']); flash('Role updated to '.$role.'.'); } }
            header('Location: index.php?page=members');exit;
        }
        if(($_POST['v6_action']??'')==='revoke_all_sessions'){
            $uid=(int)($_POST['user_id']??0);
            $n=v6_session_revoke_all_for_user(db(),$uid);
            system_audit('sessions_revoked_all',$uid.' ('.$n.')',current_user()['email']);
            flash($n.' session(s) revoked.'); header('Location: index.php?page=members'); exit;
        }
        $email=strtolower(trim((string)($_POST['email']??'')));$pass=(string)($_POST['password']??'');
        $role=($_POST['role']??'member')==='admin'?'admin':'member';
        if(!filter_var($email,FILTER_VALIDATE_EMAIL)||strlen($pass)<10) $err='Valid email and 10+ character password needed.';
        else{
            try{
                db()->prepare('INSERT INTO users (email,pass_hash,created_at,role,name) VALUES (?,?,?,?,?)')
                    ->execute([$email,password_hash($pass,PASSWORD_DEFAULT),now(),$role,trim((string)($_POST['name']??''))]);
                flash('Account created for '.$email.' ('.$role.').');
            }catch(Throwable $ex){$err='Could not create account (email may already exist).';}
        }
    }
    $users=db()->query('SELECT * FROM users ORDER BY id')->fetchAll();
    $body='<h1>Members</h1>'.($err?'<div class="err">'.e($err).'</div>':'')
      .'<table><tr><th>Name</th><th>Email</th><th>Role</th><th>Created (UTC)</th><th>Actions</th></tr>';
    foreach($users as $u) $body.='<tr><td>'.e($u['name']??'').'</td><td>'.e($u['email']).(!empty($u['disabled'])?' (disabled)':'').'</td><td>'.e($u['role']??'member').'</td><td>'.e($u['created_at']).'</td><td>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="'.(!empty($u['disabled'])?'enable':'disable').'"><input type="hidden" name="user_id" value="'.(int)$u['id'].'"><button class="btn-secondary">'.(!empty($u['disabled'])?'Enable':'Disable').'</button></form> '
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="confirm_identity"><input type="hidden" name="user_id" value="'.(int)$u['id'].'"><button class="btn-secondary">'.(!empty($u['identity_confirmed'])?'Identity confirmed':'Confirm identity').'</button></form> '
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="set_role"><input type="hidden" name="user_id" value="'.(int)$u['id'].'"><select name="role"><option value="member">member</option><option value="admin">admin</option></select><button class="btn-secondary">Set role</button></form></td></tr>';
    $body.='</table><h2>Add account</h2><form method="post">'.csrf_field()
      .'<label>Name<input name="name"></label><label>Email<input name="email" type="email" required></label>'
      .'<label>Temporary password (10+)<input name="password" type="password" required minlength="10"></label>'
      .'<label>Role<select name="role"><option value="member">Member (sees own envelopes)</option><option value="admin">Admin (sees all)</option></select></label>'
      .'<button>Create account</button></form>' . v6_sessions_admin_html(db());
    layout('Members',$body);exit;
}
if($page==='api_keys'){
    require_admin();
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        if(($_POST['action']??'')==='revoke'){
            $del=db()->prepare('DELETE FROM api_keys WHERE id=?'); $del->execute([(int)($_POST['key_id']??0)]);
            flash($del->rowCount()?'API key revoked.':'API key not found.');
        } elseif(trim((string)($_POST['webhook_url']??''))!==''&&!preg_match('#^https?://#i',trim((string)$_POST['webhook_url']))){
            flash('Webhook URL must start with http:// or https://.');
        } else {
            $key='sk_'.bin2hex(random_bytes(24));
            db()->prepare('INSERT INTO api_keys (user_id,name,prefix,key_hash,webhook_url,webhook_secret,created_at) VALUES (?,?,?,?,?,?,?)')
                ->execute([(int)current_user()['id'],trim((string)($_POST['name']??'API key'))?:'API key',substr($key,0,11),hash('sha256',$key),
                    trim((string)($_POST['webhook_url']??''))?:null,trim((string)($_POST['webhook_secret']??''))!==''?v6_secret_store_value(trim((string)$_POST['webhook_secret'])):null,now()]);
            flash('New API key (copy it now, it will not be shown again): '.$key);
        }
        header('Location: index.php?page=api_keys');exit;
    }
    $keys=db()->query('SELECT * FROM api_keys ORDER BY id DESC')->fetchAll();
    $body='<h1>API keys</h1><p class="muted">Use as <code>Authorization: Bearer KEY</code> with <code>api.php</code>: '
      .'<code>POST api.php</code> (multipart: pdf, title, signers_json, fields_json, deadline_days, copy_recipients_json) creates and sends an envelope; '
      .'<code>GET api.php?id=123</code> returns its status. Webhooks POST JSON with <code>X-Signature: sha256=HMAC</code> when a secret is set.</p>'
      .'<table><tr><th>Name</th><th>Prefix</th><th>Webhook</th><th>Created</th><th>Last used</th><th></th></tr>';
    foreach($keys as $k) $body.='<tr><td>'.e($k['name']).'</td><td><code>'.e($k['prefix']).'...</code></td><td>'.e($k['webhook_url']??'').'</td><td>'.e($k['created_at']).'</td><td>'.e($k['last_used_at']??'-').'</td>'
      .'<td><form method="post">'.csrf_field().'<input type="hidden" name="action" value="revoke"><input type="hidden" name="key_id" value="'.(int)$k['id'].'"><button class="btn-danger">Revoke</button></form></td></tr>';
    $body.='</table><h2>New key</h2><form method="post">'.csrf_field()
      .'<label>Name<input name="name" placeholder="Website form"></label>'
      .'<label>Webhook URL (optional)<input name="webhook_url" placeholder="https://example.com/hook"></label>'
      .'<label>Webhook secret (optional)<input name="webhook_secret" type="password" autocomplete="off"></label>'
      .'<button>Create API key</button></form>';
    layout('API keys',$body);exit;
}
$v3_scope='private'; require __DIR__ . '/v3_pages.php';
if(!in_array($page,['home',''],true)){http_response_code(404);layout('Not found','<h1>Page not found</h1><p><a href="index.php">Back to dashboard</a></p>');exit;}
// dashboard
$u=current_user();
$q=trim((string)($_GET['q']??'')); $statusFilter=trim((string)($_GET['status']??''));
$where=[]; $params=[];
if(!is_admin()){ $where[]='(e.created_by=? OR e.team_id IN (SELECT team_id FROM team_members WHERE user_id=?))'; $params[]=(int)$u['id']; $params[]=(int)$u['id']; }
if($q!==''){ $where[]="(e.title LIKE ? ESCAPE '!' OR EXISTS (SELECT 1 FROM signers sx WHERE sx.envelope_id=e.id AND (sx.name LIKE ? ESCAPE '!' OR sx.email LIKE ? ESCAPE '!')))"; $like='%' . strtr($q,['!'=>'!!','%'=>'!%','_'=>'!_']) . '%'; $params[]=$like;$params[]=$like;$params[]=$like; }
if(in_array($statusFilter,['draft','sent','completed','declined','voided','expired'],true)){ $where[]='e.status=?'; $params[]=$statusFilter; }
$sql='SELECT e.*, (SELECT COUNT(*) FROM signers s WHERE s.envelope_id=e.id AND s.status=\'signed\') done, (SELECT COUNT(*) FROM signers s WHERE s.envelope_id=e.id) total FROM envelopes e'
    .($where?' WHERE '.implode(' AND ',$where):'').' ORDER BY e.id DESC';
$st=db()->prepare($sql); $st->execute($params); $rows=$st->fetchAll();
// Work-queue counts over everything this user can see (unfiltered).
$vis=is_admin()?'':'(created_by=? OR team_id IN (SELECT team_id FROM team_members WHERE user_id=?))';
$visP=is_admin()?[]:[(int)$u['id'],(int)$u['id']];
$countQ=function(string $cond,array $extra=[]) use ($vis,$visP): int {
    $st=db()->prepare('SELECT COUNT(*) c FROM envelopes WHERE '.$cond.($vis?' AND '.$vis:''));
    $st->execute(array_merge($extra,$visP)); return (int)$st->fetch()['c'];
};
$qAttention=$countQ("status IN ('declined','expired')");
$qWaiting=$countQ("status='sent'");
$qCompleted=$countQ("status='completed'");
$attnHref='index.php?page=home&status='.($countQ("status='declined'")>0?'declined':'expired');
$body='<h1>Envelopes</h1>'
  .'<div class="sd-actions"><a class="btn" href="index.php?page=new">'.icon('plus').'New envelope</a></div>'
  .'<div class="sd-queues">'
  .'<a class="sd-queue'.($qAttention>0?' is-attention':'').'" href="'.$attnHref.'"><span class="sd-queue-n">'.$qAttention.'</span><span class="sd-queue-label">Needs attention (declined or expired)</span></a>'
  .'<a class="sd-queue" href="index.php?page=home&status=sent"><span class="sd-queue-n">'.$qWaiting.'</span><span class="sd-queue-label">Waiting on others</span></a>'
  .'<a class="sd-queue" href="index.php?page=home&status=completed"><span class="sd-queue-n">'.$qCompleted.'</span><span class="sd-queue-label">Completed</span></a>'
  .'</div>'
  .'<form method="get" class="sd-filter"><input type="hidden" name="page" value="home"><label>Search title or signer<input name="q" value="'.e($q).'" placeholder="Search"></label>'
  .'<label>Status<select name="status"><option value="">All statuses</option>';
foreach(['draft'=>'Draft','sent'=>'Waiting','completed'=>'Completed','declined'=>'Declined','voided'=>'Voided','expired'=>'Expired'] as $stt=>$stLabel)
    $body.='<option value="'.$stt.'"'.($statusFilter===$stt?' selected':'').'>'.$stLabel.'</option>';
$body.='</select></label><button class="btn-secondary">'.icon('search').'Search and filter</button></form>';
if(!$rows) $body.='<div class="sd-empty">'.icon('document').'<p>No envelopes match.</p>'
    .'<div class="sd-actions"><a class="btn" href="index.php?page=new">'.icon('plus').'New envelope</a></div></div>';
else{
    $body.='<div class="cards">';
    foreach($rows as $r){
        $waiting=$r['status']==='sent'?waiting_on((int)$r['id']):[];
        $waitText=$waiting?('Waiting on group '.(int)$waiting[0]['ord'].': '.implode(', ',array_map(fn($s)=>$s['name'],$waiting))):'';
        $body.='<div class="card"><h2><a href="index.php?page=envelope&id='.(int)$r['id'].'">'.e($r['title']).'</a></h2>'
          .status_badge((string)$r['status']).' <span class="muted">'.(int)$r['done'].'/'.(int)$r['total'].' signed</span>'
          .($waitText?'<p>'.e($waitText).'</p>':'')
          .'<p class="muted">Created <time datetime="'.e(str_replace(' ','T',(string)$r['created_at'])).'Z" title="'.e($r['created_at']).' UTC">'.e(human_date((string)$r['created_at'])).'</time></p></div>';
    }
    $body.='</div>';
}
layout('Dashboard',$body);
