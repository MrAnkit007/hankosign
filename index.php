<?php
declare(strict_types=1);
$__cfgFile=__DIR__.'/config.php'; $__cfg=is_file($__cfgFile)?(require $__cfgFile):[];
$__https=(!empty($_SERVER['HTTPS'])&&$_SERVER['HTTPS']!=='off')||(!empty($__cfg['trust_proxy_https'])&&($_SERVER['HTTP_X_FORWARDED_PROTO']??'')==='https');
session_set_cookie_params(['httponly'=>true,'samesite'=>'Lax','secure'=>$__https||!empty($__cfg['force_secure_cookie'])]);
session_start();
require __DIR__ . '/lib.php';
require __DIR__ . '/icons.php';
require __DIR__ . '/phase3_preview_host.php';
require __DIR__ . '/phase3_links_bulk.php';
require __DIR__ . '/phase3_attach_email.php';
require __DIR__ . '/phase3_pages.php';
require __DIR__ . '/phase4_detect.php';
require __DIR__ . '/phase4_formula.php';
require __DIR__ . '/phase4_collab.php';
require __DIR__ . '/phase4_pages.php';
require_once __DIR__ . '/phase5_fill.php';
foreach(array_merge($_GET,$_POST) as $v) if(is_array($v)){http_response_code(400);exit('Bad request');}
$page = is_string($_GET['page'] ?? null) ? $_GET['page'] : 'home';
if($page==='embed_sign') $page='sign';
if($page==='home' && empty($_SESSION['uid']) && user_count()) $page='landing';
$p3Redirect=p3_host_guard($page); if($p3Redirect!==null){header('Location: '.$p3Redirect);exit;}
function current_user(): ?array {
    if (empty($_SESSION['uid'])) return null;
    $timeout=(int)setting('session_timeout_minutes','480');
    if($timeout>0 && !empty($_SESSION['last_activity']) && $_SESSION['last_activity']<time()-$timeout*60){
        session_destroy(); session_start();
        flash('You were logged out because you were away for a while. Log in again to continue.');
        return null;
    }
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
/** Brand mark: uploaded logo, else organisation initial in brand colour.
 *  White-label: no product mark is shown when an org brand is set. */
function brand_mark(int $size=32): string {
    if (setting('logo_name') && storage_file(setting('logo_name')))
        return '<img class="sd-brand-logo" src="index.php?page=logo" alt="" width="'.$size.'" height="'.$size.'">';
    $initial=mb_strtoupper(mb_substr(trim(org_name()),0,1)) ?: 'D';
    $font=(int)round($size*0.58);
    return '<span class="sd-brand-initial" aria-hidden="true" style="width:'.$size.'px;height:'.$size.'px;font-size:'.$font.'px;background:'.e(brand_color()).'">'.e($initial).'</span>';
}
/** Header logo choice (generic setting): 'mark' = logo mark + org name
 *  (default), 'wordmark' = full wide logo on its own. Falls back to the
 *  mark + name when no wordmark file is uploaded, so the header is
 *  never blank. */
function header_logo_mode(): string {
    return setting('header_logo_mode')==='wordmark' ? 'wordmark' : 'mark';
}
function header_brand_html(): string {
    if (header_logo_mode()==='wordmark' && setting('logo_wordmark_name')
        && storage_file(setting('logo_wordmark_name')))
        return '<img class="sd-brand-wordmark" src="index.php?page=logo_wordmark" alt="'.e(org_name()).'">';
    return brand_mark(32).'<span>'.e(org_name()).'</span>';
}
/** Branding live preview (settings): signer start card + email header
 *  mock, updated client-side by assets/branding-preview.js. Generic
 *  sample document; org name/logo/colours come from settings only. */
function brand_preview_html(): string {
    $hasLogo=setting('logo_name') && storage_file(setting('logo_name'));
    $hasWord=setting('logo_wordmark_name') && storage_file(setting('logo_wordmark_name'));
    $mode=header_logo_mode();
    $initial=mb_strtoupper(mb_substr(trim(org_name()),0,1)) ?: 'D';
    $mark='<img class="sd-preview-logo" alt=""'.($hasLogo?' src="index.php?page=logo"':' hidden').'>'
        .'<img class="sd-preview-wordmark" alt=""'.($hasWord?' src="index.php?page=logo_wordmark"':' hidden').'>'
        .'<span class="sd-preview-initial" aria-hidden="true"'.($hasLogo||$hasWord?' hidden':'').'>'.e($initial).'</span>';
    return '<div class="sd-brand-preview" id="brand-preview" data-header-mode="'.$mode.'"'
      .' data-has-logo="'.($hasLogo?'1':'0').'" data-has-wordmark="'.($hasWord?'1':'0').'">'
      .'<h3>Preview</h3><p class="sd-hint">What signers see. Updates as you type; save to apply.</p>'
      .'<div class="sd-preview-grid">'
      .'<div class="sd-preview-pane"><div class="sd-preview-pane-head">Signer start screen</div>'
      .'<div class="sd-preview-body"><div class="sd-preview-header">'.$mark
      .'<span class="sd-preview-org">'.e(org_name()).'</span></div>'
      .'<p class="sd-preview-doc">Employment Contract</p>'
      .'<p class="muted"><span class="sd-preview-sender">'.e(setting('sender_name')?:org_name()).'</span> sent you this document to sign.</p>'
      .'<div class="sd-preview-progress" aria-hidden="true"><i></i></div>'
      .'<p class="muted">4 fields to complete</p>'
      .'<div class="sd-preview-btn">Get started</div></div></div>'
      .'<div class="sd-preview-pane"><div class="sd-preview-pane-head">Email to signer</div>'
      .'<div class="sd-preview-email-band">'.$mark
      .'<span class="sd-preview-org">'.e(org_name()).'</span></div>'
      .'<div class="sd-preview-body"><p class="sd-preview-doc">Please sign: Employment Contract</p>'
      .'<p class="muted">Hi Mia, please review and sign this document.</p>'
      .'<div class="sd-preview-btn">Review and sign</div>'
      .'<p class="sd-preview-msg muted">Questions? Contact <span class="sd-preview-support">'
      .e(setting('support_email')?:'your support email').'</span>.</p></div></div>'
      .'</div></div>';
}
/** WCAG contrast ratio of white text on a hex colour (button text). */
function white_contrast(string $hex): float {
    if (!preg_match('/^#[0-9a-fA-F]{6}$/',$hex)) return 21.0;
    $lin=function(int $v): float { $c=$v/255; return $c<=0.03928 ? $c/12.92 : pow(($c+0.055)/1.055,2.4); };
    $lum=0.2126*$lin(hexdec(substr($hex,1,2)))+0.7152*$lin(hexdec(substr($hex,3,2)))
        +0.0722*$lin(hexdec(substr($hex,5,2)));
    return 1.05/($lum+0.05);
}
/** Status badge: semantic colour + human label (raw status stays in class). */
function status_badge(string $status): string {
    $labels=['draft'=>'Draft','sent'=>'Waiting','completed'=>'Completed','declined'=>'Declined',
      'voided'=>'Cancelled','expired'=>'Expired','signed'=>'Signed','pending'=>'Pending',
      'approved'=>'Approved','rejected'=>'Rejected'];
    $key=preg_replace('/[^a-z0-9_-]/','',strtolower($status));
    return '<span class="badge badge-'.$key.'">'.e($labels[$key]??ucfirst(str_replace('_',' ',$status))).'</span>';
}
/** Signer state card: one screen, one message, one next step.
 *  Used for every dead-end signer state (expired, voided, declined,
 *  waiting, wrong link) so none of them is a bare heading. Support
 *  contact from settings is always reachable. Generic wording only;
 *  branding comes from org settings via layout(). */
function signer_state(string $title, string $icon, string $heading, string $bodyHtml, string $tone=''): void {
    $support=setting('support_email');
    $supportHtml=$support
        ? '<p class="sd-state-support">Need help? Email <a href="mailto:'.e($support).'">'.e($support).'</a></p>' : '';
    layout($title,'<section class="sd-state'.($tone?' is-'.$tone:'').'">'
        .'<span class="sd-state-icon" aria-hidden="true">'.icon($icon).'</span>'
        .'<h1>'.e($heading).'</h1>'.$bodyHtml.$supportHtml.'</section>');
    exit;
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
    $hosting=function_exists('p3_host_active') && p3_host_active();
    $toggle='<button type="button" id="theme-toggle" class="sd-theme-toggle" aria-label="Toggle dark mode" aria-pressed="false"><span class="icon-moon">'.icon('moon').'</span><span class="icon-sun">'.icon('sun').'</span></button>';
    $link=function(string $href,string $label,string $icon,string $for) use ($page): string {
        $cur=in_array($page,(array)$for,true)?' aria-current="page"':'';
        return '<a href="'.$href.'"'.$cur.'>'.icon($icon).e($label).'</a>';
    };
    if ($hosting) { $nav=$toggle; }
    elseif ($u) {
        // Grouped nav (pass 3): work links stay visible, admin tools collapse
        // into Manage / Settings menus, account actions into the account
        // menu. Same items, same roles — just grouped. Mobile gets a
        // hamburger panel with the same groups (see .sd-nav-panel).
        $work=[['index.php','Dashboard','home','home'],
               ['index.php?page=fill','Fill a form','pen','fill'],
               ['index.php?page=templates','Templates','template','templates'],
               ['index.php?page=verify','Verify','shield','verify'],
               ['index.php?page=help','Help','help','help']];
        $manage=[]; $admin=[];
        if (is_admin()) {
            $manage=[['index.php?page=members','People','users','members'],
                     ['index.php?page=teams','Teams','team','teams'],
                     ['index.php?page=signer_data','Signer data','document','signer_data'],
                     ['index.php?page=audit_log','Audit log','eye','audit_log']];
            $admin=[['index.php?page=settings','Settings','settings','settings'],
                    ['index.php?page=api_keys','API keys','key','api_keys'],
                    ['index.php?page=webhooks','Webhooks','webhook','webhooks'],
                    ['index.php?page=sending_domains','Sending domains','mail','sending_domains'],
                    ['index.php?page=service_tests','Service tests','check','service_tests']];
        }
        $items=function(array $list) use ($link): string {
            $h=''; foreach ($list as $i) $h.=$link($i[0],$i[1],$i[2],$i[3]); return $h;
        };
        $dropdown=function(string $label,array $list) use ($items,$page): string {
            $cur=''; foreach ($list as $i) if ($page===$i[3]) $cur=' is-current';
            return '<span class="sd-menu-wrap"><button type="button" class="sd-nav-btn'.$cur.'" aria-haspopup="true" aria-expanded="false">'
              .e($label).icon('chevron','sd-icon sd-chevron').'</button>'
              .'<span class="sd-menu sd-dropdown" hidden>'.$items($list).'</span></span>';
        };
        $initial=strtoupper(substr(trim((string)($u['name']??''))!==''?(string)$u['name']:(string)$u['email'],0,1));
        $account='<span class="sd-menu-wrap sd-account"><button type="button" class="sd-nav-btn sd-account-btn" aria-haspopup="true" aria-expanded="false" aria-label="Account menu">'
          .'<span class="sd-avatar" aria-hidden="true">'.e($initial).'</span>'.icon('chevron','sd-icon sd-chevron').'</button>'
          .'<span class="sd-menu sd-dropdown sd-dropdown-right" hidden>'
          .'<span class="sd-menu-head"><span class="sd-menu-email">'.e($u['email']).'</span>'
          .'<span class="sd-menu-role">'.e(ucfirst((string)($u['role']??'member'))).'</span></span>'
          .$link('index.php?page=profile','Profile','users','profile')
          .'<form method="post" action="index.php?page=logout">'.csrf_field()
          .'<button type="submit" class="sd-menu-logout">Log out</button></form></span></span>';
        $cta='<a class="btn btn-sm sd-nav-cta" href="index.php?page=new"'
          .($page==='new'?' aria-current="page"':'').'>'.icon('plus').'New envelope</a>';
        $nav='<span class="sd-nav-main">'.$items($work)
          .($manage?$dropdown('Manage',$manage):'')
          .($admin?$dropdown('Settings',$admin):'')
          .'</span>'.$cta.$account.$toggle
          .'<button type="button" class="sd-nav-burger" aria-haspopup="true" aria-expanded="false" aria-label="Open menu">'
          .'<span class="icon-menu">'.icon('menu').'</span><span class="icon-close">'.icon('close').'</span></button>';
        // Mobile panel: same groups, stacked with headings.
        $group=function(string $label,array $list) use ($items): string {
            return $list?'<span class="sd-panel-group"><span class="sd-panel-head">'.e($label).'</span>'.$items($list).'</span>':'';
        };
        $nav.='<span class="sd-nav-panel" hidden>'
          .'<a class="btn sd-panel-cta" href="index.php?page=new">'.icon('plus').'New envelope</a>'
          .$group('Work',$work).$group('Manage',$manage).$group('Settings',$admin)
          .'<span class="sd-panel-group"><span class="sd-panel-head">Account</span>'
          .'<span class="sd-panel-user">'.e($u['email']).' ('.e($u['role']??'member').')</span>'
          .$link('index.php?page=profile','Profile','users','profile')
          .'<form method="post" action="index.php?page=logout">'.csrf_field()
          .'<button type="submit" class="sd-panel-logout">Log out</button></form></span></span>';
    } else {
        // Signers arrive by link and need no account: a Log in link on
        // the signing page only confuses them, so it is left off there.
        $signerPage=in_array($page,['sign','sign_download','sign_original'],true);
        $nav=$link('index.php?page=verify','Verify a signed PDF','shield','verify')
          .$link('index.php?page=help','Help','help','help')
          .($signerPage?'':$link('index.php?page=login','Log in','key','login')).$toggle;
    }
    $logo=header_brand_html();
    // Brand override: only restyle when an admin actually set a colour;
    // --on-brand follows luminance so pale brands keep readable text.
    $brand=brand_color(); $accent=brand_accent(); $brandCss='';
    if (setting('brand_color')!=='' && strcasecmp($brand,'#c82027')!==0) {
        // Button text: white unless it would fail AA on the brand
        // colour, then near-black (settings preview warns the admin).
        $onBrand=white_contrast($brand)>=4.5 ? '#fff' : '#1f1b16';
        // Derive hover/soft/ink from the brand pair so no default-theme
        // colour leaks through; dark ink uses the accent for contrast.
        $brandCss='<style>:root{--brand:'.$brand.';--accent:'.$accent
          .';--brand-hover:color-mix(in srgb,'.$brand.' 82%,#000)'
          .';--accent-hover:color-mix(in srgb,'.$brand.' 82%,#000)'
          .';--accent-soft:color-mix(in srgb,'.$brand.' 12%,#fff)'
          .';--accent-softer:color-mix(in srgb,'.$brand.' 6%,#fff)'
          .';--accent-ink:color-mix(in srgb,'.$brand.' 78%,#000)'
          .';--on-brand:'.$onBrand.'}'
          .':root[data-theme="dark"]{--accent-soft:color-mix(in srgb,'.$brand.' 28%,#000)'
          .';--accent-softer:color-mix(in srgb,'.$brand.' 18%,#000)'
          .';--accent-ink:'.$accent.'}</style>';
    }
    if (!headers_sent()) { header('X-Content-Type-Options: nosniff'); header('Referrer-Policy: no-referrer'); header('X-Frame-Options: SAMEORIGIN');
        header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; object-src 'self' blob:; font-src 'self' data: blob:; connect-src 'self'; worker-src 'self' blob:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'");
        header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
        header('Cross-Origin-Opener-Policy: same-origin-allow-popups'); }
    $favicon=(setting('logo_name') && storage_file(setting('logo_name')))
        ? 'index.php?page=logo'
        : 'data:image/svg+xml,'.rawurlencode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect x="36" y="36" width="440" height="440" rx="110" fill="'.brand_color().'"/><text x="256" y="340" font-family="Arial,sans-serif" font-size="280" font-weight="700" fill="#fff" text-anchor="middle">'.e(mb_strtoupper(mb_substr(trim(org_name()),0,1)) ?: 'D').'</text></svg>');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover,interactive-widget=resizes-content">'
       .'<meta name="theme-color" content="'.e(brand_color()).'">'
       .'<meta name="description" content="Documents signed online with '.e(org_name()).'.">'
       .'<meta property="og:title" content="'.e(org_name()).'">'
       .'<meta property="og:description" content="Documents signed online with '.e(org_name()).'.">'
       .'<meta property="og:image" content="'.e(app_url().'/index.php?page=brand_icon&size=512').'">'
       .'<meta name="twitter:card" content="summary">'
       .'<link rel="manifest" href="index.php?page=manifest">'
       .'<link rel="icon" href="'.$favicon.'">'
       .'<link rel="apple-touch-icon" href="index.php?page=brand_icon">'
       .'<title>'.e($title).' - '.e(org_name()).'</title><link rel="preload" href="fonts/inter-variable.woff2" as="font" type="font/woff2" crossorigin><link rel="stylesheet" href="'.asset_url('assets/inter.css').'"><link rel="stylesheet" href="'.asset_url('theme.css').'">'
       .'<script>try{var t=localStorage.getItem("sd-theme");if(t!=="dark"&&t!=="light")t=window.matchMedia&&matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";document.documentElement.dataset.theme=t;}catch(e){document.documentElement.dataset.theme="light";}</script>'
       .$brandCss.'</head><body>'
       .'<a class="sd-skip" href="#main">Skip to content</a>'
        .'<header class="sd-header"><a class="sd-brand" href="index.php" aria-label="'.e(org_name()).' home">'.$logo.'</a>'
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
       .'b.onclick=function(){var d=document.documentElement,cur=d.dataset.theme||(window.matchMedia&&matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light"),t=cur==="dark"?"light":"dark";d.dataset.theme=t;'
       .'try{localStorage.setItem("sd-theme",t)}catch(e){}this.setAttribute("aria-pressed",t==="dark"?"true":"false")};}'
       // Nav menus (pass 3): dropdowns + mobile panel. Close on outside
       // click / Escape, arrow keys move inside an open menu.
       .'(function(){var wraps=document.querySelectorAll(".sd-menu-wrap");'
       .'function closeAll(except){wraps.forEach(function(w){if(w===except)return;'
       .'var m=w.querySelector(".sd-dropdown"),b=w.querySelector(".sd-nav-btn");'
       .'if(m)m.hidden=true;if(b)b.setAttribute("aria-expanded","false")});}'
       .'wraps.forEach(function(w){var b=w.querySelector(".sd-nav-btn"),m=w.querySelector(".sd-dropdown");'
       .'if(!b||!m)return;'
       .'b.addEventListener("click",function(){var open=m.hidden;closeAll(w);m.hidden=!open;'
       .'b.setAttribute("aria-expanded",open?"true":"false")});'
       .'b.addEventListener("keydown",function(ev){if(ev.key==="ArrowDown"&&m.hidden){ev.preventDefault();b.click();'
       .'var f=m.querySelector("a,button");if(f)f.focus()}});'
       .'m.addEventListener("keydown",function(ev){var items=[].slice.call(m.querySelectorAll("a,button"));'
       .'var i=items.indexOf(document.activeElement);'
       .'if(ev.key==="Escape"){m.hidden=true;b.setAttribute("aria-expanded","false");b.focus()}'
       .'else if(ev.key==="ArrowDown"){ev.preventDefault();(items[i+1]||items[0]).focus()}'
       .'else if(ev.key==="ArrowUp"){ev.preventDefault();(items[i-1]||items[items.length-1]).focus()}'
       .'else if(ev.key==="Home"){ev.preventDefault();items[0].focus()}'
       .'else if(ev.key==="End"){ev.preventDefault();items[items.length-1].focus()}'
       .'else if(ev.key==="Tab"){m.hidden=true;b.setAttribute("aria-expanded","false")}});});'
       .'document.addEventListener("click",function(ev){if(!ev.target.closest(".sd-menu-wrap"))closeAll(null)});'
       .'document.addEventListener("keydown",function(ev){if(ev.key==="Escape")closeAll(null)});'
       .'var burger=document.querySelector(".sd-nav-burger"),panel=document.querySelector(".sd-nav-panel");'
       .'if(burger&&panel){burger.addEventListener("click",function(){var open=panel.hidden;'
       .'panel.hidden=!open;burger.setAttribute("aria-expanded",open?"true":"false");'
       .'burger.setAttribute("aria-label",open?"Close menu":"Open menu");'
       .'document.body.classList.toggle("sd-nav-open",open)});'
       .'document.addEventListener("keydown",function(ev){if(ev.key==="Escape"&&!panel.hidden){'
       .'panel.hidden=true;burger.setAttribute("aria-expanded","false");'
       .'burger.setAttribute("aria-label","Open menu");document.body.classList.remove("sd-nav-open");burger.focus()}});}'
       .'})();'
       .'document.addEventListener("submit",function(ev){var f=ev.target;if(!f||f.dataset.loading)return;'
       .'var btn=ev.submitter||f.querySelector("button:not([type=button])");'
       .'setTimeout(function(){if(ev.defaultPrevented)return;f.dataset.loading="1";'
       .'if(btn){btn.classList.add("is-loading");btn.setAttribute("aria-busy","true");}},0);},true);})();</script>'
       .'</body></html>';
}
/** The two things people come here to do, in plain language. */
function workflow_cards(bool $public=false): string {
    $fillHref=$public?'index.php?page=login&next=fill':'index.php?page=fill';
    $sendHref=$public?'index.php?page=login&next=new':'index.php?page=new';
    $note=$public?'<p class="sd-workflow-note">You will need to log in first.</p>':'';
    return '<section class="sd-workflows" aria-label="Choose what you want to do">'
      .'<div class="sd-workflow"><span class="sd-workflow-icon">'.icon('pen').'</span>'
      .'<h2>Fill a form yourself</h2>'
      .'<p>You have a PDF or a photo of a paper form, and <strong>you</strong> need to complete and sign it on this device. Nothing is uploaded unless you choose to save a copy.</p>'
      .'<a class="btn" href="'.$fillHref.'">Start filling'.icon('arrow-right').'</a>'.$note.'</div>'
      .'<div class="sd-workflow"><span class="sd-workflow-icon">'.icon('mail').'</span>'
      .'<h2>Send for signing</h2>'
      .'<p>You have a document and <strong>other people</strong> need to fill or sign it. Add them, place the fields, and they get an email link — no account needed for them.</p>'
      .'<a class="btn" href="'.$sendHref.'">Send a document'.icon('arrow-right').'</a>'.$note.'</div>'
      .'</section>';
}
function require_login(): void { if(!current_user()){header('Location: index.php?page=login');exit;} }
function require_admin(): void { require_login(); if(!is_admin()){http_response_code(403);layout('Forbidden','<h1>Admins only</h1>');exit;} }
function user_count(): int { return (int)db()->query('SELECT COUNT(*) c FROM users')->fetch()['c']; }
function remember_links(int $envId, array $links): void { foreach($links as $email=>$link) $_SESSION['links'][$envId][$email]=$link; }
function links_flash(array $links): void { foreach($links as $email=>$link) flash('Signing link ready for '.$email.'. Copy it from the envelope page.'); }
function storage_file(?string $name): ?string { if(!$name) return null; $f=storage_dir().'/'.basename($name); return is_file($f)?$f:null; }
function send_pdf_file(?string $name, bool $inline=false): void {
    $f=storage_file($name); if(!$f){http_response_code(404);exit('Not found');}
    header('Content-Type: application/pdf'); header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'none'; sandbox");
    header('Content-Disposition: '.($inline?'inline':'attachment').'; filename="'.basename((string)$name).'"');
    header('Cache-Control: no-store, private');
    header('Content-Length: '.filesize($f));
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
function clear_auth_session(): void { unset($_SESSION['csrf'],$_SESSION['unlocked'],$_SESSION['otp_ok'],$_SESSION['pending_2fa'],$_SESSION['links'],$_SESSION['copy_links'],$_SESSION['login_next']); }

if ($page==='setup') {
    if (user_count()>0){header('Location: index.php?page=login');exit;}
    $err='';
    if ($_SERVER['REQUEST_METHOD']==='POST') {
        csrf_check();
        $email=strtolower(trim((string)($_POST['email']??''))); $pass=(string)($_POST['password']??'');
        $org=trim((string)($_POST['org_name']??''));
        if (!filter_var($email,FILTER_VALIDATE_EMAIL)||strlen($pass)<10||$org==='') $err='Enter your organisation name, a valid email and a password of at least 10 characters.';
        else {
            $ins=db()->prepare("INSERT INTO users (email,pass_hash,created_at,role,name) SELECT ?,?,?,'admin',? WHERE NOT EXISTS (SELECT 1 FROM users)");
            $ins->execute([$email,password_hash($pass,PASSWORD_DEFAULT),now(),trim((string)($_POST['name']??''))]);
            if($ins->rowCount()<1){header('Location: index.php?page=login');exit;}
            if($org!=='') set_setting('org_name',$org);
            clear_auth_session(); $_SESSION['uid']=(int)db()->lastInsertId(); session_regenerate_id(true); v6_register_current_session((int)$_SESSION['uid']);
            flash('Admin account created.'); header('Location: index.php'); exit;
        }
    }
    layout('Set up','<div class="sd-auth"><h1>First-time setup</h1><p class="sd-lede">Create the administrator account for this site.</p><div class="sd-auth-card">'
        .($err?'<div class="err" role="alert">'.e($err).'</div>':'')
        .'<form method="post">'.csrf_field()
        .'<label>Organisation name<input name="org_name" autocomplete="organization" placeholder="Acme Pty Ltd" required></label>'
        .'<label>Your name<input name="name" autocomplete="name"></label>'
        .'<label>Admin email<input name="email" type="email" autocomplete="email" required></label>'
        .'<label>Password<input name="password" type="password" autocomplete="new-password" required minlength="10"></label><p class="sd-hint">At least 10 characters.</p>'
        .'<button>Create admin account</button></form></div></div>');
    exit;
}
if ($page==='login') {
    if (user_count()===0){header('Location: index.php?page=setup');exit;}
    if (in_array($_GET['next']??'',['fill','new'],true)) $_SESSION['login_next']=$_GET['next'];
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
            $next=$_SESSION['login_next']??''; clear_auth_session(); $_SESSION['uid']=(int)$u['id']; $_SESSION['last_activity']=time(); session_regenerate_id(true); v6_register_current_session((int)$u['id']); header('Location: index.php'.(in_array($next,['fill','new'],true)?'?page='.$next:'')); exit;
        } else { if(!$u) password_verify((string)($_POST['password']??''),'$2y$10$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG'); $err='Wrong email or password.';
            if($u){ $fails=(int)($u['failed_logins']??0)+1;
                db()->prepare('UPDATE users SET failed_logins=?, locked_until=? WHERE id=?')
                  ->execute([$fails,$fails>=5?gmdate('Y-m-d H:i:s',time()+900):null,$u['id']]); } }
    }
    login_render:
    $cfgAll=cfg(); $ssoOn=!empty($cfgAll['oidc_issuer'])&&!empty($cfgAll['oidc_client_id']);
    $samlOn=!empty($cfgAll['saml_idp_entity_id'])&&!empty($cfgAll['saml_idp_sso_url']);
    $pwOff=($ssoOn&&!empty($cfgAll['oidc_disable_password']))||($samlOn&&!empty($cfgAll['saml_disable_password']));
    layout('Log in','<div class="sd-auth"><h1>Log in</h1><p class="sd-lede">Send documents and track signatures.</p><div class="sd-auth-card">'
        .($err?'<div class="err" role="alert">'.e($err).'</div>':'')
        .(($ssoOn||$samlOn)?'<div class="sd-sso">'.($ssoOn?'<a class="btn btn-secondary" href="index.php?page=oidc_login">Sign in with SSO</a>':'')
        .($samlOn?'<a class="btn btn-secondary" href="index.php?page=saml_login">Sign in with SAML SSO</a>':'').'</div>':'')
        .($pwOff?'<p class="muted">Password login is disabled; use SSO.</p>'
        :'<form method="post">'.csrf_field().'<label>Email<input name="email" type="email" autocomplete="email" required></label>'
        .'<label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Log in</button></form>')
        .'</div></div>');
    exit;
}
if ($page==='logout'){
    if($_SERVER['REQUEST_METHOD']==='POST'){csrf_check();try{v6_session_revoke_by_session_id(db(),session_id());}catch(Throwable $ex){}session_destroy();header('Location: index.php?page=login');exit;}
    layout('Log out','<div class="sd-auth"><h1>Log out</h1><p class="sd-lede">End your session on this device.</p><div class="sd-auth-card"><form method="post">'.csrf_field().'<button>Log out</button></form></div></div>');exit;
}
if ($page==='fill') { p5_fill_page(); exit; }
if ($page==='fill_save') { p5_fill_save(); exit; }
if ($page==='fill_download') { p5_fill_download(); exit; }
if ($page==='fill_convert') { p5_fill_convert(); exit; }
if ($page==='fill_details') { p5_fill_details(); exit; }
if ($page==='fill_saved_sig') { p5_fill_saved_sig(); exit; }
if ($page==='logo' || $page==='logo_wordmark') {
    $f=storage_file(setting($page==='logo_wordmark' ? 'logo_wordmark_name' : 'logo_name'));
    $mime=$f&&function_exists('mime_content_type')?mime_content_type($f):'';
    if($f && in_array($mime,['image/png','image/jpeg','image/gif','image/webp'],true)){
        header('Content-Type: '.$mime); header('X-Content-Type-Options: nosniff'); header('Cache-Control: public, max-age=604800');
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
    layout('Verify','<div class="sd-auth"><h1>Verify a signed PDF</h1><p class="sd-lede">Check a document against this site\'s records. The file is hashed on the server and not kept.</p><div class="sd-auth-card">'.$result.$sealNote
        .'<form method="post" enctype="multipart/form-data">'.csrf_field()
        .'<label>Upload the PDF<input type="file" name="pdf" accept="application/pdf"></label>'
        .'<label>or paste its SHA-256<input name="hash" class="mono" autocomplete="off" spellcheck="false" pattern="[0-9a-fA-F]{64}"></label>'
        .'<button>Verify</button></form></div></div>');
    exit;
}
if ($page==='copy_download') {
    $token=(string)($_GET['token']??'');
    $st=db()->prepare('SELECT cr.*, e.title, e.status, e.signed_name, e.cert_name FROM copy_recipients cr JOIN envelopes e ON e.id=cr.envelope_id WHERE cr.token_hash=?');
    $st->execute([hash('sha256',$token)]); $cr=$st->fetch();
    if(!$cr || (!empty($cr['token_expires']) && $cr['token_expires']<now())){
        signer_state('Link not valid','x-circle','This link does not work',
            '<p>This copy link is invalid or has expired. Ask the sender to email you a new one.</p>','warn');
    }
    if(in_array($_GET['kind']??'',['signed','cert'],true)){
        $name=$_GET['kind']==='cert'?$cr['cert_name']:$cr['signed_name'];
        if($cr['status']!=='completed'||!$name){http_response_code(404);exit('Not ready');}
        send_pdf_file($name);
    }
    if($cr['status']!=='completed'){
        signer_state('Copy not ready yet','clock','Your copy is not ready yet',
            '<p class="sd-state-doc">'.e($cr['title']).'</p><p>Everyone has not signed yet. We will email you when the completed copy is ready, and this link will work then.</p>');
    }
    signer_state('Completed copy','check-circle','Your completed copy',
        '<p class="sd-state-doc">'.e($cr['title']).'</p><p>Everyone has signed. Download your copy below and keep it somewhere safe.</p>'
        .'<div class="sd-state-actions"><a class="btn" href="index.php?page=copy_download&kind=signed&token='.e($token).'">'.icon('download').'Download signed PDF</a>'
        .'<a class="btn btn-secondary" href="index.php?page=copy_download&kind=cert&token='.e($token).'">Download audit certificate</a></div>','good');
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

if ($page==='manifest') {
    header('Content-Type: application/manifest+json'); header('Cache-Control: public, max-age=3600');
    echo json_encode(['name'=>org_name(),'short_name'=>mb_substr(org_name(),0,24),'start_url'=>'index.php',
      'display'=>'standalone','background_color'=>'#ffffff','theme_color'=>brand_color(),
      'description'=>'Documents signed online with '.org_name().'.',
      'icons'=>[['src'=>'index.php?page=brand_icon&size=180','sizes'=>'180x180','type'=>'image/png','purpose'=>'any'],
                ['src'=>'index.php?page=brand_icon&size=512','sizes'=>'512x512','type'=>'image/png','purpose'=>'any maskable']]]);
    exit;
}
if ($page==='brand_icon') {
    // Favicon / apple-touch / manifest icon from the uploaded logo
    // (white-label): square PNG on white, logo fitted inside, never
    // stretched. Without GD, the uploaded file is served as-is with
    // its real type. No logo: bundled generic icon.
    $size=in_array((int)($_GET['size']??180),[180,512],true) ? (int)$_GET['size'] : 180;
    $logoFile=(setting('logo_name') && storage_file(setting('logo_name')))
        ? storage_path(setting('logo_name')) : null;
    if ($logoFile && function_exists('imagecreatefromstring')) {
        $src=@imagecreatefromstring((string)file_get_contents($logoFile));
        if ($src) {
            $canvas=imagecreatetruecolor($size,$size);
            $white=imagecolorallocate($canvas,255,255,255);
            imagefill($canvas,0,0,$white);
            $sw=imagesx($src); $sh=imagesy($src); $pad=(int)round($size*0.08);
            $scale=min(($size-2*$pad)/$sw,($size-2*$pad)/$sh);
            $dw=max(1,(int)round($sw*$scale)); $dh=max(1,(int)round($sh*$scale));
            imagecopyresampled($canvas,$src,(int)(($size-$dw)/2),(int)(($size-$dh)/2),0,0,$dw,$dh,$sw,$sh);
            header('Content-Type: image/png'); header('X-Content-Type-Options: nosniff');
            header('Cache-Control: public, max-age=604800');
            imagepng($canvas); exit;
        }
    }
    $iconFile=$logoFile ?: __DIR__.'/brand/icon-180.png';
    if(!is_file($iconFile)){http_response_code(404);exit('Not found');}
    $mime=function_exists('mime_content_type') ? mime_content_type($iconFile) : 'image/png';
    header('Content-Type: '.($mime?:'image/png')); header('X-Content-Type-Options: nosniff');
    header('Cache-Control: public, max-age=604800');
    header('Content-Length: '.filesize($iconFile));
    readfile($iconFile); exit;
}
if ($page==='contacts') {
    // Recipient typeahead: sender's own past recipients only.
    header('Content-Type: application/json'); header('Cache-Control: no-store, private');
    $u=current_user();
    if(!$u){http_response_code(401);echo json_encode(['contacts'=>[]]);exit;}
    echo json_encode(['contacts'=>contacts_search((int)$u['id'],input_string($_GET['q']??''))]);
    exit;
}
if ($page==='prepare_doc') {
    // One envelope document for the field editor (auth + access checked).
    $env=get_envelope((int)($_GET['id']??0));
    if(!$env||!can_access($env)){http_response_code(404);exit('Not found');}
    $docs=v5doc_list_documents(db(),(int)$env['id']);
    if(!$docs) $docs=[['doc_index'=>0,'stored_name'=>$env['stored_name'],'original_name'=>$env['original_name']]];
    $want=(int)($_GET['doc']??0); $doc=null;
    foreach($docs as $d) if((int)$d['doc_index']===$want) $doc=$d;
    if(!$doc||!storage_file($doc['stored_name'])){http_response_code(404);exit('Not found');}
    send_pdf_file($doc['stored_name'],true);
}
if ($page==='prepare_save') {
    // Editor auto-save. Draft envelopes only: sent envelopes' fields are
    // never mutated here. CSRF via header (csrf_check reads it).
    header('Content-Type: application/json'); header('Cache-Control: no-store, private');
    $env=get_envelope((int)($_GET['id']??0));
    if(!$env||!can_access($env)){http_response_code(404);echo json_encode(['ok'=>false,'error'=>'Envelope not found.']);exit;}
    if($_SERVER['REQUEST_METHOD']!=='POST'){http_response_code(405);echo json_encode(['ok'=>false,'error'=>'Method not allowed.']);exit;}
    csrf_check();
    if($env['status']!=='draft'){http_response_code(409);echo json_encode(['ok'=>false,'error'=>'Fields can only be edited while the envelope is a draft.']);exit;}
    $raw=json_decode((string)file_get_contents('php://input'),true);
    $signers=get_signers((int)$env['id']);
    $docCount=max(1,count(v5doc_list_documents(db(),(int)$env['id'])));
    [$fields,$ferr]=validate_editor_fields(is_array($raw)?($raw['fields']??null):null,count($signers),$docCount);
    if($ferr){http_response_code(422);echo json_encode(['ok'=>false,'error'=>$ferr]);exit;}
    $id=(int)$env['id'];
    $st=db()->prepare('SELECT signer_id,type,label,page,x,y,w,h,required,options,doc_index,default_value,formula,conditional,font_size FROM fields WHERE envelope_id=? ORDER BY id');
    $st->execute([$id]); $before=json_encode($st->fetchAll());
    db()->beginTransaction();
    db()->prepare('DELETE FROM fields WHERE envelope_id=?')->execute([$id]);
    foreach($fields as $f){
        db()->prepare('INSERT INTO fields (envelope_id,signer_id,type,label,page,x,y,required,options,doc_index,w,h,default_value,formula,conditional,font_size) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id,$signers[$f['signer']-1]['id'],$f['type'],$f['label'],$f['page'],$f['x'],$f['y'],
                $f['required']?1:0,$f['options'],$f['doc_index'],$f['w'],$f['h'],$f['default'],
                $f['formula']??null,$f['conditional']??null,field_font_size($f['font_size']??null)]);
    }
    db()->commit();
    $st=db()->prepare('SELECT signer_id,type,label,page,x,y,w,h,required,options,doc_index,default_value,formula,conditional,font_size FROM fields WHERE envelope_id=? ORDER BY id');
    $st->execute([$id]);
    if(json_encode($st->fetchAll())!==$before) audit($id,'fields_edited',count($fields).' field(s) (editor auto-save)');
    echo json_encode(['ok'=>true,'fields'=>count($fields)]);
    exit;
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
if(p4_public_routes($page)) exit;
if(p3_public_routes($page)) exit;
$v3_scope='public'; require __DIR__ . '/v3_pages.php';
/* signing (public, token) */
if ($page==='sign' || $page==='sign_download' || $page==='sign_original') {
    $token=(string)($_GET['token']??'');
    $st=db()->prepare('SELECT s.*, e.title, e.status AS env_status, e.require_otp, e.expires_at AS env_expires, e.original_name, e.stored_name, e.signed_name, e.cert_name, e.allow_delegate, e.created_by FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE s.token_hash=?');
    $st->execute([hash('sha256',$token)]); $signer=$st->fetch();
    if(!$signer){signer_state('Link not valid','x-circle','This link does not work',
        '<p>This signing link is invalid or has been replaced. Ask the sender to email you a new one.</p>','warn');}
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
            $closedCopy=['voided'=>['This document was cancelled','The sender cancelled "'.e($signer['title']).'", so it can no longer be signed. You do not need to do anything.'],
                'declined'=>['This document was declined','"'.e($signer['title']).'" was declined, so it can no longer be signed.'],
                'completed'=>['This document is complete','"'.e($signer['title']).'" has already been completed.'],
                'expired'=>['This document has expired','"'.e($signer['title']).'" expired before it was signed. Ask the sender to send it again if you still need to sign.']];
            [$ch,$cb]=$closedCopy[$signer['env_status']]
                ?? ['This document is closed','"'.e($signer['title']).'" can no longer be signed.'];
            signer_state('Closed','x-circle',$ch,'<p>'.$cb.'</p>','warn');
        }
        if(($signer['token_expires'] && $signer['token_expires']<now()) || ($signer['env_expires'] && $signer['env_expires']<now())){
            signer_state('Link expired','clock','This link has expired',
                '<p class="sd-state-doc">'.e($signer['title']).'</p><p>Your signing link ran out of time. Ask the sender to email you a new one, then sign from that link.</p>','warn');
        }
        $active=active_group($envId);
        if($active===null || (int)$signer['ord']!==$active){
            signer_state('Not your turn yet','clock','Not your turn yet',
                '<p class="sd-state-doc">'.e($signer['title']).'</p><p>Someone else signs first. We will email you when it is your turn, and this same link will work then.</p>');
        }
    } elseif(!in_array($signer['status'],['signed','declined'],true)){
        signer_state('Closed','x-circle','This signing link is closed',
            '<p>"'.e($signer['title']).'" can no longer be signed from this link. Ask the sender if you still need to sign.</p>','warn');
    }
    // Phase 3 in-person: identity confirm before other gates.
    $action=(string)($_POST['action']??'');
    if($signer['status']==='pending' && p3_host_active($envId,(int)$signer['id']) && !p3_host_identity_confirmed()){
        $hostErr='';
        if($_SERVER['REQUEST_METHOD']==='POST' && $action==='host_identity'){
            csrf_check();
            // Real form fields are host_identity_name/host_identity_ack
            // (phase3_preview_host.php); typed_name/acknowledged kept as
            // accepted aliases so older cached forms still work.
            $typed=input_string($_POST['host_identity_name']??($_POST['typed_name']??''));
            $ack=!empty($_POST['host_identity_ack']) || !empty($_POST['acknowledged']);
            $hr=p3_host_confirm_identity($typed,$ack);
            if(!empty($hr['ok'])){ header('Location: index.php?page=sign&token='.urlencode($token)); exit; }
            $hostErr=(string)($hr['error']??'Please confirm your identity.');
        }
        layout('Confirm your identity', p3_host_identity_html(get_envelope($envId)?:[], $signer,
            'index.php?page=sign&token='.urlencode($token), $hostErr));
        exit;
    }
    // identity gates: access code, then OTP
    $err='';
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
        layout('Access code','<div class="sd-auth"><h1>Access code required</h1><p class="sd-lede">The sender set an access code for "'.e($signer['title']).'".</p><div class="sd-auth-card">'
            .($err?'<div class="err" role="alert">'.e($err).'</div>':'')
            .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="unlock">'
            .'<label>Access code<input name="access_code" autocomplete="one-time-code" autocapitalize="characters" required></label><button>Continue</button></form>'
            .'<p class="sd-auth-hint">The sender gave you this code separately, for example by phone or text message. It is not in the email with your signing link.</p></div></div>');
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
            require_once __DIR__.'/email_templates.php';
            $otpTpl=email_tpl_signing_code(['signer_name'=>$signer['name'],'title'=>$signer['title'],'code'=>$code,'expires_minutes'=>15,'product'=>org_name()]);
            $sent=send_mail($signer['email'],$otpTpl['subject'],$otpTpl['body']);
            audit($envId,$sent?'otp_emailed':'otp_send_failed',$signer['email']);
            if(!$sent) $err='We could not email your code. Ask the sender to check email settings.';
            }
        }
        layout('One-time code','<div class="sd-auth"><h1>Check your email</h1><p class="sd-lede">We emailed a 6-digit code to '.e($signer['email']).'.</p><div class="sd-auth-card">'
            .($err?'<div class="err" role="alert">'.e($err).'</div>':'')
            .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="otp_verify">'
            .'<label>One-time code<input name="otp" class="sd-code-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button>Continue</button></form>'
            .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="otp_resend"><button class="btn-secondary">Email me a new code</button></form>'
            .'<p class="sd-auth-hint">The code lasts 15 minutes. Check your spam or junk folder if it does not arrive.</p></div></div>');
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
        $copyMsg='';
        if($_SERVER['REQUEST_METHOD']==='POST' && $action==='email_copy'){
            csrf_check();
            if($signer['env_status']!=='completed'){
                $copyMsg='<div class="sd-banner sd-banner-success" role="status">We will email you a copy as soon as everyone has signed.</div>';
            } elseif(gate_failures($envId,'completion_emailed',$signer['email'].' (resend)',15)>0
                     || gate_failures($envId,'completion_link_created',$signer['email'].' (resend)',15)>0){
                $copyMsg='<div class="sd-banner sd-banner-success" role="status">A copy was just emailed to '.e($signer['email']).'. Check your inbox.</div>';
            } else {
                require_once __DIR__.'/email_templates.php';
                $envRow=get_envelope($envId); $sender=envelope_sender($envRow);
                try { $dtok=issue_download_token($envId,(string)$signer['email']); } catch(Throwable $ex){ $dtok=null; }
                if($dtok){
                    $tpl=email_tpl_completion_signer(['signer_name'=>$signer['name'],'sender_name'=>$sender['name'],'title'=>$signer['title'],
                        'signed_url'=>app_url().'/index.php?page=download_token&kind=signed&token='.$dtok,
                        'certificate_url'=>app_url().'/index.php?page=download_token&kind=cert&token='.$dtok,
                        'ttl_days'=>14,'product'=>org_name(),'brand_color'=>brand_color()]);
                    $sentCopy=send_mail($signer['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null,
                        'reply_to'=>$sender['email']!==''?$sender['email']:null,'from_name'=>$sender['name'].' via '.org_name()]);
                    audit($envId,$sentCopy?'completion_emailed':'completion_link_created',$signer['email'].' (resend)');
                    $_SESSION['copy_emailed_at'][$signer['id']]=time();
                    $copyMsg='<div class="sd-banner sd-banner-success" role="status">'.($sentCopy
                        ? 'Copy emailed to '.e($signer['email']).'. The download links work for 14 days.'
                        : 'Email is not configured on this site, so we could not send the copy. Download it below instead.').'</div>';
                }
            }
        }
        if($signer['env_status']==='completed'){
            $dl='<p>Everyone has signed. Your copy is ready, and download links were emailed to '.e($signer['email']).'.</p>'
                .'<div class="sd-actions"><a class="btn" href="index.php?page=sign_download&kind=signed&token='.e($token).'">'.icon('download').'Download signed PDF</a>'
                .'<a class="btn btn-secondary" href="index.php?page=sign_download&kind=cert&token='.e($token).'">Download audit certificate</a></div>'
                .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="email_copy"><button class="btn-secondary">Email me a copy</button></form>';
        } else {
            $st=db()->prepare("SELECT COUNT(*) total, SUM(CASE WHEN status='signed' THEN 1 ELSE 0 END) signed FROM signers WHERE envelope_id=?");
            $st->execute([$envId]); $counts=$st->fetch();
            $dl='<p>'.(int)$counts['signed'].' of '.(int)$counts['total'].' signed. Waiting for the other signers — we will email you a copy as soon as everyone has signed.</p>'
                .'<div class="sd-progress" role="progressbar" aria-valuemin="0" aria-valuemax="'.(int)$counts['total'].'" aria-valuenow="'.(int)$counts['signed'].'" aria-label="Signing progress"><i style="width:'.($counts['total']?round(100*(int)$counts['signed']/(int)$counts['total']):0).'%"></i></div>'
                .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="email_copy"><button class="btn-secondary">Email me a copy when complete</button></form>';
        }
        if(p3_host_active($envId,(int)$signer['id']))
            $dl.='<div class="sd-host-banner"><p><strong>Please hand the device back</strong> to the person who gave it to you.</p>'
              .'<a class="btn" href="index.php?page=host_done">Hand device back</a></div>';
        layout('Signed','<ol class="sd-steps"><li class="is-done"><span class="sd-step-n">'.icon('check').'</span>Review</li><li class="is-done"><span class="sd-step-n">'.icon('check').'</span>Sign</li><li aria-current="step"><span class="sd-step-n">3</span>Done</li></ol>'
            .$copyMsg
            .'<div class="sd-stamp">'.brand_mark(72).'<div><h1>Thank you, '.e($signer['name']).'</h1><p>You have signed "'.e($signer['title']).'".</p>'.$dl.'</div></div>');exit;
    }
    if($signer['status']==='declined'){
        signer_state('Declined','x-circle','You declined this document',
            '<p class="sd-state-doc">'.e($signer['title']).'</p>'
            .(($signer['decline_reason']??'')!==''?'<p>Your reason: '.e($signer['decline_reason']).'</p>':'')
            .'<p>The sender has been told. You do not need to do anything else. If this was a mistake, ask the sender to send it again.</p>','warn');
    }
    $st=db()->prepare('SELECT * FROM fields WHERE signer_id=? ORDER BY id');$st->execute([$signer['id']]);$fields=$st->fetchAll();
    if($_SERVER['REQUEST_METHOD']==='POST' && ($signer['kind']??'signer')==='approver' && !in_array($action,['approve','decline','delegate'],true)) $err='Approvers approve or decline; they do not sign fields.';
    if($_SERVER['REQUEST_METHOD']==='POST' && ($signer['kind']??'signer')!=='approver' && in_array($action,['approve','unlock','otp_verify','otp_resend'],true)) $err='Unknown action.';
    $delegateErr=''; $commentErr='';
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
            if(!empty($_POST['consent_version']) && input_string($_POST['consent_version'])!==CONSENT_VERSION) $err='The consent disclosure has been updated. Please review it and approve again.';
            if($err){ /* fall through to re-render with the error */ }
            else {
            $upd=sm_signer_transition(db(),(int)$signer['id'],'approved',$signer['email'],'',
                ['action'=>'approve','audit_event'=>false,'check_group'=>true,
                 'extra_set'=>['signed_at'=>now(),'ip'=>ip(),'ua'=>ua(),'sig_type'=>'approved',
                               'sig_text'=>$signer['name'],'consent_at'=>now(),
                               'consent_version'=>CONSENT_VERSION,
                               'meaning'=>setting('part11_mode')==='1'?($_POST['meaning']??null):null]]);
            if(!$upd['ok']){header('Location: index.php?page=sign&token='.urlencode($token));exit;}
            audit($envId,'consent',$signer['name'].' <'.$signer['email'].'> agreed to electronic records (disclosure version '.CONSENT_VERSION.')');
            audit($envId,'approved',$signer['name'].' <'.$signer['email'].'> (approver, group '.$signer['ord'].')');
            webhook_notify(get_envelope($envId),'envelope.signed');
            maybe_complete($envId);
            }
            header('Location: index.php?page=sign&token='.urlencode($token));exit;
        }
    }
    if($_SERVER['REQUEST_METHOD']==='POST' && $action==='decline'){
        csrf_check();
        $g=v5_guard_mutation('envelope','decline',['status'=>$signer['env_status']]);
        if(!$g['ok']){ signer_state('Closed','x-circle','This document is closed','<p>'.e($g['message']).'</p>','warn'); }
        $reason=trim(input_string($_POST['decline_reason']??''));
        $choice=trim(input_string($_POST['decline_reason_choice']??''));
        /* Choice is one of the offered reasons only; anything else is
           ignored (the free-text reason still carries the signer's words). */
        if(in_array($choice,['This is not for me','I do not agree with this document',
            'Some details are wrong','I need more information first'],true))
            $reason=$choice.($reason!==''?': '.$reason:'');
        $reason=mb_substr($reason,0,1000,'UTF-8');
        $upd=sm_signer_transition(db(),(int)$signer['id'],'declined',$signer['email'],'',
            ['action'=>'decline','audit_event'=>false,'check_group'=>true,
             'extra_set'=>['decline_reason'=>$reason]]);
        if(!$upd['ok']){header('Location: index.php?page=sign&token='.urlencode($token));exit;}
        $er=sm_envelope_transition(db(),$envId,'declined',$signer['email'],
            $signer['name'].' <'.$signer['email'].'>: '.$reason,['action'=>'decline']);
        if(!$er['ok']) audit($envId,'declined',$signer['name'].' <'.$signer['email'].'>: '.$reason);
        require_once __DIR__.'/email_templates.php';
        $envRow=get_envelope($envId);
        $cst=db()->prepare('SELECT name,email FROM users WHERE id=?'); $cst->execute([$envRow['created_by']]); $creator=$cst->fetch();
        if($creator){ $tpl=email_tpl_decline_notification(['title'=>$envRow['title'],'sender_name'=>$creator['name']?:'there','signer_name'=>$signer['name'],'reason'=>$reason,'product'=>org_name(),'envelope_url'=>app_url().'/index.php?page=envelope&id='.$envId]);
            send_mail($creator['email'],$tpl['subject'],$tpl['body']); }
        webhook_notify(get_envelope($envId),'envelope.declined');
        header('Location: index.php?page=sign&token='.urlencode($token));exit;
    }
    if($_SERVER['REQUEST_METHOD']==='POST' && $action==='delegate'){
        csrf_check();
        // Phase 1 item 6: signer-initiated reassignment. Reuses the
        // correct-email link rotation (issue_token replaces token_hash,
        // so the original link dies immediately) but changes the person:
        // name + email, access code and OTP cleared (they were issued to
        // the original person), viewed state reset. The original token
        // is never emailed or shown to anyone.
        $newName=mb_substr(trim(input_string($_POST['delegate_name']??'')),0,255,'UTF-8');
        $newEmail=mb_substr(trim(input_string($_POST['delegate_email']??'')),0,255,'UTF-8');
        $reason=mb_substr(trim(input_string($_POST['delegate_reason']??'')),0,1000,'UTF-8');
        $st=db()->prepare("SELECT COUNT(*) c FROM audit WHERE envelope_id=? AND event='delegated'");
        $st->execute([$envId]); $delegateCount=(int)$st->fetch()['c'];
        if(empty($signer['allow_delegate'])) $delegateErr='The sender has not allowed this document to be assigned to someone else. Contact the sender instead.';
        elseif(setting('part11_mode')==='1') $delegateErr='Assignment is not available in Part 11 mode. Contact the sender instead.';
        elseif($newName==='' || !filter_var($newEmail,FILTER_VALIDATE_EMAIL)) $delegateErr='Enter the new signer\'s full name and a valid email address.';
        elseif(strtolower($newEmail)===strtolower((string)$signer['email'])) $delegateErr='That is your own email address. Enter the new signer\'s email.';
        elseif($delegateCount>=20) $delegateErr='This document has been reassigned too many times. Contact the sender instead.';
        else {
            $st=db()->prepare('SELECT COUNT(*) c FROM signers WHERE envelope_id=? AND id<>? AND lower(email)=lower(?)');
            $st->execute([$envId,$signer['id'],$newEmail]);
            if((int)$st->fetch()['c']>0) $delegateErr='That email address is already a signer on this document.';
        }
        if(!$delegateErr){
            $oldName=(string)$signer['name']; $oldEmail=(string)$signer['email'];
            $chain=$oldName.' <'.$oldEmail.'>'.(!empty($signer['delegated_from'])?' (previously: '.$signer['delegated_from'].')':'');
            // Guard on the current token hash: a second submit of the same
            // form (or a race) cannot delegate twice from one link.
            $upd=sm_signer_transition(db(),(int)$signer['id'],'delegated',$oldEmail,
                $oldName.' <'.$oldEmail.'> assigned to '.$newName.' <'.$newEmail.'>'.($reason!==''?': '.$reason:''),
                ['action'=>'delegate',
                 'extra_set'=>['name'=>$newName,'email'=>$newEmail,'access_code_hash'=>null,
                               'otp_hash'=>null,'otp_expires'=>null,'viewed_at'=>null,
                               'delegated_from'=>mb_substr($chain,0,512,'UTF-8')],
                 'where_sql'=>'token_hash=?','where_params'=>[hash('sha256',$token)]]);
            if(!$upd['ok']){
                $delegateErr='This link has already been replaced. Ask the sender for a new one.';
            } else {
                unset($_SESSION['unlocked'][$signer['id']],$_SESSION['otp_ok'][$signer['id']]);
                $newToken=issue_token((int)$signer['id']);
                $envRow=get_envelope($envId);
                $newSigner=$signer; $newSigner['name']=$newName; $newSigner['email']=$newEmail; $newSigner['access_code_hash']=null;
                notify_signer($envRow,$newSigner,$newToken);
                require_once __DIR__.'/email_templates.php';
                $sender=envelope_sender($envRow);
                $base=['title'=>$signer['title'],'from_name'=>$oldName,'from_email'=>$oldEmail,
                    'to_name'=>$newName,'to_email'=>$newEmail,'reason'=>$reason,
                    'sender_name'=>$sender['name'],'product'=>org_name(),'brand_color'=>brand_color(),
                    'envelope_url'=>app_url().'/index.php?page=envelope&id='.$envId];
                if($sender['email']!==''){
                    $tpl=email_tpl_delegation_notice($base+['audience'=>'sender']);
                    $ok=send_mail($sender['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null]);
                    audit($envId,$ok?'delegation_notice_emailed':'delegation_notice_failed',$sender['email'].' (sender)');
                }
                $tpl=email_tpl_delegation_notice($base+['audience'=>'original']);
                $ok=send_mail($oldEmail,$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null,
                    'reply_to'=>$sender['email']!==''?$sender['email']:null]);
                audit($envId,$ok?'delegation_notice_emailed':'delegation_notice_failed',$oldEmail.' (original signer)');
                // Other parties: generic notice, no reason, no links.
                $st=db()->prepare('SELECT name,email FROM signers WHERE envelope_id=? AND id<>?');
                $st->execute([$envId,$signer['id']]);
                foreach($st->fetchAll() as $other){
                    $tpl=email_tpl_delegation_notice(['title'=>$signer['title'],'from_name'=>$oldName,'from_email'=>$oldEmail,
                        'to_name'=>$newName,'to_email'=>$newEmail,'signer_name'=>$other['name'],
                        'audience'=>'other','product'=>org_name(),'brand_color'=>brand_color()]);
                    $ok=send_mail($other['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null]);
                    audit($envId,$ok?'delegation_notice_emailed':'delegation_notice_failed',$other['email'].' (co-signer)');
                }
                webhook_notify($envRow,'envelope.delegated');
                layout('Assigned','<div class="sd-stamp">'.brand_mark(72).'<div><h1>Assigned to '.e($newName).'</h1>'
                    .'<p>"'.e($signer['title']).'" has been assigned to '.e($newName).' ('.e($newEmail).'). '
                    .'They have been emailed their own signing link, and the sender has been notified. '
                    .'Your link no longer works. Thank you for passing it on.</p></div></div>');
                exit;
            }
        }
        if($delegateErr) $err=$delegateErr;
    }
    // Phase 4: signer question to sender (private thread per signer).
    if($_SERVER['REQUEST_METHOD']==='POST' && $action==='comment'){
        csrf_check();
        p4_collab_ensure_schema();
        if(!p4_rate_ok('comment:'.(int)$signer['id'],10,3600)){
            $commentErr='Too many questions in a short time. Please wait and try again.'; $err=$commentErr;
        } else {
            $res=p4_comment_add($envId,(int)$signer['id'],'signer',(string)$signer['name'],
                input_string($_POST['comment_body']??''));
            if(!empty($res['ok'])){
                p4_comments_mark_read_signer($envId,(int)$signer['id']);
                $envRow=get_envelope($envId); $sender=envelope_sender($envRow?:[]);
                if(($sender['email']??'')!==''){
                    send_mail($sender['email'],'Question about: '.$signer['title'],
                        $signer['name'].' <'.$signer['email'].'> asked a question about "'
                        .$signer['title'].'":'."\n\n".input_string($_POST['comment_body']??'')
                        ."\n\nReply from the envelope page: ".app_url().'/index.php?page=envelope&id='.$envId);
                }
                flash('Question sent to the sender. Their reply will appear here and by email.');
                header('Location: index.php?page=sign&token='.urlencode($token).'#comments-panel');exit;
            }
            $commentErr=(string)($res['error']??'Could not send that question.'); $err=$commentErr;
        }
    }
    // Phase 4: phone-pad signature capture (QR/link, 15-minute token).
    if($_SERVER['REQUEST_METHOD']==='POST' && $action==='phone_pad_start'){
        csrf_check();
        p4_collab_ensure_schema();
        $ajax=!empty($_POST['ajax']);
        if(!p4_rate_ok('phone_pad_start:'.(int)$signer['id'],10,3600)){
            if($ajax){header('Content-Type: application/json');echo json_encode(['ok'=>false,'error'=>'Too many phone links in a short time. Wait and try again.']);exit;}
            $err='Too many phone links in a short time. Wait and try again.';
        } else {
            $res=p4_phone_pad_create($envId,(int)$signer['id'],'signature');
            if($ajax){
                header('Content-Type: application/json');
                if(empty($res['ok'])){echo json_encode(['ok'=>false,'error'=>$res['error']??'Could not create the link.']);exit;}
                $qr=''; try{$qr=p3_qr_svg((string)$res['url']);}catch(Throwable $ex){$qr='';}
                echo json_encode(['ok'=>true,'url'=>$res['url'],'qr_svg'=>$qr,'expires_at'=>$res['expires_at']??null]);exit;
            }
            if(!empty($res['ok'])){
                flash('Open this link on your phone within 15 minutes to draw your signature: '.$res['url']);
                header('Location: index.php?page=sign&token='.urlencode($token));exit;
            }
            $err=(string)($res['error']??'Could not create the phone link.');
        }
    }
    // Saved signature is only ever offered to the logged-in owner whose
    // email matches this signer (never shown to a bare link holder).
    $cuSaved=current_user();
    $savedSig=null;
    if(!p3_host_active() && $cuSaved && strtolower((string)$cuSaved['email'])===strtolower((string)$signer['email'])
        && (!empty($cuSaved['saved_sig_file']) || trim((string)($cuSaved['saved_sig_text']??''))!=='')){
        $savedSig=$cuSaved;
    }
    $postedValues=[]; $missingFields=[];
    if($_SERVER['REQUEST_METHOD']==='POST' && ($signer['kind']??'signer')!=='approver'
        && !in_array($action,['decline','delegate','approve','unlock','otp_verify','otp_resend','email_copy','comment','phone_pad_start'],true)){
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
        $sigText=mb_substr(trim(input_string($_POST['sig_text']??'')),0,255,'UTF-8');
        $sigPng=input_string($_POST['sig_png']??'');
        $sigSource=in_array($_POST['sig_source']??'',['drawn','typed','upload','saved'],true)?$_POST['sig_source']:'';
        if($sigSource===''){ // legacy posts / no-JS: drawn beats typed, as before
            $sigSource=strpos($sigPng,'data:image/')===0?'drawn':'typed';
        }
        $sigStyle=sig_style_valid(isset($_POST['sig_style'])?input_string($_POST['sig_style']):null);
        $hasSigField=false; $hasRequiredSigField=false; foreach($fields as $f) if($f['type']==='signature'){ $hasSigField=true; if(!empty($f['required'])) $hasRequiredSigField=true; }
        $uploadRaw=null;
        if($sigSource==='upload'){
            $uploadError=(int)($_FILES['sig_upload']['error']??UPLOAD_ERR_NO_FILE);
            if($uploadError===UPLOAD_ERR_OK && !empty($_FILES['sig_upload']['tmp_name']) && is_uploaded_file($_FILES['sig_upload']['tmp_name'])){
                if((int)($_FILES['sig_upload']['size']??0)>=2000000) $err='That signature image is too large (2 MB max).';
                else $uploadRaw=(string)file_get_contents($_FILES['sig_upload']['tmp_name']);
            } elseif($uploadError!==UPLOAD_ERR_NO_FILE){
                $err=in_array($uploadError,[UPLOAD_ERR_INI_SIZE,UPLOAD_ERR_FORM_SIZE],true)
                    ? 'That signature image is too large (2 MB max).'
                    : 'That signature image could not be uploaded. Try again.';
            }
        }
        if(empty($_POST['consent'])) $missingFields[]=['id'=>'consent','label'=>'Consent'];
        elseif(!empty($_POST['consent_version']) && input_string($_POST['consent_version'])!==CONSENT_VERSION && !$err)
            $err='The consent disclosure has been updated. Please review it and sign again.';
        $initialsText=mb_substr(trim(input_string($_POST['initials_text']??'')),0,64,'UTF-8');
        $initialsPng=input_string($_POST['initials_png']??'');
        $initialsStyle=sig_style_valid(isset($_POST['initials_style'])?input_string($_POST['initials_style']):null) ?? $sigStyle;
        if($hasRequiredSigField){
            if($sigSource==='typed' && $sigText==='') $missingFields[]=['id'=>'signature','label'=>'Signature'];
            elseif($sigSource==='drawn' && strpos($sigPng,'data:image/')!==0) $missingFields[]=['id'=>'signature','label'=>'Signature'];
            elseif($sigSource==='upload' && $uploadRaw===null && strpos($sigPng,'data:image/')!==0 && !$err) $missingFields[]=['id'=>'signature','label'=>'Signature'];
            elseif($sigSource==='saved' && !$savedSig && !$err) $err='No saved signature is available for this signer. Draw, type or upload instead.';
        }
        $values=[];
        // Phase 4: conditional visibility from posted values (server is
        // authoritative; hidden fields are not required and stamp nothing).
        $postedByLabel=[];
        foreach($fields as $pf){
            if($pf['type']==='signature') continue;
            $pv=trim(input_string($_POST['field_'.$pf['id']]??''));
            if($pf['type']==='checkbox') $pv=!empty($_POST['field_'.$pf['id']])?'1':'0';
            if($pv==='' && trim((string)($pf['default_value']??''))!=='') $pv=trim((string)$pf['default_value']);
            $postedByLabel[(string)$pf['label']]=$pv;
        }
        $fieldVisible=[];
        foreach($fields as $pf) $fieldVisible[(int)$pf['id']]=p4_conditional_visible($pf['conditional']??null,$postedByLabel);
        // Only the first name field is the signer's own name. Later name
        // fields (next of kin, emergency contact, referee) must never be
        // filled with the signer's name, here or in the form prefill.
        $firstNameFieldId=null;
        foreach($fields as $pf) if($pf['type']==='name'){ $firstNameFieldId=(int)$pf['id']; break; }
        $formulaAudit=[];
        foreach($fields as $f){
            if($f['type']==='signature') continue;
            $val=trim(input_string($_POST['field_'.$f['id']]??''));
            if($f['type']==='checkbox') $val=!empty($_POST['field_'.$f['id']])?'1':'0';
            if($f['type']==='attachment' || $f['type']==='photo'){
                $af=$_FILES['field_'.$f['id']]??null;
                $val=($af && (int)($af['error']??UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_OK)
                    ? basename((string)($af['name']??'attachment')) : '';
            }
            if(empty($fieldVisible[(int)$f['id']])) $val='';
            if($f['type']==='formula') $val=''; // computed below, never trusted from POST
            $postedValues[$f['id']]=$val;
            if($f['type']==='date' && $val==='' && !empty($f['required'])) $val=date('d/m/Y');
            if($f['type']==='date' && $val!==''){ $nd=au_date_normalize($val); if($nd!==null) $val=$nd; }
            if($f['type']==='name' && $val==='' && (int)$f['id']===$firstNameFieldId) $val=$signer['name'];
            if($f['type']==='initials' && $initialsText!=='') $val=$initialsText;
            if($f['type']==='initials' && $val===''){
                $parts=preg_split('/\s+/',$signer['name']); $val='';
                foreach($parts as $pt) if($pt!=='') $val.=strtoupper(mb_substr($pt,0,1,'UTF-8')).'.';
            }
            if(empty($fieldVisible[(int)$f['id']])){ /* hidden conditional: no required/validation */ }
            elseif($f['type']==='formula'){ /* computed below */ }
            elseif(!empty($f['required']) && $f['type']==='checkbox' && $val!=='1') $missingFields[]=['id'=>(int)$f['id'],'label'=>$f['label']];
            elseif(!empty($f['required']) && $f['type']!=='checkbox' && $val==='') $missingFields[]=['id'=>(int)$f['id'],'label'=>$f['label']];
            elseif(strlen($val)>2000){ if(!$err) $err=$f['label'].' is too long.'; }
            elseif($f['type']==='date' && $val!=='' && au_date_normalize($val)===null){ if(!$err) $err=$f['label'].' must be a valid date (DD/MM/YYYY).'; }
            elseif($f['type']==='number' && $val!=='' && !is_numeric($val)
                && !preg_match('/^\+?[0-9][0-9\s\-().\/]*$/',$val)){ if(!$err) $err=$f['label'].' must be a number.'; }
            // Number fields also hold identifiers (postcode, BSB, account,
            // phone, ABN, dates typed as DD/MM/YYYY): leading zeros, spaces,
            // +61 and separators are kept exactly as typed, never coerced.
            elseif(in_array($f['type'],['dropdown','radio'],true) && $val!==''){
                $opts=array_map('trim',explode(',',(string)($f['options']??'')));
                if($opts && !in_array($val,$opts,true) && !$err) $err='Choose a valid option for '.$f['label'].'.';
            }
            $values[$f['id']]=$val;
        }
        // Phase 4: evaluate formula fields server-side (iterate so
        // formula-on-formula chains resolve; cycle = error, never 0).
        if(!$err){
            $valuesByLabel=[];
            foreach($fields as $f) if($f['type']!=='signature') $valuesByLabel[(string)$f['label']]=$values[$f['id']]??'';
            $pendingFormulas=[];
            foreach($fields as $f) if($f['type']==='formula' && !empty($fieldVisible[(int)$f['id']])) $pendingFormulas[]=$f;
            $guard=0;
            while($pendingFormulas && $guard++<20){
                $progress=false; $still=[];
                foreach($pendingFormulas as $f){
                    $res=p4_formula_evaluate((string)($f['formula']??''),$valuesByLabel);
                    if(!empty($res['ok'])){
                        $values[$f['id']]=(string)$res['formatted'];
                        $valuesByLabel[(string)$f['label']]=(string)$res['formatted'];
                        $formulaAudit[]=p4_formula_audit_line((string)$f['label'],(string)($f['formula']??''),$res);
                        $progress=true;
                    } else $still[]=$f;
                }
                $pendingFormulas=$still;
                if(!$progress) break;
            }
            if($pendingFormulas && !$missingFields){
                $f=$pendingFormulas[0];
                $res=p4_formula_evaluate((string)($f['formula']??''),$valuesByLabel);
                $err='The calculated field "'.$f['label'].'" could not be worked out: '
                    .($res['error']??'check the values it depends on.').' Check the fields it uses and try again.';
            }
        }
        if(!$err && $missingFields){
            $err='Please complete: '.implode(', ',array_map(fn($m)=>$m['label'],$missingFields)).'.';
        }
        if(!$err){
            $sigFile=null;$sigType='typed';$sigAuditSource=$sigSource;
            $writeSig=function(string $png) use ($signer): ?string {
                $name='sig-'.$signer['id'].'-'.bin2hex(random_bytes(6)).'.png';
                return file_put_contents(storage_dir().'/'.$name,$png)!==false ? $name : null;
            };
            if($sigSource==='saved' && $savedSig){
                if(!empty($savedSig['saved_sig_file']) && is_file(storage_dir().'/'.basename((string)$savedSig['saved_sig_file']))){
                    [$png,$imgErr]=p3_sig_image_normalise_v2((string)file_get_contents(storage_dir().'/'.basename((string)$savedSig['saved_sig_file'])),['source'=>'saved']);
                    if($png===null) $err='Your saved signature could not be read. Draw, type or upload instead.';
                    else { $sigFile=$writeSig($png); $sigType='drawn'; }
                }
                if(!$err && !$sigFile && trim((string)($savedSig['saved_sig_text']??''))!==''){
                    $sigText=mb_substr(trim((string)($savedSig['saved_sig_text']??'')),0,255,'UTF-8') ?: $signer['name'];
                    $sigStyle=sig_style_valid($savedSig['saved_sig_style']??null) ?: $sigStyle;
                    $sigType='typed';
                } elseif(!$err && !$sigFile) {
                    $err='Your saved signature could not be applied. Draw, type or upload instead.';
                }
                if($sigText==='') $sigText=$signer['name'];
            } elseif(!$hasRequiredSigField && (($sigSource==='typed' && $sigText==='') || ($sigSource==='drawn' && $sigPng==='') || ($sigSource==='upload' && $uploadRaw===null && strpos($sigPng,'data:image/')!==0))){
                // Optional signature field deliberately left blank: record
                // that honestly instead of stamping the signer's name.
                $sigType='none'; $sigText=''; $sigStyle=null; $sigAuditSource='none';
            } elseif($sigSource==='upload'){
                $raw=$uploadRaw;
                if($raw===null && strpos($sigPng,'data:image/')===0){
                    $comma=strpos($sigPng,',');
                    $raw=$comma===false?null:base64_decode(substr($sigPng,$comma+1),true);
                    if($raw===false) $raw=null;
                }
                if($raw===null) $err='Choose a signature image to upload.';
                else {
                    [$png,$imgErr]=p3_sig_image_normalise_v2($raw,['source'=>'auto']);
                    if($png===null) $err=$imgErr;
                    else { $sigFile=$writeSig($png); $sigType='uploaded'; }
                }
                if($sigText==='') $sigText=$signer['name'];
            } elseif($sigSource==='drawn' && $sigPng!==''){
                $comma=strpos($sigPng,',');
                $raw=$comma===false?false:base64_decode(substr($sigPng,$comma+1),true);
                if($raw===false) $err='That drawn signature could not be read. Clear it and draw again, or type your name.';
                else {
                    [$png,$imgErr]=p3_sig_image_normalise_v2($raw,['source'=>'auto']);
                    if($png===null) $err='That drawn signature could not be read. Clear it and draw again, or type your name.';
                    else { $sigFile=$writeSig($png); $sigType='drawn'; }
                }
                if($sigText==='') $sigText=$signer['name'];
            }
            if(!$err && $sigType==='typed'){
                if($sigText==='' && $hasRequiredSigField) $sigText=$signer['name'];
                if($sigStyle){
                    $png=sig_typed_render_png($sigText,$sigStyle);
                    if($png!==null) $sigFile=$writeSig($png);
                }
            }
            if(!$err && $sigFile===null && in_array($sigType,['drawn','uploaded'],true))
                $err='Your signature could not be saved. Please try again.';
            // Adopted initials (Phase 1 item 4): drawn initials image, or
            // typed initials rendered in the same style as the signature.
            // Only when the signer actually adopted initials in the modal
            // (initials_text/png posted); legacy posts keep the text stamp.
            $initialsFile=null; $hasInitialsField=false;
            foreach($fields as $f) if($f['type']==='initials') $hasInitialsField=true;
            if(!$err && $hasInitialsField && ($initialsText!=='' || $initialsPng!=='')){
                if($initialsPng!==''){
                    $comma=strpos($initialsPng,',');
                    $raw=$comma===false?false:base64_decode(substr($initialsPng,$comma+1),true);
                    if($raw===false) $err='Those drawn initials could not be read. Clear them and draw again, or type your initials.';
                    else {
                        [$png,$imgErr]=p3_sig_image_normalise_v2($raw,['source'=>'auto']);
                        if($png===null) $err='Those drawn initials could not be read. Clear them and draw again, or type your initials.';
                        else {
                            $initialsFile='init-'.$signer['id'].'-'.bin2hex(random_bytes(6)).'.png';
                            if(file_put_contents(storage_dir().'/'.$initialsFile,$png)===false){ $initialsFile=null; $err='Your initials could not be saved. Please try again.'; }
                        }
                    }
                } elseif($initialsStyle){
                    $png=sig_typed_render_png($initialsText,$initialsStyle);
                    if($png!==null){
                        $initialsFile='init-'.$signer['id'].'-'.bin2hex(random_bytes(6)).'.png';
                        if(file_put_contents(storage_dir().'/'.$initialsFile,$png)===false) $initialsFile=null;
                    }
                }
            }
            if($err){ if(!empty($sigFile)) @unlink(storage_dir().'/'.$sigFile);
                if(!empty($initialsFile)) @unlink(storage_dir().'/'.$initialsFile); }
            if(!$err){
                foreach($fields as $f){
                    if($f['type']!=='attachment') continue;
                    if(empty($fieldVisible[(int)$f['id']])) continue;
                    $af=$_FILES['field_'.$f['id']]??null;
                    if(!$af || (int)($af['error']??UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE) continue;
                    $ar=p3_attachment_accept_upload($af,$envId,(int)$signer['id'],(int)$f['id'],(string)$f['label']);
                    if(empty($ar['ok'])){ $err=(string)($ar['error']??'Attachment could not be uploaded.'); break; }
                    $values[$f['id']]=(string)($ar['attachment']['original_name']??$values[$f['id']]);
                }
                if($err){ if(!empty($sigFile)) @unlink(storage_dir().'/'.$sigFile);
                    if(!empty($initialsFile)) @unlink(storage_dir().'/'.$initialsFile); }
            }
            if(!$err){
                // Phase 5: photo fields — validated image stored, filename is the value.
                foreach($fields as $f){
                    if($f['type']!=='photo') continue;
                    if(empty($fieldVisible[(int)$f['id']])) continue;
                    $af=$_FILES['field_'.$f['id']]??null;
                    if(!$af || (int)($af['error']??UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE) continue;
                    if((int)($af['error']??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_OK || empty($af['tmp_name']) || !is_uploaded_file($af['tmp_name'])){ $err='That photo could not be uploaded. Try again.'; break; }
                    if((int)($af['size']??0) > 10000000){ $err='That photo is too large (10 MB max).'; break; }
                    $raw=(string)file_get_contents($af['tmp_name']);
                    $isPng=str_starts_with($raw,"\x89PNG\r\n\x1a\n"); $isJpg=str_starts_with($raw,"\xff\xd8\xff");
                    if(!$isPng && !$isJpg){ $err='Photo must be a PNG or JPEG image.'; break; }
                    $info=@getimagesizefromstring($raw);
                    if(!$info || $info[0]<10 || $info[1]<10 || $info[0]>12000 || $info[1]>12000){ $err='That photo could not be read. Try a different PNG or JPEG.'; break; }
                    $pname='photo-'.$signer['id'].'-'.$f['id'].'-'.bin2hex(random_bytes(6)).($isPng?'.png':'.jpg');
                    if(file_put_contents(storage_dir().'/'.$pname,$raw)===false){ $err='That photo could not be saved. Please try again.'; break; }
                    $values[$f['id']]=$pname;
                }
                if($err){ if(!empty($sigFile)) @unlink(storage_dir().'/'.$sigFile);
                    if(!empty($initialsFile)) @unlink(storage_dir().'/'.$initialsFile); }
            }
            if(!$err){
                $upd=sm_signer_transition(db(),(int)$signer['id'],'signed',$signer['email'],'',
                    ['action'=>'sign','audit_event'=>false,'check_group'=>true,
                     'extra_set'=>['signed_at'=>now(),'ip'=>ip(),'ua'=>ua(),'sig_type'=>$sigType,
                                   'sig_text'=>$sigText,'sig_file'=>$sigFile,'sig_style'=>$sigStyle,
                                   'meaning'=>setting('part11_mode')==='1'?($_POST['meaning']??null):null,
                                   'consent_at'=>now(),'consent_version'=>CONSENT_VERSION,
                                   'initials_text'=>$initialsText!==''?$initialsText:null,
                                   'initials_file'=>$initialsFile,
                                   'initials_style'=>$initialsFile?$initialsStyle:null]]);
                if(!$upd['ok']){ if($sigFile) @unlink(storage_dir().'/'.$sigFile);
                    if($initialsFile) @unlink(storage_dir().'/'.$initialsFile);
                    header('Location: index.php?page=sign&token='.urlencode($token));exit; }
                foreach($values as $fid=>$val) db()->prepare('UPDATE fields SET value=? WHERE id=? AND signer_id=?')->execute([$val,$fid,$signer['id']]);
                audit($envId,'consent',$signer['name'].' <'.$signer['email'].'> agreed to electronic records (disclosure version '.CONSENT_VERSION.')');
                audit($envId,'signed',$signer['name'].' <'.$signer['email'].'> ('.$sigType.'/'.$sigAuditSource.($sigStyle?', style '.$sigStyle:'').($initialsFile?', initials adopted':'').', group '.$signer['ord'].')');
                webhook_notify(get_envelope($envId),'envelope.signed');
                foreach($formulaAudit as $fa) audit($envId,'formula_evaluated',$fa);
                maybe_complete($envId);
                header('Location: index.php?page=sign&token='.urlencode($token));exit;
            }
        }
    } else {
        if(empty($signer['viewed_at'])){
            $vu=sm_signer_transition(db(),(int)$signer['id'],'viewed',$signer['email'],
                $signer['name'].' <'.$signer['email'].'>',
                ['action'=>'view','extra_set'=>['viewed_at'=>now()],
                 'where_sql'=>'viewed_at IS NULL']);
            if($vu['ok']) webhook_notify(get_envelope($envId),'envelope.viewed'); }
    }
    /* ---- Phase 1: document-rendered signing ----
       The document renders in-page (bundled PDF.js, same-origin only)
       with field overlays at the stored x/y% geometry. The Phase 0 form
       below is the fallback: it is what renders with no JS, and sign.js
       reveals it again if rendering fails, so a signer is never blocked.
       Field controls keep their names/order; sign.js moves the actual
       controls into the overlays once pages render (one source of truth,
       two-way focus for free). */
    $docsList=v5doc_list_documents(db(),$envId) ?: [['doc_index'=>0,'original_name'=>$signer['original_name'],'page_count'=>0]];
    $allSigners=get_signers($envId);
    $signerIdx=[]; foreach($allSigners as $i=>$sg) $signerIdx[(int)$sg['id']]=$i;
    $st=db()->prepare('SELECT f.*, s.name AS signer_name, s.status AS signer_status FROM fields f JOIN signers s ON s.id=f.signer_id WHERE f.envelope_id=? ORDER BY f.doc_index, f.page, f.y, f.x, f.id');
    $st->execute([$envId]); $allFields=$st->fetchAll();
    $envRow=get_envelope($envId); $senderInfo=envelope_sender($envRow ?: []);
    $isApprover=($signer['kind']??'signer')==='approver';
    $signConfig=[
        'docs'=>array_map(fn($d)=>['index'=>(int)$d['doc_index'],'name'=>(string)$d['original_name'],
            'url'=>'index.php?page=sign_original&doc='.(int)$d['doc_index'].'&token='.$token],$docsList),
        'fields'=>array_map(fn($f)=>[
            'id'=>(int)$f['id'],'doc'=>(int)($f['doc_index']??0),'page'=>(int)$f['page'],
            'x'=>(float)$f['x'],'y'=>(float)$f['y'],
            'w'=>field_size($f)[0],'h'=>field_size($f)[1],'type'=>(string)$f['type'],
            'label'=>(string)$f['label'],'required'=>!empty($f['required']),'fontSize'=>field_font_size($f['font_size']??null),
            'own'=>(int)$f['signer_id']===(int)$signer['id'] && !$isApprover,
            'signerName'=>(string)$f['signer_name'],'signerIdx'=>$signerIdx[(int)$f['signer_id']]??0,
            'value'=>($f['signer_status']==='signed' && (int)$f['signer_id']!==(int)$signer['id'])?(string)($f['value']??''):'',
        ],$allFields),
        'signerName'=>(string)$signer['name'],'signerEmail'=>(string)$signer['email'],'title'=>(string)$signer['title'],'senderName'=>(string)($senderInfo['name']??''),
        'message'=>trim((string)($envRow['email_message']??'')),
        'pageCount'=>array_sum(array_map(fn($d)=>(int)($d['page_count']??0),$docsList)),
        'approver'=>$isApprover,
        'pdfjs'=>['worker'=>'assets/pdfjs/pdf.worker.min.js','cmaps'=>'assets/pdfjs/cmaps/',
            'fonts'=>'assets/pdfjs/standard_fonts/'],
    ];
    $viewerHtml='<section class="sd-viewer" id="doc-viewer" aria-label="Document" hidden>'
        .'<div class="sd-viewer-bar">'
        .'<button type="button" class="btn-secondary btn-sm" id="page-prev" aria-label="Previous page">'.icon('arrow-left').'</button>'
        .'<span class="sd-viewer-page" id="page-label" aria-live="polite">Loading document</span>'
        .'<button type="button" class="btn-secondary btn-sm" id="page-next" aria-label="Next page">'.icon('arrow-right').'</button>'
        .'<span class="sd-spacer"></span>'
        .'<span class="sd-viewer-doc" id="doc-label"></span>'
        .'<button type="button" class="btn-secondary btn-sm" id="zoom-out" aria-label="Zoom out">'.icon('minus').'</button>'
        .'<span class="sd-viewer-zoom" id="zoom-label">100%</span>'
        .'<button type="button" class="btn-secondary btn-sm" id="zoom-in" aria-label="Zoom in">'.icon('plus').'</button>'
        .'<button type="button" class="btn-secondary btn-sm" id="zoom-fit">'.icon('fit').'Fit width</button>'
        .'</div>'
        .'<div class="sd-viewer-body"><aside class="sd-thumbs" id="doc-thumbs" aria-label="Pages"></aside>'
        .'<div class="sd-pages" id="doc-pages" tabindex="0" aria-label="Document pages"></div></div>'
        .'<p class="sd-viewer-status muted" id="viewer-status" role="status"></p></section>';
    /* Round 5: decline / assign / ask are proper sheets, not buried
       <details> cards. Server renders the full form (usable with no
       JS, stacked); sign.js lifts each panel into a bottom sheet on
       phone / centred dialog on desktop, with focus management,
       inline validation and a two-step decline confirm. */
    $docTitle='<p class="sd-action-doc">'.e($signer['title']).'</p>';
    $sheetHead=function(string $id,string $title): string {
        return '<div class="sd-action-grab" aria-hidden="true"></div>'
            .'<div class="sd-action-head"><h2 id="'.$id.'-title" tabindex="-1">'.e($title).'</h2>'
            .'<button type="button" class="btn-secondary sd-action-x" data-close-panel>Close</button></div>';
    };
    $delegatePanel='';
    if(!empty($signer['allow_delegate'])){
        $delegatePanel='<section class="sd-action-panel" id="delegate-panel" data-action-panel'
            .($delegateErr?' data-server-error="1"':'').' aria-labelledby="delegate-panel-title">'
            .'<div class="sd-action-backdrop" data-close-panel></div>'
            .'<div class="sd-action-sheet" role="dialog" aria-modal="true" aria-labelledby="delegate-panel-title">'
            .$sheetHead('delegate-panel','Assign to someone else').$docTitle
            .'<p>Not the right person to sign? Send this document to someone else instead.</p>'
            .'<ul class="sd-action-next"><li>They get their own signing link by email.</li>'
            .'<li>Your link will stop working straight away.</li>'
            .'<li>The sender is told about the change.</li></ul>'
            .($delegateErr?'<div class="err" role="alert">'.e($delegateErr).'</div>':'')
            .'<form method="post" novalidate>'.csrf_field().'<input type="hidden" name="action" value="delegate">'
            .'<label>New signer full name<input name="delegate_name" autocomplete="name" required maxlength="255" value="'.e(input_string($_POST['delegate_name']??'')).'"></label>'
            .'<p class="sd-field-error" data-error-for="delegate_name" role="alert" hidden></p>'
            .'<label>New signer email<input name="delegate_email" type="email" inputmode="email" autocomplete="email" required maxlength="255" value="'.e(input_string($_POST['delegate_email']??'')).'"></label>'
            .'<p class="sd-field-error" data-error-for="delegate_email" role="alert" hidden></p>'
            .'<label>Message to the sender <span class="sd-optional">(optional)</span><textarea name="delegate_reason" rows="2" maxlength="1000" placeholder="For example: Sam handles payroll">'.e(input_string($_POST['delegate_reason']??'')).'</textarea></label>'
            .'<div class="sd-action-actions"><button type="button" class="btn-secondary" data-close-panel>Cancel</button>'
            .'<button class="sd-sheet-primary">Assign and email them</button></div></form></div></section>';
    }
    $declineReasons=['This is not for me','I do not agree with this document',
        'Some details are wrong','I need more information first','Other reason'];
    $declineChips='';
    foreach($declineReasons as $r)
        $declineChips.='<label class="sd-reason-chip"><input type="radio" name="decline_reason_choice" value="'.e($r).'"> '.e($r).'</label>';
    $declinePanel='<section class="sd-action-panel" id="decline-panel" data-action-panel aria-labelledby="decline-panel-title">'
        .'<div class="sd-action-backdrop" data-close-panel></div>'
        .'<div class="sd-action-sheet" role="dialog" aria-modal="true" aria-labelledby="decline-panel-title">'
        .$sheetHead('decline-panel','Decline to sign').$docTitle
        .'<form method="post" novalidate>'.csrf_field().'<input type="hidden" name="action" value="decline">'
        .'<div class="sd-decline-step" id="decline-step-reason">'
        .'<p>If you decline, the sender is told and this document cannot be signed with your link. '
        .'You can give a reason so they know what to fix.</p>'
        .'<fieldset class="sd-reason-group"><legend>Why are you declining? <span class="sd-optional">(optional)</span></legend>'
        .$declineChips.'</fieldset>'
        .'<label>Anything else the sender should know? <span class="sd-optional">(optional)</span>'
        .'<textarea name="decline_reason" rows="2" maxlength="1000"></textarea></label>'
        .'<div class="sd-action-actions"><button type="button" class="btn-secondary" data-close-panel>Cancel</button>'
        .'<button type="button" class="btn-danger sd-sheet-primary" id="decline-continue">Continue</button></div></div>'
        .'<div class="sd-decline-step sd-decline-confirm" id="decline-step-confirm">'
        .'<h3>Decline this document?</h3>'
        .'<p class="sd-decline-summary" id="decline-summary"></p>'
        .'<ul class="sd-action-next"><li>The sender is told straight away.</li>'
        .'<li>Your link stops working and the document cannot be signed.</li>'
        .'<li>This cannot be undone. If it is a mistake, the sender must send it again.</li></ul>'
        .'<div class="sd-action-actions"><button type="button" class="btn-secondary" id="decline-back">Back</button>'
        .'<button class="btn-danger sd-sheet-primary" id="decline-confirm-btn">Yes, decline</button></div></div>'
        .'</form></div></section>';
    $otherOptions=function(bool $withAsk) use ($signer): string {
        $row=function(string $panel,string $iconName,string $label,string $hint): string {
            return '<a class="sd-other-row'.($panel==='decline-panel'?' is-danger':'').'" href="#'.$panel.'" data-open-panel="'.$panel.'">'
                .icon($iconName).'<span class="sd-other-row-text"><strong>'.e($label).'</strong>'
                .'<span>'.e($hint).'</span></span>'.icon('chevron','sd-icon sd-other-chev').'</a>';
        };
        return '<section class="sd-other-options" id="other-options" aria-label="Other options">'
            .'<h2>Other options</h2>'
            .($withAsk?$row('comments-panel','message','Ask a question','Message the sender about this document'):'')
            .(!empty($signer['allow_delegate'])?$row('delegate-panel','assign','Assign to someone else','Send it to the right person instead'):'')
            .$row('decline-panel','x-circle','Decline to sign','Tell the sender you will not sign')
            .'</section>';
    };
    $disclosureHtml='<div class="sd-disclosure"><h2>Before you sign</h2>'
        .implode('',array_map(fn($ln)=>'<p>'.e($ln).'</p>',consent_disclosure_lines())).'</div>';
    $part11Html=setting('part11_mode')==='1'
        ? '<p><strong>Part 11 mode:</strong> sign in with your own identity-confirmed account first.</p>'
          .'<label>Re-enter your account password<input type="password" name="part11_password" required autocomplete="current-password"></label>'
          .'<label>Meaning of signature<select name="meaning" required><option value="">Choose...</option><option value="approval">Approval</option><option value="review">Review</option><option value="responsibility">Responsibility</option><option value="authorship">Authorship</option></select></label>' : '';
    $scriptsHtml='<script>window.HANKO_SIGN='.json_encode($signConfig,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT).';</script>'
        .'<script src="'.asset_url('assets/pdfjs/pdf.min.js').'" defer></script>'
        .'<script src="'.asset_url('assets/sigpad.js').'" defer></script><script src="'.asset_url('assets/sign.js').'" defer></script>'
        .'<script src="'.asset_url('assets/phase4.js').'" defer></script>';
    if($isApprover){
        layout('Approve','<ol class="sd-steps"><li aria-current="step"><span class="sd-step-n">1</span>Read</li><li><span class="sd-step-n">2</span>Approve</li><li><span class="sd-step-n">3</span>Done</li></ol>'
        .'<section class="sd-welcome"><h1>Approve: '.e($signer['title']).'</h1><p>Hello '.e($signer['name']).', '.e($senderInfo['name']).' asked you to approve this document. '
        .'Read it below first, then approve at the bottom. You do not sign any fields.</p>'
        .(trim((string)($envRow['email_message']??''))!==''?'<p class="sd-sender-message">'.e(trim((string)$envRow['email_message'])).'</p>':'')
        .'<div class="sd-welcome-actions">'
        .(!empty($signer['allow_delegate'])?'<a class="sd-other-row" href="#delegate-panel" data-open-panel="delegate-panel">'.icon('assign')
        .'<span class="sd-other-row-text"><strong>Assign to someone else</strong><span>Send it to the right person instead</span></span>'.icon('chevron','sd-icon sd-other-chev').'</a>':'')
        .'<a class="sd-other-row is-danger" href="#decline-panel" data-open-panel="decline-panel">'.icon('x-circle')
        .'<span class="sd-other-row-text"><strong>Decline</strong><span>Tell the sender you will not approve</span></span>'.icon('chevron','sd-icon sd-other-chev').'</a>'
        .'</div></section>'
        .($err && !$delegateErr?'<div class="err" role="alert">'.e($err).'</div>':'')
        .'<p class="sd-doc-links">'.implode(' &middot; ',array_map(fn($d)=>'<a class="btn btn-secondary" href="index.php?page=sign_original&doc='.(int)$d['doc_index'].'&token='.e($token).'" target="_blank" rel="noopener">'.icon('document').'Open '.e($d['original_name']).' (PDF)</a>',$docsList)).'</p>'
        .$viewerHtml
        .'<form method="post" id="approveform">'.csrf_field().'<input type="hidden" name="action" value="approve">'
        .'<input type="hidden" name="consent_version" value="'.CONSENT_VERSION.'">'
        .$disclosureHtml.$part11Html
        .'<label class="check" id="consent-row"><input type="checkbox" name="consent" value="1"'.(!empty($_POST['consent'])?' checked':'').'> I have read this document and I agree to use electronic records and approve it. <span class="req-star" aria-hidden="true">*</span></label>'
        .'<div class="sd-sign-bar"><span class="sd-spacer"></span><button>'.icon('check').'Approve document</button></div></form>'
        .$otherOptions(false).$delegatePanel.$declinePanel.$scriptsHtml);exit;
    }
    $inputs='';
    $requiredTotal=0; $optionalTotal=0; $seenInitials=false; $seenNameField=false;
    foreach($fields as $f){
        if($f['type']==='signature') continue;
        $isReq=!empty($f['required']);
        // Initials fields are one adopted item, however many there are.
        if($f['type']==='initials'){ if(!$seenInitials){ $seenInitials=true; $isReq?$requiredTotal++:$optionalTotal++; } }
        elseif($f['type']==='formula'){ /* calculated, not counted */ }
        elseif($isReq) $requiredTotal++; else $optionalTotal++;
        $req=$isReq?' required':'';
        $posted=$postedValues[$f['id']]??null;
        $label=e($f['label']).($isReq?' <span class="req-star" aria-hidden="true">*</span>':' <span class="sd-optional">(optional)</span>');
        $fsVal=field_font_size($f['font_size']??null); $fsStyle=$fsVal!==null?' style="font-size:'.$fsVal.'pt"':'';
        $data=' data-required="'.($isReq?'1':'0').'" data-field-type="'.e($f['type']).'" data-label="'.e($f['label']).'"'
            .(!empty($f['conditional'])?' data-conditional="'.e($f['conditional']).'"':'')
            .($f['type']==='formula'?' data-formula="'.e($f['formula']??'').'"':'');
        if($f['type']==='formula'){
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><label>'.$label
              .'<input type="text" name="field_'.(int)$f['id'].'" readonly'.$data.$fsStyle.' value="" placeholder="Calculated from your answers"></label>'
              .'<p class="muted">Calculated automatically: '.e($f['formula']??'').'</p></div>';
        } elseif($f['type']==='photo'){
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><label>'.$label
              .'<input type="file" name="field_'.(int)$f['id'].'" accept=".png,.jpg,.jpeg,image/png,image/jpeg" capture="environment"'.$req.$data.'></label>'
              .'<p class="muted sd-attach-note">PNG or JPEG photo, 10 MB max. It will be placed in the photo box on the form.</p></div>';
        } elseif($f['type']==='comb'){
            $cj=json_decode((string)($f['options']??''),true);
            $ncells=(is_array($cj)&&!empty($cj['cells']))?count($cj['cells']):10;
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><label>'.$label
              .'<input type="text" name="field_'.(int)$f['id'].'" autocapitalize="characters" autocomplete="off" maxlength="120"'.$req.$data.$fsStyle
              .' value="'.e($posted??trim((string)($f['default_value']??''))).'" placeholder="'.$ncells.' boxes, one letter each"></label>'
              .'<p class="muted">Type normally — letters are placed one per printed box. Dates can include / separators.</p></div>';
        } elseif($f['type']==='attachment'){
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><label>'.$label
              .'<input type="file" name="field_'.(int)$f['id'].'" accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg"'.$req.$data.'></label>'
              .'<p class="muted sd-attach-note">PDF, PNG or JPEG, 10 MB max. '.e(p3_attachment_virus_scan_note()).'</p></div>';
        } elseif($f['type']==='checkbox'){
            $cbChecked=$posted!==null?$posted==='1':in_array(strtolower(trim((string)($f['default_value']??''))),['1','yes','true'],true);
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><label class="check"><input type="checkbox" name="field_'.(int)$f['id'].'" value="1"'.$data.($cbChecked?' checked':'').'> '.$label.'</label></div>';
        } elseif($f['type']==='dropdown'){
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><label>'.$label.'<select name="field_'.(int)$f['id'].'"'.$req.$data.$fsStyle.'><option value="">Choose...</option>';
            $ddSel=$posted??trim((string)($f['default_value']??''));
            foreach(array_map('trim',explode(',',(string)($f['options']??''))) as $o) if($o!=='') $inputs.='<option value="'.e($o).'"'.($ddSel===$o?' selected':'').'>'.e($o).'</option>';
            $inputs.='</select></label></div>';
        } elseif($f['type']==='radio'){
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><fieldset class="sd-fieldset"><legend>'.$label.'</legend>';
            foreach(array_map('trim',explode(',',(string)($f['options']??''))) as $o) if($o!=='')
                $inputs.='<label class="radio"><input type="radio" name="field_'.(int)$f['id'].'" value="'.e($o).'"'.$req.$data.(($posted??trim((string)($f['default_value']??'')))===$o?' checked':'').'> '.e($o).'</label>';
            $inputs.='</fieldset></div>';
        } else {
            $prefill=$posted;
            if($prefill===null && trim((string)($f['default_value']??''))!=='') $prefill=trim((string)$f['default_value']);
            if($f['type']==='date' && $prefill!==null && $prefill!==''){ $nd=au_date_normalize((string)$prefill); if($nd!==null) $prefill=$nd; }
            if($prefill===null && $f['type']==='date' && $isReq) $prefill=date('d/m/Y');
            // Prefill the signer's name into the first name field only.
            // Later name fields are other people (next of kin and so on).
            $prefilledAttr='';
            if($f['type']==='name'){
                if(!$seenNameField && $prefill===null){ $prefill=$signer['name']; $prefilledAttr=' data-prefilled="1"'; }
                $seenNameField=true;
            }
            $autoInit='';
            if($f['type']==='initials' && $prefill===null){
                $prefill=''; foreach(preg_split('/\s+/',$signer['name']) as $pt) if($pt!=='') $prefill.=strtoupper(mb_substr($pt,0,1,'UTF-8')).'.';
                $autoInit=' data-auto-initials="1"';
            }
            // Input type follows what the field asks for, not just its
            // stored type: senders often place DOB/expiry/phone/email as
            // plain text or number fields. Number inputs are never used:
            // their spinbox strips leading zeros and rejects spaces/+61.
            $lbl=strtolower((string)$f['label']);
            $isDateField=$f['type']==='date'
                || (bool)preg_match('/\b(dob|d\.o\.b|date of birth|birth date|expiry|expires|expiration|valid (to|until)|start date|end date|commencement)\b/',$lbl);
            $type='text'; $attrs=' autocomplete="off"';
            if($isDateField){
                $attrs=' inputmode="numeric" autocomplete="off" placeholder="DD/MM/YYYY" data-au-date="1"'
                    .' pattern="[0-9]{1,2}/[0-9]{1,2}/[0-9]{4}" title="Use DD/MM/YYYY, for example 15/12/2026"';
                if($prefill!==null && $prefill!=='' && $f['type']!=='date'){
                    $nd=au_date_normalize((string)$prefill); if($nd!==null) $prefill=$nd;
                }
            } elseif(preg_match('/\be-?mail\b/',$lbl)){
                $type='email'; $attrs=' inputmode="email" autocomplete="email" placeholder="name@example.com"';
            } elseif(preg_match('/\b(phone|mobile|telephone|contact number)\b/',$lbl)){
                $type='tel'; $attrs=' inputmode="tel" autocomplete="tel" placeholder="04xx xxx xxx"';
            } elseif(preg_match('/\b(postcode|post code|bsb|account|abn|acn|tfn|tax file|medicare|licen[cs]e|passport|member|employee (id|number|no)|staff (id|number|no)|super|fund member)\b/',$lbl)){
                $attrs=' inputmode="numeric" autocomplete="off"';
            } elseif($f['type']==='number'){
                $attrs=preg_match('/\b(amount|rate|salary|wage|pay|hours|price|cost|total|balance|percent|age|years|quantity|qty)\b/',$lbl)
                    ? ' inputmode="decimal" autocomplete="off"'
                    : ' inputmode="numeric" autocomplete="off"';
            } elseif($f['type']==='name'){
                $attrs=$prefilledAttr!==''?' autocomplete="name"':' autocomplete="off"';
            } elseif(preg_match('/\b(address|street)\b/',$lbl)){
                $attrs=' autocomplete="street-address"';
            } elseif(preg_match('/\bsuburb\b|\bcity\b/',$lbl)){
                $attrs=' autocomplete="address-level2"';
            }
            $inputs.='<div class="sd-field-row" id="field-'.(int)$f['id'].'"><label>'.$label.'<input type="'.$type.'"'.$attrs.' name="field_'.(int)$f['id'].'"'.$req.$data.$fsStyle.$autoInit.$prefilledAttr.' value="'.e($prefill??'').'"></label></div>';
        }
    }
    $hasSigField=false; $hasRequiredSigField=false; foreach($fields as $f) if($f['type']==='signature'){ $hasSigField=true; if(!empty($f['required'])) $hasRequiredSigField=true; }
    if($hasSigField){ $hasRequiredSigField?$requiredTotal++:$optionalTotal++; }
    $postedSource=in_array($_POST['sig_source']??'',['drawn','typed','upload','saved'],true)?$_POST['sig_source']:'typed';
    if($postedSource==='saved' && !$savedSig) $postedSource='typed';
    $postedStyle=sig_style_valid(isset($_POST['sig_style'])?input_string($_POST['sig_style']):null) ?? 'caveat';
    $styleCards='';
    foreach(SIG_STYLES as $key=>$st){
        $styleCards.='<label class="sd-sig-style"><input type="radio" name="sig_style" value="'.e($key).'"'.($key===$postedStyle?' checked':'').'>'
            .'<span class="sd-sig-preview" data-sig-preview style="font-family:'.e($st['family']).'">'.e($signer['name']).'</span>'
            .'<span class="sd-sig-style-name">'.e($st['label']).'</span></label>';
    }
    $savedPanel='';
    if($savedSig){
        $savedPreview='';
        if(!empty($savedSig['saved_sig_file']) && is_file(storage_dir().'/'.basename((string)$savedSig['saved_sig_file']))){
            $rawSaved=(string)file_get_contents(storage_dir().'/'.basename((string)$savedSig['saved_sig_file']));
            $mimeSaved=str_starts_with($rawSaved,"\x89PNG")?'image/png':'image/jpeg';
            if(strlen($rawSaved)<=600000) $savedPreview='<img class="sd-sig-preview-img" id="saved-sig-img" alt="Your saved signature" src="data:'.$mimeSaved.';base64,'.base64_encode($rawSaved).'">';
        }
        if($savedPreview==='' && trim((string)($savedSig['saved_sig_text']??''))!==''){
            $fam=SIG_STYLES[sig_style_valid($savedSig['saved_sig_style']??null)??'caveat']['family'];
            $savedPreview='<span class="sd-sig-preview" id="saved-sig-text" style="font-family:'.e($fam).';font-size:34px">'.e($savedSig['saved_sig_text']).'</span>';
        }
        $savedPanel='<div class="sd-sig-panel" id="sig-panel-saved" role="tabpanel"'.($postedSource==='saved'?'':' hidden').'>'
            .'<p>Use the signature saved on your account. It will be applied to every signature field.</p>'
            .$savedPreview
            .'<p class="muted">Not right? Choose Draw, Type or Upload above to use a different signature for this document.</p></div>';
    }
    $banner='';
    if($err && !$commentErr && (!$delegateErr || empty($signer['allow_delegate']))){
        $firstMissing=$missingFields[0]??null;
        $banner='<div class="sd-banner sd-banner-error" role="alert" id="sign-banner">'.e($err)
            .($firstMissing?' <a class="btn btn-secondary btn-sm" href="#'.($firstMissing['id']==='signature'?'signature-section':($firstMissing['id']==='consent'?'review-panel':'field-'.(int)$firstMissing['id'])).'">Go to '.e($firstMissing['label']).'</a>':'')
            .'</div>';
    }
    $autoInitials=''; foreach(preg_split('/\s+/',$signer['name']) as $pt) if($pt!=='') $autoInitials.=strtoupper(mb_substr($pt,0,1,'UTF-8')).'.';
    $postedInitials=input_string($_POST['initials_text']??'');
    $welcome='<section class="sd-welcome" id="sign-welcome"><h1>Sign: '.e($signer['title']).'</h1>'
        .'<p>Hello '.e($signer['name']).', '.e($senderInfo['name']).' sent you this document to sign. No account needed.</p>'
        .'<p class="sd-welcome-counts"><strong>'.$requiredTotal.' required field'.($requiredTotal===1?'':'s').'</strong>'
        .($optionalTotal?' and '.$optionalTotal.' optional field'.($optionalTotal===1?'':'s'):'')
        .($signer['env_expires']?' &middot; please sign by '.e(human_date((string)$signer['env_expires'])):'').'.</p>'
        .'<p class="muted">First read the document, then fill in your details, review your answers and sign. '
        .'Your name may already be filled in on the first name field — check it, and type other people\'s names (such as next of kin) yourself.</p>'
        .'<div class="sd-welcome-actions">'
        .'<a class="sd-other-row" href="#comments-panel" data-open-panel="comments-panel">'.icon('message')
        .'<span class="sd-other-row-text"><strong>Ask a question</strong><span>Message the sender about this document</span></span>'.icon('chevron','sd-icon sd-other-chev').'</a>'
        .(!empty($signer['allow_delegate'])?'<a class="sd-other-row" href="#delegate-panel" data-open-panel="delegate-panel">'.icon('assign')
        .'<span class="sd-other-row-text"><strong>Assign to someone else</strong><span>Not the right person? Send it to them instead</span></span>'.icon('chevron','sd-icon sd-other-chev').'</a>':'')
        .'<a class="sd-other-row is-danger" href="#decline-panel" data-open-panel="decline-panel">'.icon('x-circle')
        .'<span class="sd-other-row-text"><strong>Decline to sign</strong><span>Tell the sender you will not sign</span></span>'.icon('chevron','sd-icon sd-other-chev').'</a>'
        .'</div></section>';
    // Phase 4: signature drawn on phone, if one arrived.
    $phoneSigPng='';
    try {
        p4_collab_ensure_schema();
        $poll=p4_phone_pad_poll($envId,(int)$signer['id'],'signature');
        if(($poll['status']??'')==='done' && !empty($poll['sig_file'])
            && is_file(storage_dir().'/'.basename((string)$poll['sig_file']))){
            $rawPhone=(string)file_get_contents(storage_dir().'/'.basename((string)$poll['sig_file']));
            if(strlen($rawPhone)<=900000) $phoneSigPng='data:image/png;base64,'.base64_encode($rawPhone);
        }
    } catch(Throwable $ex) { $phoneSigPng=''; }
    if($phoneSigPng!==''){
        $postedSource='drawn';
        $banner='<div class="sd-banner sd-banner-success" role="status">Signature received from your phone. '
            .'It will be applied when you sign. Draw or type instead if you want to change it.</div>'.$banner;
    }
    $commentsPanel=p4_signer_comments_panel($envId,(int)$signer['id'],$token,(string)$signer['title'],(string)($senderInfo['name']??''),$commentErr);
    layout('Sign','<ol class="sd-steps" id="sign-steps"><li aria-current="step"><span class="sd-step-n">1</span>Read</li><li><span class="sd-step-n">2</span>Fill in</li><li><span class="sd-step-n">3</span>Review</li><li><span class="sd-step-n">4</span>Sign</li></ol>'
        .$welcome.$banner
        .'<p class="sd-doc-links">'.implode(' &middot; ',array_map(fn($d)=>'<a class="btn btn-secondary" href="index.php?page=sign_original&doc='.(int)$d['doc_index'].'&token='.e($token).'" target="_blank" rel="noopener">'.icon('document').'Open '.e($d['original_name']).' (PDF)</a>',$docsList)).'</p>'
        .'<div class="sd-sign-progress" id="sign-progress"><div class="sd-progress-row"><span id="sign-progress-text">'
        .($requiredTotal>0?$requiredTotal.' required field'.($requiredTotal===1?'':'s').' to complete':'No required fields')
        .'</span><div class="sd-progress" role="progressbar" aria-valuemin="0" aria-valuemax="'.max(1,$requiredTotal).'" aria-valuenow="0" aria-label="Required fields completed" id="sign-progress-bar"><i style="width:0%"></i></div></div>'
        .'<div id="sign-progress-banner"></div></div>'
        .'<form method="post" id="signform" class="sd-sign-form" enctype="multipart/form-data" novalidate>'.csrf_field()
        .$viewerHtml
        .'<div id="fallback-panel"><h2>Your fields</h2>'
        .'<p class="muted" id="fallback-note">Complete each field below. The document is linked above as a PDF.</p>'
        .$inputs
        .'<div id="signature-home"><section id="signature-section"><h2>Your signature'.($hasRequiredSigField?' <span class="req-star" aria-hidden="true">*</span>':' <span class="sd-optional">(optional)</span>').'</h2>'
        .'<input type="hidden" name="sig_source" id="sig_source" value="'.e($postedSource).'">'
        .'<input type="hidden" name="initials_png" id="initials_png">'
        .'<input type="hidden" name="initials_style" id="initials_style" value="'.e($postedStyle).'">'
        .'<div class="sd-grid-2"><label>Full name<input name="sig_text" id="sig_text" maxlength="255" autocomplete="name" placeholder="'.e($signer['name']).'" value="'.e(is_scalar($_POST['sig_text']??null)?$_POST['sig_text']:'').'"></label>'
        .'<label>Initials<input name="initials_text" id="initials_text" maxlength="64" autocomplete="off" value="'.e($postedInitials!==''?$postedInitials:$autoInitials).'"></label></div>'
        .'<div class="sd-sig-tabs" role="tablist" aria-label="Signature method">'
        .'<button type="button" role="tab" data-sig-tab="drawn" aria-selected="'.($postedSource==='drawn'?'true':'false').'">Draw</button>'
        .'<button type="button" role="tab" data-sig-tab="typed" aria-selected="'.($postedSource==='typed'?'true':'false').'">Type</button>'
        .'<button type="button" role="tab" data-sig-tab="upload" aria-selected="'.($postedSource==='upload'?'true':'false').'">Upload</button>'
        .($savedSig?'<button type="button" role="tab" data-sig-tab="saved" aria-selected="'.($postedSource==='saved'?'true':'false').'">Saved</button>':'')
        .'</div>'
        .'<div class="sd-sig-panel" id="sig-panel-drawn" role="tabpanel"'.($postedSource==='drawn'?'':' hidden').'>'
        .'<p>Draw your signature with your finger, stylus or mouse, above the line.</p>'
        .'<p class="sd-rotate-hint muted">Tip: turning your phone sideways gives you a wider pad.</p>'
        .'<canvas id="pad" class="sd-sig-canvas" width="700" height="200" role="img" aria-label="Signature drawing pad"></canvas>'
        .'<div class="sd-pad-bar"><button type="button" id="pad-undo" class="btn-secondary" disabled>Undo stroke</button>'
        .'<button type="button" id="clear" class="btn-secondary" disabled>Clear</button></div>'
        .'<div id="pad-preview-wrap" class="sd-pad-preview" hidden><span class="muted">How it will appear on the document:</span>'
        .'<img id="pad-preview" alt="Your drawn signature as it will appear"></div></div>'
        .'<div class="sd-sig-panel" id="sig-panel-typed" role="tabpanel"'.($postedSource==='typed'?'':' hidden').'>'
        .'<p class="muted">Choose a style. This is how your signature will appear on the document.</p>'
        .'<div class="sd-sig-styles">'.$styleCards.'</div></div>'
        .'<div class="sd-sig-panel" id="sig-panel-upload" role="tabpanel"'.($postedSource==='upload'?'':' hidden').'>'
        .'<label>Upload a signature image (PNG or JPEG, 2 MB max)<input type="file" name="sig_upload" id="sig_upload" accept="image/png,image/jpeg"></label>'
        .'<p><img id="sig-upload-preview" class="sd-sig-preview-img" alt="Uploaded signature preview" hidden></p>'
        .'<p class="muted">A clear photo or scan of your signature on white paper works best.</p></div>'
        .$savedPanel
        .p4_phone_pad_panel($token)
        .'<input type="hidden" name="sig_png" id="sig_png" value="'.e($phoneSigPng??'').'">'
        .'<div class="sd-initials-adopt"><label class="check"><input type="checkbox" id="initials-draw-toggle"> Draw my initials instead of typing them</label>'
        .'<div id="initials-draw-wrap" hidden><canvas id="initials-pad" class="sd-sig-canvas sd-initials-canvas" width="420" height="160" role="img" aria-label="Initials drawing pad"></canvas>'
        .'<div class="sd-pad-bar"><button type="button" id="initials-undo" class="btn-secondary" disabled>Undo stroke</button>'
        .'<button type="button" id="initials-clear" class="btn-secondary" disabled>Clear</button></div>'
        .'<div id="initials-preview-wrap" class="sd-pad-preview" hidden><span class="muted">How your initials will appear:</span>'
        .'<img id="initials-pad-preview" alt="Your drawn initials as they will appear"></div></div>'
        .'<p class="muted">Your initials preview: <span class="sd-sig-preview" id="initials-preview" data-initials-preview>'.e($postedInitials!==''?$postedInitials:$autoInitials).'</span></p></div>'
        .'</section></div></div>'
        .'<section id="review-panel" class="sd-review" aria-label="Review and sign">'
        .'<h2>Review and sign</h2>'
        .'<p>Check your answers first, then the completed document. Nothing is signed until you choose <strong>Sign document</strong>.</p>'
        .'<div id="review-summary"></div>'
        .$disclosureHtml.$part11Html
        .'<input type="hidden" name="consent_version" value="'.CONSENT_VERSION.'">'
        .'<label class="check" id="consent-row"><input type="checkbox" name="consent" value="1" data-required="1" data-label="Consent"'.(!empty($_POST['consent'])?' checked':'').'> I have read this document and I agree to use electronic records and signatures for it. <span class="req-star" aria-hidden="true">*</span></label>'
        .'</section>'
        .'<div class="sd-sign-bar" id="sign-bar"><span class="sd-guided-prompt" id="guided-prompt" aria-live="polite"></span>'
        .'<span class="muted" id="sign-bar-count"></span><span class="sd-spacer"></span>'
        .'<button type="button" class="btn-secondary" id="review-back" hidden>'.icon('arrow-left').'Back to document</button>'
        .'<button type="button" class="btn-secondary" id="review-now-btn" hidden>Review now</button>'
        .'<button type="button" id="guided-btn" hidden><span id="guided-label">Get Started</span></button>'
        .'<button id="sign-submit">'.icon('pen').'<span id="sign-submit-label">Sign document</span></button></div>'
        .'<div class="sd-modal" id="sig-modal" hidden><div class="sd-modal-backdrop" data-modal-close></div>'
        .'<div class="sd-modal-panel" role="dialog" aria-modal="true" aria-labelledby="sig-modal-title">'
        .'<div class="sd-modal-head"><h2 id="sig-modal-title">Adopt your signature</h2>'
        .'<button type="button" class="btn-ghost" data-modal-close aria-label="Close">'.icon('close').'</button></div>'
        .'<p class="muted">Adopt once and it will be applied to every signature field. Your initials will use the same style.</p>'
        .'<div id="sig-modal-home"></div>'
        .'<p class="err" id="sig-modal-error" role="alert" hidden></p>'
        .'<div class="sd-actions"><button type="button" class="btn-secondary" data-modal-close>Cancel</button>'
        .'<button type="button" id="sig-adopt">Adopt and sign</button></div>'
        .'</div></div>'
        .'</form>'
        .(!empty(cfg()['provider'])?'<p><a class="btn btn-secondary" href="index.php?page=provider_start&token='.e($token).'">Sign with provider (qualified signature)</a></p>':'')
        .$otherOptions(true).$commentsPanel.$delegatePanel.$declinePanel.$scriptsHtml);
    exit;
}

/* admin / member */
require_login();
if(p4_private_routes($page)) exit;
if(p3_private_routes($page)) exit;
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
        $title=trim(input_string($_POST['title']??''));
        $signers=parse_signers_json(input_string($_POST['signers_json']??''))
            ?? parse_signers(input_string($_POST['signers']??''));
        $fields=parse_fields(input_string($_POST['fields']??''));
        $file=$_FILES['pdf']??[];
        $copyRecips=parse_copy_recipients(input_string($_POST['copy_recipients']??''));
        $copyLines=count(array_filter(array_map('trim',explode("\n",input_string($_POST['copy_recipients']??'')))));
        $fieldLines=count(array_filter(array_map('trim',explode("\n",input_string($_POST['fields']??'')))));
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
                if(!$fields){ $fields=[]; $pos=0;
                    foreach($signers as $si=>$sg){ if(($sg['kind']??'signer')==='approver') continue; $pos++;
                        $fields[]=['signer'=>$si+1,'type'=>'signature','label'=>'Signature','page'=>1,'x'=>10,'y'=>max(10,84-$pos*8),'required'=>true];
                        $fields[]=['signer'=>$si+1,'type'=>'date','label'=>'Date','page'=>1,'x'=>60,'y'=>max(10,84-$pos*8),'required'=>true]; } }
                $problems=envelope_send_problems($signers,$fields,count($docs));
                if(empty($_POST['draft']) && $problems['errors']){
                    $err='Before sending: '.implode(' ',$problems['errors']);
                    foreach($docs as $d) @unlink(storage_path($d['stored_name']));
                } else {
                $envId=create_envelope_record((int)current_user()['id'],$title,$stored,$docs[0]['original_name'],$signers,$fields,['documents'=>$docs,
                    'deadline_days'=>(int)($_POST['deadline_days']??30),'reminder_days'=>max(0,min(30,(int)($_POST['reminder_days']??0))),
                    'require_otp'=>!empty($_POST['require_otp']),'draft'=>!empty($_POST['draft']),'allow_delegate'=>!empty($_POST['allow_delegate']),'attach_signed_pdf'=>!empty($_POST['attach_signed_pdf']),
                    'email_subject'=>trim(input_string($_POST['email_subject']??'')),'email_message'=>trim(input_string($_POST['email_message']??'')),
                    'copy_recipients'=>$copyRecips,'team_id'=>((int)($_POST['team_id']??0)>0&&in_array((int)$_POST['team_id'],array_map(fn($t)=>(int)$t['id'],is_admin()?db()->query('SELECT id FROM teams')->fetchAll():user_teams((int)current_user()['id'])),true))?(int)$_POST['team_id']:null]);
                form_token_consume();
                if(empty($_POST['draft'])){
                    $links=activate_group($envId); remember_links($envId,$links);
                    flash('Envelope sent to group '.(active_group($envId)??'-').'. If email is not configured, copy the signing links from the envelope page.');
                } else flash('Draft saved. Send it from the envelope page when ready.');
                foreach($problems['warnings'] as $w) flash('Check: '.$w);
                header('Location: index.php?page=envelope&id='.$envId);exit;
                }
            }
        }
    }
    $oldRecipients=parse_signers_json(input_string($_POST['signers_json']??''))
        ?? parse_signers(input_string($_POST['signers']??''));
    $oldRecipients=array_map(fn($r)=>['group'=>(int)($r['group']??1),'name'=>(string)$r['name'],'email'=>(string)$r['email'],
        'role'=>(string)($r['role']??''),'access_code'=>(string)($r['access_code']??''),'kind'=>(string)($r['kind']??'signer')],$oldRecipients);
    $oldFieldsForEditor=parse_fields($oldNewFields=input_string($_POST['fields']??''));
    if(!$oldFieldsForEditor) $oldFieldsForEditor=[
        ['signer'=>1,'type'=>'signature','label'=>'Signature','page'=>1,'x'=>10,'y'=>78,'required'=>true,'options'=>null,'doc_index'=>0,'w'=>22,'h'=>5,'default'=>null],
        ['signer'=>1,'type'=>'date','label'=>'Date','page'=>1,'x'=>60,'y'=>78,'required'=>true,'options'=>null,'doc_index'=>0,'w'=>18,'h'=>2.4,'default'=>null]];
    $editorConfig=['mode'=>'new','signers'=>array_map(fn($r)=>['name'=>$r['name'],'kind'=>$r['kind']],$oldRecipients),
        'fields'=>array_map(fn($f)=>['signer'=>(int)$f['signer'],'type'=>$f['type'],'label'=>$f['label'],'page'=>(int)$f['page'],
            'x'=>(float)$f['x'],'y'=>(float)$f['y'],'w'=>field_size($f)[0],'h'=>field_size($f)[1],
            'required'=>!empty($f['required']),'options'=>(string)($f['options']??''),'doc'=>(int)($f['doc_index']??0),
            'def'=>(string)($f['default']??'')],$oldFieldsForEditor),
        'docs'=>[],'textareaId'=>'fields'];
    $oldNew=['title'=>input_string($_POST['title']??''),'signers'=>input_string($_POST['signers']??''),'fields'=>input_string($_POST['fields']??''),'copy'=>input_string($_POST['copy_recipients']??''),'subject'=>input_string($_POST['email_subject']??''),'message'=>input_string($_POST['email_message']??''),'deadline'=>max(3,min(90,(int)($_POST['deadline_days']??30))),'reminder'=>max(0,min(30,(int)($_POST['reminder_days']??0)))];
    layout('New envelope','<div class="sd-page-head"><h1>New envelope</h1><p class="sd-lede">Upload a document, name the signers, and send signing links.</p></div>'.($err?'<div class="err" role="alert">'.e($err).'</div>':'')
      .'<form method="post" enctype="multipart/form-data">'.csrf_field().form_token_field()
      .'<section class="sd-section"><h2>Document</h2>'
      .'<label>Title<input name="title" required maxlength="255" placeholder="Consulting agreement" value="'.e($oldNew['title']).'"></label>'
      .'<label>Document (PDF or Word .docx)<input type="file" name="pdf" id="pdf" accept="application/pdf,.docx" required></label>'
      .'<label>Extra documents <span class="sd-optional">(optional, PDF or .docx, up to 9 more)</span><input type="file" name="documents[]" accept="application/pdf,.docx" multiple></label>'
      .'</section>'
      .'<section class="sd-section"><h2>Signers and fields</h2>'
      .'<p class="sd-hint">Add each recipient, then place their fields on the document. Same group signs in any order; later groups wait. Start typing a name or email to reuse a past recipient.</p>'
      .'<div id="recipient-rows" data-initial="'.e(json_encode($oldRecipients)).'"></div>'
      .'<input type="hidden" name="signers_json" id="signers-json" value="">'
      .'<noscript><label>Signers, one per line: group | Name | email | role | access code | kind signer/approver<textarea name="signers" rows="4" required placeholder="1 | Jane Smith | jane@example.com | Client">'.e($oldNew['signers']).'</textarea></label></noscript>'
      .'<div id="field-editor" hidden></div>'
      .'<div id="editor-fallback"><div class="preview" id="preview" style="display:none"><embed id="embed" type="application/pdf"><div class="overlay" id="overlay" title="Click to place a field"></div></div>'
      .'<p class="sd-hint">Choose a PDF document to place fields visually. Clicking the preview adds a signature field.</p></div>'
      .'<details class="sd-advanced"><summary>Advanced: field lines</summary>'
      .'<label>Fields, one per line: signer#; type; label; page; x%; y%; required 1/0; options (dropdown/radio, comma separated); doc#; width%; height%; default value. Types: signature, initials, date, name, text, number, checkbox, dropdown, radio.'
      .'<textarea name="fields" id="fields" rows="6">'.e($oldNew['fields']!==''?$oldNew['fields']:"1; signature; Signature; 1; 10; 78; 1; ; 1; 22; 5;\n1; date; Date; 1; 60; 78; 1; ; 1; 18; 2.4;").'</textarea></label></details>'
      .'<label>Also send the finished copy to <span class="sd-optional">(optional, one per line: Name | email)</span><textarea name="copy_recipients" rows="2">'.e($oldNew['copy']).'</textarea></label></section>'
      .'<section class="sd-section"><h2>Email to signers</h2>'
      .'<label>Subject <span class="sd-optional">(optional; default is "Please sign: title")</span><input name="email_subject" maxlength="255" placeholder="Please sign: Consulting agreement" value="'.e($oldNew['subject']).'"></label>'
      .'<label>Message to signers <span class="sd-optional">(optional)</span><textarea name="email_message" rows="3" maxlength="5000" placeholder="Hi, please review and sign by Friday. Let me know if anything is unclear.">'.e($oldNew['message']).'</textarea></label></section>'
      .'<section class="sd-section"><h2>Options</h2>'
      .'<label>Team (team members can see this envelope)<select name="team_id"><option value="0">No team</option>'
      .implode('',array_map(fn($t)=>'<option value="'.(int)$t['id'].'">'.e($t['name']).'</option>', is_admin()?db()->query('SELECT * FROM teams ORDER BY name')->fetchAll():user_teams((int)current_user()['id'])))
      .'</select></label>'
      .'<div class="sd-grid-2"><label>Deadline (days, 3-90)<input type="number" name="deadline_days" value="'.$oldNew['deadline'].'" min="3" max="90"></label>'
      .'<label>Remind every (days, 0 = never)<input type="number" name="reminder_days" value="'.$oldNew['reminder'].'" min="0" max="30"></label></div>'
      .'<div class="sd-check-row"><label class="check"><input type="checkbox" name="require_otp" value="1"'.(!empty($_POST['require_otp'])?' checked':'').'> Require emailed one-time code</label><label class="check"><input type="checkbox" name="attach_signed_pdf" value="1"'.(!empty($_POST['attach_signed_pdf'])?' checked':'').'> Attach signed PDF to completion emails (link-only if over 10 MB)</label>'
      .'<label class="check"><input type="checkbox" name="allow_delegate" value="1"'.(($_SERVER['REQUEST_METHOD']==='POST'&&empty($_POST['allow_delegate']))?'':' checked').'> Signers can assign to someone else</label>'
      .'<label class="check"><input type="checkbox" name="draft" value="1"'.(!empty($_POST['draft'])?' checked':'').'> Save as draft (do not send yet)</label></div></section>'
      .'<div class="sd-actions sd-sticky-actions"><button>'.icon('mail').'Send for signing</button></div></form>'
      .'<script>window.HANKO_EDITOR='.json_encode($editorConfig,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT).';</script>'
      .'<script src="'.asset_url('assets/recipients.js').'" defer></script>'
      .'<script src="'.asset_url('assets/pdfjs/pdf.min.js').'" defer></script>'
      .'<script src="'.asset_url('assets/formdetect.js').'" defer></script>'
      .'<script src="'.asset_url('assets/editor.js').'" defer></script>'
      .'<script>const pdf=document.getElementById("pdf");pdf.addEventListener("change",()=>{if(pdf.files[0]&&/\.pdf$/i.test(pdf.files[0].name)){document.getElementById("embed").src=URL.createObjectURL(pdf.files[0]);document.getElementById("preview").style.display="block"}});'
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
                sm_signer_transition(db(),$sid,'notified',current_user()['email'],'',
                    ['action'=>$action,'audit_event'=>false,
                     'extra_set'=>['last_reminded_at'=>now()]]);
                $sent=notify_signer($env,$s,$token,$action==='reminder'?'reminder':'new_link');
                audit($id,$action==='reminder'?'reminded_manual':'new_link',$s['email']);
                remember_links($id,[$s['email']=>sign_link($token)]);
                flash($sent?'Link emailed to '.$s['email'].'.':'Email is not configured. Copy the signing link for '.$s['name'].' below.');
            }
        } elseif($action==='copy_link'){
            // Issue a fresh signing link for copying by hand. This rotates
            // the token: any link already emailed to this signer stops
            // working, which the button label warns about. No email sent.
            $sid=(int)($_POST['signer_id']??0);
            $st=db()->prepare('SELECT * FROM signers WHERE id=? AND envelope_id=?');$st->execute([$sid,$id]);$s=$st->fetch();
            if($s&&$s['status']==='pending'&&$env['status']==='sent'&&!($env['expires_at']&&$env['expires_at']<now())){
                $token=issue_token($sid);
                audit($id,'new_link',$s['email'].' (copied by sender)');
                remember_links($id,[$s['email']=>sign_link($token)]);
                flash('New signing link ready for '.$s['email'].'. Copy it below. Any earlier link for this signer no longer works.');
            } else flash('A signing link can only be copied while the envelope is waiting and the signer has not acted.');
        } elseif($action==='correct_email'){
            $sid=(int)($_POST['signer_id']??0); $email=trim((string)($_POST['email']??''));
            $st=db()->prepare('SELECT * FROM signers WHERE id=? AND envelope_id=?');$st->execute([$sid,$id]);$s=$st->fetch();
            $g=v5_guard_mutation('envelope','correct_email',['status'=>$env['status'],'allow_php_legacy'=>true]);
            if(!$g['ok']){ flash($g['message']); }
            elseif(!$s||$s['status']!=='pending'){ flash('Signer not found or already acted.'); }
            elseif(filter_var($email,FILTER_VALIDATE_EMAIL)){
                $cr=sm_signer_transition(db(),$sid,'pending',current_user()['email'],
                    $s['name'].' -> '.$email,
                    ['action'=>'correct_email','audit_event'=>'email_corrected',
                     'require_envelope_status'=>false,
                     'extra_set'=>['email'=>$email,'otp_hash'=>null,'otp_expires'=>null],
                     'where_sql'=>'envelope_id=?','where_params'=>[$id]]);
                if(!$cr['ok']){ flash('Signer not found or already acted.'); header('Location: index.php?page=envelope&id='.$id);exit; }
                $s['email']=$email;
                if($env['status']==='sent'&&!($env['expires_at']&&$env['expires_at']<now())&&(int)$s['ord']===active_group($id)){
                    $token=issue_token($sid); $sent=notify_signer($env,$s,$token);
                    remember_links($id,[$email=>sign_link($token)]);
                    flash($sent?'Corrected and emailed to '.$email.'. Old link no longer works.':'Corrected. Copy the new signing link for '.$email.' below. Old link no longer works.');
                } else { if(!empty($s['token_hash'])) issue_token($sid); flash('Email corrected to '.$email.'.'); }
            } else flash('That email is not valid.');
        } elseif($action==='void'){
            $g=v5_guard_mutation('envelope','void',['status'=>$env['status'],'allow_php_legacy'=>true]);
            $voidReason=trim(input_string($_POST['void_reason']??''));
            if(!$g['ok']) flash($g['message']);
            elseif(empty($_POST['void_confirm'])) flash('Voiding was not confirmed, so nothing changed. Tick the confirmation box to void this envelope.');
            elseif(in_array($env['status'],['sent','draft'],true)){
                $upd=sm_envelope_transition(db(),$id,'voided',current_user()['email'],
                    current_user()['email'].($voidReason!==''?' - '.$voidReason:''),
                    ['action'=>'void','expected_from'=>['sent','draft']]);
                if(!$upd['ok']){flash('Envelope already changed state.');header('Location: index.php?page=envelope&id='.$id);exit;}
                unset($_SESSION['links'][$id]);
                webhook_notify(get_envelope($id),'envelope.voided');
                flash('Envelope voided. Signing links no longer work.');
            } else flash('Cannot void an envelope that is '.$env['status'].'.');
        } elseif($action==='delete_draft'){
            if($env['status']!=='draft') flash('Only a draft can be discarded this way.');
            elseif(empty($_POST['delete_confirm'])) flash('Discarding was not confirmed, so the draft was kept.');
            else {
                // Remove the draft record and its files. Audit rows go with
                // it: a never-sent draft has no signing evidence to keep.
                $docs=v5doc_list_documents(db(),$id);
                db()->prepare('DELETE FROM fields WHERE envelope_id=?')->execute([$id]);
                db()->prepare('DELETE FROM signers WHERE envelope_id=?')->execute([$id]);
                db()->prepare('DELETE FROM copy_recipients WHERE envelope_id=?')->execute([$id]);
                db()->prepare('DELETE FROM audit WHERE envelope_id=?')->execute([$id]);
                try { db()->prepare('DELETE FROM envelope_documents WHERE envelope_id=?')->execute([$id]); } catch(Throwable $ex) {}
                db()->prepare('DELETE FROM envelopes WHERE id=?')->execute([$id]);
                foreach($docs as $d){ $f=storage_file($d['stored_name']??''); if($f) @unlink($f); }
                $f=storage_file($env['stored_name']??''); if($f) @unlink($f);
                unset($_SESSION['links'][$id],$_SESSION['copy_links'][$id]);
                flash('Draft discarded.');
                header('Location: index.php');exit;
            }
        } elseif($action==='send_draft'){
            $g=v5_guard_mutation('envelope','send',['status'=>$env['status']]);
            if(!$g['ok']) flash($g['message']);
            elseif($env['status']==='draft'){
                $st=db()->prepare('SELECT * FROM fields WHERE envelope_id=? ORDER BY id');$st->execute([$id]);
                $problems=envelope_send_problems(get_signers($id),$st->fetchAll(),max(1,count(v5doc_list_documents(db(),$id))));
                if($problems['errors']){ flash('Before sending: '.implode(' ',$problems['errors'])); header('Location: index.php?page=review&id='.$id);exit; }
                foreach($problems['warnings'] as $w) flash('Check: '.$w);
                $deadline=max(3,min(90,(int)$env['deadline_days']));
                $upd=sm_envelope_transition(db(),$id,'sent',current_user()['email'],
                    current_user()['email'],
                    ['action'=>'send','expected_from'=>'draft',
                     'extra_set'=>['expires_at'=>gmdate('Y-m-d H:i:s',time()+$deadline*86400)]]);
                if(!$upd['ok']){flash('Envelope already changed state.');header('Location: index.php?page=envelope&id='.$id);exit;}
                webhook_notify(get_envelope($id),'envelope.sent');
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
            foreach($st->fetchAll() as $f) $fields[]=['signer'=>$signerIndex[$f['signer_id']]??1,'type'=>$f['type'],'label'=>$f['label'],'page'=>(int)$f['page'],'x'=>(float)$f['x'],'y'=>(float)$f['y'],'w'=>field_size($f)[0],'h'=>field_size($f)[1],'required'=>(bool)$f['required'],'options'=>$f['options'],'doc_index'=>(int)($f['doc_index']??0),'default'=>$f['default_value']??null,'formula'=>$f['formula']??null,'conditional'=>$f['conditional']??null,'font_size'=>field_font_size($f['font_size']??null)];
            $st=db()->prepare('SELECT * FROM copy_recipients WHERE envelope_id=?');$st->execute([$id]);$crs=$st->fetchAll();
            $newId=create_envelope_record((int)current_user()['id'],$env['title'].' (copy)',$newStored,$env['original_name'],$signers,$fields,
                ['documents'=>$newDocs,'draft'=>true,'deadline_days'=>(int)$env['deadline_days'],'reminder_days'=>(int)$env['reminder_days'],'require_otp'=>(bool)$env['require_otp'],'allow_delegate'=>!empty($env['allow_delegate']),'token_days'=>isset($env['token_days'])&&$env['token_days']!==null?(int)$env['token_days']:null,'email_subject'=>$env['email_subject']??'','email_message'=>$env['email_message']??'','copy_recipients'=>$crs,'team_id'=>$env['team_id']??null]);
            audit($id,'copied','to draft #'.$newId);
            flash('Copied to a new draft.'); header('Location: index.php?page=envelope&id='.$newId);exit;
        } elseif($action==='delete_schedule'){
            if(!empty($env['deleted_at'])) flash('Deletion is already scheduled.');
            else { $dr=sm_envelope_transition(db(),$id,(string)$env['status'],current_user()['email'],
                       current_user()['email'].' (14 day grace)',
                       ['action'=>'delete_schedule','audit_event'=>'deletion_scheduled',
                        'extra_set'=>['deleted_at'=>now(),'delete_after'=>gmdate('Y-m-d H:i:s',time()+14*86400)],
                        'where_sql'=>'deleted_at IS NULL']);
                   flash($dr['ok']?'Deletion scheduled in 14 days. You can cancel it before then.':'Deletion is already scheduled.'); }
        } elseif($action==='delete_cancel'){
            if(empty($env['deleted_at'])) flash('No deletion is scheduled.');
            else { $dr=sm_envelope_transition(db(),$id,(string)$env['status'],current_user()['email'],
                       current_user()['email'],
                       ['action'=>'delete_cancel','audit_event'=>'deletion_cancelled',
                        'extra_set'=>['deleted_at'=>null,'delete_after'=>null],
                        'where_sql'=>'deleted_at IS NOT NULL']);
                   flash($dr['ok']?'Scheduled deletion cancelled.':'No deletion is scheduled.'); }
        } elseif($action==='deadline'){
            $gr=v5_guard_mutation('envelope','deadline',['status'=>$env['status'],'allow_php_legacy'=>true]); $g=$gr['ok']?null:$gr['message'];
            if($g) flash($g); else { $d=max(3,min(90,(int)($_POST['deadline_days']??30)));
                $dr=sm_envelope_transition(db(),$id,(string)$env['status'],current_user()['email'],
                    $d.' days',
                    ['action'=>'deadline','audit_event'=>'deadline_changed','expected_from'=>['sent','draft'],
                     // Links must outlive the new deadline (see lib.php).
                     'extra_set'=>['deadline_days'=>$d,'expires_at'=>gmdate('Y-m-d H:i:s',time()+$d*86400),
                                   'token_days'=>max(envelope_token_days($env),$d)]]);
                flash($dr['ok']?'Deadline updated to '.$d.' days from now.':$dr['message']); }
        } elseif($action==='reminders_set'){
            $gr=v5_guard_mutation('envelope','reminders_set',['status'=>$env['status'],'allow_php_legacy'=>true]); $g=$gr['ok']?null:$gr['message'];
            if($g) flash($g); else { $d=max(0,min(30,(int)($_POST['reminder_days']??0)));
                $dr=sm_envelope_transition(db(),$id,(string)$env['status'],current_user()['email'],
                    'every '.$d.' days',
                    ['action'=>'reminders_set','audit_event'=>'reminders_changed','expected_from'=>['sent','draft'],
                     'extra_set'=>['reminder_days'=>$d]]);
                flash($dr['ok']?'Reminders updated.':$dr['message']); }
        } elseif($action==='nudge_all'){
            $gr=v5_guard_mutation('envelope','remind',['status'=>$env['status']]);
            if(!$gr['ok']||($env['expires_at']&&$env['expires_at']<now())) flash('Cannot remind signers of a '.$env['status'].' envelope.');
            else { $links=activate_group($id,true,'reminder'); remember_links($id,$links); links_flash($links);
                   audit($id,'nudged_all',current_user()['email']); flash('Reminders sent to everyone waiting.'); }
        } elseif($action==='download_token_create'){
            if($env['status']!=='completed') flash('Download links are available once the envelope is completed.');
            else { $tok=issue_download_token($id,current_user()['email']);
                   $_SESSION['copy_links'][$id][current_user()['email']]=app_url().'/index.php?page=download_token&token='.$tok;
                   flash('Download link ready (works 14 days). Copy it below.'); }
        } elseif($action==='save_template'){
            $name=trim((string)($_POST['template_name']??''))?:$env['title'];
            $roles=[];$signerIndex=[];
            foreach(get_signers($id) as $i=>$s){$roles[]=['name'=>$s['role_label']?:('Signer '.($i+1)),'group'=>(int)$s['ord'],'kind'=>$s['kind']??'signer'];$signerIndex[$s['id']]=$i+1;}
            $st=db()->prepare('SELECT * FROM fields WHERE envelope_id=? ORDER BY id');$st->execute([$id]);$fields=[];
            // Signer values/signatures live in fields.value and signer rows
            // and are never copied. Sender-set defaults are part of the
            // form design and are kept (the UI says so).
            foreach($st->fetchAll() as $f) $fields[]=['signer'=>$signerIndex[$f['signer_id']]??1,'type'=>$f['type'],'label'=>$f['label'],'page'=>(int)$f['page'],'x'=>(float)$f['x'],'y'=>(float)$f['y'],'w'=>field_size($f)[0],'h'=>field_size($f)[1],'required'=>(bool)$f['required'],'options'=>$f['options'],'doc_index'=>(int)($f['doc_index']??0),'default'=>$f['default_value']??null,'formula'=>$f['formula']??null,'conditional'=>$f['conditional']??null,'font_size'=>field_font_size($f['font_size']??null)];
            // Phase 2: templates preserve ALL documents + field targeting.
            $srcDocs=v5doc_list_documents(db(),$id);
            if(!$srcDocs) $srcDocs=[['doc_index'=>0,'stored_name'=>$env['stored_name'],'original_name'=>$env['original_name'],'sha256'=>$env['sha256'],'page_count'=>0,'source_kind'=>'pdf']];
            $tplDocs=[];
            foreach($srcDocs as $d){
                if(!storage_file($d['stored_name'])){foreach($tplDocs as $td) @unlink(storage_dir().'/'.$td['stored_name']);
                    flash('A document file is missing; cannot save template.');header('Location: index.php?page=envelope&id='.$id);exit;}
                $ns='tpl-'.bin2hex(random_bytes(10)).'.pdf';
                copy(storage_file($d['stored_name']),storage_dir().'/'.$ns);
                $tplDocs[]=['doc_index'=>count($tplDocs),'original_name'=>$d['original_name'],'stored_name'=>$ns,
                    'sha256'=>$d['sha256'],'page_count'=>(int)($d['page_count']??0),'source_kind'=>$d['source_kind']??'pdf'];
            }
            db()->prepare('INSERT INTO templates (name,created_by,original_name,stored_name,sha256,roles_json,fields_json,documents_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
                ->execute([$name,(int)current_user()['id'],$tplDocs[0]['original_name'],$tplDocs[0]['stored_name'],$tplDocs[0]['sha256'],json_encode($roles),json_encode($fields),json_encode($tplDocs),now()]);
            flash('Template saved: '.$name.(count($tplDocs)>1?' ('.count($tplDocs).' documents)':'')); header('Location: index.php?page=templates');exit;
        } else flash('Unknown action.');
        header('Location: index.php?page=envelope&id='.$id);exit;
    }
    $env=get_envelope($id); $signers=get_signers($id);
    $st=db()->prepare('SELECT * FROM copy_recipients WHERE envelope_id=?');$st->execute([$id]);$crs=$st->fetchAll();
    $st=db()->prepare('SELECT * FROM audit WHERE envelope_id=? ORDER BY id');$st->execute([$id]);$auditRows=$st->fetchAll();
    $waiting=waiting_on($id);
    $body='<h1>'.e($env['title']).'</h1><p>'.status_badge((string)$env['status']).' <span class="muted">Created '.e(human_date((string)$env['created_at']))
      .($env['expires_at']?' &middot; Sign by '.e(human_date((string)$env['expires_at'])):'').'</span></p>'
      .'<details class="sd-file-check"><summary>File details</summary><p>Original file: '.e($env['original_name'])
      .'<br>File check code (SHA-256): <code>'.e($env['sha256']).'</code></p></details>';
    // One primary action first, by state (phone + desktop).
    if($env['status']==='draft') $body.='<div class="sd-actions"><form method="post">'.csrf_field().'<input type="hidden" name="action" value="send_draft"><button>'.icon('mail').'Send to signers</button></form>'
      .'<a class="btn btn-secondary" href="index.php?page=prepare&id='.$id.'">'.icon('pen').'Place fields</a></div>';
    elseif($env['status']==='sent') $body.='<div class="sd-actions"><form method="post">'.csrf_field().'<input type="hidden" name="action" value="nudge_all"><button>'.icon('mail').'Remind everyone waiting</button></form></div>';
    elseif($env['status']==='completed') $body.='<div class="sd-actions"><a class="btn" href="index.php?page=download&id='.$id.'&kind=signed">'.icon('download').'Download signed PDF</a><a class="btn btn-secondary" href="index.php?page=download&id='.$id.'&kind=cert">Download audit certificate</a></div>';
    $envDocs=v5doc_list_documents(db(),$id);
    if($envDocs){ $body.='<h2>Documents</h2><div class="sd-doc-figs">';
        foreach($envDocs as $d) $body.='<figure><img src="index.php?page=thumb&env='.$id.'&doc='.(int)$d['doc_index'].'" alt="" width="160"><figcaption>'.e($d['original_name']).'<br><span class="muted">'.(int)($d['page_count']??0).' page'.((int)($d['page_count']??0)===1?'':'s').' &middot; SHA-256 '.e(substr((string)$d['sha256'],0,16)).'...</span></figcaption></figure>';
        $body.='</div>'; }
    if($env['status']==='sent'&&$waiting) $body.='<div class="flash">Waiting on group '.(int)$waiting[0]['ord'].': '.e(implode(', ',array_map(fn($s)=>$s['name'].' <'.$s['email'].'>',$waiting))).'</div>';
    if($env['status']==='sent') foreach(($_SESSION['links'][$id]??[]) as $email=>$link) $body.='<div class="flash">'.masked_link_html('Signing link for '.$email,$link).'</div>';
    if($env['status']==='completed') foreach(($_SESSION['copy_links'][$id]??[]) as $email=>$link) $body.='<div class="flash">'.masked_link_html('Completed-copy link for '.$email,$link).'</div>';
    if($env['status']==='completed') $body.='<details class="sd-file-check"><summary>Signed file check code</summary><p>SHA-256: <code>'.e($env['signed_sha256']).'</code></p></details>';
    $body.='<h2>Who needs to sign</h2><div class="sd-table-wrap"><table><tr><th scope="col" class="sd-num">Group</th><th scope="col">Name</th><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Status</th><th scope="col">Signed</th><th scope="col">Actions</th></tr>';
    foreach($signers as $s){
        $actions='';
        if($s['status']==='pending'&&$env['status']==='sent'){
            $actions.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="reminder"><input type="hidden" name="signer_id" value="'.(int)$s['id'].'"><button class="btn-secondary">Remind by email</button></form> '
              .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="copy_link"><input type="hidden" name="signer_id" value="'.(int)$s['id'].'"><button class="btn-secondary" title="Creates a new link. Any link already emailed to this signer will stop working.">Copy a new signing link</button></form> '
              .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="correct_email"><input type="hidden" name="signer_id" value="'.(int)$s['id'].'"><input name="email" type="email" placeholder="Correct email" aria-label="Correct email for '.e($s['name']).'" required><button class="btn-secondary">Correct email and resend</button></form>';
        }
        $roleShown=trim((string)($s['role_label']??''))!==''?(string)$s['role_label']:ucfirst((string)($s['kind']??'signer'));
        $statusShown=(string)$s['status'];
        if($statusShown==='pending'&&in_array($env['status'],['voided','declined','expired'],true)) $statusShown=(string)$env['status'];
        $body.='<tr><td class="sd-cell-title" data-label="Name">'.e($s['name']).'</td><td data-label="Email">'.e($s['email']).'</td><td data-label="Role">'.e($roleShown).'</td><td data-label="Signing order">Group '.(int)$s['ord'].'</td><td data-label="Status">'.status_badge($statusShown)
          .($s['decline_reason']?'<br><span class="muted">'.e($s['decline_reason']).'</span>':'').(!empty($s['delegated_from'])?'<br><span class="muted">Assigned from '.e($s['delegated_from']).'</span>':'').'</td><td data-label="Signed">'.e($s['signed_at']?human_date((string)$s['signed_at']):'Not yet').'</td>'
          .($actions?'<td class="sd-cell-actions" data-label="Actions">'.$actions.'</td>':'').'</tr>';
    }
    $body.='</table></div>';
    $atts=p3_attachments_for_envelope($id);
    if($atts){ $body.='<h2>Signer attachments</h2><p class="muted">'.e(p3_attachment_virus_scan_note()).'</p><ul>';
        foreach($atts as $a) $body.='<li><a href="index.php?page=attachment_download&id='.(int)$a['id'].'">'.e($a['original_name']).'</a> '
          .'<span class="muted">from '.e($a['signer_name']??'').' &middot; '.e(p3_format_bytes((int)$a['size_bytes']))
          .' &middot; SHA-256 '.e(substr((string)$a['sha256'],0,16)).'...</span></li>';
        $body.='</ul>'; }
    $body.='<nav class="sd-link-list" aria-label="Envelope tools">'
      .'<a href="index.php?page=preview_as_signer&id='.$id.'">'.icon('eye').'Preview as signer</a>'
      .($env['status']==='sent'?'<a href="index.php?page=host&id='.$id.'">'.icon('pen').'Sign in person</a>':'')
      .($env['status']==='draft'?'<a href="index.php?page=detect_fields&id='.$id.'">'.icon('search').'Suggest fields from document text</a>':'')
      .'<a href="index.php?page=interim_certificate&id='.$id.'">'.icon('document').'Audit certificate so far</a></nav>';
    if($crs){$body.='<h2>Copy recipients</h2><ul>';foreach($crs as $cr)$body.='<li>'.e($cr['name']).' &lt;'.e($cr['email']).'&gt;'.($cr['notified_at']?' (notified '.e($cr['notified_at']).' UTC)':'').'</li>';$body.='</ul>';}
    $body.='<h2>Cancel or discard</h2>';
    if(in_array($env['status'],['sent','draft'],true)) $body.='<details class="sd-danger-zone"><summary>Cancel this envelope</summary>'
      .'<p>Cancelling stops all signing links for this envelope. This cannot be undone. Signers are not emailed.</p>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="void">'
      .'<label>Reason <span class="sd-optional">(optional, kept in the audit trail)</span><input name="void_reason" maxlength="255" placeholder="Sent in error"></label>'
      .'<label class="check"><input type="checkbox" name="void_confirm" value="1" required> I understand signing links will stop working</label>'
      .'<button class="btn-danger">Cancel envelope</button></form></details>';
    if($env['status']==='draft') $body.='<details class="sd-danger-zone"><summary>Discard this draft</summary>'
      .'<p>Discarding deletes this draft and its document. It was never sent, so no signing record is kept.</p>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="delete_draft">'
      .'<label class="check"><input type="checkbox" name="delete_confirm" value="1" required> I understand this draft will be deleted</label>'
      .'<button class="btn-danger">Discard draft</button></form></details>';
    $body.='<div class="sd-actions">';
    $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="copy_draft"><button class="btn-secondary">Copy to new draft</button></form> '
      .'</div><section class="sd-section"><h2>Save as template</h2><p class="muted">Reuse this document and its fields for future envelopes. Signer answers and signatures are not copied. Prefilled defaults you set on fields are kept, so check them before reusing.</p><form method="post">'.csrf_field().'<input type="hidden" name="action" value="save_template"><label>Template name<input name="template_name" value="'.e($env['title']).'"></label><button class="btn-secondary">Save as template</button></form></section>';
    $body.='<nav class="sd-link-list" aria-label="More envelope tools">'
      .'<a href="index.php?page=review&id='.$id.'">'.icon('check').'Review before sending</a>'
      .($env['status']==='draft'?'<a href="index.php?page=prepare&id='.$id.'">'.icon('pen').'Place fields</a><a href="index.php?page=signers_edit&id='.$id.'">'.icon('users').'Edit signers</a>':'')
      .'<a href="index.php?page=audit_export&id='.$id.'">'.icon('download').'Download audit record (CSV)</a></nav>';
    if(!empty($env['deleted_at'])) $body.='<div class="err">Deletion scheduled for '.e($env['delete_after']).' UTC. <form method="post">'.csrf_field().'<input type="hidden" name="action" value="delete_cancel"><button class="btn-secondary">Cancel deletion</button></form></div>';
    $body.='<h2>More actions</h2><div class="sd-actions">';
    if($env['status']==='completed') $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="download_token_create"><button class="btn-secondary">Create download link</button></form> ';
    $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="delete_schedule"><button class="btn-danger">Schedule deletion (14 day grace)</button></form></div>';
    if(in_array($env['status'],['sent','draft'],true)) $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="deadline"><label>New deadline (days from now, 3-90)<input type="number" name="deadline_days" value="'.(int)$env['deadline_days'].'" min="3" max="90"></label><button class="btn-secondary">Update deadline</button></form>'
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="reminders_set"><label>Remind every (days, 0=never)<input type="number" name="reminder_days" value="'.(int)$env['reminder_days'].'" min="0" max="30"></label><button class="btn-secondary">Update reminders</button></form>';
    $body.=p4_sender_comments_section($id,$signers);
    $body.=p4_signature_cards_section($id);
    $body.='<h2>What happened</h2><p class="muted">Audit record: '.(audit_chain_ok($id)?'complete and unchanged':'BROKEN - contact your admin').'. Times are UTC.</p><ol class="sd-timeline">';
    require_once __DIR__.'/seal.php';
    foreach($auditRows as $r) $body.='<li><span class="sd-timeline-what">'.e(ucfirst(str_replace('_',' ',(string)$r['event']))).'</span>'
      .'<span class="sd-timeline-when">'.e(human_date((string)$r['created_at'])).' &middot; '.e(substr((string)$r['created_at'],11,5)).' UTC</span>'
      .'<span>'.e(hankosign_audit_detail_display((string)$r['event'],(string)($r['detail']??'')))
      .(!empty($r['ip'])?' <span class="muted">(IP '.e($r['ip']).')</span>':'').'</span></li>';
    $body.='</ol>';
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
if($page==='template_new'){
    $err='';
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $name=trim(input_string($_POST['name']??''));
        $roleLines=array_values(array_filter(array_map('trim',explode("\n",input_string($_POST['roles']??'')))));
        $roles=[];
        foreach($roleLines as $i=>$line){
            $parts=array_map('trim',explode('|',$line));
            $roles[]=['name'=>$parts[0]!==''?$parts[0]:('Signer '.($i+1)),
                'group'=>max(1,(int)($parts[1]??1)),
                'kind'=>in_array(strtolower($parts[2]??'signer'),['signer','approver'],true)?strtolower($parts[2]??'signer'):'signer'];
        }
        if(!form_token_valid()) $err='This form was already submitted. Check Templates before creating another.';
        elseif($name===''||!$roles) $err='Give the template a name and at least one signer role.';
        elseif(strlen($name)>255) $err='Template name is too long (255 characters max).';
        elseif(count($roles)>50) $err='Too many roles (50 max).';
        $fields=parse_fields(input_string($_POST['fields']??''));
        $fieldLines=count(array_filter(array_map('trim',explode("\n",input_string($_POST['fields']??'')))));
        if(!$err&&$fieldLines&&$fieldLines!==count($fields)) $err='A field line is invalid. Use: role#; type; label; page; x%; y%; required; options; doc#';
        if(!$err) foreach($fields as $f){
            if((int)$f['signer']<1||(int)$f['signer']>count($roles)){$err='Field "'.($f['label']??'').'" points at role #'.$f['signer'].', but there are '.count($roles).' role(s).';break;}
            if(!in_array($f['type'],FIELD_TYPES,true)){$err='Unknown field type: '.$f['type'];break;}
        }
        if(!$err){
            [$docs,$docErr]=collect_upload_documents();
            if($docErr) $err=$docErr;
            elseif($ferr=v5doc_validate_fields_for_documents($fields,$docs)){ $err=$ferr; foreach($docs as $d) @unlink(storage_path($d['stored_name'])); }
            else{
                if(!$fields){ $pos=0;
                    foreach($roles as $i=>$role){ if(($role['kind']??'signer')==='approver') continue; $pos++;
                        $fields[]=['signer'=>$i+1,'type'=>'signature','label'=>'Signature','page'=>1,'x'=>10,'y'=>max(10,84-$pos*8),'required'=>true];
                        $fields[]=['signer'=>$i+1,'type'=>'date','label'=>'Date','page'=>1,'x'=>60,'y'=>max(10,84-$pos*8),'required'=>true]; } }
                $tplDocs=[];
                foreach($docs as $d) $tplDocs[]=['doc_index'=>(int)$d['doc_index'],'original_name'=>$d['original_name'],
                    'stored_name'=>$d['stored_name'],'sha256'=>$d['sha256'],'page_count'=>(int)($d['page_count']??0),
                    'source_kind'=>$d['source_kind']??'pdf'];
                db()->prepare('INSERT INTO templates (name,created_by,original_name,stored_name,sha256,roles_json,fields_json,documents_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
                    ->execute([$name,(int)current_user()['id'],$tplDocs[0]['original_name'],$tplDocs[0]['stored_name'],$tplDocs[0]['sha256'],
                        json_encode($roles),json_encode($fields),json_encode($tplDocs),now()]);
                form_token_consume();
                $newTplId=(int)db()->lastInsertId();
                flash('Template created: '.$name.'. Now place the fields on the document.');
                header('Location: index.php?page=template_edit&id='.$newTplId);exit;
            }
        }
    }
    $oldRoles=input_string($_POST['roles']??'')?:'Signer';
    $oldFields=input_string($_POST['fields']??'');
    layout('New template','<div class="sd-page-head"><h1>New template</h1><p class="sd-lede">Upload a document, name the signer roles, and place fields once.</p></div>'
      .($err?'<div class="err" role="alert">'.e($err).'</div>':'')
      .'<form method="post" enctype="multipart/form-data">'.csrf_field().form_token_field()
      .'<section class="sd-section"><h2>Template</h2>'
      .'<label>Template name<input name="name" required maxlength="255" placeholder="Consulting agreement" value="'.e(input_string($_POST['name']??'')).'"></label>'
      .'<label>Document (PDF or Word .docx)<input type="file" name="pdf" accept="application/pdf,.docx" required></label>'
      .'<label>Extra documents <span class="sd-optional">(optional, up to 9 more)</span><input type="file" name="documents[]" accept="application/pdf,.docx" multiple></label></section>'
      .'<section class="sd-section"><h2>Signer roles</h2>'
      .'<p class="sd-hint">One role per line. Add a group number for signing order, for example: Client | 1. Same group signs in any order.</p>'
      .'<label>Roles<textarea name="roles" rows="3" required>'.e($oldRoles).'</textarea></label>'
      .'<details class="sd-advanced"><summary>Advanced: field lines</summary>'
      .'<p class="sd-hint">Leave blank to add a Signature and Date field for each signer role near the end of page 1. After uploading, the field editor opens so you can drag fields into place.</p>'
      .'<label>Fields<textarea name="fields" rows="5" placeholder="1; signature; Signature; 1; 10; 78; 1;">'.e($oldFields).'</textarea></label></details></section>'
      .'<div class="sd-actions"><button>Upload and place fields</button> <a class="btn btn-secondary" href="index.php?page=templates">Cancel</a></div></form>');
    exit;
}

if($page==='template_doc'||$page==='template_save_fields'||$page==='template_edit'){
    $tid=(int)($_GET['id']??0);
    $st=db()->prepare('SELECT * FROM templates WHERE id=?');$st->execute([$tid]);$tpl=$st->fetch();
    if(!$tpl||(!is_admin()&&(int)$tpl['created_by']!==(int)current_user()['id'])){
        if($page==='template_save_fields'){header('Content-Type: application/json');http_response_code(404);echo json_encode(['ok'=>false,'error'=>'Template not found.']);exit;}
        layout('Not found','<h1>Template not found</h1>');exit;
    }
    $tplDocs=template_documents($tpl);
    if($page==='template_doc'){
        $want=(int)($_GET['doc']??0); $doc=null;
        foreach($tplDocs as $d) if((int)$d['doc_index']===$want) $doc=$d;
        if(!$doc||!storage_file($doc['stored_name'])){http_response_code(404);exit('Not found');}
        send_pdf_file($doc['stored_name'],true);
    }
    $roles=json_decode($tpl['roles_json'],true)?:[];
    if($page==='template_save_fields'){
        // Editor auto-save for templates (same payload as prepare_save).
        header('Content-Type: application/json'); header('Cache-Control: no-store, private');
        if($_SERVER['REQUEST_METHOD']!=='POST'){http_response_code(405);echo json_encode(['ok'=>false,'error'=>'Method not allowed.']);exit;}
        csrf_check();
        $raw=json_decode((string)file_get_contents('php://input'),true);
        [$fields,$ferr]=validate_editor_fields(is_array($raw)?($raw['fields']??null):null,count($roles),max(1,count($tplDocs)));
        if($ferr){http_response_code(422);echo json_encode(['ok'=>false,'error'=>$ferr]);exit;}
        db()->prepare('UPDATE templates SET fields_json=? WHERE id=?')->execute([json_encode($fields),$tid]);
        echo json_encode(['ok'=>true,'fields'=>count($fields)]);exit;
    }
    // template_edit: same Prepare fields editor as envelopes, roles as signers.
    $err='';
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $name=trim(input_string($_POST['name']??''));
        $roleLines=array_values(array_filter(array_map('trim',explode("\n",input_string($_POST['roles']??'')))));
        $newRoles=[];
        foreach($roleLines as $i=>$line){
            $parts=array_map('trim',explode('|',$line));
            $newRoles[]=['name'=>$parts[0]!==''?$parts[0]:('Signer '.($i+1)),
                'group'=>max(1,(int)($parts[1]??1)),
                'kind'=>in_array(strtolower($parts[2]??'signer'),['signer','approver'],true)?strtolower($parts[2]??'signer'):'signer'];
        }
        $fields=parse_fields(input_string($_POST['fields']??''));
        if($name===''||!$newRoles) $err='Give the template a name and at least one signer role.';
        elseif(strlen($name)>255) $err='Template name is too long (255 characters max).';
        elseif(count($newRoles)>50) $err='Too many roles (50 max).';
        else foreach($fields as $f){
            if((int)$f['signer']<1||(int)$f['signer']>count($newRoles)){$err='Field "'.($f['label']??'').'" points at role #'.$f['signer'].', but there are '.count($newRoles).' role(s).';break;}
            if(!in_array($f['type'],FIELD_TYPES,true)){$err='Unknown field type: '.$f['type'];break;}
            if((int)($f['doc_index']??0)>=count($tplDocs)){$err='Field "'.($f['label']??'').'" points at a document that is not in this template.';break;}
        }
        if(!$err){
            db()->prepare('UPDATE templates SET name=?,roles_json=?,fields_json=? WHERE id=?')
                ->execute([$name,json_encode($newRoles),json_encode($fields),$tid]);
            flash('Template saved: '.$name);
            header('Location: index.php?page=templates');exit;
        }
        $roles=$newRoles; $tpl['name']=$name;
        $fieldsJson=$fields;
    } else {
        $fieldsJson=json_decode($tpl['fields_json'],true)?:[];
    }
    $roleText='';
    foreach($roles as $r) $roleText.=($r['name']??'Signer').' | '.(int)($r['group']??1).' | '.($r['kind']??'signer')."\n";
    $lines=format_field_lines(array_map(fn($f)=>['signer'=>(int)($f['signer']??1),'type'=>$f['type'],'label'=>$f['label']??'',
        'page'=>(int)($f['page']??1),'x'=>(float)($f['x']??10),'y'=>(float)($f['y']??80),
        'w'=>field_size($f)[0],'h'=>field_size($f)[1],'required'=>!empty($f['required']),
        'options'=>$f['options']??'','doc_index'=>(int)($f['doc_index']??0),
        'default'=>$f['default']??'','formula'=>$f['formula']??'','conditional'=>$f['conditional']??'',
        'font_size'=>field_font_size($f['font_size']??null)],$fieldsJson));
    if($_SERVER['REQUEST_METHOD']==='POST'&&$err) $lines=input_string($_POST['fields']??'');
    $legend='';
    foreach($roles as $i=>$r){
        $parts=preg_split('/\s+/',trim((string)($r['name']??''))); $ini='';
        foreach($parts as $pt) if($pt!=='') $ini.=strtoupper(mb_substr($pt,0,1,'UTF-8'));
        $legend.='<span class="sd-signer-chip"><span class="sd-avatar signer-'.(($i%8)+1).'">'.e(mb_substr($ini,0,2,'UTF-8')).'</span>'.e($r['name']??'Signer').'</span>';
    }
    $editorConfig=['mode'=>'prepare',
        'signers'=>array_map(fn($r)=>['name'=>(string)($r['name']??'Signer'),'kind'=>(string)($r['kind']??'signer')],$roles),
        'fields'=>array_map(fn($f)=>['signer'=>(int)($f['signer']??1),'type'=>$f['type'],'label'=>(string)($f['label']??''),
            'page'=>(int)($f['page']??1),'x'=>(float)($f['x']??10),'y'=>(float)($f['y']??80),
            'w'=>field_size($f)[0],'h'=>field_size($f)[1],'required'=>!empty($f['required']),
            'options'=>(string)($f['options']??''),'doc'=>(int)($f['doc_index']??0),
            'def'=>(string)($f['default']??''),'formula'=>(string)($f['formula']??''),
            'conditional'=>(string)($f['conditional']??''),'font_size'=>field_font_size($f['font_size']??null)],$fieldsJson),
        'docs'=>array_map(fn($d)=>['name'=>(string)$d['original_name'],
            'url'=>'index.php?page=template_doc&id='.$tid.'&doc='.(int)$d['doc_index']],$tplDocs),
        'saveUrl'=>'index.php?page=template_save_fields&id='.$tid,
        'csrf'=>csrf_token(),'textareaId'=>'fields'];
    layout('Edit template fields','<h1>Place fields: '.e($tpl['name']).'</h1>'
      .($err?'<div class="err" role="alert">'.e($err).'</div>':'')
      .'<p>Choose the role, then drag fields from the palette onto the document, or click a field type and click the document to place it. Drag a marker to move it, drag its corner to resize. Changes save automatically. Press ? in the editor for keyboard shortcuts.</p>'
      .($legend?'<div class="sd-signer-legend" aria-label="Role colours">'.$legend.'</div>':'')
      .(count($tplDocs)>1?'<p class="muted">This template has '.count($tplDocs).' documents. Use the Document selector in the editor to place fields on each one.</p>':'')
      .'<div id="field-editor" hidden></div>'
      .'<div id="editor-fallback"><p class="muted">Loading the field editor. If it does not appear, use Advanced: field lines below.</p></div>'
      .'<form method="post">'.csrf_field()
      .'<section class="sd-section"><h2>Template details</h2>'
      .'<label>Template name<input name="name" required maxlength="255" value="'.e($tpl['name']).'"></label>'
      .'<label>Signer roles <span class="sd-optional">(one per line: Name | group | signer or approver)</span><textarea name="roles" rows="3" required>'.e($roleText).'</textarea></label></section>'
      .'<details class="sd-advanced"><summary>Advanced: field lines</summary>'
      .'<label>Fields (role#; type; label; page; x%; y%; required; options; doc#; width%; height%; default; formula; conditional; font size pt)<textarea name="fields" id="fields" rows="7">'.e($lines).'</textarea></label></details>'
      .'<div class="sd-actions"><button>Save template</button> <a class="btn btn-secondary" href="index.php?page=templates">Back to templates</a></div></form>'
      .'<script>window.HANKO_EDITOR='.json_encode($editorConfig,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT).';</script>'
      .'<script src="'.asset_url('assets/pdfjs/pdf.min.js').'" defer></script>'
      .'<script src="'.asset_url('assets/formdetect.js').'" defer></script>'
      .'<script src="'.asset_url('assets/editor.js').'" defer></script>');
    exit;
}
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
            if(in_array($mode,['csv_preview','csv_confirm','csv'],true) && !$err){
                $fallback=[]; $fbLines=parse_signers(input_string($_POST['fallback_signers']??''));
                foreach($roles as $i=>$role){ if($i===0) continue;
                    if(isset($fbLines[$i-1])) $fallback[$i]=['name'=>$fbLines[$i-1]['name'],'email'=>$fbLines[$i-1]['email']]; }
                if($mode==='csv_confirm'){
                    $csvText=(string)($_SESSION['bulk_csv'][$tid]??'');
                    $mapping=json_decode(input_string($_POST['mapping_json']??''),true);
                    $parsed=p3_csv_parse($csvText,$tpl,['fallback_signers'=>$fallback,
                        'mapping'=>is_array($mapping)?$mapping:[]]);
                    unset($_SESSION['bulk_csv'][$tid]);
                    $outcome=p3_bulk_send($tpl,$parsed,(int)current_user()['id'],[
                        'deadline_days'=>(int)($_POST['deadline_days']??30),
                        'email_subject'=>trim(input_string($_POST['email_subject']??'')),
                        'email_message'=>trim(input_string($_POST['email_message']??''))]);
                    form_token_consume();
                    layout('Send to many results','<h1>Sent: '.e($tpl['name']).'</h1>'
                      .p3_bulk_results_html($outcome)
                      .'<p><a href="index.php">Back to dashboard</a> &middot; <a href="index.php?page=template_use&id='.$tid.'">Use template again</a></p>');
                    exit;
                }
                // preview step (also accepts legacy mode=csv posts)
                if(!empty($_FILES['csv_file']['name'])){
                    [$csvText,$csvErr]=p3_csv_read_upload($_FILES['csv_file']);
                    if($csvErr) $err=$csvErr;
                } else $csvText=input_string($_POST['csv']??'');
                if(!$err){
                    $parsed=p3_csv_parse($csvText,$tpl,['fallback_signers'=>$fallback]);
                    $_SESSION['bulk_csv'][$tid]=$csvText;
                    $mapFields='';
                    foreach(p3_csv_expected_headers($tpl) as $h){
                        $opts='<option value="">Auto / not mapped</option>';
                        foreach($parsed['headers'] as $hdr)
                            $opts.='<option value="'.e($hdr).'"'.(($parsed['mapping'][str_replace([' ','-'],'_',strtolower($h))]??'')===$hdr?' selected':'').'>'.e($hdr).'</option>';
                        $mapFields.='<label>'.e($h).' column<select data-map-key="'.e($h).'">'.$opts.'</select></label>';
                    }
                    layout('Check bulk send','<h1>Check before sending: '.e($tpl['name']).'</h1>'
                      .p3_csv_preview_html($parsed,$tpl)
                      .($parsed['file_errors']?'':'<h2>Check the columns</h2><p class="muted">Fix a column here if it was matched to the wrong heading. Good rows send. Rows with problems are skipped and listed after.</p>'
                      .'<form method="post" id="bulk-confirm-form">'.csrf_field().form_token_field()
                      .'<input type="hidden" name="mode" value="csv_confirm">'
                      .'<input type="hidden" name="mapping_json" id="mapping-json" value="">'
                      .'<input type="hidden" name="fallback_signers" value="'.e(input_string($_POST['fallback_signers']??'')).'">'
                      .'<input type="hidden" name="deadline_days" value="'.(int)($_POST['deadline_days']??30).'">'
                      .'<input type="hidden" name="email_subject" value="'.e(input_string($_POST['email_subject']??'')).'">'
                      .'<input type="hidden" name="email_message" value="'.e(input_string($_POST['email_message']??'')).'">'
                      .$mapFields
                      .'<div class="sd-actions sd-sticky-actions"><button>Send '.(int)($parsed['summary']['valid']??0).' document(s)</button></div></form>'
                      .'<script>document.getElementById("bulk-confirm-form").addEventListener("submit",function(){var m={};document.querySelectorAll("[data-map-key]").forEach(function(s){if(s.value)m[s.dataset.mapKey]=s.value});document.getElementById("mapping-json").value=JSON.stringify(m)});</script>')
                      .'<p><a href="index.php?page=template_use&id='.$tid.'">Back</a></p>');
                    exit;
                }
            }
            if($mode==='csv' && !$err){
                // Send to many: Title | Name | Email per row (first role; other roles use the fallback lines if given)
                $rows=array_filter(array_map('trim',explode("\n",input_string($_POST['csv']??''))));
                if(count($rows)>100){ flash('Send-to-many is limited to 100 rows at a time.'); header('Location: index.php?page=template_use&id='.$tid); exit; }
                $created=0;$skipped=0;$allLinks=[];
                foreach($rows as $row){
                    $p=array_map('trim',explode('|',$row));
                    if(count($p)<3||$p[0]===''||$p[1]===''||!filter_var($p[2],FILTER_VALIDATE_EMAIL)){ $skipped++; continue; }
                    $signers=[];
                    foreach($roles as $i=>$role){
                        if($i===0) $signers[]=['name'=>$p[1],'email'=>$p[2],'group'=>(int)($role['group']??1),'role'=>$role['name']??null,'kind'=>$role['kind']??'signer'];
                        else {
                            $fb=parse_signers(input_string($_POST['fallback_signers']??''));
                            $f=$fb[$i-1]??['name'=>$role['name']??'Signer','email'=>''];
                            if(!filter_var($f['email'],FILTER_VALIDATE_EMAIL)){ $skipped++; continue 2; }
                            $signers[]=['name'=>$f['name'],'email'=>$f['email'],'group'=>(int)($role['group']??($i+1)),'role'=>$role['name']??null,'kind'=>$role['kind']??'signer'];
                        }
                    }
                    $tplDocCount=count(template_documents($tpl));
                    $problems=envelope_send_problems($signers,$fields,$tplDocCount);
                    if($problems['errors']){ $skipped++; continue; }
                    $newDocs=copy_template_documents($tpl);
                    if(!$newDocs){ $skipped++; continue; }
                    $envId=create_envelope_record((int)current_user()['id'],substr($p[0],0,255),$newDocs[0]['stored_name'],$tpl['original_name'],$signers,$fields,
                        ['documents'=>$newDocs,'deadline_days'=>(int)($_POST['deadline_days']??30),'template_id'=>$tid,
                         'email_subject'=>trim(input_string($_POST['email_subject']??'')),'email_message'=>trim(input_string($_POST['email_message']??''))]);
                    $links=activate_group($envId);remember_links($envId,$links);
                    foreach($links as $em=>$lk) $allLinks[]='Signing link ready for '.$em.'. Open that envelope to copy it.';
                    $created++;
                }
                form_token_consume();
                flash('Send-to-many created '.$created.' envelope(s) from template '.$tpl['name'].'.'.($skipped?' Skipped '.$skipped.' invalid row(s).':''));
                foreach($allLinks as $lk) flash($lk);
                header('Location: index.php');exit;
            }
            $title=trim(input_string($_POST['title']??''))?:$tpl['name'];
            $people=parse_signers_json(input_string($_POST['signers_json']??''))
                ?? parse_signers(input_string($_POST['signers']??''));
            if(!$err && count($people)!==count($roles)) $err='Fill in every role exactly ('.count($roles).' signer line(s) needed, '.count($people).' given).';
            else foreach($people as $s) if(!filter_var($s['email'],FILTER_VALIDATE_EMAIL)){$err='Bad email: '.$s['email'];break;}
            if(!$err){
                $signers=[];
                foreach($roles as $i=>$role) $signers[]=['name'=>$people[$i]['name'],'email'=>$people[$i]['email'],
                    'group'=>(int)($role['group']??($i+1)),'role'=>$role['name']??null,'access_code'=>$people[$i]['access_code']??null,'kind'=>$role['kind']??'signer'];
                $problems=envelope_send_problems($signers,$fields,count(template_documents($tpl)));
                if($problems['errors']) $err='Before sending: '.implode(' ',$problems['errors']);
            }
            if(!$err){
                $newDocs=copy_template_documents($tpl);
                if(!$newDocs) $err='Template document file is missing.';
            }
            if(!$err){
                $envId=create_envelope_record((int)current_user()['id'],$title,$newDocs[0]['stored_name'],$tpl['original_name'],$signers,$fields,[
                    'documents'=>$newDocs,
                    'deadline_days'=>(int)($_POST['deadline_days']??30),'reminder_days'=>max(0,min(30,(int)($_POST['reminder_days']??0))),
                    'require_otp'=>!empty($_POST['require_otp']),'template_id'=>$tid,
                    'email_subject'=>trim(input_string($_POST['email_subject']??'')),'email_message'=>trim(input_string($_POST['email_message']??'')),
                    'copy_recipients'=>parse_copy_recipients(input_string($_POST['copy_recipients']??''))]);
                form_token_consume();
                $links=activate_group($envId);remember_links($envId,$links);
                flash('Envelope created from template '.$tpl['name'].'.');
                header('Location: index.php?page=envelope&id='.$envId);exit;
            }
        }
        $roleLines='';
        $tplDocList=template_documents($tpl);
        $roleLines.='<p class="muted">'.count($tplDocList).' document'.(count($tplDocList)===1?'':'s').': '
            .e(implode(', ',array_map(fn($d)=>$d['original_name'],$tplDocList))).'</p>';
        foreach($roles as $i=>$role) $roleLines.='<p class="muted">Role '.($i+1).' (group '.(int)($role['group']??($i+1)).'): '.e($role['name']??'').'</p>';
        $oldPeople=parse_signers_json(input_string($_POST['signers_json']??''))
            ?? parse_signers(input_string($_POST['signers']??''));
        $roleRows=[];
        foreach($roles as $i=>$role) $roleRows[]=['group'=>(int)($role['group']??($i+1)),
            'name'=>(string)($oldPeople[$i]['name']??''),'email'=>(string)($oldPeople[$i]['email']??''),
            'role'=>(string)($role['name']??''),'access_code'=>'','kind'=>(string)($role['kind']??'signer')];
        $postedMode=input_string($_POST['mode']??'');
        $oldSingle=$postedMode==='single'; $oldCsv=in_array($postedMode,['csv','csv_preview','csv_confirm'],true);
        layout('Use template','<h1>Use template: '.e($tpl['name']).'</h1>'.($err?'<div class="err">'.e($err).'</div>':'').$roleLines
          .'<h2>Send to one</h2><form method="post">'.csrf_field().form_token_field().'<input type="hidden" name="mode" value="single">'
          .'<label>Title<input name="title" value="'.e($oldSingle&&input_string($_POST['title']??'')!==''?input_string($_POST['title']):$tpl['name']).'"></label>'
          .'<p class="sd-hint">Who fills each role? Start typing to reuse a past recipient.</p>'
          .'<div id="recipient-rows" data-fixed-roles="1" data-initial="'.e(json_encode($roleRows)).'"></div>'
          .'<input type="hidden" name="signers_json" id="signers-json" value="">'
          .'<noscript><label>People, one line per role in order: Name | email<textarea name="signers" rows="3" required>'.e($oldSingle?input_string($_POST['signers']??''):'').'</textarea></label></noscript>'
          .'<label>Also send the finished copy to <span class="sd-optional">(optional, one per line: Name | email)</span><textarea name="copy_recipients" rows="2">'.e($oldSingle?input_string($_POST['copy_recipients']??''):'').'</textarea></label>'
          .'<label>Email subject <span class="sd-optional">(optional)</span><input name="email_subject" maxlength="255" value="'.e($oldSingle?input_string($_POST['email_subject']??''):'').'"></label>'
          .'<label>Message to signers <span class="sd-optional">(optional)</span><textarea name="email_message" rows="3" maxlength="5000">'.e($oldSingle?input_string($_POST['email_message']??''):'').'</textarea></label>'
          .'<label>Deadline (days)<input type="number" name="deadline_days" value="'.($oldSingle?max(3,min(90,(int)($_POST['deadline_days']??30))):30).'" min="3" max="90"></label>'
          .'<label>Remind every (days, 0=never)<input type="number" name="reminder_days" value="'.($oldSingle?max(0,min(30,(int)($_POST['reminder_days']??0))):0).'" min="0" max="30"></label>'
          .'<label class="check"><input type="checkbox" name="require_otp" value="1"'.($oldSingle&&!empty($_POST['require_otp'])?' checked':'').'> Require emailed one-time code</label>'
          .'<div class="sd-actions sd-sticky-actions"><button>'.icon('mail').'Create and send</button></div></form>'
          .'<h2>Send to many people</h2><p class="muted">Upload or paste a spreadsheet (CSV) with headers: '.e(implode(', ',p3_csv_expected_headers($tpl))).'. You check the list before anything sends.</p>'
          .'<form method="post" enctype="multipart/form-data">'.csrf_field().form_token_field().'<input type="hidden" name="mode" value="csv_preview">'
          .'<label>Spreadsheet file (CSV)<input type="file" name="csv_file" accept=".csv,text/csv"></label>'
          .'<label>Or paste the list<textarea name="csv" rows="4" placeholder="title,name,email">'.e($oldCsv?input_string($_POST['csv']??''):'').'</textarea></label>'
          .'<label>Other roles (if template has more than one), one line each: Name | email<textarea name="fallback_signers" rows="2">'.e($oldCsv?input_string($_POST['fallback_signers']??''):'').'</textarea></label>'
          .'<label>Email subject <span class="sd-optional">(optional)</span><input name="email_subject" maxlength="255" value="'.e($oldCsv?input_string($_POST['email_subject']??''):'').'"></label>'
          .'<label>Message to signers <span class="sd-optional">(optional)</span><textarea name="email_message" rows="3" maxlength="5000">'.e($oldCsv?input_string($_POST['email_message']??''):'').'</textarea></label>'
          .'<label>Deadline (days)<input type="number" name="deadline_days" value="'.($oldCsv?max(3,min(90,(int)($_POST['deadline_days']??30))):30).'" min="3" max="90"></label>'
          .'<div class="sd-actions sd-sticky-actions"><button class="btn-secondary">Check the list before sending</button></div></form>'
          .'<script src="'.asset_url('assets/recipients.js').'" defer></script>');
        exit;
    }
    $sql=is_admin()?'SELECT * FROM templates ORDER BY id DESC':'SELECT * FROM templates WHERE created_by=? ORDER BY id DESC';
    $st=db()->prepare($sql); $st->execute(is_admin()?[]:[current_user()['id']]); $tpls=$st->fetchAll();
    $body='<div class="sd-page-head"><h1>Templates</h1><p class="sd-lede">Create a template once, then reuse it for the same document.</p></div>'
      .'<div class="sd-actions"><a class="btn" href="index.php?page=template_new">'.icon('plus').'New template</a></div>'
      .'<p class="muted">You can also save any envelope as a template from its envelope page.</p>';
    if(!$tpls) $body.='<div class="sd-empty">'.icon('template').'<h2>No templates yet</h2><p>Create your first template to reuse a document and its fields.</p></div>';
    else{
        $body.='<div class="sd-table-wrap"><table><tr><th scope="col">Name</th><th scope="col">Documents</th><th scope="col">Roles</th><th scope="col">Created</th><th scope="col">Actions</th></tr>';
        foreach($tpls as $t){
            $roles=json_decode($t['roles_json'],true)?:[];
            $body.='<tr><td class="sd-cell-title" data-label="Name">'.e($t['name']).'</td><td data-label="Documents">'.count(template_documents($t)).'</td><td data-label="Who signs">'.e(implode(', ',array_map(fn($r)=>($r['name']??'').' (group '.($r['group']??1).')',$roles))).'</td><td data-label="Created">'.e(human_date((string)$t['created_at'])).'</td>'
              .'<td class="sd-cell-actions" data-label="Actions"><a class="btn" href="index.php?page=template_use&id='.(int)$t['id'].'">Use template</a>'
              .'<a class="btn btn-secondary" href="index.php?page=template_send_many&id='.(int)$t['id'].'">Send to many</a>'
              .'<a class="btn btn-secondary" href="index.php?page=template_edit&id='.(int)$t['id'].'">Edit fields</a>'
              .'<a class="btn btn-secondary" href="index.php?page=direct_links&template='.(int)$t['id'].'">Direct links</a>'
              .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="delete_template"><input type="hidden" name="template_id" value="'.(int)$t['id'].'"><button class="btn-danger">Delete template</button></form></td></tr>';
        }
        $body.='</table></div>';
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
    // Legacy signed-feed check is superseded by GitHub updates; old
    // bookmarks land on the one truthful Updates section.
    require_admin();
    layout('Updates','<h1>Updates</h1>'.gh_update_admin_html().v6_sbom_admin_html()); exit;
}
if($page==='github_update_check'){
    require_admin(); $result=null;
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        if(!gh_update_rate_ok('admin_check',10,3600)) $result=['status'=>'error','message'=>'Too many update checks. Try again in an hour.'];
        else { $result=gh_update_check(); system_audit('github_update_checked',($result['status']??'').' '.($result['latest_version']??''),current_user()['email']); }
    }
    layout('Updates','<h1>Updates</h1>'.gh_update_admin_html($result).v6_sbom_admin_html()); exit;
}
if($page==='github_update_autoapply'){
    require_admin();
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $on=!empty($_POST['auto_apply']);
        set_setting('github_auto_apply',$on?'1':'0');
        system_audit('github_update_autoapply',$on?'enabled':'disabled',current_user()['email']);
        flash($on?'Auto-apply enabled: verified GitHub releases will be installed by the daily check, with backup and rollback.':'Auto-apply disabled: updates need an admin to install them in Settings.');
    }
    header('Location: index.php?page=settings'); exit;
}
if($page==='github_update_apply'){
    require_admin(); $result=null;
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $u=current_user();
        // Re-auth: a hijacked session alone must not be able to replace code.
        if(!password_verify((string)($_POST['confirm_password']??''),$u['pass_hash'])){
            system_audit('github_update_reauth_failed','', $u['email']);
            $result=['ok'=>false,'message'=>'Password confirmation failed. Nothing was changed.'];
        } elseif(!gh_update_rate_ok('admin_apply',5,3600)){
            $result=['ok'=>false,'message'=>'Too many update attempts. Try again in an hour.'];
        } else {
            $result=gh_update_apply(['actor'=>$u['email'],'expect_version'=>(string)($_POST['expect_version']??'')]);
        }
    }
    layout('Updates','<h1>Updates</h1>'.gh_update_admin_html($result).v6_sbom_admin_html()); exit;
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
        // Hex text boxes win when posted (they can also clear the
        // accent); colour pickers are the fallback for older posts.
        $color=isset($_POST['brand_color_hex']) ? trim((string)$_POST['brand_color_hex'])
            : trim((string)($_POST['brand_color']??'#c82027'));
        $accentColor=isset($_POST['brand_accent_hex']) ? trim((string)$_POST['brand_accent_hex'])
            : trim((string)($_POST['brand_accent']??''));
        $support=trim((string)($_POST['support_email']??'')); $hook=trim((string)($_POST['webhook_url']??''));
        $retentionPosted=isset($_POST['retention_days'])?max(0,min(3650,(int)$_POST['retention_days'])):null;
        if($retentionPosted!==null&&$retentionPosted>0&&$retentionPosted<30&&empty($_POST['retention_confirm']))
            $err='Retention under 30 days deletes completed envelopes and their signed documents very soon. Tick the short-retention confirmation to save it, or use 0 to keep documents forever.';
        elseif(!preg_match('/^#[0-9a-fA-F]{6}$/',$color)) $err='Brand colour must be a hex colour like #AF4093 (a # then 6 letters or numbers).';
        elseif($accentColor!==''&&!preg_match('/^#[0-9a-fA-F]{6}$/',$accentColor)) $err='Accent colour must be a hex colour like #F24175, or blank for none.';
        elseif($support!==''&&!filter_var($support,FILTER_VALIDATE_EMAIL)) $err='Support email is not valid.';
        elseif($hook!==''&&!preg_match('#^https?://#i',$hook)) $err='Webhook URL must start with http:// or https://.';
        else{
            if(trim((string)($_POST['org_name']??''))!=='') set_setting('org_name',trim((string)$_POST['org_name']));
            set_setting('brand_color',$color);
            set_setting('brand_accent',$accentColor);
            if(isset($_POST['header_logo_mode']))
                set_setting('header_logo_mode',$_POST['header_logo_mode']==='wordmark'?'wordmark':'mark');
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
            foreach([['logo','logo_name','Logo mark'],['logo_wordmark','logo_wordmark_name','Full logo']] as [$field,$key,$label]){
                if(!empty($_POST['remove_'.$field])) set_setting($key,'');
                $up=$_FILES[$field]??null;
                if(!$up || ($up['error']??UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE) continue;
                if(($up['error']??1)!==UPLOAD_ERR_OK || empty($up['tmp_name']) || !is_uploaded_file($up['tmp_name'])){
                    $err=$label.' could not be uploaded. It may be too large (2 MB max).'; continue;
                }
                $mime=function_exists('mime_content_type')?mime_content_type($up['tmp_name']):'';
                if(in_array($mime,['image/png','image/jpeg','image/gif','image/webp'],true) && $up['size']<2*1024*1024){
                    $ext=['image/png'=>'png','image/jpeg'=>'jpg','image/gif'=>'gif','image/webp'=>'webp'][$mime];
                    $name=$field.'-'.bin2hex(random_bytes(6)).'.'.$ext;
                    if(move_uploaded_file($up['tmp_name'],storage_dir().'/'.$name)) set_setting($key,$name);
                } else $err=$label.' must be a PNG, JPG, GIF or WebP image under 2 MB.';
            }
            if(!$err) flash('Settings saved.');
        }
    }
    layout('Settings','<h1>Settings and branding</h1>'.($err?'<div class="err" role="alert">'.e($err).'</div>':'')
      .'<form method="post" enctype="multipart/form-data">'.csrf_field()
      .'<section class="sd-section"><h2>Branding</h2>'
      .'<p class="sd-hint">Signers see your organisation name, logo and colours. The preview below updates as you type. Nothing changes until you save.</p>'
      .'<label>Organisation name<input name="org_name" autocomplete="organization" value="'.e(org_name()).'"></label>'
      .'<div class="sd-colour-row"><label>Brand colour (hex)<input name="brand_color_hex" value="'.e(brand_color()).'" pattern="#[0-9a-fA-F]{6}" spellcheck="false" autocomplete="off" aria-describedby="brand-hex-error"></label>'
      .'<input type="color" name="brand_color" value="'.e(brand_color()).'" aria-label="Pick brand colour"></div>'
      .'<p class="sd-field-error" id="brand-hex-error" role="alert" hidden></p>'
      .'<p class="sd-field-warn" id="brand-contrast-warn" role="status" hidden></p>'
      .'<div class="sd-colour-row"><label>Accent colour <span class="sd-optional">(optional, blank for none)</span><input name="brand_accent_hex" value="'.e(setting('brand_accent')).'" pattern="#[0-9a-fA-F]{6}" spellcheck="false" autocomplete="off" placeholder="#F24175"></label>'
      .'<input type="color" name="brand_accent" value="'.e(brand_accent()).'" aria-label="Pick accent colour"></div>'
      .'<label>Support email<input name="support_email" type="email" autocomplete="email" value="'.e(setting('support_email')).'"></label>'
      .'<label>Sender name (shown on emails)<input name="sender_name" value="'.e(setting('sender_name')).'"></label>'
      .'<label>Logo mark <span class="sd-optional">(small square logo, PNG/JPG/GIF/WebP under 2 MB)</span><input type="file" name="logo" accept="image/png,image/jpeg,image/gif,image/webp"></label>'
      .'<p class="sd-field-error" id="logo-error" role="alert" hidden></p>'
      .(setting('logo_name')?'<label class="check"><input type="checkbox" name="remove_logo" value="1"> Remove the current logo mark</label>':'')
      .'<label>Full logo <span class="sd-optional">(wide logo with your name, optional)</span><input type="file" name="logo_wordmark" accept="image/png,image/jpeg,image/gif,image/webp"></label>'
      .'<p class="sd-field-error" id="logo-wordmark-error" role="alert" hidden></p>'
      .(setting('logo_wordmark_name')?'<label class="check"><input type="checkbox" name="remove_logo_wordmark" value="1"> Remove the current full logo</label>':'')
      .'<fieldset class="sd-fieldset"><legend>Header logo</legend><div class="sd-choice-row">'
      .'<label class="sd-choice"><input type="radio" name="header_logo_mode" value="mark"'.(header_logo_mode()==='mark'?' checked':'').'><span><strong>Logo mark + name</strong><span>Small logo, then your organisation name. Best for most logos.</span></span></label>'
      .'<label class="sd-choice"><input type="radio" name="header_logo_mode" value="wordmark"'.(header_logo_mode()==='wordmark'?' checked':'').'><span><strong>Full logo only</strong><span>Your wide logo on its own. Needs a full logo above.</span></span></label>'
      .'</div></fieldset>'
      .'<label class="check"><input type="checkbox" id="preview-no-logo" value="1"> Preview with no logo (uses your first letter)</label>'
      .brand_preview_html()
      .'<div class="sd-actions"><button type="button" class="btn-secondary" id="brand-reset">Reset colours and logo choice</button></div>'
      .'</section>'
      .'<section class="sd-section"><h2>Notifications</h2>'
      .'<label>Webhook URL (POSTed on envelope events; see docs/API.md)<input name="webhook_url" value="'.e(setting('webhook_url')).'" placeholder="https://example.com/hook"></label>'
      .'<label>Webhook secret (leave blank to keep current; sent as X-Signature HMAC-SHA256)<input name="webhook_secret" type="password"></label>'
      .'</section><section class="sd-section"><h2>Retention and access</h2>'
      .'<label>Retention: delete completed envelopes after (days, 0 = keep forever)<input type="number" name="retention_days" value="'.e(setting('retention_days','0')).'" min="0" max="3650"></label>'
      .((int)setting('retention_days','0')>0&&(int)setting('retention_days','0')<30?'<div class="err" role="alert">Warning: completed envelopes and signed documents are currently deleted after '.(int)setting('retention_days','0').' day(s). Set retention to 0 to keep them forever.</div>':'')
      .'<p class="sd-hint">Recommended: 0 (keep forever) or at least 30 days. Short retention permanently deletes signed documents.</p>'
      .'<label class="check"><input type="checkbox" name="retention_confirm" value="1"> I understand retention under 30 days permanently deletes completed envelopes and signed documents</label>'
      .'<input type="hidden" name="allow_signup_present" value="1"><label class="check"><input type="checkbox" name="allow_signup" value="1"'.(setting('allow_signup')==='1'?' checked':'').'> Allow public sign-up (member accounts)</label>'
      .'<label>Send a test email to<input name="email_test_to" type="email" placeholder="you@example.com"></label>'
      .'<input type="hidden" name="part11_present" value="1"><label class="check"><input type="checkbox" name="part11_mode" value="1"'.(setting('part11_mode')==='1'?' checked':'').'> Part 11 mode (own identity-confirmed accounts, password re-entry, signature meaning, retention lock)</label>'
      .'<label>Session timeout (minutes, 0 = never; 480 = 8 hours recommended)<input type="number" name="session_timeout_minutes" value="'.e(setting('session_timeout_minutes','480')).'" min="0" max="10080"></label></section>'
      .'<div class="sd-actions sd-sticky-actions"><button>Save settings</button></div></form>'
      .'<script src="'.asset_url('assets/branding-preview.js').'" defer></script>'
      .'<h2>Security</h2><p>Two-step verification for your admin account: <strong>'.(!empty(current_user()['totp_enabled'])?'enabled':'not enabled').'</strong>. '
      .'</p><nav class="sd-link-list" aria-label="Security">'
      .(!empty(current_user()['totp_enabled'])?'<a href="index.php?page=profile">'.icon('lock').'Manage two-step verification in Profile</a>':'<a href="index.php?page=two_step_setup">'.icon('lock').'Turn on two-step verification</a>')
      .'</nav><p>'
      .' SSO/OIDC is available when oidc_issuer/oidc_client_id are set in config.php (needs an identity provider). SMS/ID verification needs an external provider and is not built in.</p>'
      .'<nav class="sd-link-list" aria-label="Admin tools"><a href="index.php?page=webhooks">'.icon('webhook').'Webhook endpoint and deliveries</a><a href="index.php?page=audit_log">'.icon('eye').'Admin audit log</a><a href="index.php?page=sending_domains">'.icon('mail').'Sending domains (DKIM)</a><a href="index.php?page=service_tests">'.icon('check').'Service tests</a></nav>'
      .'<form method="post" action="index.php?page=webhook_secrets_migrate">'.csrf_field().'<button class="btn-secondary">Encrypt existing webhook secrets at rest</button></form>'
      .gh_update_admin_html().v6_sbom_admin_html());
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
    $activeAdmins=count(array_filter($users,fn($x)=>($x['role']??'')==='admin'&&empty($x['disabled'])));
    $body='<h1>Members</h1>'.($err?'<div class="err" role="alert">'.e($err).'</div>':'')
      .'<div class="sd-table-wrap"><table><tr><th scope="col">Name</th><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Created (UTC)</th><th scope="col">Actions</th></tr>';
    foreach($users as $u){
      $soleAdmin=($u['role']??'')==='admin'&&empty($u['disabled'])&&$activeAdmins<=1;
      $body.='<tr><td class="sd-cell-wrap">'.e($u['name']??'').'</td><td class="sd-cell-wrap">'.e($u['email']).(!empty($u['disabled'])?' (disabled)':'').'</td><td class="sd-cell-wrap">'.e($u['role']??'member').'</td><td>'.e($u['created_at']).'</td><td>';
      if($soleAdmin) $body.='<p class="muted">Only admin: cannot be disabled or demoted. Add another admin first.</p>';
      else $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="'.(!empty($u['disabled'])?'enable':'disable').'"><input type="hidden" name="user_id" value="'.(int)$u['id'].'"><button class="btn-secondary">'.(!empty($u['disabled'])?'Enable':'Disable').'</button></form> ';
      $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="confirm_identity"><input type="hidden" name="user_id" value="'.(int)$u['id'].'"><button class="btn-secondary">'.(!empty($u['identity_confirmed'])?'Identity confirmed':'Confirm identity').'</button></form> ';
      if(!$soleAdmin) $body.='<form method="post">'.csrf_field().'<input type="hidden" name="action" value="set_role"><input type="hidden" name="user_id" value="'.(int)$u['id'].'"><select name="role" aria-label="Role for '.e($u['email']).'">'
        .'<option value="member"'.(($u['role']??'member')==='member'?' selected':'').'>member</option>'
        .'<option value="admin"'.(($u['role']??'')==='admin'?' selected':'').'>admin</option></select><button class="btn-secondary">Set role</button></form>';
      $body.='</td></tr>';
    }
    $body.='</table></div><h2>Add account</h2><form method="post" class="sd-form">'.csrf_field()
      .'<label>Name<input name="name"></label><label>Email<input name="email" type="email" required></label>'
      .'<label>Temporary password (10+)<input name="password" type="password" required minlength="10"></label>'
      .'<label>Role<select name="role"><option value="member">Member (sees own envelopes)</option><option value="admin">Admin (sees all)</option></select></label>'
      .'<button>Create account</button></form>' . v6_sessions_admin_html(db());
    layout('Members',$body);exit;
}
if($page==='api_keys'){
    require_admin();
    require_once __DIR__.'/api_gaps.php';
    gap_api_keys_ensure_schema();
    if($_SERVER['REQUEST_METHOD']==='POST'){
        csrf_check();
        $act=(string)($_POST['action']??'');
        if($act==='revoke'){
            $del=sm_api_key_revoke(db(),(int)($_POST['key_id']??0),current_user()['email'],
                ['mode'=>'delete']);
            flash($del['ok']?'API key revoked.':'API key not found.');
        } elseif($act==='rotate'){
            $st=db()->prepare('SELECT * FROM api_keys WHERE id=?'); $st->execute([(int)($_POST['key_id']??0)]);
            $old=$st->fetch();
            $gr=$old?sm_api_key_guard($old,'rotate',current_user()['email']):null;
            if(!$old||!$gr['ok']){ flash('API key not found.'); }
            else {
                $key='sk_'.bin2hex(random_bytes(24));
                db()->prepare('INSERT INTO api_keys (user_id,name,prefix,key_hash,webhook_url,webhook_secret,created_at,scope,expires_at,rate_limit_per_10min) VALUES (?,?,?,?,?,?,?,?,?,?)')
                    ->execute([(int)$old['user_id'],$old['name'],substr($key,0,11),hash('sha256',$key),
                        $old['webhook_url'],$old['webhook_secret'],now(),$old['scope']??'write',
                        $old['expires_at']??null,$old['rate_limit_per_10min']??null]);
                // Old key active/expired/revoked -> rotated (row deleted
                // now that its replacement exists).
                sm_api_key_revoke(db(),(int)$old['id'],current_user()['email'],
                    ['mode'=>'delete','audit_event'=>'api_key_rotated']);
                flash('Rotated API key (copy it now, it will not be shown again; the old key no longer works): '.$key);
            }
        } elseif(trim((string)($_POST['webhook_url']??''))!==''&&!preg_match('#^https?://#i',trim((string)$_POST['webhook_url']))){
            flash('Webhook URL must start with http:// or https://.');
        } elseif(!in_array((string)($_POST['scope']??'write'),['read','write','admin'],true)
            || !in_array((int)($_POST['expires_days']??0),[0,30,90,365],true)
            || (trim((string)($_POST['rate_limit']??''))!==''&&(!ctype_digit(trim((string)$_POST['rate_limit']))
                ||(int)$_POST['rate_limit']<1||(int)$_POST['rate_limit']>100000))){
            flash('Choose a scope, an expiry, and a rate limit between 1 and 100000 per 10 minutes (or leave it blank).');
        } else {
            $key='sk_'.bin2hex(random_bytes(24));
            $days=(int)($_POST['expires_days']??0);
            $rate=trim((string)($_POST['rate_limit']??''))!==''?(int)$_POST['rate_limit']:null;
            $name=trim((string)($_POST['name']??'API key'))?:'API key';
            db()->prepare('INSERT INTO api_keys (user_id,name,prefix,key_hash,webhook_url,webhook_secret,created_at,scope,expires_at,rate_limit_per_10min) VALUES (?,?,?,?,?,?,?,?,?,?)')
                ->execute([(int)current_user()['id'],$name,substr($key,0,11),hash('sha256',$key),
                    trim((string)($_POST['webhook_url']??''))?:null,trim((string)($_POST['webhook_secret']??''))!==''?v6_secret_store_value(trim((string)$_POST['webhook_secret'])):null,now(),
                    (string)($_POST['scope']??'write'),$days>0?gmdate('Y-m-d H:i:s',time()+$days*86400):null,$rate]);
            system_audit('api_key_created',$name.' ('.(string)($_POST['scope']??'write').')',current_user()['email']);
            flash('New API key (copy it now, it will not be shown again): '.$key);
        }
        header('Location: index.php?page=api_keys');exit;
    }
    $keys=db()->query('SELECT * FROM api_keys ORDER BY id DESC')->fetchAll();
    $body='<h1>API keys</h1><p class="muted">Use as <code>Authorization: Bearer &lt;key&gt;</code> or <code>X-Api-Key: &lt;key&gt;</code> with <code>api.php</code>. '
      .'Read keys can only read; write keys can also create and send; admin keys are a superset of write for destructive operations. '
      .'Keys are stored hashed and shown once. Full guide: <a href="api.php?action=openapi">OpenAPI description</a> and the API guide in Help. '
      .'Webhooks POST JSON with <code>X-Signature: sha256=HMAC</code> when a secret is set.</p>'
      .'<div class="sd-table-wrap"><table><tr><th scope="col">Name</th><th scope="col">Prefix</th><th scope="col">Scope</th><th scope="col">Webhook</th><th scope="col">Expires</th><th scope="col">Rate limit</th><th scope="col">Created</th><th scope="col">Last used</th><th scope="col">Action</th></tr>';
    if(!$keys) $body.='<tr><td colspan="9">No API keys yet. Create one below.</td></tr>';
    foreach($keys as $k) $body.='<tr><td>'.e($k['name']).'</td><td><code>'.e($k['prefix']).'...</code></td><td>'.e($k['scope']??'write').'</td><td>'.e($k['webhook_url']??'').'</td><td>'.e($k['expires_at']??'never').'</td><td>'.e(isset($k['rate_limit_per_10min'])&&$k['rate_limit_per_10min']!==null?(string)(int)$k['rate_limit_per_10min'].' / 10 min':'site default').'</td><td>'.e($k['created_at']).'</td><td>'.e($k['last_used_at']??'-').'</td>'
      .'<td><form method="post">'.csrf_field().'<input type="hidden" name="action" value="rotate"><input type="hidden" name="key_id" value="'.(int)$k['id'].'"><button class="btn-secondary">Rotate</button></form> '
      .'<form method="post">'.csrf_field().'<input type="hidden" name="action" value="revoke"><input type="hidden" name="key_id" value="'.(int)$k['id'].'"><button class="btn-danger">Revoke</button></form></td></tr>';
    $body.='</table></div><h2>New key</h2><form method="post" class="sd-form">'.csrf_field()
      .'<label>Name<input name="name" placeholder="Website form"></label>'
      .'<label>Scope<select name="scope"><option value="read">Read only</option><option value="write" selected>Write (create and send)</option><option value="admin">Admin (write plus destructive operations)</option></select></label>'
      .'<label>Expiry<select name="expires_days"><option value="0">Never</option><option value="30">30 days</option><option value="90">90 days</option><option value="365">365 days</option></select></label>'
      .'<label>Rate limit per 10 minutes (blank = site default)<input name="rate_limit" type="number" min="1" max="100000" placeholder="600"></label>'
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
$body='<div class="sd-page-head"><h1>What do you want to do?</h1></div>'
  .workflow_cards()
  .'<h2 class="sd-dash-sub">Documents you sent</h2>'
  .'<div class="sd-queues">'
  .'<a class="sd-queue'.($qAttention>0?' is-attention':'').'" href="'.$attnHref.'"><span class="sd-queue-n">'.$qAttention.'</span><span class="sd-queue-label">Needs attention</span></a>'
  .'<a class="sd-queue" href="index.php?page=home&status=sent"><span class="sd-queue-n">'.$qWaiting.'</span><span class="sd-queue-label">Waiting to sign</span></a>'
  .'<a class="sd-queue" href="index.php?page=home&status=completed"><span class="sd-queue-n">'.$qCompleted.'</span><span class="sd-queue-label">Completed</span></a>'
  .'</div>'
  .'<form method="get" class="sd-filter"><input type="hidden" name="page" value="home"><label>Search title or signer<input name="q" value="'.e($q).'" placeholder="Search"></label>'
  .'<label>Status<select name="status"><option value="">All statuses</option>';
foreach(['draft'=>'Draft','sent'=>'Waiting','completed'=>'Completed','declined'=>'Declined','voided'=>'Cancelled','expired'=>'Expired'] as $stt=>$stLabel)
    $body.='<option value="'.$stt.'"'.($statusFilter===$stt?' selected':'').'>'.$stLabel.'</option>';
$body.='</select></label><button class="btn-secondary">'.icon('search').'Search</button></form>';
if(!$rows) $body.='<div class="sd-empty">'.icon('document').'<h2>Nothing here yet</h2><p>No documents match. Try a different search, or send a new document.</p>'
    .'<div class="sd-actions"><a class="btn" href="index.php?page=new">'.icon('plus').'New envelope</a></div></div>';
else{
    $body.='<div class="cards">';
    foreach($rows as $r){
        $waiting=$r['status']==='sent'?waiting_on((int)$r['id']):[];
        $waitText=$waiting?('Waiting on group '.(int)$waiting[0]['ord'].': '.implode(', ',array_map(fn($s)=>$s['name'],$waiting))):'';
        $body.='<div class="card"><h2><a href="index.php?page=envelope&id='.(int)$r['id'].'">'.e($r['title']).'</a></h2>'
          .status_badge((string)$r['status']).' <span class="muted">'.(int)$r['done'].'/'.(int)$r['total'].' signed</span>'
          .($waitText?'<p>'.e($waitText).'</p>':'')
          .'<p class="muted">Created <time datetime="'.e(str_replace(' ','T',(string)$r['created_at'])).'Z" title="'.e($r['created_at']).' UTC">'.e(human_date((string)$r['created_at'])).'</time></p>'
          .'<form method="post" action="index.php?page=envelope&id='.(int)$r['id'].'">'.csrf_field().'<input type="hidden" name="action" value="save_template"><input type="hidden" name="template_name" value="'.e($r['title']).'"><button class="btn-secondary">Save as template</button></form></div>';
    }
    $body.='</div>';
}
layout('Dashboard',$body);
