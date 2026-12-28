<?php
declare(strict_types=1);
// API v1, HankoSign shared-hosting PHP port. Auth: Bearer <key> or X-Api-Key,
// except GET ?action=openapi. Read-scope keys may only GET; write-scope keys
// may also POST/DELETE. Revoked/expired keys and disabled users are refused.
// Compat: POST multipart create, GET ?id= status.
// Expanded actions: me,list,events,templates,webhook_deliveries,files,openapi,
// remind,void,send,template_envelope,uploads, DELETE envelope.
// Completion actions: template,template_pdf,template_create,direct_links,direct_link_create,
// direct_link_disable,direct_link_enable,signers,delegate,attachments,
// attachment,comments,comment,detect_fields,fill_save,fill_convert,fills.
// See docs/API.md.
require __DIR__ . '/lib.php';
require_once __DIR__ . '/phase4_formula.php';
require_once __DIR__ . '/api_gaps.php';
require_once __DIR__ . '/v4_features.php'; // idempotency keys // gap_api_key_authenticate() (scope/expiry/revoked)
require_once __DIR__ . '/phase3_links_bulk.php'; // direct links (p3_direct_link_*)
require_once __DIR__ . '/phase3_attach_email.php'; // signer attachments (p3_attachment_*)
require_once __DIR__ . '/phase4_collab.php'; // signer/sender comments (p4_comment_*)
require_once __DIR__ . '/phase4_detect.php'; // field detection proposals (p4_detect_*)
require_once __DIR__ . '/phase5_fill.php'; // self-fill save/convert cores (p5_fill_*_core)
header('Content-Type: application/json');
header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; sandbox");
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
header('Cross-Origin-Opener-Policy: same-origin-allow-popups');
// Never leak paths/SQL/driver messages to API clients.
set_exception_handler(static function (Throwable $ex): void {
    error_log('api.php: ' . $ex->getMessage());
    if (!headers_sent()) http_response_code(500);
    echo json_encode(['error' => 'Internal error']);
});
// Set by api_idem_begin() and by the create action (until the envelope
// exists): a failed request releases its claim so the client may retry
// with the same key.
$GLOBALS['api_idem_release'] = null;
function api_fail(int $c, string $m): void {
    if (!empty($GLOBALS['api_idem_release'])) {
        try { idempotency_release((int)$GLOBALS['api_idem_release'][0], (string)$GLOBALS['api_idem_release'][1]); } catch (Throwable $ex) {}
        $GLOBALS['api_idem_release'] = null;
    }
    http_response_code($c); echo json_encode(['error'=>$m], JSON_HEX_TAG|JSON_HEX_AMP); exit;
}
function api_json($d, int $c=200): void { http_response_code($c); echo json_encode($d, JSON_HEX_TAG|JSON_HEX_AMP); exit; }
function api_page(): array { // [limit, offset], clamped
    $limit = filter_input(INPUT_GET, 'limit', FILTER_VALIDATE_INT);
    $offset = filter_input(INPUT_GET, 'offset', FILTER_VALIDATE_INT);
    return [max(1, min(100, $limit === false || $limit === null ? 100 : $limit)),
            max(0, min(100000, $offset === false || $offset === null ? 0 : $offset))];
}
$action = is_string($_GET['action'] ?? null) ? $_GET['action'] : '';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($action === 'openapi') {
    if ($method !== 'GET') api_fail(405, 'Method not allowed for this action');
    $sec = [['bearerAuth'=>[]],['apiKeyAuth'=>[]]];
    $op = static fn(string $s, bool $write=false) => ['summary'=>$s,'security'=>$sec,
        'description'=>($write?'Requires a write-scope API key.':'Read or write-scope API key.'),
        'responses'=>['200'=>['description'=>'OK'],'401'=>['description'=>'Missing/invalid/revoked/expired key'],
            '403'=>['description'=>'Insufficient scope'],'404'=>['description'=>'Not found or not accessible'],
            '409'=>['description'=>'Illegal state transition'],'422'=>['description'=>'Invalid input'],
            '429'=>['description'=>'Rate limited']]];
    api_json(['openapi'=>'3.0.0','info'=>['title'=>org_name().' signing API','version'=>'1.0'],
     'components'=>['securitySchemes'=>[
        'bearerAuth'=>['type'=>'http','scheme'=>'bearer'],
        'apiKeyAuth'=>['type'=>'apiKey','in'=>'header','name'=>'X-Api-Key']]],
     'paths'=>[
     '/api.php?action=me'=>['get'=>$op('Current API user and key scope')],
     '/api.php?action=list'=>['get'=>$op('List envelopes (status, limit 1-100, offset)')],
     '/api.php'=>['post'=>$op('Create and send envelope (multipart pdf|upload_id,title,signers_json,fields_json,copy_recipients_json,deadline_days,reminder_days,require_otp,draft,allow_delegate 0|1 default 1,token_days 1-90 default max(14,deadline_days))', true)],
     '/api.php?id={id}'=>['get'=>$op('Envelope status')],
     '/api.php?action=events&id={id}'=>['get'=>$op('Audit events (limit, offset)')],
     '/api.php?action=files&id={id}&kind=signed|cert|original'=>['get'=>$op('Download file (signed/cert only when completed)')],
     '/api.php?action=remind&id={id}'=>['post'=>$op('Remind waiting signers (15-minute cooldown)', true)],
     '/api.php?action=void&id={id}'=>['post'=>$op('Void a sent, draft or expired envelope', true)],
     '/api.php?action=send&id={id}'=>['post'=>$op('Send draft', true)],
     '/api.php?action=templates'=>['get'=>$op('List templates (limit, offset)')],
     '/api.php?action=template_envelope&template_id={id}'=>['post'=>$op('Create from template (JSON signers,title,deadline_days,draft,allow_delegate 0|1 default 1,token_days 1-90 default max(14,deadline_days))', true)],
     '/api.php?action=uploads'=>['post'=>$op('Upload PDF for later use (multipart pdf, or JSON filename+content_base64; single-use upload_id)', true)],
     '/api.php?action=webhook_deliveries'=>['get'=>$op('Webhook delivery log for accessible envelopes (limit, offset)')],
     '/api.php?action=envelope&id={id}'=>['delete'=>$op('Schedule deletion (owner/admin only)', true)],
     '/api.php?action=template&id={id}'=>['get'=>$op('Template detail: roles, fields (incl. default/options), documents (owner/admin)')],
     '/api.php?action=template_pdf&id={id}&doc={doc}'=>['get'=>$op('Download a template document PDF (owner/admin; doc is the 0-based document index, default 0)')],
     '/api.php?action=template_create'=>['post'=>$op('Create template (multipart pdf,name,roles_json,fields_json; Idempotency-Key supported)', true)],
     '/api.php?action=direct_links'=>['get'=>$op('List direct links (own/admin; limit, offset, template_id; no token hashes)')],
     '/api.php?action=direct_link_create'=>['post'=>$op('Create direct link (JSON template_id,label,envelope_title,role_index,expires_days|expires_at,max_uses,access_code,fallback_signers,allow_delegate,token_days; url returned once; Idempotency-Key supported)', true)],
     '/api.php?action=direct_link_disable&id={id}'=>['post'=>$op('Disable a direct link (link creator, template owner, or admin)', true)],
     '/api.php?action=direct_link_enable&id={id}'=>['post'=>$op('Re-enable a direct link (link creator, template owner, or admin)', true)],
     '/api.php?action=signers&id={id}'=>['get'=>$op('Envelope signers with status/group/role/kind/signed_at/viewed_at (no tokens or codes)')],
     '/api.php?action=delegate&id={id}&signer_id={signer_id}'=>['post'=>$op('Delegate a pending signer to a new person (JSON name,email,reason)', true)],
     '/api.php?action=attachments&id={id}'=>['get'=>$op('List signer attachments on an envelope')],
     '/api.php?action=attachment&id={id}&attachment_id={attachment_id}'=>['get'=>$op('Download one signer attachment')],
     '/api.php?action=comments&id={id}'=>['get'=>$op('List signer/sender comments (limit, offset)')],
     '/api.php?action=comment&id={id}'=>['post'=>$op('Add a sender comment (JSON body, optional signer_id to reply to that signer; without signer_id an internal sender note)', true)],
     '/api.php?action=detect_fields'=>['post'=>$op('Detect field proposals, never auto-applied (multipart pdf, or JSON envelope_id|template_id)', true)],
     '/api.php?action=fill_save'=>['post'=>$op('Save a self-filled form (multipart file,items,name; Idempotency-Key supported)', true)],
     '/api.php?action=fill_convert'=>['post'=>$op('Convert a saved fill (JSON fill_id,mode template|envelope,title)', true)],
     '/api.php?action=fills'=>['get'=>$op('List own saved fills (limit, offset)')],
     '/api.php?action=documents'=>['get'=>$op('List pending uploads (own; admin: all) with id, name, sha256, created_at')],
     '/api.php?action=document&id={id}'=>['get'=>$op('Pending upload metadata (owner/admin)'),
        'delete'=>$op('Delete a pending upload and its file (owner only)', true)],
     '/api.php?action=template_update&id={id}'=>['post'=>$op('Update template name/roles/fields (JSON; owner/admin)', true)],
     '/api.php?action=template_delete&id={id}'=>['delete'=>$op('Delete template (owner/admin; 409 while direct links reference it unless force=1)', true)],
     '/api.php?action=bulk_send'=>['post'=>$op('Bulk send from template (JSON template_id,rows,title,deadline_days,allow_delegate,token_days; max 100 rows; Idempotency-Key supported)', true)],
     '/api.php?action=host_session&id={id}'=>['post'=>$op('In-person signing: returns signing_links (host session itself is browser-bound; optional signer_id)', true)],
     '/api.php?action=verify'=>['post'=>$op('Verify by hash (JSON sha256 or multipart pdf; read scope is enough)')]]]);
}
/* Rate limiting: fixed 10-minute windows in a small table.
   600 requests/window per key (as upstream); 120 failed auths/window per IP. */
function api_rate_hit(string $bucket, int $limit): bool { // true = over limit
    $window = intdiv(time(), 600);
    $mysql = (cfg()['db_driver'] ?? 'sqlite') === 'mysql';
    db()->exec('CREATE TABLE IF NOT EXISTS api_rate_limits (bucket VARCHAR(160) NOT NULL, window_id INT NOT NULL, hits INT NOT NULL DEFAULT 0, PRIMARY KEY(bucket,window_id))'
        . ($mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : ''));
    if ($mysql) db()->prepare('INSERT INTO api_rate_limits (bucket,window_id,hits) VALUES (?,?,1) ON DUPLICATE KEY UPDATE hits=hits+1')->execute([$bucket,$window]);
    else db()->prepare('INSERT INTO api_rate_limits (bucket,window_id,hits) VALUES (?,?,1) ON CONFLICT(bucket,window_id) DO UPDATE SET hits=hits+1')->execute([$bucket,$window]);
    $st = db()->prepare('SELECT hits FROM api_rate_limits WHERE bucket=? AND window_id=?');
    $st->execute([$bucket,$window]);
    if (random_int(1,50) === 1) db()->prepare('DELETE FROM api_rate_limits WHERE window_id<?')->execute([$window-1]);
    return (int)($st->fetch()['hits'] ?? 0) > $limit;
}
$auth = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? ''); $key = '';
if (preg_match('/^Bearer[ \t]+([^\s]+)$/i', trim($auth), $m)) $key = $m[1];
elseif (!empty($_SERVER['HTTP_X_API_KEY']) && is_string($_SERVER['HTTP_X_API_KEY'])) $key = trim($_SERVER['HTTP_X_API_KEY']);
if ($key === '' || strlen($key) > 255) {
    if (api_rate_hit('ipfail:' . ip(), 120)) { header('Retry-After: 600'); api_fail(429, 'Too many requests'); }
    api_fail(401, 'Missing API key');
}
// Every non-GET is a write for scope purposes, including unknown
// actions, except verify: it only reads (hash lookup), so a
// read-scope key may use it.
$authRes = gap_api_key_authenticate($key,
    ($method === 'GET' || $action === 'verify') ? 'read' : 'write');
if (($authRes['status'] ?? 500) !== 200) {
    if (($authRes['status'] ?? 0) === 401 && api_rate_hit('ipfail:' . ip(), 120)) {
        header('Retry-After: 600'); api_fail(429, 'Too many requests');
    }
    api_fail((int)$authRes['status'], (string)($authRes['body']['error'] ?? 'Unauthorized'));
}
$apiKey = $authRes['body']['apiKey']; $apiUser = $authRes['body']['user'];
$rateLimit = isset($apiKey['rate_limit_per_10min']) && $apiKey['rate_limit_per_10min'] !== null
    ? (int)$apiKey['rate_limit_per_10min']
    : (int)(cfg()['api_rate_limit_per_10min'] ?? 600);
if ($rateLimit > 0 && api_rate_hit('key:' . (int)$apiKey['id'], $rateLimit)) {
    header('Retry-After: 600'); api_fail(429, 'Too many requests');
}
function api_can_access(array $env): bool { global $apiUser;
  if (($apiUser['role']??'')==='admin' || (int)$env['created_by']===(int)$apiUser['id']) return true;
  if (!empty($env['team_id'])) { $st=db()->prepare('SELECT 1 FROM team_members WHERE team_id=? AND user_id=?'); $st->execute([$env['team_id'],$apiUser['id']]); return (bool)$st->fetch(); }
  return false; }
function api_is_owner_or_admin(array $env): bool { global $apiUser;
  return ($apiUser['role']??'')==='admin' || (int)$env['created_by']===(int)$apiUser['id']; }
function envelope_view(array $env): array {
  $signers=array_map(fn($s)=>['name'=>$s['name'],'email'=>$s['email'],'group'=>(int)$s['ord'],'role'=>$s['role_label'],'kind'=>$s['kind']??'signer','status'=>$s['status'],'signed_at'=>$s['signed_at']],get_signers((int)$env['id']));
  return ['id'=>(int)$env['id'],'title'=>$env['title'],'status'=>$env['status'],'created_at'=>$env['created_at'],'expires_at'=>$env['expires_at'],'completed_at'=>$env['completed_at']??null,'signed_sha256'=>$env['signed_sha256'],
    'deadline_days'=>(int)($env['deadline_days']??30),'allow_delegate'=>!empty($env['allow_delegate']),'token_days'=>envelope_token_days($env),'signers'=>$signers,'documents'=>array_map(fn($d)=>['doc_index'=>(int)$d['doc_index'],'original_name'=>$d['original_name'],'sha256'=>$d['sha256'],'page_count'=>(int)($d['page_count']??0),'source_kind'=>$d['source_kind']??'pdf'],v5doc_list_documents(db(),(int)$env['id'])),'waiting_on'=>array_map(fn($s)=>$s['email'],waiting_on((int)$env['id']))]; }
function json_body(int $maxBytes = 65536): array {
  $len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
  if ($len > $maxBytes) api_fail(413, 'Request body too large');
  $raw = (string)file_get_contents('php://input', false, null, 0, $maxBytes + 1);
  if (strlen($raw) > $maxBytes) api_fail(413, 'Request body too large');
  $d = json_decode($raw, true);
  if ($raw !== '' && !is_array($d)) api_fail(422, 'Request body must be a JSON object');
  return is_array($d) ? $d : [];
}
function api_validate_people($people, string $what, int $max): array {
  if (!is_array($people) || !$people || count($people) > $max || array_keys($people) !== range(0, count($people)-1))
    api_fail(422, "$what must be a JSON array of 1-$max people");
  $out = [];
  foreach ($people as $p) {
    if (!is_array($p) || !is_string($p['name'] ?? null) || !is_string($p['email'] ?? null)
        || trim($p['name']) === '' || mb_strlen($p['name']) > 255 || strlen($p['email']) > 255
        || !filter_var(trim($p['email']), FILTER_VALIDATE_EMAIL))
      api_fail(422, "Each entry in $what needs a name and valid email");
    $kind = $p['kind'] ?? 'signer';
    if (!in_array($kind, ['signer','approver'], true)) api_fail(422, 'kind must be signer or approver');
    $group = $p['group'] ?? null;
    if ($group !== null && (!is_int($group) || $group < 1 || $group > 50)) api_fail(422, 'group must be an integer 1-50');
    $code = $p['access_code'] ?? null;
    if ($code !== null && (!is_string($code) || strlen($code) > 128)) api_fail(422, 'access_code is too long');
    $role = $p['role'] ?? null;
    if ($role !== null && (!is_string($role) || mb_strlen($role) > 255)) api_fail(422, 'role is too long');
    $phone = $p['phone'] ?? null;
    if ($phone !== null && (!is_string($phone) || strlen($phone) > 32)) api_fail(422, 'phone is too long');
    $out[] = ['name'=>trim($p['name']),'email'=>trim($p['email']),'group'=>$group,'role'=>$role,
              'access_code'=>$code,'kind'=>$kind,'phone'=>$phone];
  }
  return $out;
}
function api_validate_fields($fields, int $signerCount): array {
  if (!is_array($fields) || count($fields) > 200) api_fail(422, 'fields_json must be an array of at most 200 fields');
  $out = [];
  foreach ($fields as $f) {
    if (!is_array($f)) api_fail(422, 'Each field must be an object');
    $type = $f['type'] ?? null;
    if (!in_array($type, FIELD_TYPES, true)) api_fail(422, 'Unknown field type');
    $signer = $f['signer'] ?? 1; $page = $f['page'] ?? 1;
    if (!is_int($signer) || $signer < 1 || $signer > $signerCount) api_fail(422, 'field signer is out of range');
    if (!is_int($page) || $page < 1 || $page > 1000) api_fail(422, 'field page is out of range');
    foreach (['x','y'] as $axis)
      if (isset($f[$axis]) && (!is_numeric($f[$axis]) || $f[$axis] < 0 || $f[$axis] > 98)) api_fail(422, "field $axis must be 0-98");
    foreach (['w','h'] as $axis)
      if (isset($f[$axis]) && (!is_numeric($f[$axis]) || $f[$axis] <= 0 || $f[$axis] > 100)) api_fail(422, "field $axis must be 0-100");
    $default = $f['default'] ?? null;
    if ($default !== null && (!is_string($default) || strlen($default) > 2000)) api_fail(422, 'field default is too long');
    $label = $f['label'] ?? $type;
    if (!is_string($label) || mb_strlen($label) > 255) api_fail(422, 'field label is too long');
    $options = $f['options'] ?? null;
    if (is_array($options)) $options = json_encode($options); // e.g. comb cells {"cells":[...]}
    if ($options !== null && (!is_string($options) || strlen($options) > 2000)) api_fail(422, 'field options are too long');
    if ($options === '') $options = null;
    $formula = $f['formula'] ?? null;
    if ($formula !== null && (!is_string($formula) || strlen($formula) > 500)) api_fail(422, 'field formula is too long');
    if (is_string($formula)) { $formula = trim(str_replace(["\r","\n"], ' ', $formula)); if ($formula === '') $formula = null; }
    if ($type === 'formula' && $formula === null) api_fail(422, 'Formula field "'.(is_string($label)?$label:$type).'" needs a formula, e.g. [Qty] * [Price]');
    $conditional = $f['conditional'] ?? null;
    if (is_array($conditional)) $conditional = json_encode($conditional);
    if ($conditional !== null && (!is_string($conditional) || strlen($conditional) > 1000)) api_fail(422, 'field conditional is too long');
    if ($conditional === '') $conditional = null;
    $docIndex = $f['doc_index'] ?? 0;
    if (!is_int($docIndex) || $docIndex < 0 || $docIndex > 9) api_fail(422, 'field doc_index must be 0-9');
    [$fw,$fh] = field_size(['type'=>$type,'w'=>$f['w'] ?? null,'h'=>$f['h'] ?? null]);
    $out[] = ['signer'=>$signer,'type'=>$type,'label'=>$label,'page'=>$page,
              'x'=>(float)($f['x'] ?? 10),'y'=>(float)($f['y'] ?? 80),'w'=>$fw,'h'=>$fh,
              'required'=>isset($f['required']) ? (bool)$f['required'] : true,'options'=>$options,'doc_index'=>$docIndex,'default'=>$default,
              'formula'=>$formula,'conditional'=>$conditional,'font_size'=>field_font_size($f['font_size'] ?? null)];
  }
  // Phase 4 semantic check, same as the web editor (validate_editor_fields).
  if (function_exists('p4_formula_validate')) {
    $labels = array_map(fn($f) => $f['label'], $out);
    foreach ($out as $f) {
      if ($f['type'] === 'formula') {
        $v = p4_formula_validate((string)$f['formula'], $labels);
        if (empty($v['ok'])) api_fail(422, 'Formula field "'.$f['label'].'": '.($v['error'] ?? 'invalid formula.'));
        foreach (($v['refs'] ?? []) as $ref)
          if (strcasecmp($ref, $f['label']) === 0) api_fail(422, 'Formula field "'.$f['label'].'" cannot refer to itself.');
      }
      if (!empty($f['conditional'])) {
        $v = p4_conditional_validate((string)$f['conditional'], $labels);
        if (empty($v['ok'])) api_fail(422, 'Field "'.$f['label'].'" visibility rule: '.($v['error'] ?? 'invalid rule.'));
      }
    }
  }
  return $out;
}
function api_int_option($v, int $default, int $min, int $max, string $name): int {
  if ($v === null || $v === '') return $default;
  if (is_string($v) && preg_match('/^-?\d+$/', $v)) $v = (int)$v;
  if (!is_int($v) || $v < $min || $v > $max) api_fail(422, "$name must be an integer $min-$max");
  return $v;
}
function api_bool_option($v, bool $default, string $name): bool {
  // Strict 0/1 (bool, int, or the usual string spellings). The old
  // !empty() parsing read the string "false" as true, which for
  // allow_delegate is an identity risk, not a cosmetic bug.
  if ($v === null || $v === '') return $default;
  if (is_bool($v)) return $v;
  if (is_int($v) && ($v === 0 || $v === 1)) return $v === 1;
  if (is_string($v)) {
    $s = strtolower(trim($v));
    if (in_array($s, ['1','true','yes','on'], true)) return true;
    if (in_array($s, ['0','false','no','off'], true)) return false;
  }
  api_fail(422, "$name must be 0 or 1");
}
function api_token_days_option($v): ?int {
  // Null = not sent: create_envelope_record defaults it to
  // max(configured token_days (14), deadline_days) and floors an
  // explicit value at the deadline, so links never die early.
  if ($v === null || $v === '') return null;
  return api_int_option($v, 14, 1, 90, 'token_days');
}
function api_check_pdf_upload($file): void {
  if (!is_array($file) || ($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK
      || empty($file['tmp_name']) || !is_uploaded_file((string)$file['tmp_name']))
    api_fail(422, 'Upload a PDF as "pdf"');
  $size = filesize((string)$file['tmp_name']);
  if ($size === false || $size < 8) api_fail(422, 'That file is not a PDF');
  if ($size > (int)cfg()['max_upload_mb']*1024*1024) api_fail(422, 'PDF too large');
  if (file_get_contents((string)$file['tmp_name'], false, null, 0, 5) !== '%PDF-') api_fail(422, 'That file is not a PDF');
  $structErr = pdf_structure_error((string)$file['tmp_name']); if ($structErr !== '') api_fail(422, $structErr);
}
function api_original_name($file): string {
  $n = basename(is_string($file['name'] ?? null) ? $file['name'] : 'document.pdf');
  $n = preg_replace('/[\x00-\x1F\x7F]/', '', $n) ?: 'document.pdf';
  return mb_substr($n, 0, 255);
}
function api_is_admin(): bool { global $apiUser; return ($apiUser['role'] ?? '') === 'admin'; }
/** Template row if owner/admin, else 404 (never reveal other owners'). */
function api_template_or_404(int $tid): array { global $apiUser;
  $st = db()->prepare('SELECT * FROM templates WHERE id=?'); $st->execute([$tid]); $tpl = $st->fetch();
  if (!$tpl || (!api_is_admin() && (int)$tpl['created_by'] !== (int)$apiUser['id'])) api_fail(404, 'Template not found');
  return $tpl; }
function api_template_view(array $tpl): array {
  $roles = json_decode((string)($tpl['roles_json'] ?? ''), true);
  $roles = is_array($roles) ? array_values(array_filter($roles, 'is_array')) : [];
  $fields = json_decode((string)($tpl['fields_json'] ?? ''), true);
  $fields = is_array($fields) ? array_values(array_filter($fields, 'is_array')) : [];
  return ['id'=>(int)$tpl['id'],'name'=>$tpl['name'],'created_at'=>$tpl['created_at'],
    'roles'=>array_map(fn($i,$r)=>['index'=>$i,'name'=>(string)($r['name'] ?? ('Signer '.($i+1))),
        'group'=>(int)($r['group'] ?? ($i+1)),'kind'=>(($r['kind'] ?? 'signer')==='approver'?'approver':'signer')],
        array_keys($roles),$roles),
    'fields_count'=>count($fields),
    'fields'=>array_map(fn($f)=>['signer'=>(int)($f['signer'] ?? 1),'type'=>(string)($f['type'] ?? 'text'),
        'label'=>(string)($f['label'] ?? ($f['type'] ?? 'text')),'page'=>(int)($f['page'] ?? 1),
        'x'=>(float)($f['x'] ?? 0),'y'=>(float)($f['y'] ?? 0),
        'w'=>isset($f['w'])?(float)$f['w']:null,'h'=>isset($f['h'])?(float)$f['h']:null,
        'required'=>!isset($f['required']) || (bool)$f['required'],
        // Prefill default + choices must round-trip (template_update
        // accepts them back); older rows may use default_value.
        'default'=>is_string($f['default'] ?? null) ? $f['default']
            : (is_string($f['default_value'] ?? null) ? $f['default_value'] : null),
        'options'=>(is_string($f['options'] ?? null) || is_array($f['options'] ?? null))
            ? $f['options'] : null,
        'doc_index'=>(int)($f['doc_index'] ?? 0)],$fields),
    'documents'=>array_map(fn($d)=>['doc_index'=>(int)$d['doc_index'],'original_name'=>$d['original_name'],
        'sha256'=>$d['sha256'],'page_count'=>(int)($d['page_count'] ?? 0),'source_kind'=>$d['source_kind'] ?? 'pdf'],
        template_documents($tpl))]; }
/** Decode a JSON string form field (multipart), capped like create. */
function api_post_json(string $name, bool $required): array {
  if (!isset($_POST[$name]) || $_POST[$name] === '') { if ($required) api_fail(422, "$name is required"); return []; }
  if (!is_string($_POST[$name]) || strlen($_POST[$name]) > 262144) api_fail(422, "$name is too large");
  $d = json_decode($_POST[$name], true);
  if (!is_array($d)) api_fail(422, "$name must be valid JSON");
  return $d; }
/** Validate template roles: 1-50, name + group 1-50, kind signer|approver. */
function api_validate_roles($roles): array {
  if (!is_array($roles) || !$roles || count($roles) > 50 || array_keys($roles) !== range(0, count($roles)-1))
    api_fail(422, 'roles_json must be a JSON array of 1-50 roles');
  $out = [];
  foreach ($roles as $i => $r) {
    if (is_string($r)) $r = ['name'=>$r];
    if (!is_array($r) || !is_string($r['name'] ?? null) || trim($r['name']) === '' || mb_strlen($r['name']) > 255)
      api_fail(422, 'Each role needs a name (max 255 characters)');
    $group = $r['group'] ?? ($i + 1);
    if (!is_int($group) || $group < 1 || $group > 50) api_fail(422, 'role group must be an integer 1-50');
    $kind = $r['kind'] ?? 'signer';
    if (!in_array($kind, ['signer','approver'], true)) api_fail(422, 'role kind must be signer or approver');
    $out[] = ['name'=>trim($r['name']),'group'=>$group,'kind'=>$kind];
  }
  return $out; }
/**
 * Idempotency-Key for the newer POST actions, keyed per API key +
 * action (the stored key is a hash, so actions never collide with
 * each other or with the original create action). Returns the stored
 * key to pass to api_idem_finish(), or null when no header was sent.
 * Replay exits here with the stored response and status.
 */
function api_idem_begin(string $action, string $hashMaterial): ?string { global $apiKey;
  $idemKey = trim((string)($_SERVER['HTTP_IDEMPOTENCY_KEY'] ?? ''));
  if ($idemKey === '') return null;
  if (!preg_match('/^[A-Za-z0-9._-]{8,128}$/', $idemKey))
    api_fail(422, 'Idempotency-Key must be 8-128 chars [A-Za-z0-9._-]');
  $storedKey = hash('sha256', $action . '|' . $idemKey);
  [$state, $stored] = idempotency_claim((int)$apiKey['id'], $storedKey,
      hash('sha256', $action . '|' . $hashMaterial));
  if ($state === 'conflict') api_fail(409, 'Idempotency-Key already used with a different request');
  if ($state === 'in_progress') api_fail(409, 'Request with this Idempotency-Key is still in progress');
  if ($state === 'replay') {
    $wrap = json_decode((string)$stored, true);
    header('Idempotency-Replayed: true');
    if (is_array($wrap) && isset($wrap['body']) && is_array($wrap['body']))
      api_json($wrap['body'], (int)($wrap['status'] ?? 200));
    echo $stored; exit;
  }
  $GLOBALS['api_idem_release'] = [(int)$apiKey['id'], $storedKey];
  return $storedKey; }
/** Complete an idempotency claim (if any) and send the response. */
function api_idem_finish(?string $storedKey, array $resp, int $status = 200): void { global $apiKey;
  if ($storedKey !== null) {
    $GLOBALS['api_idem_release'] = null;
    idempotency_complete((int)$apiKey['id'], $storedKey,
        json_encode(['status'=>$status,'body'=>$resp], JSON_HEX_TAG|JSON_HEX_AMP));
  }
  api_json($resp, $status); }
/** Public direct-link row: no token/access-code hashes, no fallback people. */
function api_direct_link_view(array $row): array {
  $roles = p3_template_roles(['roles_json'=>$row['roles_json'] ?? '[]']);
  return ['id'=>(int)$row['id'],'template_id'=>(int)$row['template_id'],
    'template_name'=>$row['template_name'] ?? null,
    'role_index'=>(int)$row['role_index'],
    'role_name'=>$roles[(int)$row['role_index']]['name'] ?? ('Role '.((int)$row['role_index']+1)),
    'label'=>$row['label'],'envelope_title'=>$row['envelope_title'],
    'access_code_required'=>!empty($row['_has_access_code']),
    'expires_at'=>$row['expires_at'],'enabled'=>(bool)(int)$row['enabled'],
    'status'=>p3_direct_link_status($row),
    'max_uses'=>isset($row['max_uses']) && $row['max_uses'] !== null ? (int)$row['max_uses'] : null,
    'use_count'=>(int)$row['use_count'],'last_used_at'=>$row['last_used_at'],
    'created_by'=>(int)$row['created_by'],'created_at'=>$row['created_at']]; }
function api_direct_link_row(int $id): ?array {
  p3_ensure_schema();
  $st = db()->prepare('SELECT dl.*, (dl.access_code_hash IS NOT NULL) AS _has_access_code,
      t.name AS template_name, t.roles_json, t.created_by AS template_created_by
      FROM direct_links dl LEFT JOIN templates t ON t.id=dl.template_id WHERE dl.id=?');
  $st->execute([$id]); $row = $st->fetch();
  return $row ?: null; }
/** Link creator, template owner, or admin may manage a direct link. */
function api_direct_link_can_manage(array $row): bool { global $apiUser;
  return api_is_admin() || (int)$row['created_by'] === (int)$apiUser['id']
      || (isset($row['template_created_by']) && $row['template_created_by'] !== null
          && (int)$row['template_created_by'] === (int)$apiUser['id']); }
function api_signer_view(array $s): array {
  return ['id'=>(int)$s['id'],'name'=>$s['name'],'email'=>$s['email'],'group'=>(int)$s['ord'],
    'role'=>$s['role_label'],'kind'=>$s['kind'] ?? 'signer','status'=>$s['status'],
    'signed_at'=>$s['signed_at'],'viewed_at'=>$s['viewed_at'] ?? null]; }
if ($method==='GET' && $action==='me') api_json(['id'=>(int)$apiUser['id'],'email'=>$apiUser['email'],'name'=>$apiUser['name'],'role'=>$apiUser['role'],'scope'=>$apiKey['scope'] ?? 'write']);
if ($method==='GET' && $action==='list') {
  $status=is_string($_GET['status'] ?? null) ? trim($_GET['status']) : ''; $where=[]; $params=[];
  if (($apiUser['role']??'')!=='admin') { $where[]='(created_by=? OR team_id IN (SELECT team_id FROM team_members WHERE user_id=?))'; $params[]=(int)$apiUser['id']; $params[]=(int)$apiUser['id']; }
  if ($status !== '') {
    if (!in_array($status,['draft','sent','completed','declined','voided','expired'],true)) api_fail(422,'Unknown status filter');
    $where[]='status=?'; $params[]=$status;
  }
  [$limit,$offset]=api_page();
  $sql='SELECT * FROM envelopes'.($where?' WHERE '.implode(' AND ',$where):'')." ORDER BY id DESC LIMIT $limit OFFSET $offset";
  $st=db()->prepare($sql); $st->execute($params); api_json(['envelopes'=>array_map('envelope_view',$st->fetchAll()),'limit'=>$limit,'offset'=>$offset]); }
if ($method==='GET' && $action==='templates') {
  $admin=($apiUser['role']??'')==='admin'; [$limit,$offset]=api_page();
  $st=db()->prepare(($admin?'SELECT id,name,created_at FROM templates ORDER BY id DESC':'SELECT id,name,created_at FROM templates WHERE created_by=? ORDER BY id DESC')." LIMIT $limit OFFSET $offset");
  $st->execute($admin?[]:[$apiUser['id']]); api_json(['templates'=>$st->fetchAll(),'limit'=>$limit,'offset'=>$offset]); }
if ($method==='GET' && $action==='template') {
  api_json(api_template_view(api_template_or_404((int)($_GET['id'] ?? 0)))); }
if ($method==='GET' && $action==='template_pdf') {
  // Same owner/admin gate (and 404) as the template detail; the stored
  // PDF bytes only — no signing links, tokens or other secrets.
  $tpl=api_template_or_404((int)($_GET['id'] ?? 0));
  $docRaw=$_GET['doc'] ?? '0';
  if (!is_string($docRaw) || !preg_match('/^\d{1,3}$/',$docRaw))
    api_fail(422,'doc must be a non-negative integer');
  $doc=null;
  foreach (template_documents($tpl) as $d)
    if ((int)$d['doc_index']===(int)$docRaw) { $doc=$d; break; }
  if ($doc===null) api_fail(404,'Template document not found');
  $path=storage_path((string)$doc['stored_name']);
  if (!is_file($path)) api_fail(404,'Template document not found');
  $dl=basename(str_replace('\\','/',(string)($doc['original_name'] ?? '')));
  $dl=preg_replace('/[\x00-\x1F\x7F"]/','',$dl) ?: 'template.pdf';
  if (!preg_match('/\.pdf$/i',$dl)) $dl=preg_replace('/\.[^.]+$/','',$dl).'.pdf';
  header('Content-Type: application/pdf');
  header('Content-Disposition: attachment; filename="'.$dl.'"');
  header('Content-Length: '.filesize($path)); readfile($path); exit; }
if ($method==='GET' && $action==='direct_links') {
  p3_ensure_schema(); [$limit,$offset]=api_page(); $where=[]; $params=[];
  if (!api_is_admin()) { $where[]='(dl.created_by=? OR t.created_by=?)';
    $params[]=(int)$apiUser['id']; $params[]=(int)$apiUser['id']; }
  if (isset($_GET['template_id'])) { $where[]='dl.template_id=?'; $params[]=(int)$_GET['template_id']; }
  $st=db()->prepare('SELECT dl.*, (dl.access_code_hash IS NOT NULL) AS _has_access_code,
      t.name AS template_name, t.roles_json, t.created_by AS template_created_by
      FROM direct_links dl LEFT JOIN templates t ON t.id=dl.template_id'
      .($where?' WHERE '.implode(' AND ',$where):'')
      ." ORDER BY dl.id DESC LIMIT $limit OFFSET $offset");
  $st->execute($params);
  api_json(['direct_links'=>array_map('api_direct_link_view',$st->fetchAll()),'limit'=>$limit,'offset'=>$offset]); }
if ($method==='GET' && $action==='fills') {
  p5__schema(); [$limit,$offset]=api_page();
  $st=db()->prepare("SELECT id,name,original_name,doc_hash,stamped_hash,pages,items_count,stamped,created_at
      FROM self_fills WHERE user_id=? ORDER BY id DESC LIMIT $limit OFFSET $offset");
  $st->execute([(int)$apiUser['id']]);
  api_json(['fills'=>array_map(fn($r)=>['id'=>(int)$r['id'],'name'=>$r['name'],
      'original_name'=>$r['original_name'],'hash'=>$r['stamped_hash'] ?: $r['doc_hash'],
      'doc_hash'=>$r['doc_hash'],'stamped_hash'=>$r['stamped_hash'],
      'pages'=>(int)$r['pages'],'items_count'=>(int)$r['items_count'],
      'stamped'=>(bool)(int)$r['stamped'],'created_at'=>$r['created_at']],$st->fetchAll()),
      'limit'=>$limit,'offset'=>$offset]); }
if ($method==='GET' && $action==='documents') {
  [$limit,$offset]=api_page();
  if (api_is_admin()) {
    $st=db()->prepare("SELECT id,user_id,original_name,sha256,created_at FROM pending_uploads ORDER BY id DESC LIMIT $limit OFFSET $offset");
    $st->execute([]);
  } else {
    $st=db()->prepare("SELECT id,user_id,original_name,sha256,created_at FROM pending_uploads WHERE user_id=? ORDER BY id DESC LIMIT $limit OFFSET $offset");
    $st->execute([(int)$apiUser['id']]);
  }
  api_json(['documents'=>array_map(fn($r)=>['id'=>(int)$r['id'],'upload_id'=>(int)$r['id'],
      'original_name'=>$r['original_name'],'sha256'=>$r['sha256'],'created_at'=>$r['created_at']],
      $st->fetchAll()),'limit'=>$limit,'offset'=>$offset]); }
if ($method==='GET' && $action==='document') {
  $st=db()->prepare('SELECT id,user_id,original_name,sha256,created_at FROM pending_uploads WHERE id=?');
  $st->execute([(int)($_GET['id'] ?? 0)]); $row=$st->fetch();
  if (!$row || (!api_is_admin() && (int)$row['user_id']!==(int)$apiUser['id']))
    api_fail(404,'Document not found');
  api_json(['id'=>(int)$row['id'],'upload_id'=>(int)$row['id'],'original_name'=>$row['original_name'],
      'sha256'=>$row['sha256'],'created_at'=>$row['created_at']]); }
if ($method==='GET' && $action==='webhook_deliveries') {
  [$limit,$offset]=api_page();
  if (($apiUser['role']??'')==='admin') {
    $st=db()->prepare("SELECT id,envelope_id,url,event,status,attempts,last_error,next_retry_at,created_at,delivered_at FROM webhook_deliveries ORDER BY id DESC LIMIT $limit OFFSET $offset");
    $st->execute([]);
  } else { // only deliveries for envelopes this user can access; never other owners'
    $st=db()->prepare("SELECT wd.id,wd.envelope_id,wd.url,wd.event,wd.status,wd.attempts,wd.last_error,wd.next_retry_at,wd.created_at,wd.delivered_at
        FROM webhook_deliveries wd JOIN envelopes e ON e.id=wd.envelope_id
        WHERE e.created_by=? OR e.team_id IN (SELECT team_id FROM team_members WHERE user_id=?)
        ORDER BY wd.id DESC LIMIT $limit OFFSET $offset");
    $st->execute([(int)$apiUser['id'],(int)$apiUser['id']]);
  }
  api_json(['deliveries'=>$st->fetchAll(),'limit'=>$limit,'offset'=>$offset]);
}
if ($action!=='' || $method==='DELETE') {
  $id=(int)($_GET['id']??0);
  if (in_array($action,['events','files','remind','void','send','envelope','signers','delegate','attachments','attachment','comments','comment','host_session'],true)) {
    $env=get_envelope($id); if (!$env || !api_can_access($env)) api_fail(404,'Envelope not found');
    if ($method==='GET' && $action==='events') { [$limit,$offset]=api_page();
      $st=db()->prepare("SELECT created_at,event,detail,ip,hash FROM audit WHERE envelope_id=? ORDER BY id LIMIT $limit OFFSET $offset"); $st->execute([$id]);
      $events=$st->fetchAll();
      if (!api_is_owner_or_admin($env)) foreach ($events as &$ev) $ev['ip']=null; // team viewers don't get signer IPs
      api_json(['events'=>$events,'audit_chain_intact'=>audit_chain_ok($id),'limit'=>$limit,'offset'=>$offset]); }
    if ($method==='GET' && $action==='files') { $kind=is_string($_GET['kind'] ?? null) ? $_GET['kind'] : 'signed';
      if (!in_array($kind,['signed','cert','original'],true)) api_fail(422,'kind must be signed, cert or original');
      if ($kind!=='original' && $env['status']!=='completed') api_fail(404,'File not ready');
      $docIdx=max(0,(int)($_GET['doc']??0)); $docs=v5doc_list_documents(db(),$id);
      $origName=$docs[$docIdx]['stored_name']??$env['stored_name'];
      $name=basename((string)($kind==='cert'?$env['cert_name']:($kind==='original'?$origName:$env['signed_name'])));
      if ($name==='' || !is_file(storage_dir().'/'.$name)) api_fail(404,'File not ready');
      header('Content-Type: application/pdf'); header('Content-Disposition: attachment; filename="'.$name.'"');
      header('Content-Length: '.filesize(storage_dir().'/'.$name)); readfile(storage_dir().'/'.$name); exit; }
    if ($method==='POST' && $action==='remind') { $g=v5_guard_mutation('envelope','remind',['status'=>$env['status']]); if (!$g['ok']) api_fail($g['http'],$g['message']);
      if (!empty($env['expires_at']) && $env['expires_at'] < now()) api_fail(409,'Cannot remind signers of an expired envelope');
      $waiting=waiting_on($id);
      foreach ($waiting as $s)
        if (!empty($s['last_reminded_at']) && $s['last_reminded_at'] > gmdate('Y-m-d H:i:s', time()-900)) {
          header('Retry-After: 900'); api_fail(429,'Signers were reminded recently; wait 15 minutes between reminders');
        }
      $links=activate_group($id,true,'reminder');
      foreach ($waiting as $s) sm_signer_transition(db(),(int)$s['id'],'notified',$apiKey['name'],'',
          ['action'=>'remind','audit_event'=>false,'extra_set'=>['last_reminded_at'=>now()]]);
      audit($id,'reminded_via_api',$apiKey['name']); api_json(['id'=>$id,'status'=>$env['status'],'signing_links'=>$links]); }
    if ($method==='POST' && $action==='void') {
      $g=v5_guard_mutation('envelope','void',['status'=>$env['status'],'allow_php_legacy'=>true]); if (!$g['ok']) api_fail($g['http'],$g['message']);
      $st=sm_envelope_transition(db(),$id,'voided',$apiKey['name'],'via API '.$apiKey['name'],
          ['action'=>'void','expected_from'=>['sent','draft','expired']]);
      if (!$st['ok']) api_fail(409,'Cannot void a '.$env['status'].' envelope');
      webhook_notify(get_envelope($id),'envelope.voided'); api_json(envelope_view(get_envelope($id))); }
    if ($method==='POST' && $action==='send') {
      $idem=api_idem_begin('send',(string)$id);
      $g=v5_guard_mutation('envelope','send',['status'=>$env['status']]); if (!$g['ok']) api_fail($g['http'],$g['message']);
      $dl=max(3,min(90,(int)$env['deadline_days']));
      $st=sm_envelope_transition(db(),$id,'sent',$apiKey['name'],'via API '.$apiKey['name'],
          ['action'=>'send','expected_from'=>'draft',
           'extra_set'=>['expires_at'=>gmdate('Y-m-d H:i:s',time()+$dl*86400)]]);
      if (!$st['ok']) api_fail(409,'Only drafts can be sent, this envelope is '.$env['status']);
      webhook_notify(get_envelope($id),'envelope.sent');
      api_idem_finish($idem,['id'=>$id,'status'=>'sent','signing_links'=>activate_group($id)]); }
    if ($method==='DELETE' && $action==='envelope') {
      if (!api_is_owner_or_admin($env)) api_fail(404,'Envelope not found');
      $g=v5_guard_mutation('envelope','delete_schedule',['status'=>$env['status'],'deletion_scheduled'=>!empty($env['deleted_at']),'allow_php_legacy'=>true]); if (!$g['ok']) api_fail($g['http'],$g['message']);
      $after=gmdate('Y-m-d H:i:s',time()+14*86400);
      $st=sm_envelope_transition(db(),$id,(string)$env['status'],$apiKey['name'],
          'via API '.$apiKey['name'],
          ['action'=>'delete_schedule','audit_event'=>'deletion_scheduled',
           'extra_set'=>['deleted_at'=>now(),'delete_after'=>$after],
           'where_sql'=>'deleted_at IS NULL']);
      if (!$st['ok']) api_fail(409,'Deletion already scheduled');
      api_json(['id'=>$id,'deletion_scheduled'=>true,'delete_after'=>$after]); }
    if ($method==='GET' && $action==='signers') {
      api_json(['id'=>$id,'signers'=>array_map('api_signer_view',get_signers($id))]); }
    if ($method==='POST' && $action==='delegate') {
      $signerId=(int)($_GET['signer_id'] ?? 0); $signer=null;
      foreach (get_signers($id) as $sg) if ((int)$sg['id']===$signerId) $signer=$sg;
      if (!$signer) api_fail(404,'Signer not found');
      $body=json_body();
      $newName=is_string($body['name'] ?? null) ? trim($body['name']) : '';
      $newEmail=is_string($body['email'] ?? null) ? trim($body['email']) : '';
      $reason=is_string($body['reason'] ?? null) ? trim($body['reason']) : '';
      if (mb_strlen($newName)>255 || mb_strlen($newEmail)>255 || mb_strlen($reason)>1000)
        api_fail(422,'name/email must be at most 255 characters, reason at most 1000');
      // Same guards as the signer-facing delegate action in index.php,
      // plus the envelope must be out for signature and it must be
      // this signer's turn (the web page gate).
      if ($env['status']!=='sent') api_fail(409,'Cannot delegate on a '.$env['status'].' envelope');
      if (!empty($env['expires_at']) && $env['expires_at'] < now()) api_fail(409,'Cannot delegate on an expired envelope');
      if ($signer['status']!=='pending') api_fail(409,'Only a pending signer can be delegated');
      if ((int)$signer['ord']!==active_group($id)) api_fail(409,'It is not this signer\'s turn yet');
      if (empty($env['allow_delegate'])) api_fail(409,'The sender has not allowed this document to be assigned to someone else');
      if (setting('part11_mode')==='1') api_fail(409,'Assignment is not available in Part 11 mode');
      if ($newName==='' || !filter_var($newEmail,FILTER_VALIDATE_EMAIL))
        api_fail(422,'Enter the new signer\'s full name and a valid email address');
      if (strtolower($newEmail)===strtolower((string)$signer['email']))
        api_fail(422,'That is the current signer\'s email address. Enter the new signer\'s email');
      $st=db()->prepare("SELECT COUNT(*) c FROM audit WHERE envelope_id=? AND event='delegated'");
      $st->execute([$id]);
      if ((int)$st->fetch()['c']>=20) api_fail(409,'This document has been reassigned too many times');
      $st=db()->prepare('SELECT COUNT(*) c FROM signers WHERE envelope_id=? AND id<>? AND lower(email)=lower(?)');
      $st->execute([$id,$signerId,$newEmail]);
      if ((int)$st->fetch()['c']>0) api_fail(422,'That email address is already a signer on this document');
      $oldName=(string)$signer['name']; $oldEmail=(string)$signer['email'];
      $chain=$oldName.' <'.$oldEmail.'>'.(!empty($signer['delegated_from'])?' (previously: '.$signer['delegated_from'].')':'');
      $upd=sm_signer_transition(db(),$signerId,'delegated',$apiKey['name'],
          $oldName.' <'.$oldEmail.'> assigned to '.$newName.' <'.$newEmail.'>'.($reason!==''?': '.$reason:'').' (via API '.$apiKey['name'].')',
          ['action'=>'delegate',
           'extra_set'=>['name'=>$newName,'email'=>$newEmail,'access_code_hash'=>null,
                         'otp_hash'=>null,'otp_expires'=>null,'viewed_at'=>null,
                         'delegated_from'=>mb_substr($chain,0,512,'UTF-8')],
           'where_sql'=>'envelope_id=?','where_params'=>[$id]]);
      if (!$upd['ok']) api_fail(409,'This signer has already acted');
      $newToken=issue_token($signerId);
      $envRow=get_envelope($id);
      $newSigner=$signer; $newSigner['name']=$newName; $newSigner['email']=$newEmail; $newSigner['access_code_hash']=null;
      notify_signer($envRow,$newSigner,$newToken);
      require_once __DIR__.'/email_templates.php';
      $sender=envelope_sender($envRow);
      $base=['title'=>$envRow['title'],'from_name'=>$oldName,'from_email'=>$oldEmail,
          'to_name'=>$newName,'to_email'=>$newEmail,'reason'=>$reason,
          'sender_name'=>$sender['name'],'product'=>org_name(),'brand_color'=>brand_color(),
          'envelope_url'=>app_url().'/index.php?page=envelope&id='.$id];
      if ($sender['email']!=='') {
          $tpl=email_tpl_delegation_notice($base+['audience'=>'sender']);
          $ok=send_mail($sender['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null]);
          audit($id,$ok?'delegation_notice_emailed':'delegation_notice_failed',$sender['email'].' (sender)');
      }
      $tpl=email_tpl_delegation_notice($base+['audience'=>'original']);
      $ok=send_mail($oldEmail,$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null,
          'reply_to'=>$sender['email']!==''?$sender['email']:null]);
      audit($id,$ok?'delegation_notice_emailed':'delegation_notice_failed',$oldEmail.' (original signer)');
      $st=db()->prepare('SELECT name,email FROM signers WHERE envelope_id=? AND id<>?');
      $st->execute([$id,$signerId]);
      foreach ($st->fetchAll() as $other) {
          $tpl=email_tpl_delegation_notice(['title'=>$envRow['title'],'from_name'=>$oldName,'from_email'=>$oldEmail,
              'to_name'=>$newName,'to_email'=>$newEmail,'signer_name'=>$other['name'],
              'audience'=>'other','product'=>org_name(),'brand_color'=>brand_color()]);
          $ok=send_mail($other['email'],$tpl['subject'],$tpl['body'],['html'=>$tpl['html']??null]);
          audit($id,$ok?'delegation_notice_emailed':'delegation_notice_failed',$other['email'].' (co-signer)');
      }
      webhook_notify($envRow,'envelope.delegated');
      $fresh=null; foreach (get_signers($id) as $sg) if ((int)$sg['id']===$signerId) $fresh=$sg;
      api_json(['id'=>$id,'signer'=>api_signer_view($fresh),'signing_link'=>sign_link($newToken)]); }
    if ($method==='GET' && $action==='attachments') {
      [$limit,$offset]=api_page();
      $rows=p3_attachments_for_envelope($id);
      $rows=array_slice($rows,$offset,$limit);
      api_json(['id'=>$id,'attachments'=>array_map(fn($a)=>['id'=>(int)$a['id'],'label'=>$a['label'],
          'original_name'=>$a['original_name'],'mime'=>$a['mime'],'size_bytes'=>(int)$a['size_bytes'],
          'sha256'=>$a['sha256'],'scan_status'=>$a['scan_status'],'created_at'=>$a['created_at'],
          'signer_id'=>(int)$a['signer_id'],'field_id'=>$a['field_id']],$rows),
          'limit'=>$limit,'offset'=>$offset]); }
    if ($method==='GET' && $action==='attachment') {
      // Same authorisation as the web download (can_access on the
      // envelope), reported as 404 like every other API resource.
      $att=p3_attachment_get((int)($_GET['attachment_id'] ?? 0));
      if (!$att || (int)$att['envelope_id']!==$id) api_fail(404,'Attachment not found');
      $res=p3_attachment_download_data((int)$att['id']);
      if (empty($res['ok'])) api_fail(404,'Attachment not found');
      $data=$res['data'];
      $mime=in_array($data['mime'],['application/pdf','image/png','image/jpeg'],true)
          ? $data['mime'] : 'application/octet-stream';
      foreach ($data['headers'] as $h) {
          if (stripos($h,'Content-Type:')===0) continue;
          header($h);
      }
      header('Content-Type: '.$mime);
      readfile($data['path']); exit; }
    if ($method==='GET' && $action==='comments') {
      [$limit,$offset]=api_page();
      $rows=array_slice(p4_comments_for_sender($id),$offset,$limit);
      api_json(['id'=>$id,'comments'=>$rows,'limit'=>$limit,'offset'=>$offset]); }
    if ($method==='POST' && $action==='comment') {
      $body=json_body();
      $text=is_string($body['body'] ?? null) ? $body['body'] : '';
      $signerId=$body['signer_id'] ?? ($_GET['signer_id'] ?? null);
      if ($signerId!==null && !is_int($signerId) && !(is_string($signerId) && preg_match('/^\d+$/',$signerId)))
        api_fail(422,'signer_id must be an integer');
      $signerId=$signerId===null ? null : (int)$signerId;
      $signer=null;
      if ($signerId!==null) {
          foreach (get_signers($id) as $sg) if ((int)$sg['id']===$signerId) $signer=$sg;
          if (!$signer) api_fail(404,'Signer not found');
      }
      // Web parity: a sender comment with a signer_id is a reply in
      // that signer's private thread (and emails them); without one
      // it is an internal sender note no signer can see.
      $author=trim((string)($apiUser['name'] ?? ''))!=='' ? (string)$apiUser['name'] : 'Sender';
      $res=p4_comment_add($id,$signerId,'sender',$author,$text);
      if (empty($res['ok'])) api_fail(422,(string)($res['error'] ?? 'Could not add that comment'));
      p4_comments_mark_read_sender($id);
      if ($signer) send_mail($signer['email'],'Reply about: '.$env['title'],
          "The sender replied to your question about \"".$env['title']."\".\n\n".trim($text)
          ."\n\nOpen your signing link to continue. If you no longer have it, ask the sender to resend.");
      $comment=null;
      foreach (p4_comments_for_sender($id) as $c) if ((int)$c['id']===(int)$res['id']) $comment=$c;
      api_json(['id'=>$id,'comment'=>$comment],201); }
    if ($method==='POST' && $action==='host_session') {
      // In-person/host mode is bound to the host's logged-in browser
      // session (p3_host_start flags $_SESSION so the dashboard stays
      // locked while the device is handed over). An API key cannot
      // create that session on the host's device, so this returns a
      // fresh signing link for the active signer instead; open it on
      // the device, or start host mode from the envelope page for
      // the locked-down flow. Issuing the link replaces any emailed
      // link for that signer, exactly like host start.
      if ($env['status']!=='sent') api_fail(409,'Only a sent envelope can be signed in person. Send it first.');
      if (!empty($env['expires_at']) && $env['expires_at'] < now()) api_fail(409,'This envelope has expired');
      $signerId=(int)($_GET['signer_id'] ?? 0); $signer=null;
      foreach (get_signers($id) as $sg) {
        if ($signerId>0 ? (int)$sg['id']===$signerId
            : ($sg['status']==='pending' && (int)$sg['ord']===active_group($id))) { $signer=$sg; break; }
      }
      if (!$signer) api_fail(404,'Signer not found');
      if ($signer['status']!=='pending') api_fail(409,'That signer has already acted on this envelope');
      if ((int)$signer['ord']!==active_group($id)) api_fail(409,'It is not this signer\'s turn yet');
      $token=issue_token((int)$signer['id']);
      audit($id,'host_signing_link_issued','via API '.$apiKey['name'].' for '.$signer['name'].' <'.$signer['email'].'> (in person; host session is browser-bound)');
      api_json(['id'=>$id,'host_session'=>false,'mode'=>'signing_link',
          'signer'=>api_signer_view($signer),
          'signing_links'=>[$signer['email']=>sign_link($token)],
          'note'=>'Host mode itself runs in the host browser session; open this signing link on the device, or use Sign in person on the envelope page for the locked-down flow.']); }
    api_fail(405,'Method not allowed for this action');
  }
  if ($method==='DELETE' && $action==='document') {
    $st=db()->prepare('SELECT * FROM pending_uploads WHERE id=? AND user_id=?');
    $st->execute([(int)($_GET['id'] ?? 0),(int)$apiUser['id']]); $row=$st->fetch();
    if (!$row) api_fail(404,'Document not found'); // owner only
    db()->prepare('DELETE FROM pending_uploads WHERE id=? AND user_id=?')
      ->execute([(int)$row['id'],(int)$apiUser['id']]);
    @unlink(storage_dir().'/'.basename((string)$row['stored_name']));
    system_audit('api_document_deleted','upload #'.(int)$row['id'].' via API '.$apiKey['name'],$apiUser['email']);
    api_json(['id'=>(int)$row['id'],'deleted'=>true]); }
  if ($method==='POST' && $action==='uploads') { $file=$_FILES['pdf']??null;
    $st=db()->prepare('SELECT COUNT(*) c FROM pending_uploads WHERE user_id=?'); $st->execute([$apiUser['id']]);
    if ((int)$st->fetch()['c'] >= 20) api_fail(429,'Too many pending uploads; use or wait for them to expire');
    $stored='upload-'.bin2hex(random_bytes(10)).'.pdf';
    if (!is_array($file) || (($file['error'] ?? UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE)) {
      // Base64 JSON form: {filename, content_base64}. Same size cap
      // and PDF magic/structure checks as the multipart form.
      $maxBytes=(int)cfg()['max_upload_mb']*1024*1024;
      $body=json_body((int)($maxBytes*1.4)+65536);
      $b64=is_string($body['content_base64'] ?? null) ? $body['content_base64'] : '';
      if ($b64==='') api_fail(422,'Upload a PDF as "pdf", or send JSON {"filename": "...", "content_base64": "..."}');
      $bytes=base64_decode(preg_replace('/\s+/','',$b64),true);
      if ($bytes===false || strlen($bytes)<8) api_fail(422,'That file is not a PDF');
      if (strlen($bytes)>$maxBytes) api_fail(422,'PDF too large');
      if (substr($bytes,0,5)!=='%PDF-') api_fail(422,'That file is not a PDF');
      $tmp=tempnam(sys_get_temp_dir(),'hanko-upload-');
      if ($tmp===false || file_put_contents($tmp,$bytes)===false) api_fail(500,'Could not save upload');
      $structErr=pdf_structure_error($tmp);
      if ($structErr!=='') { @unlink($tmp); api_fail(422,$structErr); }
      if (!rename($tmp,storage_dir().'/'.$stored)) {
        if (!copy($tmp,storage_dir().'/'.$stored)) { @unlink($tmp); api_fail(500,'Could not save upload'); }
        @unlink($tmp);
      }
      $original=api_original_name(['name'=>is_string($body['filename'] ?? null)?$body['filename']:'document.pdf']);
    } else {
      api_check_pdf_upload($file);
      if (!move_uploaded_file($file['tmp_name'],storage_dir().'/'.$stored)) api_fail(500,'Could not save upload');
      $original=api_original_name($file);
    }
    $sha=hash_file('sha256',storage_dir().'/'.$stored);
    db()->prepare('INSERT INTO pending_uploads (user_id,stored_name,original_name,sha256,created_at) VALUES (?,?,?,?,?)')
      ->execute([$apiUser['id'],$stored,$original,$sha,now()]);
    $uploadId=(int)db()->lastInsertId();
    system_audit('api_upload','upload #'.$uploadId.' via API '.$apiKey['name'],$apiUser['email']);
    api_json(['upload_id'=>$uploadId,'original_name'=>$original,'sha256'=>$sha],201); }
  if ($method==='POST' && $action==='template_create') {
    $file=$_FILES['pdf']??null;
    $name=is_string($_POST['name'] ?? null) ? trim($_POST['name']) : '';
    $fileHash=(is_array($file) && !empty($file['tmp_name']) && is_uploaded_file((string)$file['tmp_name']))
        ? (string)hash_file('sha256',(string)$file['tmp_name']) : '';
    $idem=api_idem_begin('template_create',$name.'|'.(string)($_POST['roles_json'] ?? '')
        .'|'.(string)($_POST['fields_json'] ?? '').'|'.$fileHash);
    if ($name==='' || mb_strlen($name)>255) api_fail(422,'name is required (max 255 characters)');
    $roles=api_validate_roles(api_post_json('roles_json',true));
    $rawFields=api_post_json('fields_json',false);
    $fields=api_validate_fields($rawFields,count($roles));
    api_check_pdf_upload($file);
    $stored='tpl-'.bin2hex(random_bytes(10)).'.pdf';
    if (!move_uploaded_file($file['tmp_name'],storage_dir().'/'.$stored)) api_fail(500,'Could not save upload');
    $original=api_original_name($file);
    $sha=hash_file('sha256',storage_dir().'/'.$stored);
    $docs=[['doc_index'=>0,'original_name'=>$original,'stored_name'=>$stored,'sha256'=>$sha,
            'page_count'=>v5doc_pdf_page_count(storage_dir().'/'.$stored),'source_kind'=>'pdf']];
    try {
      db()->prepare('INSERT INTO templates (name,created_by,original_name,stored_name,sha256,roles_json,fields_json,documents_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
        ->execute([$name,(int)$apiUser['id'],$original,$stored,$sha,json_encode($roles),json_encode($fields),json_encode($docs),now()]);
    } catch (Throwable $ex) { @unlink(storage_dir().'/'.$stored); throw $ex; }
    $tid=(int)db()->lastInsertId();
    system_audit('template_created',$name.' (via API '.$apiKey['name'].')',$apiUser['email']);
    api_idem_finish($idem,['id'=>$tid,'name'=>$name],201); }
  if ($method==='POST' && $action==='direct_link_create') {
    $body=json_body();
    $tid=$body['template_id'] ?? null;
    if (!is_int($tid)) api_fail(422,'template_id is required and must be an integer');
    $tpl=api_template_or_404($tid);
    $idem=api_idem_begin('direct_link_create',(string)json_encode($body));
    $roleIndex=api_int_option($body['role_index'] ?? null,0,0,49,'role_index');
    foreach (['label','envelope_title','access_code','email_subject','email_message'] as $k)
      if (isset($body[$k]) && !is_string($body[$k])) api_fail(422,"$k must be a string");
    if (isset($body['label']) && mb_strlen($body['label'])>255) api_fail(422,'label is too long');
    if (isset($body['envelope_title']) && mb_strlen($body['envelope_title'])>255) api_fail(422,'envelope_title is too long');
    if (isset($body['access_code']) && strlen($body['access_code'])>128) api_fail(422,'access_code is too long');
    if (isset($body['expires_days']) && isset($body['expires_at']))
      api_fail(422,'Send expires_days or expires_at, not both');
    $expiresDays=isset($body['expires_days'])
        ? api_int_option($body['expires_days'],30,1,366,'expires_days') : null;
    $expiresAt=null;
    if (isset($body['expires_at'])) {
      if (!is_string($body['expires_at']) || trim($body['expires_at'])==='') api_fail(422,'expires_at must be a date-time string');
      $expiresAt=trim($body['expires_at']);
    }
    $maxUses=null;
    if (isset($body['max_uses']) && $body['max_uses']!==null)
      $maxUses=api_int_option($body['max_uses'],0,1,100000,'max_uses');
    // fallback_signers: object keyed by role index, a list aligned to
    // all roles, or a list for the other roles in order.
    $fallback=[];
    if (isset($body['fallback_signers'])) {
      if (!is_array($body['fallback_signers'])) api_fail(422,'fallback_signers must be an array');
      $roles=p3_template_roles($tpl); $fb=$body['fallback_signers'];
      if (array_keys($fb)===range(0,count($fb)-1) && count($fb)===count($roles)-1 && count($roles)>1) {
        $fi=0;
        foreach ($roles as $i=>$r) { if ($i===$roleIndex) continue; $fallback[$i]=$fb[$fi++]; }
      } else $fallback=$fb;
      foreach ($fallback as $p)
        if (!is_array($p) || !is_string($p['name'] ?? null) || !is_string($p['email'] ?? null))
          api_fail(422,'Each fallback signer needs a name and email');
    }
    $opts=['label'=>$body['label'] ?? '','envelope_title'=>$body['envelope_title'] ?? '',
        'access_code'=>$body['access_code'] ?? '','fallback_signers'=>$fallback,
        'max_uses'=>$maxUses,
        'deadline_days'=>api_int_option($body['deadline_days'] ?? null,30,3,90,'deadline_days'),
        'reminder_days'=>api_int_option($body['reminder_days'] ?? null,0,0,30,'reminder_days'),
        'require_otp'=>!empty($body['require_otp']),
        'email_subject'=>$body['email_subject'] ?? '','email_message'=>$body['email_message'] ?? ''];
    if (array_key_exists('allow_delegate',$body)) $opts['allow_delegate']=api_bool_option($body['allow_delegate'],true,'allow_delegate');
    $dlTokenDays=api_token_days_option($body['token_days'] ?? null);
    if ($dlTokenDays!==null) $opts['token_days']=$dlTokenDays;
    if ($expiresAt!==null) $opts['expires_at']=$expiresAt;
    else $opts['expires_days']=$expiresDays ?? 30; // web default; expiry is mandatory
    try { $res=p3_direct_link_create((int)$apiUser['id'],$tpl,$roleIndex,$opts); }
    catch (InvalidArgumentException $ex) { api_fail(422,$ex->getMessage()); }
    api_idem_finish($idem,['id'=>(int)$res['id'],'url'=>$res['url'],'template_id'=>$tid,
        'role_index'=>$roleIndex,'expires_at'=>$res['expires_at'],
        'access_code_required'=>(bool)$res['access_code_required'],
        'warnings'=>$res['warnings']],201); }
  if ($method==='POST' && ($action==='direct_link_disable' || $action==='direct_link_enable')) {
    $linkId=(int)($_GET['id'] ?? 0); $row=api_direct_link_row($linkId);
    if (!$row || !api_direct_link_can_manage($row)) api_fail(404,'Direct link not found');
    $enabled=$action==='direct_link_enable';
    $lr=sm_direct_link_set_enabled(db(),$linkId,$enabled,$apiUser['email'],
        ['audit_detail'=>'Link #'.$linkId.' (via API '.$apiKey['name'].')']);
    if (!$lr['ok']) api_fail($lr['http'],$lr['message']);
    api_json(api_direct_link_view(api_direct_link_row($linkId))); }
  if ($method==='POST' && $action==='detect_fields') {
    // Proposals only, never auto-applied. Envelope detection matches
    // the web page: draft envelopes the caller can access.
    $proposals=[]; $notes=[];
    if (!empty($_FILES['pdf']) && (($_FILES['pdf']['error'] ?? UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_NO_FILE)) {
      api_check_pdf_upload($_FILES['pdf']);
      $res=p4_detect_fields_in_pdf((string)$_FILES['pdf']['tmp_name'],0);
      $proposals=$res['proposals'] ?? []; $notes=$res['notes'] ?? [];
      if (empty($res['ok'])) api_json(['ok'=>false,'error'=>p4_detect_summary($res),
          'proposals'=>[],'notes'=>$notes],422);
      api_json(['ok'=>true,'proposals'=>$proposals,'notes'=>$notes,'summary'=>p4_detect_summary($res)]);
    }
    $body=json_body();
    $hasEnv=isset($body['envelope_id']); $hasTpl=isset($body['template_id']);
    if ($hasEnv===$hasTpl) api_fail(422,'Send a pdf upload, or JSON with exactly one of envelope_id or template_id');
    $docFilter=isset($body['doc_index']) ? api_int_option($body['doc_index'],0,0,9,'doc_index') : null;
    if ($hasEnv) {
      if (!is_int($body['envelope_id'])) api_fail(422,'envelope_id must be an integer');
      $env=get_envelope((int)$body['envelope_id']);
      if (!$env || !api_can_access($env)) api_fail(404,'Envelope not found');
      if ($env['status']!=='draft') api_fail(409,'Detection needs a draft envelope; fields can only change while it is a draft');
      $docs=v5doc_list_documents(db(),(int)$env['id'])
          ?: [['doc_index'=>0,'original_name'=>$env['original_name'],'stored_name'=>$env['stored_name']]];
    } else {
      if (!is_int($body['template_id'])) api_fail(422,'template_id must be an integer');
      $docs=template_documents(api_template_or_404((int)$body['template_id']));
    }
    foreach ($docs as $d) {
      if ($docFilter!==null && (int)$d['doc_index']!==$docFilter) continue;
      $path=storage_dir().'/'.basename((string)$d['stored_name']);
      if (!is_file($path)) { $notes[]=$d['original_name'].': file missing, skipped.'; continue; }
      $res=p4_detect_fields_in_pdf($path,(int)$d['doc_index']);
      foreach (($res['proposals'] ?? []) as $pr) $proposals[]=$pr;
      foreach (($res['notes'] ?? []) as $n) $notes[]=$d['original_name'].': '.$n;
    }
    $merged=['ok'=>true,'proposals'=>$proposals,'notes'=>$notes];
    api_json(['ok'=>true,'proposals'=>$proposals,'notes'=>$notes,'summary'=>p4_detect_summary($merged)]); }
  if ($method==='POST' && $action==='fill_save') {
    $file=$_FILES['file'] ?? $_FILES['pdf'] ?? null;
    $itemsRaw=$_POST['items'] ?? $_POST['items_json'] ?? '';
    if (!is_string($itemsRaw)) api_fail(422,'items must be a JSON string');
    $name=is_string($_POST['name'] ?? null) ? $_POST['name'] : '';
    $fileHash=(is_array($file) && !empty($file['tmp_name']) && is_uploaded_file((string)$file['tmp_name']))
        ? (string)hash_file('sha256',(string)$file['tmp_name']) : '';
    $idem=api_idem_begin('fill_save',$name.'|'.$itemsRaw.'|'.$fileHash);
    $res=p5_fill_save_core((int)$apiUser['id'],$file,$itemsRaw,$name);
    if (empty($res['ok'])) api_fail((int)$res['status'],(string)$res['error']);
    api_idem_finish($idem,['id'=>(int)$res['id'],'name'=>$res['name'],'hash'=>$res['hash'],
        'stamped'=>(bool)$res['stamped'],'pages'=>(int)$res['pages'],
        'items_count'=>(int)$res['items_count']],201); }
  if ($method==='POST' && $action==='fill_convert') {
    $body=json_body();
    $fillId=$body['fill_id'] ?? $body['id'] ?? null;
    if (!is_int($fillId)) api_fail(422,'fill_id is required and must be an integer');
    $mode=is_string($body['mode'] ?? null) ? $body['mode'] : '';
    $title=is_string($body['title'] ?? null) ? $body['title'] : '';
    if (isset($body['title']) && !is_string($body['title'])) api_fail(422,'title must be a string');
    if (mb_strlen($title)>255) api_fail(422,'title is too long');
    $res=p5_fill_convert_core((int)$apiUser['id'],$fillId,$mode,$title);
    if (empty($res['ok'])) api_fail((int)$res['status'],(string)$res['error']);
    $resp=['fill_id'=>$fillId,'mode'=>$res['mode'],'name'=>$res['name']];
    if ($res['mode']==='template') $resp['template_id']=(int)$res['template_id'];
    else { $resp['envelope_id']=(int)$res['envelope_id']; $resp['status']='draft'; }
    api_json($resp,201); }
  if ($method==='POST' && $action==='template_update') {
    $tpl=api_template_or_404((int)($_GET['id'] ?? 0));
    $body=json_body(262144);
    $name=$tpl['name'];
    if (array_key_exists('name',$body)) {
      if (!is_string($body['name']) || trim($body['name'])==='' || mb_strlen(trim($body['name']))>255)
        api_fail(422,'name must be 1-255 characters');
      $name=trim($body['name']);
    }
    $rolesIn=$body['roles'] ?? null;
    if ($rolesIn===null && isset($body['roles_json'])) {
      $rolesIn=is_string($body['roles_json']) ? json_decode($body['roles_json'],true) : $body['roles_json'];
    }
    $roles=$rolesIn!==null ? api_validate_roles($rolesIn)
        : api_validate_roles(json_decode((string)$tpl['roles_json'],true) ?: []);
    $fieldsIn=$body['fields'] ?? null;
    if ($fieldsIn===null && isset($body['fields_json'])) {
      $fieldsIn=is_string($body['fields_json']) ? json_decode($body['fields_json'],true) : $body['fields_json'];
    }
    if ($fieldsIn===null) $fieldsIn=json_decode((string)$tpl['fields_json'],true) ?: [];
    $fields=api_validate_fields($fieldsIn,count($roles));
    db()->prepare('UPDATE templates SET name=?, roles_json=?, fields_json=? WHERE id=?')
      ->execute([$name,json_encode($roles),json_encode($fields),(int)$tpl['id']]);
    system_audit('template_updated',$name.' (via API '.$apiKey['name'].')',$apiUser['email']);
    api_json(api_template_view(api_template_or_404((int)$tpl['id']))); }
  if ($method==='DELETE' && ($action==='template' || $action==='template_delete')) {
    $tpl=api_template_or_404((int)($_GET['id'] ?? 0));
    p3_ensure_schema();
    $st=db()->prepare('SELECT COUNT(*) c FROM direct_links WHERE template_id=?');
    $st->execute([(int)$tpl['id']]); $linkCount=(int)$st->fetch()['c'];
    if ($linkCount>0 && empty($_GET['force']))
      api_fail(409,'Template has '.$linkCount.' direct link(s). Disable/delete them first, or retry with force=1');
    if ($linkCount>0) db()->prepare('DELETE FROM direct_links WHERE template_id=?')->execute([(int)$tpl['id']]);
    $docs=template_documents($tpl);
    db()->prepare('DELETE FROM templates WHERE id=?')->execute([(int)$tpl['id']]);
    foreach ($docs as $d) { // remove files no longer referenced anywhere
      $st=db()->prepare('SELECT (SELECT COUNT(*) FROM templates WHERE stored_name=?)'
          .' + (SELECT COUNT(*) FROM envelopes WHERE stored_name=?)'
          .' + (SELECT COUNT(*) FROM pending_uploads WHERE stored_name=?) c');
      $st->execute([$d['stored_name'],$d['stored_name'],$d['stored_name']]);
      if ((int)$st->fetch()['c']===0) @unlink(storage_dir().'/'.basename((string)$d['stored_name']));
    }
    system_audit('template_deleted',$tpl['name'].' (via API '.$apiKey['name'].')',$apiUser['email']);
    api_json(['id'=>(int)$tpl['id'],'deleted'=>true,'direct_links_removed'=>$linkCount]); }
  if ($method==='POST' && $action==='bulk_send') {
    $body=json_body(1048576);
    $tid=$body['template_id'] ?? null;
    if (!is_int($tid)) api_fail(422,'template_id is required and must be an integer');
    $tpl=api_template_or_404($tid);
    $idem=api_idem_begin('bulk_send',(string)json_encode($body));
    $rows=$body['rows'] ?? null;
    if (!is_array($rows) || !$rows || array_keys($rows)!==range(0,count($rows)-1))
      api_fail(422,'rows must be a JSON array of 1-'.P3_CSV_MAX_ROWS.' rows');
    if (count($rows)>P3_CSV_MAX_ROWS)
      api_fail(422,'Too many rows: '.count($rows).' given, '.P3_CSV_MAX_ROWS.' allowed per batch');
    $roles=p3_template_roles($tpl);
    if (!$roles) api_fail(422,'This template has no roles');
    $defaultTitle=is_string($body['title'] ?? null) ? trim($body['title']) : '';
    if (mb_strlen($defaultTitle)>255) api_fail(422,'title is too long');
    $parsed=['rows'=>[],'file_errors'=>[]];
    foreach ($rows as $i=>$row) {
      $errors=[]; $warnings=[];
      if (!is_array($row)) { $parsed['rows'][]=['line'=>$i+2,'title'=>'','signers'=>[],
          'errors'=>['Row must be an object'],'warnings'=>[],'valid'=>false]; continue; }
      $title=is_string($row['title'] ?? null) && trim($row['title'])!=='' ? trim($row['title'])
          : ($defaultTitle!=='' ? $defaultTitle : (string)$tpl['name']);
      if (mb_strlen($title)>255) $errors[]='Title is longer than 255 characters.';
      // People: row.signers (aligned to roles), or row.name/email for
      // role 1 plus row.fallback_signers for the remaining roles.
      $peopleIn=is_array($row['signers'] ?? null) ? array_values($row['signers']) : null;
      if ($peopleIn===null) {
        $peopleIn=[['name'=>$row['name'] ?? '','email'=>$row['email'] ?? '',
                    'access_code'=>$row['access_code'] ?? null,'phone'=>$row['phone'] ?? null]];
        foreach (array_values(is_array($row['fallback_signers'] ?? null) ? $row['fallback_signers'] : []) as $fb)
          $peopleIn[]=$fb;
      }
      $people=[];
      foreach ($roles as $ri=>$role) {
        $p=is_array($peopleIn[$ri] ?? null) ? $peopleIn[$ri] : [];
        $pname=is_string($p['name'] ?? null) ? trim($p['name']) : '';
        $pemail=is_string($p['email'] ?? null) ? trim($p['email']) : '';
        $label='Role '.($ri+1).' ('.$role['name'].')';
        if ($pname==='' || mb_strlen($pname)>255) $errors[]=$label.': name is missing or too long.';
        if (!filter_var($pemail,FILTER_VALIDATE_EMAIL) || mb_strlen($pemail)>255)
          $errors[]=$label.': a valid email is required.';
        $code=is_string($p['access_code'] ?? null) && $p['access_code']!=='' ? $p['access_code'] : null;
        if ($code!==null && strlen($code)>128) $errors[]=$label.': access code is too long.';
        $phone=is_string($p['phone'] ?? null) && $p['phone']!=='' ? $p['phone'] : null;
        if ($phone!==null && strlen($phone)>32) $errors[]=$label.': phone is too long.';
        $people[$ri]=['name'=>$pname,'email'=>$pemail,'access_code'=>$code,'phone'=>$phone];
      }
      $parsed['rows'][]=['line'=>$i+2,'title'=>$title,'signers'=>$people,
          'errors'=>$errors,'warnings'=>$warnings,'valid'=>$errors===[]];
    }
    $copyRaw=$body['copy_recipients'] ?? [];
    $copy=is_array($copyRaw) && $copyRaw ? api_validate_people($copyRaw,'copy_recipients',20) : [];
    $out=p3_bulk_send($tpl,$parsed,(int)$apiUser['id'],[
        'deadline_days'=>api_int_option($body['deadline_days'] ?? null,30,3,90,'deadline_days'),
        'reminder_days'=>api_int_option($body['reminder_days'] ?? null,0,0,30,'reminder_days'),
        'require_otp'=>!empty($body['require_otp']),
        'email_subject'=>is_string($body['email_subject'] ?? null)?trim($body['email_subject']):'',
        'email_message'=>is_string($body['email_message'] ?? null)?trim($body['email_message']):'',
        'copy_recipients'=>$copy,
        'allow_delegate'=>api_bool_option($body['allow_delegate'] ?? null,true,'allow_delegate'),
        'token_days'=>api_token_days_option($body['token_days'] ?? null)]);
    $results=array_map(fn($r)=>['line'=>(int)$r['line'],'title'=>$r['title'],'ok'=>(bool)$r['ok'],
        'envelope_id'=>$r['envelope_id'],'signing_links'=>$r['links'],
        'errors'=>$r['errors'],'warnings'=>$r['warnings']],$out['results']);
    api_idem_finish($idem,['template_id'=>$tid,'summary'=>$out['summary'],'results'=>$results],
        $out['summary']['sent']>0 ? 201 : 200); }
  if ($method==='POST' && $action==='verify') {
    if (api_rate_hit('verify:key:'.(int)$apiKey['id'],60)) {
      header('Retry-After: 600'); api_fail(429,'Too many verify requests'); }
    $hash='';
    if (!empty($_FILES['pdf']) && (($_FILES['pdf']['error'] ?? UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_NO_FILE)) {
      $f=$_FILES['pdf'];
      if (!is_array($f) || ($f['error'] ?? UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_OK
          || empty($f['tmp_name']) || !is_uploaded_file((string)$f['tmp_name']))
        api_fail(422,'Upload a PDF as "pdf", or send JSON {"sha256": "..."}');
      if ((int)filesize((string)$f['tmp_name'])>(int)cfg()['max_upload_mb']*1024*1024)
        api_fail(422,'PDF too large');
      $hash=(string)hash_file('sha256',(string)$f['tmp_name']); // hashed, not kept
    } else {
      $body=json_body();
      $hash=strtolower(trim(is_string($body['sha256'] ?? null) ? $body['sha256']
          : (is_string($body['hash'] ?? null) ? $body['hash'] : '')));
    }
    if (!preg_match('/^[0-9a-f]{64}$/',$hash)) api_fail(422,'That is not a SHA-256 hash');
    $st=db()->prepare('SELECT * FROM envelopes WHERE signed_sha256=? OR cert_sha256=? OR sha256=?
        ORDER BY (signed_sha256=?) DESC, (cert_sha256=?) DESC, id DESC');
    $st->execute([$hash,$hash,$hash,$hash,$hash]); $env=$st->fetch();
    $kind=null;
    if ($env) $kind=$hash===$env['signed_sha256'] ? 'signed'
        : ($hash===$env['cert_sha256'] ? 'certificate' : 'original');
    if (!$env) { // multi-document originals
      try {
        $st=db()->prepare('SELECT e.* FROM envelope_documents d JOIN envelopes e ON e.id=d.envelope_id WHERE d.sha256=? LIMIT 1');
        $st->execute([$hash]); $env=$st->fetch() ?: null;
        if ($env) $kind='original';
      } catch (Throwable $ex) { $env=null; }
    }
    if (!$env) api_json(['match'=>false,'sha256'=>$hash]);
    $resp=['match'=>true,'sha256'=>$hash,'kind'=>$kind,'status'=>$env['status']];
    if (api_can_access($env)) { // other users learn match/status only
      $resp['envelope_id']=(int)$env['id']; $resp['title']=$env['title'];
      $resp['signed_sha256']=$env['signed_sha256']; $resp['cert_sha256']=$env['cert_sha256'];
      $resp['audit_chain_intact']=audit_chain_ok((int)$env['id']);
    }
    api_json($resp); }
  if ($method==='POST' && $action==='template_envelope') { $tid=(int)($_GET['template_id']??0);
    $st=db()->prepare('SELECT * FROM templates WHERE id=?'); $st->execute([$tid]); $tpl=$st->fetch();
    if (!$tpl || (($apiUser['role']??'')!=='admin' && (int)$tpl['created_by']!==(int)$apiUser['id'])) api_fail(404,'Template not found');
    $body=json_body(); $idem=api_idem_begin('template_envelope',$tid.'|'.(string)json_encode($body));
    $roles=json_decode($tpl['roles_json'],true)?:[]; $fields=json_decode($tpl['fields_json'],true)?:[];
    if (!is_array($roles) || !$roles || count($roles)>50) api_fail(422,'Template has no usable roles');
    $people=api_validate_people($body['signers'] ?? null,'signers',50);
    if (count($people)<count($roles)) api_fail(422,'signers must fill every template role');
    $title=is_string($body['title'] ?? null) ? trim($body['title']) : '';
    if (mb_strlen($title)>255) api_fail(422,'title is too long');
    $deadline=api_int_option($body['deadline_days'] ?? null,30,3,90,'deadline_days');
    // Default stays 1 for compatibility with existing callers; send
    // allow_delegate:0 when the signer's identity is fixed and the
    // document must not be reassigned to someone else.
    $allowDelegate=api_bool_option($body['allow_delegate'] ?? null,true,'allow_delegate');
    $tokenDays=api_token_days_option($body['token_days'] ?? null);
    if (isset($body['draft']) && !is_bool($body['draft'])) api_fail(422,'draft must be true or false');
    $signers=[];
    foreach ($roles as $i=>$role) { $p=$people[$i];
      $signers[]=['name'=>$p['name'],'email'=>$p['email'],'group'=>(int)($role['group']??($i+1)),'role'=>$role['name']??null,'access_code'=>$p['access_code'],'kind'=>in_array($role['kind'] ?? null,['signer','approver'],true)?$role['kind']:$p['kind'],'phone'=>$p['phone']]; }
    if (empty($body['draft'])) { $gp=envelope_send_problems($signers,is_array($fields)?$fields:[],count(template_documents($tpl)));
      if ($gp['errors']) api_fail(422,'Before sending: '.implode(' ',$gp['errors'])); }
    $newDocs=copy_template_documents($tpl);
    if (!$newDocs) api_fail(404,'Template file not found');
    $envId=create_envelope_record((int)$apiUser['id'],$title!==''?$title:$tpl['name'],$newDocs[0]['stored_name'],$tpl['original_name'],$signers,is_array($fields)?$fields:[],
      ['documents'=>$newDocs,'deadline_days'=>$deadline,'template_id'=>$tid,'draft'=>!empty($body['draft']),
       'allow_delegate'=>$allowDelegate,'token_days'=>$tokenDays,
       'email_subject'=>is_scalar($body['email_subject'] ?? null)?trim((string)$body['email_subject']):'','email_message'=>is_scalar($body['email_message'] ?? null)?trim((string)$body['email_message']):'',
       'webhook_url'=>$apiKey['webhook_url'] ?? null,'webhook_secret'=>$apiKey['webhook_secret'] ?? null]);
    audit($envId,'created_via_api_template',$apiKey['name']);
    $createdEnv=get_envelope($envId);
    api_idem_finish($idem,['id'=>$envId,'status'=>empty($body['draft'])?'sent':'draft','signing_links'=>empty($body['draft'])?activate_group($envId):[],
      'allow_delegate'=>$allowDelegate,'deadline_days'=>$deadline,
      'token_days'=>$createdEnv?envelope_token_days($createdEnv):resolve_envelope_token_days($tokenDays,$deadline)],201); }
  if (in_array($action,['me','list','templates','template','webhook_deliveries','uploads','template_envelope','template_create','direct_links','direct_link_create','direct_link_disable','direct_link_enable','detect_fields','fill_save','fill_convert','fills','documents','document','template_update','template_delete','bulk_send','verify'],true))
    api_fail(405,'Method not allowed for this action');
  api_fail(404,'Unknown action');
}
if ($method==='GET') { $id=(int)($_GET['id']??0); $env=get_envelope($id);
  if (!$env || !api_can_access($env)) api_fail(404,'Envelope not found'); api_json(envelope_view($env)); }
if ($method!=='POST') api_fail(405,'Use GET or POST');
$idemKey=trim((string)($_SERVER['HTTP_IDEMPOTENCY_KEY'] ?? ''));
if ($idemKey!=='' && !preg_match('/^[A-Za-z0-9._-]{8,128}$/',$idemKey)) api_fail(422,'Idempotency-Key must be 8-128 chars [A-Za-z0-9._-]');
// Hash the WHOLE request (every form field + uploaded file bytes), not
// just title/signers/fields: reusing a key with a different PDF, copy
// list, deadline or email text must conflict, never silently replay the
// first envelope.
$idemPost=$_POST; ksort($idemPost);
$idemFiles=[];
foreach ($_FILES as $idemField=>$idemFile) {
  $idemNames=is_array($idemFile['name']??null)?$idemFile['name']:[$idemFile['name']??''];
  $idemTmps=is_array($idemFile['tmp_name']??null)?$idemFile['tmp_name']:[$idemFile['tmp_name']??''];
  foreach ($idemTmps as $idemI=>$idemTmp)
    $idemFiles[]=$idemField.':'.(string)($idemNames[$idemI]??'').':'
      .((is_string($idemTmp)&&$idemTmp!==''&&is_uploaded_file($idemTmp))?(string)hash_file('sha256',$idemTmp):'none');
}
$idemHash=hash('sha256', (string)json_encode($idemPost).'|'.implode('|',$idemFiles));
if ($idemKey!=='') { [$idemState,$idemStored]=idempotency_claim((int)$apiKey['id'],$idemKey,$idemHash);
  if ($idemState==='conflict') api_fail(409,'Idempotency-Key already used with a different request');
  if ($idemState==='in_progress') api_fail(409,'Request with this Idempotency-Key is still in progress');
  if ($idemState==='replay') { header('Idempotency-Replayed: true'); echo $idemStored; exit; }
  // A validation failure before the envelope exists releases the claim
  // (api_fail), so the client can fix the request and retry with the
  // same key instead of being stuck on in_progress for 48 hours. The
  // release is cancelled right before creation below.
  $GLOBALS['api_idem_release']=[(int)$apiKey['id'],$idemKey]; }
$title=is_string($_POST['title'] ?? null) ? trim($_POST['title']) : '';
if ($title==='' || mb_strlen($title)>255) api_fail(422,'title is required (max 255 characters)');
$decode=function(string $name, bool $required) {
  if (!isset($_POST[$name]) || $_POST[$name]==='') { if ($required) api_fail(422,"$name is required"); return []; }
  if (!is_string($_POST[$name]) || strlen($_POST[$name])>262144) api_fail(422,"$name is too large");
  $d=json_decode($_POST[$name],true);
  if (!is_array($d)) api_fail(422,"$name must be valid JSON");
  return $d;
};
$signers=api_validate_people($decode('signers_json',true),'signers_json',50);
foreach ($signers as $i=>&$s) if ($s['group']===null) $s['group']=$i+1;
unset($s);
$fields=api_validate_fields($decode('fields_json',false),count($signers));
$copyRaw=$decode('copy_recipients_json',false);
$copy=$copyRaw ? api_validate_people($copyRaw,'copy_recipients_json',20) : [];
$deadline=api_int_option($_POST['deadline_days'] ?? null,30,3,90,'deadline_days');
$reminder=api_int_option($_POST['reminder_days'] ?? null,0,0,30,'reminder_days');
// Default stays 1 for compatibility; send allow_delegate=0 when the
// signer's identity is fixed (no "Assign to someone else").
$allowDelegate=api_bool_option($_POST['allow_delegate'] ?? null,true,'allow_delegate');
$tokenDays=api_token_days_option($_POST['token_days'] ?? null);
$file=$_FILES['pdf']??null; $uploadId=(int)($_POST['upload_id']??0);
$extraUploadIds=[];
if (isset($_POST['upload_ids_json']) && $_POST['upload_ids_json']!=='') {
  $ids=api_post_json('upload_ids_json',false);
  if (count($ids)>9) api_fail(422,'Too many documents (10 max)');
  foreach ($ids as $v) {
    if (!is_int($v) || $v<1) api_fail(422,'upload_ids_json must be an array of upload ids');
    $extraUploadIds[]=$v;
  }
  if (count($extraUploadIds)!==count(array_unique($extraUploadIds)))
    api_fail(422,'upload_ids_json contains duplicates');
}
if ($uploadId===0 && $extraUploadIds
    && (!is_array($file) || (($file['error'] ?? UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE)))
  $uploadId=array_shift($extraUploadIds); // first upload is the primary document
if (in_array($uploadId,$extraUploadIds,true)) api_fail(422,'upload_id is repeated in upload_ids_json');
$pending=null; $extraPending=[];
if ($uploadId>0) { $st=db()->prepare('SELECT * FROM pending_uploads WHERE id=? AND user_id=?'); $st->execute([$uploadId,$apiUser['id']]); $pending=$st->fetch();
  if (!$pending) api_fail(404,'Upload not found');
  $src=storage_dir().'/'.basename((string)$pending['stored_name']);
  if (!is_file($src)) api_fail(404,'Upload not found');
  $stored='doc-'.bin2hex(random_bytes(10)).'.pdf';
  if (!copy($src,storage_dir().'/'.$stored)) api_fail(500,'Could not copy upload');
  $original=$pending['original_name'];
} else {
  $stored='doc-'.bin2hex(random_bytes(10)).'.pdf'; $original=api_original_name($file);
  $ext=strtolower(pathinfo($original,PATHINFO_EXTENSION));
  if (in_array($ext,['docx','doc','docm'],true)) {
    if (!is_array($file) || ($file['error']??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_OK || empty($file['tmp_name']) || !is_uploaded_file((string)$file['tmp_name'])) api_fail(422,'Upload a PDF or .docx as "pdf"');
    $rej=v5doc_word_rejection((string)$file['tmp_name'],$original); if ($rej!=='') api_fail(422,$rej);
    try { v5doc_convert_docx_to_pdf((string)$file['tmp_name'],storage_dir().'/'.$stored,['original_name'=>$original,'max_bytes'=>(int)cfg()['max_upload_mb']*1048576]); }
    catch (Throwable $ex) { api_fail(422,'Could not convert Word document: '.$ex->getMessage()); }
  } else { api_check_pdf_upload($file);
    if (!move_uploaded_file($file['tmp_name'],storage_dir().'/'.$stored)) api_fail(500,'Could not save upload'); }
}
if (!$fields) $fields=[['signer'=>1,'type'=>'signature','label'=>'Signature','page'=>1,'x'=>10,'y'=>78,'required'=>true]];
// NB: created_by/status/team_id/webhook_url in the request are ignored on
// purpose (no mass assignment); owner is the key's user, webhook is the key's.
$apiDocs=[['doc_index'=>0,'stored_name'=>$stored,'original_name'=>$original,'sha256'=>hash_file('sha256',storage_dir().'/'.$stored),'page_count'=>v5doc_pdf_page_count(storage_dir().'/'.$stored),'source_kind'=>strtolower(pathinfo($original,PATHINFO_EXTENSION))==='docx'?'docx':'pdf']];
if (!empty($_FILES['documents']['name']) && is_array($_FILES['documents']['name'])) {
  foreach ($_FILES['documents']['name'] as $di=>$dname) {
    if (($_FILES['documents']['error'][$di]??UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE) continue;
    if (count($apiDocs)>=10) api_fail(422,'Too many documents (10 max)');
    $dfile=['name'=>$dname,'tmp_name'=>$_FILES['documents']['tmp_name'][$di],'error'=>$_FILES['documents']['error'][$di],'size'=>$_FILES['documents']['size'][$di]];
    $dorig=api_original_name($dfile); $dext=strtolower(pathinfo($dorig,PATHINFO_EXTENSION));
    $dstored='doc-'.bin2hex(random_bytes(10)).'.pdf';
    if (in_array($dext,['docx','doc','docm'],true)) {
      if (($dfile['error']??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_OK || !is_uploaded_file((string)$dfile['tmp_name'])) api_fail(422,'Upload failed for '.$dorig);
      $rej=v5doc_word_rejection((string)$dfile['tmp_name'],$dorig); if ($rej!=='') api_fail(422,$rej);
      try { v5doc_convert_docx_to_pdf((string)$dfile['tmp_name'],storage_dir().'/'.$dstored,['original_name'=>$dorig,'max_bytes'=>(int)cfg()['max_upload_mb']*1048576]); }
      catch (Throwable $ex) { api_fail(422,'Could not convert '.$dorig.': '.$ex->getMessage()); }
      $dkind='docx';
    } else { api_check_pdf_upload($dfile);
      if (!move_uploaded_file($dfile['tmp_name'],storage_dir().'/'.$dstored)) api_fail(500,'Could not save upload');
      $dkind='pdf'; }
    $apiDocs[]=['doc_index'=>count($apiDocs),'stored_name'=>$dstored,'original_name'=>$dorig,'sha256'=>hash_file('sha256',storage_dir().'/'.$dstored),'page_count'=>v5doc_pdf_page_count(storage_dir().'/'.$dstored),'source_kind'=>$dkind];
  }
}
foreach ($extraUploadIds as $extraId) {
  if (count($apiDocs)>=10) api_fail(422,'Too many documents (10 max)');
  $st=db()->prepare('SELECT * FROM pending_uploads WHERE id=? AND user_id=?');
  $st->execute([$extraId,$apiUser['id']]); $pend=$st->fetch();
  if (!$pend) api_fail(404,'Upload not found');
  $src=storage_dir().'/'.basename((string)$pend['stored_name']);
  if (!is_file($src)) api_fail(404,'Upload not found');
  $dstored='doc-'.bin2hex(random_bytes(10)).'.pdf';
  if (!copy($src,storage_dir().'/'.$dstored)) api_fail(500,'Could not copy upload');
  $extraPending[]=$pend;
  $apiDocs[]=['doc_index'=>count($apiDocs),'stored_name'=>$dstored,'original_name'=>$pend['original_name'],
      'sha256'=>hash_file('sha256',storage_dir().'/'.$dstored),
      'page_count'=>v5doc_pdf_page_count(storage_dir().'/'.$dstored),'source_kind'=>'pdf'];
}
$ferr=v5doc_validate_fields_for_documents($fields,$apiDocs); if ($ferr!=='') api_fail(422,$ferr);
if (empty($_POST['draft'])) { $gp=envelope_send_problems($signers,$fields,count($apiDocs));
  if ($gp['errors']) api_fail(422,'Before sending: '.implode(' ',$gp['errors'])); }
$GLOBALS['api_idem_release']=null; // point of no return: keep the claim
$envId=create_envelope_record((int)$apiKey['user_id'],$title,$stored,$original,$signers,$fields,[
  'documents'=>$apiDocs,
  'deadline_days'=>$deadline,'reminder_days'=>$reminder,
  'require_otp'=>!empty($_POST['require_otp']),'draft'=>!empty($_POST['draft']),'copy_recipients'=>$copy,
  'allow_delegate'=>$allowDelegate,'token_days'=>$tokenDays,
  'email_subject'=>is_scalar($_POST['email_subject'] ?? null)?trim((string)$_POST['email_subject']):'','email_message'=>is_scalar($_POST['email_message'] ?? null)?trim((string)$_POST['email_message']):'',
  'webhook_url'=>$apiKey['webhook_url'] ?? null,'webhook_secret'=>$apiKey['webhook_secret'] ?? null]);
if ($pending) { // upload_ids are single-use
  db()->prepare('DELETE FROM pending_uploads WHERE id=? AND user_id=?')->execute([$uploadId,$apiUser['id']]);
  @unlink(storage_dir().'/'.basename((string)$pending['stored_name']));
}
foreach ($extraPending as $pend) {
  db()->prepare('DELETE FROM pending_uploads WHERE id=? AND user_id=?')->execute([(int)$pend['id'],$apiUser['id']]);
  @unlink(storage_dir().'/'.basename((string)$pend['stored_name']));
}
audit($envId,'created_via_api',$apiKey['name']);
$createdEnv=get_envelope($envId);
$resp=['id'=>$envId,'title'=>$title,'status'=>empty($_POST['draft'])?'sent':'draft','signing_links'=>empty($_POST['draft'])?activate_group($envId):[],
  'allow_delegate'=>$allowDelegate,'deadline_days'=>$deadline,
  'token_days'=>$createdEnv?envelope_token_days($createdEnv):resolve_envelope_token_days($tokenDays,$deadline)];
if ($idemKey!=='') idempotency_complete((int)$apiKey['id'],$idemKey,json_encode($resp));
api_json($resp,201);
