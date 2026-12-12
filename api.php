<?php
declare(strict_types=1);
// API v1, HankoSign shared-hosting PHP port. Auth: Bearer <key> or X-Api-Key,
// except GET ?action=openapi. Read-scope keys may only GET; write-scope keys
// may also POST/DELETE. Revoked/expired keys and disabled users are refused.
// Compat: POST multipart create, GET ?id= status.
// Expanded actions: me,list,events,templates,webhook_deliveries,files,openapi,
// remind,void,send,template_envelope,uploads, DELETE envelope.
require __DIR__ . '/lib.php';
require_once __DIR__ . '/api_gaps.php';
require_once __DIR__ . '/v4_features.php'; // idempotency keys // gap_api_key_authenticate() (scope/expiry/revoked)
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
function api_fail(int $c, string $m): void { http_response_code($c); echo json_encode(['error'=>$m], JSON_HEX_TAG|JSON_HEX_AMP); exit; }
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
     '/api.php'=>['post'=>$op('Create and send envelope (multipart pdf|upload_id,title,signers_json,fields_json,copy_recipients_json,deadline_days,reminder_days,require_otp,draft)', true)],
     '/api.php?id={id}'=>['get'=>$op('Envelope status')],
     '/api.php?action=events&id={id}'=>['get'=>$op('Audit events (limit, offset)')],
     '/api.php?action=files&id={id}&kind=signed|cert|original'=>['get'=>$op('Download file (signed/cert only when completed)')],
     '/api.php?action=remind&id={id}'=>['post'=>$op('Remind waiting signers (15-minute cooldown)', true)],
     '/api.php?action=void&id={id}'=>['post'=>$op('Void a sent, draft or expired envelope', true)],
     '/api.php?action=send&id={id}'=>['post'=>$op('Send draft', true)],
     '/api.php?action=templates'=>['get'=>$op('List templates (limit, offset)')],
     '/api.php?action=template_envelope&template_id={id}'=>['post'=>$op('Create from template (JSON signers,title,deadline_days,draft)', true)],
     '/api.php?action=uploads'=>['post'=>$op('Upload PDF for later use (single-use upload_id)', true)],
     '/api.php?action=webhook_deliveries'=>['get'=>$op('Webhook delivery log for accessible envelopes (limit, offset)')],
     '/api.php?action=envelope&id={id}'=>['delete'=>$op('Schedule deletion (owner/admin only)', true)]]]);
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
// Every non-GET is a write for scope purposes, including unknown actions.
$authRes = gap_api_key_authenticate($key, $method === 'GET' ? 'read' : 'write');
if (($authRes['status'] ?? 500) !== 200) {
    if (($authRes['status'] ?? 0) === 401 && api_rate_hit('ipfail:' . ip(), 120)) {
        header('Retry-After: 600'); api_fail(429, 'Too many requests');
    }
    api_fail((int)$authRes['status'], (string)($authRes['body']['error'] ?? 'Unauthorized'));
}
$apiKey = $authRes['body']['apiKey']; $apiUser = $authRes['body']['user'];
$rateLimit = (int)(cfg()['api_rate_limit_per_10min'] ?? 600);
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
  return ['id'=>(int)$env['id'],'title'=>$env['title'],'status'=>$env['status'],'created_at'=>$env['created_at'],'expires_at'=>$env['expires_at'],'completed_at'=>$env['completed_at']??null,'signed_sha256'=>$env['signed_sha256'],'signers'=>$signers,'documents'=>array_map(fn($d)=>['doc_index'=>(int)$d['doc_index'],'original_name'=>$d['original_name'],'sha256'=>$d['sha256'],'page_count'=>(int)($d['page_count']??0),'source_kind'=>$d['source_kind']??'pdf'],v5doc_list_documents(db(),(int)$env['id'])),'waiting_on'=>array_map(fn($s)=>$s['email'],waiting_on((int)$env['id']))]; }
function json_body(): array {
  $len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
  if ($len > 65536) api_fail(413, 'Request body too large');
  $raw = (string)file_get_contents('php://input', false, null, 0, 65537);
  if (strlen($raw) > 65536) api_fail(413, 'Request body too large');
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
      if (isset($f[$axis]) && (!is_numeric($f[$axis]) || $f[$axis] < 0 || $f[$axis] > 95)) api_fail(422, "field $axis must be 0-95");
    $label = $f['label'] ?? $type;
    if (!is_string($label) || mb_strlen($label) > 255) api_fail(422, 'field label is too long');
    $options = $f['options'] ?? null;
    if ($options !== null && (!is_string($options) || strlen($options) > 2000)) api_fail(422, 'field options are too long');
    $docIndex = $f['doc_index'] ?? 0;
    if (!is_int($docIndex) || $docIndex < 0 || $docIndex > 9) api_fail(422, 'field doc_index must be 0-9');
    $out[] = ['signer'=>$signer,'type'=>$type,'label'=>$label,'page'=>$page,
              'x'=>(float)($f['x'] ?? 10),'y'=>(float)($f['y'] ?? 80),
              'required'=>isset($f['required']) ? (bool)$f['required'] : true,'options'=>$options,'doc_index'=>$docIndex];
  }
  return $out;
}
function api_int_option($v, int $default, int $min, int $max, string $name): int {
  if ($v === null || $v === '') return $default;
  if (is_string($v) && preg_match('/^-?\d+$/', $v)) $v = (int)$v;
  if (!is_int($v) || $v < $min || $v > $max) api_fail(422, "$name must be an integer $min-$max");
  return $v;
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
  if (in_array($action,['events','files','remind','void','send','envelope'],true)) {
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
      $links=activate_group($id,true);
      foreach ($waiting as $s) db()->prepare('UPDATE signers SET last_reminded_at=? WHERE id=?')->execute([now(),$s['id']]);
      audit($id,'reminded_via_api',$apiKey['name']); api_json(['id'=>$id,'status'=>$env['status'],'signing_links'=>$links]); }
    if ($method==='POST' && $action==='void') {
      $g=v5_guard_mutation('envelope','void',['status'=>$env['status'],'allow_php_legacy'=>true]); if (!$g['ok']) api_fail($g['http'],$g['message']);
      $st=db()->prepare("UPDATE envelopes SET status='voided' WHERE id=? AND status IN ('sent','draft','expired')"); $st->execute([$id]);
      if ($st->rowCount()!==1) api_fail(409,'Cannot void a '.$env['status'].' envelope');
      audit($id,'voided','via API '.$apiKey['name']);
      webhook_notify(get_envelope($id),'envelope.voided'); api_json(envelope_view(get_envelope($id))); }
    if ($method==='POST' && $action==='send') {
      $g=v5_guard_mutation('envelope','send',['status'=>$env['status']]); if (!$g['ok']) api_fail($g['http'],$g['message']);
      $dl=max(3,min(90,(int)$env['deadline_days']));
      $st=db()->prepare("UPDATE envelopes SET status='sent', expires_at=? WHERE id=? AND status='draft'");
      $st->execute([gmdate('Y-m-d H:i:s',time()+$dl*86400),$id]);
      if ($st->rowCount()!==1) api_fail(409,'Only drafts can be sent, this envelope is '.$env['status']);
      audit($id,'sent','via API '.$apiKey['name']); api_json(['id'=>$id,'status'=>'sent','signing_links'=>activate_group($id)]); }
    if ($method==='DELETE' && $action==='envelope') {
      if (!api_is_owner_or_admin($env)) api_fail(404,'Envelope not found');
      $g=v5_guard_mutation('envelope','delete_schedule',['status'=>$env['status'],'deletion_scheduled'=>!empty($env['deleted_at']),'allow_php_legacy'=>true]); if (!$g['ok']) api_fail($g['http'],$g['message']);
      $after=gmdate('Y-m-d H:i:s',time()+14*86400);
      $st=db()->prepare('UPDATE envelopes SET deleted_at=?, delete_after=? WHERE id=? AND deleted_at IS NULL');
      $st->execute([now(),$after,$id]);
      if ($st->rowCount()!==1) api_fail(409,'Deletion already scheduled');
      audit($id,'deletion_scheduled','via API '.$apiKey['name']); api_json(['id'=>$id,'deletion_scheduled'=>true,'delete_after'=>$after]); }
    api_fail(405,'Method not allowed for this action');
  }
  if ($method==='POST' && $action==='uploads') { $file=$_FILES['pdf']??null;
    api_check_pdf_upload($file);
    $st=db()->prepare('SELECT COUNT(*) c FROM pending_uploads WHERE user_id=?'); $st->execute([$apiUser['id']]);
    if ((int)$st->fetch()['c'] >= 20) api_fail(429,'Too many pending uploads; use or wait for them to expire');
    $stored='upload-'.bin2hex(random_bytes(10)).'.pdf';
    if (!move_uploaded_file($file['tmp_name'],storage_dir().'/'.$stored)) api_fail(500,'Could not save upload');
    db()->prepare('INSERT INTO pending_uploads (user_id,stored_name,original_name,sha256,created_at) VALUES (?,?,?,?,?)')
      ->execute([$apiUser['id'],$stored,api_original_name($file),hash_file('sha256',storage_dir().'/'.$stored),now()]);
    api_json(['upload_id'=>(int)db()->lastInsertId(),'original_name'=>api_original_name($file)],201); }
  if ($method==='POST' && $action==='template_envelope') { $tid=(int)($_GET['template_id']??0);
    $st=db()->prepare('SELECT * FROM templates WHERE id=?'); $st->execute([$tid]); $tpl=$st->fetch();
    if (!$tpl || (($apiUser['role']??'')!=='admin' && (int)$tpl['created_by']!==(int)$apiUser['id'])) api_fail(404,'Template not found');
    $body=json_body(); $roles=json_decode($tpl['roles_json'],true)?:[]; $fields=json_decode($tpl['fields_json'],true)?:[];
    if (!is_array($roles) || !$roles || count($roles)>50) api_fail(422,'Template has no usable roles');
    $people=api_validate_people($body['signers'] ?? null,'signers',50);
    if (count($people)<count($roles)) api_fail(422,'signers must fill every template role');
    $title=is_string($body['title'] ?? null) ? trim($body['title']) : '';
    if (mb_strlen($title)>255) api_fail(422,'title is too long');
    $deadline=api_int_option($body['deadline_days'] ?? null,30,3,90,'deadline_days');
    if (isset($body['draft']) && !is_bool($body['draft'])) api_fail(422,'draft must be true or false');
    $signers=[];
    foreach ($roles as $i=>$role) { $p=$people[$i];
      $signers[]=['name'=>$p['name'],'email'=>$p['email'],'group'=>(int)($role['group']??($i+1)),'role'=>$role['name']??null,'access_code'=>$p['access_code'],'kind'=>$p['kind']]; }
    $tplFile=storage_dir().'/'.basename((string)$tpl['stored_name']);
    if (!is_file($tplFile)) api_fail(404,'Template file not found');
    $stored='doc-'.bin2hex(random_bytes(10)).'.pdf';
    if (!copy($tplFile,storage_dir().'/'.$stored)) api_fail(500,'Could not copy template document');
    $envId=create_envelope_record((int)$apiUser['id'],$title!==''?$title:$tpl['name'],$stored,$tpl['original_name'],$signers,is_array($fields)?$fields:[],
      ['deadline_days'=>$deadline,'template_id'=>$tid,'draft'=>!empty($body['draft']),'webhook_url'=>$apiKey['webhook_url'] ?? null,'webhook_secret'=>$apiKey['webhook_secret'] ?? null]);
    audit($envId,'created_via_api_template',$apiKey['name']);
    api_json(['id'=>$envId,'status'=>empty($body['draft'])?'sent':'draft','signing_links'=>empty($body['draft'])?activate_group($envId):[]],201); }
  if (in_array($action,['me','list','templates','webhook_deliveries','uploads','template_envelope'],true))
    api_fail(405,'Method not allowed for this action');
  api_fail(404,'Unknown action');
}
if ($method==='GET') { $id=(int)($_GET['id']??0); $env=get_envelope($id);
  if (!$env || !api_can_access($env)) api_fail(404,'Envelope not found'); api_json(envelope_view($env)); }
if ($method!=='POST') api_fail(405,'Use GET or POST');
$idemKey=trim((string)($_SERVER['HTTP_IDEMPOTENCY_KEY'] ?? ''));
if ($idemKey!=='' && !preg_match('/^[A-Za-z0-9._-]{8,128}$/',$idemKey)) api_fail(422,'Idempotency-Key must be 8-128 chars [A-Za-z0-9._-]');
$idemHash=hash('sha256', (string)($_POST['title']??'').'|'.(string)($_POST['signers_json']??'').'|'.(string)($_POST['fields_json']??''));
if ($idemKey!=='') { [$idemState,$idemStored]=idempotency_claim((int)$apiKey['id'],$idemKey,$idemHash);
  if ($idemState==='conflict') api_fail(409,'Idempotency-Key already used with a different request');
  if ($idemState==='in_progress') api_fail(409,'Request with this Idempotency-Key is still in progress');
  if ($idemState==='replay') { header('Idempotency-Replayed: true'); echo $idemStored; exit; } }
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
$file=$_FILES['pdf']??null; $uploadId=(int)($_POST['upload_id']??0);
$pending=null;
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
$ferr=v5doc_validate_fields_for_documents($fields,$apiDocs); if ($ferr!=='') api_fail(422,$ferr);
$envId=create_envelope_record((int)$apiKey['user_id'],$title,$stored,$original,$signers,$fields,[
  'documents'=>$apiDocs,
  'deadline_days'=>$deadline,'reminder_days'=>$reminder,
  'require_otp'=>!empty($_POST['require_otp']),'draft'=>!empty($_POST['draft']),'copy_recipients'=>$copy,
  'webhook_url'=>$apiKey['webhook_url'] ?? null,'webhook_secret'=>$apiKey['webhook_secret'] ?? null]);
if ($pending) { // upload_ids are single-use
  db()->prepare('DELETE FROM pending_uploads WHERE id=? AND user_id=?')->execute([$uploadId,$apiUser['id']]);
  @unlink(storage_dir().'/'.basename((string)$pending['stored_name']));
}
audit($envId,'created_via_api',$apiKey['name']);
$resp=['id'=>$envId,'title'=>$title,'status'=>empty($_POST['draft'])?'sent':'draft','signing_links'=>empty($_POST['draft'])?activate_group($envId):[]];
if ($idemKey!=='') idempotency_complete((int)$apiKey['id'],$idemKey,json_encode($resp));
api_json($resp,201);
