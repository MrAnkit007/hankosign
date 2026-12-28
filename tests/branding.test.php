<?php
// White-label regression: signer-visible surfaces render the organisation
// brand from settings and contain no hardcoded product name.
$fail=0; $pass=0;
function ok($cond,$label){ global $fail,$pass; if($cond){$pass++;}else{$fail++; echo "FAIL: $label\n";} }
$root=dirname(__DIR__);
$visible=['index.php','lib.php','email_templates.php','v3_pages.php','phase4_pages.php',
 'phase4_collab.php','phase5_fill.php','oidc.php','v5_saml.php','assets/fill.js','assets/sign.js'];
foreach($visible as $f){
  $src=file_get_contents("$root/$f");
  // strip comments, error_log lines and identifiers
  $src=preg_replace('#/\*.*?\*/#s','',$src);
  $lines=array_filter(explode("\n",$src),fn($l)=>!str_contains($l,'error_log')&&!preg_match('#^\s*//#',$l));
  $joined=implode("\n",$lines);
  ok(!preg_match("/['\"][^'\"]*HankoSign[^'\"]*['\"]/",$joined),"$f no hardcoded HankoSign string");
}
require "$root/email_templates.php";
$tpl=email_tpl_signing_invitation(['signer_name'=>'Mia','sender_name'=>'Admin','title'=>'Form',
  'sign_url'=>'https://example.com/sign','product'=>'Sunrise Disability Services','brand_color'=>'#123456']);
ok(str_contains($tpl['body'],'Sunrise Disability Services'),'email renders brand from config');
ok(!str_contains($tpl['body'].$tpl['subject'],'HankoSign'),'email has no HankoSign');
$tpl2=email_tpl_signing_invitation(['signer_name'=>'Mia','sender_name'=>'Admin','title'=>'Form','sign_url'=>'https://example.com/sign']);
ok(!str_contains($tpl2['body'].$tpl2['subject'],'HankoSign'),'email fallback brand is generic');
echo "branding: $pass passed, $fail failed\n";
exit($fail?1:0);
