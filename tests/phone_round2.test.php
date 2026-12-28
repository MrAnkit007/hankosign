<?php
declare(strict_types=1);
/* Round 2 phone polish regression checks (static, no server).
   Run: php tests/phone_round2.test.php */
$root = dirname(__DIR__);
$index = (string)file_get_contents($root . '/index.php');
$v3 = (string)file_get_contents($root . '/v3_pages.php');
$js = (string)file_get_contents($root . '/assets/sign.js');
$css = (string)file_get_contents($root . '/theme.css');
$icons = (string)file_get_contents($root . '/icons.php');
$pass = 0; $fail = 0;
function check(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name\n"; }
}
check('signer_state helper exists', str_contains($index, 'function signer_state('));
foreach (['This link does not work', 'This document was cancelled',
          'This link has expired', 'Not your turn yet',
          'You declined this document', 'Your copy is not ready yet',
          'Your completed copy'] as $copy) {
    check("state copy: $copy", str_contains($index, $copy));
}
check('download token uses state card', str_contains($v3, 'signer_state('));
check('no bare closed/expired headings left',
    !str_contains($index, "layout('Expired','<h1>")
    && !str_contains($index, "layout('Closed','<h1>"));
check('session timeout explains itself',
    str_contains($index, 'logged out because you were away'));
check('OTP hint present', str_contains($index, 'code lasts 15 minutes'));
check('draw-first on phone', str_contains($js, "setTab('drawn')"));
check('live breakpoint listener', str_contains($js, "addEventListener('change', onMqChange)"));
check('enter/leave phone mode', str_contains($js, 'function enterPhoneMode()')
    && str_contains($js, 'function leavePhoneMode()'));
check('approver phone sync', str_contains($js, 'sd-phone-approver'));
check('lazy viewer on phone', str_contains($js, 'if (!phoneMode) ensureViewer()'));
check('document skeleton', str_contains($js, 'sd-doc-skeleton')
    && str_contains($css, '.sd-doc-skeleton-page'));
check('done tick', str_contains($js, 'sd-done-tick') && str_contains($css, '.sd-done-tick'));
check('state card CSS', str_contains($css, '.sd-state{'));
check('tap highlight off', str_contains($css, '-webkit-tap-highlight-color:transparent'));
check('overscroll contained', str_contains($css, 'overscroll-behavior-y:none'));
check('reduced motion still global',
    str_contains($css, '@media (prefers-reduced-motion:reduce)'));
foreach (['clock', 'check-circle', 'x-circle', 'message', 'lock'] as $icon) {
    check("icon $icon", str_contains($icons, "'$icon'"));
}
check('zero Sunrise hardcoded in product files',
    !str_contains($index . $v3 . $js . $css . $icons, 'Sunrise'));
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
