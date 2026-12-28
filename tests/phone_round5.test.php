<?php
declare(strict_types=1);
/* Round 5 regression checks (static, no server): action sheets with
   real button-row entry points, two-step decline, fill-on-document
   section mode. Run: php tests/phone_round5.test.php */
$root = dirname(__DIR__);
$index = (string)file_get_contents($root . '/index.php');
$p4 = (string)file_get_contents($root . '/phase4_pages.php');
$js = (string)file_get_contents($root . '/assets/sign.js');
$css = (string)file_get_contents($root . '/theme.css');
$pass = 0; $fail = 0;
function check(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name\n"; }
}
/* Entry points are bordered button rows, never highlighted text */
check('other-options button rows', str_contains($index, 'sd-other-options')
    && str_contains($index, 'data-open-panel'));
check('welcome button rows', str_contains($index, 'sd-welcome-actions'));
check('no inline assign/decline paragraph links',
    !str_contains($index, 'Assign it to someone else</a>')
    && !str_contains($index, '<a href="#decline-panel">Decline</a>'));
check('read view button rows', str_contains($js, 'data-open-panel="comments-panel"')
    && !str_contains($js, 'sd-read-links'));
check('entry row CSS bordered + 60px', str_contains($css, '.sd-other-row{')
    && str_contains($css, 'min-height:60px')
    && str_contains($css, '.sd-other-row:active'));
check('decline entry restrained danger', str_contains($css, '.sd-other-row.is-danger'));
/* Sheets */
check('decline/assign panels are action sheets',
    str_contains($index, 'id="decline-panel" data-action-panel')
    && str_contains($index, 'id="delegate-panel" data-action-panel'));
check('ask panel is action sheet', str_contains($p4, 'id="comments-panel" data-action-panel')
    && str_contains($p4, 'Ask a question'));
check('no details other-actions left',
    !str_contains($index, 'sd-advanced sd-other-actions')
    && !str_contains($p4, 'sd-advanced sd-other-actions'));
check('sheet headings plain', str_contains($index, "'Decline to sign'")
    && str_contains($index, "'Assign to someone else'"));
check('decline two-step confirm', str_contains($index, 'Decline this document?')
    && str_contains($index, 'decline-continue')
    && str_contains($index, 'decline-confirm-btn')
    && str_contains($index, 'cannot be undone'));
check('decline reason choices', str_contains($index, 'decline_reason_choice')
    && str_contains($index, 'This is not for me'));
check('delegate consequences listed', str_contains($index, 'Your link will stop working'));
check('server error reopens sheet', str_contains($index, 'data-server-error')
    && str_contains($js, 'data-server-error'));
check('inline validation own-email', str_contains($js, 'your own email address'));
check('focus management + Esc', str_contains($js, 'openActionPanel')
    && str_contains($js, "e.key === 'Escape'"));
check('sheet inputs 54px/16px', str_contains($css, '.sd-action-sheet input')
    && str_contains($css, 'min-height:54px'));
/* Section mode */
check('fill mode choice offered', str_contains($js, 'Fill as form')
    && str_contains($js, 'Fill on document'));
check('fill choice remembered per session', str_contains($js, "sessionStorage.setItem('sd-fill-mode'"));
check('section mode full screen', str_contains($js, 'section-fill')
    && str_contains($css, '.sd-section-fill{position:fixed'));
check('section single bottom editor + live marker', str_contains($js, 'sd-section-current')
    && str_contains($js, 'section-editor')
    && !str_contains($js, 'Mirror input'));
check('section render cancel + error card', str_contains($js, 'sectionRenderTask.cancel')
    && str_contains($js, 'Fill as form instead')
    && str_contains($css, '.sd-section-pan'));
check('section nav + progress', str_contains($js, 'section-next')
    && str_contains($js, 'section-progress'));
check('section zoom + fit', str_contains($js, 'section-zoom-fit')
    && str_contains($js, 'pinchDist'));
check('signature from section opens modal', str_contains($js, 'Add signature'));
check('approver unaffected by section mode', str_contains($js, 'approver || readOnly'));
/* Stage C audit regressions */
check('decline confirm never autofocuses Yes-decline',
    !str_contains($js, "btn.focus({ preventScroll: true }); }, 60);\n    }\n  }\n  (function actionSheetsInit")
    && str_contains($js, 'btn.disabled = true')
    && str_contains($js, 'backBtn.focus'));
check('decline choice allowlisted server-side',
    str_contains($index, "in_array(\$choice,['This is not for me'"));
check('section editor listeners assigned not stacked',
    str_contains($js, 'host.oninput = syncMarker')
    && !str_contains($js, "host.addEventListener('input', syncMarker)"));
check('tab trap in section + phone sheet + panels',
    str_contains($js, 'function trapTab')
    && str_contains($js, 'trapTab(openPanelEl, e)')
    && str_contains($js, 'trapTab(phoneEls.sheet, e)'));
check('read rows carry icon + chevron like other entries',
    str_contains($js, "cloneNode(true)"));
check('zero Sunrise hardcoded in changed product files',
    !str_contains($index . $p4 . $js . $css, 'Sunrise'));
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
