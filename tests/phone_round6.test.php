<?php
declare(strict_types=1);
/* Round 6+7 regression checks (static, no server): fill-on-document is
   the phone default, Next field keeps the keyboard open via one
   persistent proxy input + gesture-safe nav taps.
   Run: php tests/phone_round6.test.php */
$root = dirname(__DIR__);
$js = (string)file_get_contents($root . '/assets/sign.js');
$css = (string)file_get_contents($root . '/theme.css');
$pass = 0; $fail = 0;
function check(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name\n"; }
}
/* Default mode */
check('document mode is the default', str_contains($js, "var fillMode = 'document'"));
check('remembered form choice respected',
    str_contains($js, "sessionStorage.getItem('sd-fill-mode') === 'form'"));
check('unplaced/empty/viewer-failed falls back to form',
    str_contains($js, 'function sectionUsable()')
    && str_contains($js, 'if (viewerFailed || !items.length) return false;'));
check('read-first entry opens section only when usable',
    str_contains($js, "fillMode === 'document' && sectionUsable()"));
check('viewer failure closes open section',
    str_contains($js, 'sectionOpen) closeSection();'));
/* Keyboard stays open */
check('one persistent proxy input', str_contains($js, 'id="section-proxy"')
    && str_contains($js, 'sectionProxy = $(\'section-proxy\')'));
check('proxy writes through to real control with input event',
    str_contains($js, 'c.value = sectionProxy.value;')
    && str_contains($js, "c.dispatchEvent(new Event('input'"));
check('proxy swaps type/inputmode, never rebuilt per field',
    str_contains($js, 'sectionProxy.type = control.type;')
    && !str_contains($js, "host.innerHTML = ''; inplace.innerHTML = '';"));
check('nav taps act on pointerdown with preventDefault',
    str_contains($js, 'function sectionTap(el, fn)')
    && str_contains($js, "el.addEventListener('pointerdown'"));
check('next/previous/markers use gesture-safe tap',
    str_contains($js, "sectionTap($('section-next')")
    && str_contains($js, "sectionTap($('section-prev')")
    && str_contains($js, 'sectionTap(m, function ()'));
check('focus moves synchronously in sectionGo',
    str_contains($js, 'if (focusEditor) sectionFocusEditor();'));
check('enterkeyhint next/done + Enter advances',
    str_contains($js, "enterkeyhint")
    && str_contains($js, "if (e.key !== 'Enter') return;"));
check('select/radio auto-advance, checkbox does not',
    str_contains($js, "t.tagName === 'SELECT'")
    && str_contains($js, "t.type === 'radio' && t.checked"));
check('keyboard resize re-centres field',
    str_contains($js, 'sectionCentreOnField(false);')
    && str_contains($js, "ae.closest('#phone-sheet, #sig-modal, #section-fill')"));
check('hidden proxy really hidden in CSS',
    str_contains($css, '#section-proxy[hidden]'));
check('zero Sunrise hardcoded in changed product files',
    !str_contains($js . $css, 'Sunrise'));
/* Round 7: Done hides keyboard, stays on document */
check('Done stays on document (sectionDone, not closeSection)',
    str_contains($js, "addEventListener('click', function () { sectionDone(); })")
    && str_contains($js, 'function sectionDone()'));
check('Done blurs editor, section stays open',
    str_contains($js, 'phoneEls.section.contains(ae)) ae.blur();'));
check('last-field Next/Go/select finish to Review or next missing',
    str_contains($js, 'function sectionFinish()')
    && substr_count($js, 'sectionFinish();') >= 3
    && str_contains($js, 'closeSection(true);')
    && str_contains($js, 'enterReview();'));
check('last Next labelled Review, never disabled Last field',
    str_contains($js, "? 'Review' : 'Next field'")
    && !str_contains($js, "'Last field'"));
check('Close/Done aria labels say where they go',
    str_contains($js, 'Close document view and go back to the form')
    && str_contains($js, 'Done typing, hide the keyboard'));
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
