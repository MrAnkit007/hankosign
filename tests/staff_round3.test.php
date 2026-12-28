<?php
declare(strict_types=1);
/* Round 3A staff phone + branding preview + help/legal regression
   checks (static, no server). Run: php tests/staff_round3.test.php */
$root = dirname(__DIR__);
$index = (string)file_get_contents($root . '/index.php');
$v3 = (string)file_get_contents($root . '/v3_pages.php');
$css = (string)file_get_contents($root . '/theme.css');
$email = (string)file_get_contents($root . '/email_templates.php');
$preview = (string)file_get_contents($root . '/assets/branding-preview.js');
$editor = (string)file_get_contents($root . '/assets/editor.js');
$recipients = (string)file_get_contents($root . '/assets/recipients.js');
$pass = 0; $fail = 0;
function check(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name\n"; }
}
// Staff phone: tables to labelled rows, sticky primary, 44px targets
check('phone tables become labelled rows',
    str_contains($css, 'td[data-label]::before')
    && str_contains($index, 'data-label="Who signs"')
    && str_contains($index, 'data-label="Signing order"')
    && str_contains($v3, 'data-label="Who fills it"'));
check('sticky primary actions', str_contains($css, '.sd-sticky-actions{position:sticky')
    && substr_count($index . $v3, 'sd-sticky-actions') >= 6);
check('phone inputs 16px/48px (no iOS zoom, big targets)',
    str_contains($css, 'font-size:16px;min-height:48px'));
check('envelope timeline + plain headings',
    str_contains($index, '<h2>What happened</h2>')
    && str_contains($index, '<h2>Who needs to sign</h2>')
    && str_contains($index, 'sd-timeline'));
check('envelope primary action first',
    str_contains($index, 'Remind everyone waiting')
    && str_contains($index, 'Send to signers'));
check('cancel wording, not void, for staff',
    str_contains($index, 'Cancel this envelope')
    && str_contains($index, "'voided'=>'Cancelled'"));
check('link rows instead of inline middot links',
    substr_count($index . $v3, 'sd-link-list') >= 5);
check('recipient plain labels',
    str_contains($recipients, 'Signing order group')
    && str_contains($recipients, 'Add another recipient'));
// Editor phone/tablet: view + nudge + honest guidance
check('editor touch nudge pad',
    str_contains($editor, 'function nudgePad()')
    && str_contains($editor, 'Nudge into place')
    && str_contains($css, '.sd-nudge{'));
check('editor larger-screen guidance',
    str_contains($v3, 'easier on a larger screen')
    && str_contains($editor, 'easier on a larger screen'));
// Branding live preview
check('branding preview markup + script',
    str_contains($index, 'function brand_preview_html()')
    && str_contains($index, 'id="brand-preview"')
    && str_contains($index, 'assets/branding-preview.js'));
check('preview signer card + email header',
    str_contains($index, 'Signer start screen')
    && str_contains($index, 'Email to signer')
    && str_contains($index, 'Get started'));
check('hex inputs + validation copy',
    str_contains($index, 'name="brand_color_hex"')
    && str_contains($preview, 'a # then 6 letters or numbers'));
check('contrast warning AA',
    str_contains($preview, 'hard to read')
    && str_contains($preview, 'whiteContrast')
    && str_contains($index, 'function white_contrast('));
check('logo type/size validation messages',
    str_contains($preview, 'PNG, JPG, GIF or WebP image under 2 MB')
    && str_contains($index, 'must be a PNG, JPG, GIF or WebP image under 2 MB'));
check('reset + missing-logo fallback preview',
    str_contains($index, 'id="brand-reset"')
    && str_contains($index, 'id="preview-no-logo"')
    && str_contains($preview, 'sd-preview-initial'));
// Header logo choice + icons + OG
check('header logo mode setting, default mark',
    str_contains($index, 'function header_logo_mode()')
    && str_contains($index, "setting('header_logo_mode')==='wordmark' ? 'wordmark' : 'mark'")
    && str_contains($index, 'name="header_logo_mode"'));
check('wordmark upload + route',
    str_contains($index, 'logo_wordmark_name')
    && str_contains($index, "page==='logo_wordmark'"));
check('brand icon square PNG from logo',
    str_contains($index, 'imagecopyresampled')
    && str_contains($index, 'brand_icon&size=512'));
check('manifest icons + og image branded',
    str_contains($index, "'purpose'=>'any maskable'")
    && str_contains($index, 'og:image'));
check('email wordmark + readable button text',
    str_contains($email, 'function email_tpl_header_logo(')
    && str_contains($email, 'function email_tpl_on_brand('));
// Help/legal plain language, support from settings, no product name
check('legal plain-language sections',
    str_contains($v3, 'What you agree to')
    && str_contains($v3, 'How signing works')
    && str_contains($v3, 'If you get stuck'));
check('legal support email from settings',
    substr_count($v3, 'Email $support') >= 4);
check('contact support email up front',
    str_contains($v3, 'Email us at'));
check('zero Sunrise hardcoded in changed product files',
    !str_contains($index . $v3 . $css . $email . $preview . $editor . $recipients, 'Sunrise'));
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
