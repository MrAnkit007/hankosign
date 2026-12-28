<?php
declare(strict_types=1);
/**
 * Email templates for all 18 original HankoSign template kinds
 * (src/lib/types/domain.ts emailTemplateKinds):
 * signing_invitation, signing_code, manual_nudge, automatic_reminder
 * (both via email_tpl_reminder), completion_notification (sender +
 * signer variants), download_links, decline_notification,
 * void_notification, expiry_notice, retention_notice, deletion_notice
 * (scheduled + cancelled), account_closure_request, contact_form,
 * email_verification, change_email_confirmation, password_reset,
 * test_email, signing_lock_alert.
 *
 * Each function takes an associative array and returns:
 *   ['subject' => string, 'body' => string]            (plain text)
 * plus 'html' => string on the signer-facing templates (invitation,
 * reminder, completion) and 'reply_to' where the original sets one.
 * Wire with the existing transport, e.g.:
 *   $m = email_tpl_signing_invitation([...]);
 *   send_mail($to, $m['subject'], $m['body'],
 *       ['html' => $m['html'] ?? null, 'reply_to' => $m['reply_to'] ?? null]);
 * send_mail() sends multipart/alternative when 'html' is given; the
 * plain-text part always carries the full message on its own.
 *
 * Injection safety: bodies are plain text (send_mail sends
 * text/plain), so there is no HTML to inject into here; a caller that
 * ever embeds a body in HTML must escape it. Every interpolated
 * single-line value (names, titles, product, dates, ...) is collapsed
 * to one line, so user input can never forge extra body lines, links
 * or a fake footer, and subjects additionally lose all control
 * characters and are length-capped, so a title can never inject mail
 * headers. URLs are accepted only as absolute http(s) URLs without
 * whitespace, controls or userinfo (anything else renders empty, so a
 * javascript:/data:/CRLF-smuggled "link" never reaches a recipient).
 * 'reply_to' is returned only if it is a valid single email address.
 * Genuinely multi-line user text (decline reason, contact message) is
 * indented line by line so it cannot pose as template lines.
 *
 * Optional keys everywhere: 'product' (default org_name() if
 * available, else 'HankoSign'), 'support_email', 'terms_url',
 * 'privacy_url', 'contact_url' for the legal footer.
 */

/** Collapse a value to a single printable line (no CR/LF/controls). */
function email_tpl_line($v): string
{
    $s = preg_replace('/[\x00-\x1F\x7F-\x9F\x{2028}\x{2029}]+/u', ' ', (string) ($v ?? ''));
    $s = preg_replace('/\s+/u', ' ', (string) $s);
    return trim((string) $s);
}

function email_tpl_clean_subject(string $s): string
{
    $s = email_tpl_line($s);
    // Cap well under the 998-octet header line limit even after any
    // "For <name>: " prefix and UTF-8 expansion.
    if (function_exists('mb_strlen') && mb_strlen($s, 'UTF-8') > 200) {
        $s = rtrim(mb_substr($s, 0, 200, 'UTF-8'));
    } elseif (strlen($s) > 200) {
        $s = rtrim(substr($s, 0, 200));
    }
    return $s;
}

/** Absolute http(s) URL or '' — never a smuggled scheme or header. */
function email_tpl_url($v): string
{
    $u = trim((string) ($v ?? ''));
    if ($u === '' || preg_match('/[\x00-\x20\x7F-\x9F]/', $u)) {
        return '';
    }
    $p = parse_url($u);
    if ($p === false || empty($p['host'])
        || !in_array(strtolower((string) ($p['scheme'] ?? '')), ['http', 'https'], true)
        || isset($p['user']) || isset($p['pass'])) {
        return '';
    }
    return $u;
}

/** Valid single email address or '' (safe for a future Reply-To). */
function email_tpl_email($v): string
{
    $e = trim((string) ($v ?? ''));
    return filter_var($e, FILTER_VALIDATE_EMAIL) !== false ? $e : '';
}

/** Multi-line user text, indented so it cannot forge template lines. */
function email_tpl_block($v): string
{
    $s = str_replace(["\r\n", "\r"], "\n", (string) ($v ?? ''));
    $s = (string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/', ' ', $s);
    $s = trim(substr($s, 0, 10000));
    if ($s === '') {
        return '';
    }
    return '  ' . str_replace("\n", "\n  ", $s);
}

function email_tpl_product(array $in): string
{
    $p = email_tpl_line($in['product'] ?? '');
    if ($p !== '') {
        return $p;
    }
    $p = function_exists('org_name') ? email_tpl_line(org_name()) : '';
    return $p !== '' ? $p : 'Document signing';
}

function email_tpl_name(array $in, string $key): string
{
    $n = email_tpl_line($in[$key] ?? '');
    return $n !== '' ? $n : 'there';
}

/** Legal footer equivalent of withUserEmailLegalFooter (text part). */
function email_tpl_footer(array $in): string
{
    $lines = [];
    foreach (['terms_url' => 'Terms of Service', 'privacy_url' => 'Privacy Policy', 'contact_url' => 'Contact'] as $k => $label) {
        $u = email_tpl_url($in[$k] ?? '');
        if ($u !== '') {
            $lines[] = '';
            $lines[] = $label . ':';
            $lines[] = $u;
        }
    }
    $support = email_tpl_email($in['support_email'] ?? '');
    if ($support === '' && function_exists('setting')) {
        $support = email_tpl_email(setting('support_email'));
    }
    if ($support !== '') {
        $lines[] = '';
        $lines[] = 'Questions? Contact ' . $support . '.';
    }
    $lines[] = '';
    $lines[] = 'Sent by ' . email_tpl_product($in) . '.';
    return "\n" . implode("\n", $lines) . "\n";
}

function email_tpl_msg(array $in, string $subject, array $bodyLines, bool $footer = true, ?string $html = null): array
{
    $body = implode("\n", $bodyLines) . "\n";
    if ($footer) {
        $body .= email_tpl_footer($in);
    }
    $m = ['subject' => email_tpl_clean_subject($subject), 'body' => $body];
    if ($html !== null && trim($html) !== '') {
        $m['html'] = $html;
    }
    return $m;
}

/** Escape a value for the HTML part. */
function email_tpl_e($v): string
{
    return htmlspecialchars((string) ($v ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function email_tpl_brand(array $in): string
{
    $c = trim((string) ($in['brand_color'] ?? ''));
    return preg_match('/^#[0-9a-fA-F]{6}$/', $c) ? strtolower($c) : '#c82027';
}

/** Readable text colour on the brand colour (white unless it would
 *  fail WCAG AA 4.5:1, then near-black). Mirrors the web preview. */
function email_tpl_on_brand(string $brand): string
{
    if (!preg_match('/^#[0-9a-fA-F]{6}$/', $brand)) return '#ffffff';
    $lin = static function (int $v): float {
        $c = $v / 255;
        return $c <= 0.03928 ? $c / 12.92 : pow(($c + 0.055) / 1.055, 2.4);
    };
    $lum = 0.2126 * $lin(hexdec(substr($brand, 1, 2)))
         + 0.7152 * $lin(hexdec(substr($brand, 3, 2)))
         + 0.0722 * $lin(hexdec(substr($brand, 5, 2)));
    return (1.05 / ($lum + 0.05)) >= 4.5 ? '#ffffff' : '#1f1b16';
}

/** Email header logo from settings: full wordmark on its own when the
 *  admin chose it, else logo mark + organisation name. White tile so
 *  opaque logos stay legible on the brand band. */
function email_tpl_header_logo(string $product): string
{
    if (!function_exists('setting') || !function_exists('app_url')) {
        return email_tpl_e($product);
    }
    if (setting('header_logo_mode') === 'wordmark' && setting('logo_wordmark_name') !== '') {
        return '<img src="' . email_tpl_e(app_url() . '/index.php?page=logo_wordmark')
            . '" alt="' . email_tpl_e($product)
            . '" height="36" style="vertical-align:middle;background:#ffffff;border-radius:6px;padding:2px 6px;">';
    }
    $img = setting('logo_name') !== ''
        ? '<img src="' . email_tpl_e(app_url() . '/index.php?page=logo')
          . '" alt="" height="32" style="vertical-align:middle;margin-right:10px;background:#ffffff;border-radius:6px;padding:2px;">'
        : '';
    return $img . email_tpl_e($product);
}

/**
 * Branded HTML alternative part, comparable to the large platforms'
 * invite/completion mail: product band, heading, short paragraphs,
 * optional personal message from the sender, one primary button,
 * detail lines, legal footer. Table layout + inline styles only (mail
 * clients), every interpolated value escaped, URLs re-validated.
 * $paras and $details are plain strings; $message is multi-line plain
 * text from the sender.
 */
function email_tpl_html(array $in, string $heading, array $paras, string $ctaLabel, string $ctaUrl, array $details = [], string $message = '', string $messageFrom = ''): string
{
    $product = email_tpl_product($in);
    $brand = email_tpl_brand($in);
    $url = email_tpl_url($ctaUrl);
    $h = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<title>' . email_tpl_e($heading) . '</title></head>'
        . '<body style="margin:0;padding:0;background:#f4f6f8;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1c2733;">'
        . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6f8;padding:24px 12px;"><tr><td align="center">'
        . '<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #dfe6ee;border-radius:8px;overflow:hidden;">'
        . '<tr><td style="background:' . $brand . ';padding:16px 28px;color:' . email_tpl_on_brand($brand) . ';font-size:18px;font-weight:600;">'
        . email_tpl_header_logo($product)
        . '</td></tr>'
        . '<tr><td style="padding:28px;">'
        . '<h1 style="margin:0 0 16px;font-size:22px;line-height:1.3;color:#16283f;">' . email_tpl_e($heading) . '</h1>';
    foreach ($paras as $para) {
        if (trim((string) $para) === '') continue;
        $h .= '<p style="margin:0 0 14px;font-size:15px;line-height:1.55;">' . email_tpl_e($para) . '</p>';
    }
    $msg = trim(str_replace(["\r\n", "\r"], "\n", $message));
    if ($msg !== '') {
        $h .= '<div style="border-left:3px solid ' . $brand . ';background:#f7f9fb;padding:12px 16px;margin:0 0 18px;">'
            . ($messageFrom !== '' ? '<p style="margin:0 0 6px;font-size:13px;color:#50617a;">Message from ' . email_tpl_e($messageFrom) . ':</p>' : '')
            . '<p style="margin:0;font-size:15px;line-height:1.55;">'
            . str_replace("\n", '<br>', email_tpl_e(substr($msg, 0, 5000))) . '</p></div>';
    }
    if ($url !== '' && trim($ctaLabel) !== '') {
        $h .= '<table role="presentation" cellpadding="0" cellspacing="0" style="margin:6px 0 18px;"><tr>'
            . '<td style="background:' . $brand . ';border-radius:6px;">'
            . '<a href="' . email_tpl_e($url) . '" style="display:inline-block;padding:13px 28px;color:' . email_tpl_on_brand($brand) . ';font-size:16px;font-weight:600;text-decoration:none;">'
            . email_tpl_e($ctaLabel) . '</a></td></tr></table>'
            . '<p style="margin:0 0 14px;font-size:13px;line-height:1.5;color:#50617a;">If the button does not work, copy this link into your browser:<br>'
            . '<a href="' . email_tpl_e($url) . '" style="color:#4a5fc1;word-break:break-all;">' . email_tpl_e($url) . '</a></p>';
    }
    foreach ($details as $d) {
        if (trim((string) $d) === '') continue;
        $h .= '<p style="margin:0 0 8px;font-size:14px;line-height:1.5;color:#333f52;">' . email_tpl_e($d) . '</p>';
    }
    $foot = [];
    foreach (['terms_url' => 'Terms of Service', 'privacy_url' => 'Privacy Policy', 'contact_url' => 'Contact'] as $k => $label) {
        $u = email_tpl_url($in[$k] ?? '');
        if ($u !== '') $foot[] = '<a href="' . email_tpl_e($u) . '" style="color:#50617a;">' . $label . '</a>';
    }
    $support = email_tpl_email($in['support_email'] ?? '');
    if ($support === '' && function_exists('setting')) {
        $support = email_tpl_email(setting('support_email'));
    }
    $h .= '</td></tr><tr><td style="padding:16px 28px;border-top:1px solid #dfe6ee;font-size:12px;line-height:1.6;color:#50617a;">'
        . ($support !== '' ? 'Questions? Contact ' . email_tpl_e($support) . '.<br>' : '')
        . ($foot ? implode(' &middot; ', $foot) . '<br>' : '')
        . 'Sent by ' . email_tpl_e($product) . '.</td></tr>'
        . '</table></td></tr></table></body></html>';
    return $h;
}

/** Personal message block for the plain-text part (indented, cannot forge lines). */
function email_tpl_message_lines(array $in): array
{
    $msg = email_tpl_block($in['message'] ?? '');
    if ($msg === '') return [];
    $from = email_tpl_line($in['sender_name'] ?? '');
    return ['', ($from !== '' ? 'Message from ' . $from . ':' : 'Message from the sender:'), $msg];
}

/** Shared-address subject prefix, as subjectForSigner() in the original. */
function email_tpl_for_signer(string $subject, array $in): string
{
    $name = email_tpl_line($in['signer_name'] ?? '');
    return !empty($in['shared_address']) && $name !== ''
        ? 'For ' . $name . ': ' . $subject
        : $subject;
}

/* ------------------------------------------------------------------ */
/* Account / auth (no equivalent flow in app-v4 yet)                   */
/* ------------------------------------------------------------------ */

/** template: email_verification. Keys: name, url. To: the new user. */
function email_tpl_email_verification(array $in): array
{
    $p = email_tpl_product($in);
    return email_tpl_msg($in, "Verify your $p email", [
        'Hi ' . email_tpl_name($in, 'name') . ',',
        '',
        "Verify your email address to finish setting up your $p sender account:",
        email_tpl_url($in['url'] ?? ''),
        '',
        "If you didn't request this, you can ignore this email.",
    ]);
}

/** template: change_email_confirmation. Keys: name, new_email, url. To: new address. */
function email_tpl_change_email_confirmation(array $in): array
{
    $p = email_tpl_product($in);
    return email_tpl_msg($in, "Confirm your $p email change", [
        'Hi ' . email_tpl_name($in, 'name') . ',',
        '',
        "Confirm that you want to change your $p sender email to " . email_tpl_email($in['new_email'] ?? '') . ':',
        email_tpl_url($in['url'] ?? ''),
        '',
        "If you didn't request this, you can ignore this email.",
    ]);
}

/** template: password_reset. Keys: name, url. To: the user. */
function email_tpl_password_reset(array $in): array
{
    $p = email_tpl_product($in);
    return email_tpl_msg($in, "Reset your $p password", [
        'Hi ' . email_tpl_name($in, 'name') . ',',
        '',
        "Use the link below to reset your $p password:",
        email_tpl_url($in['url'] ?? ''),
        '',
        "If you didn't request this reset, you can ignore this email.",
    ]);
}

/**
 * template: account_closure_request. To: support address, reply_to: user.
 * Wire: api_gaps.php closure action (sends its own inline mail today).
 * Keys: name, email, user_id, submitted_at, export_days, export_ends_at,
 * purge_after_at, envelope_counts (string, one "- status: n" per line).
 */
function email_tpl_account_closure_request(array $in): array
{
    $p = email_tpl_product($in);
    $email = email_tpl_email($in['email'] ?? '');
    $m = email_tpl_msg($in, 'Account closure request — ' . email_tpl_line($in['name'] ?? ''), [
        "A sender requested account closure from the $p settings page.",
        '',
        'Sender: ' . email_tpl_line($in['name'] ?? '') . ' <' . $email . '>',
        'User ID: ' . email_tpl_line($in['user_id'] ?? ''),
        'Submitted at: ' . email_tpl_line($in['submitted_at'] ?? ''),
        'Export window: ' . max(0, min(3650, (int) ($in['export_days'] ?? 30))) . ' days',
        'Export window ends: ' . email_tpl_line($in['export_ends_at'] ?? ''),
        'Automatic purge eligible at: ' . email_tpl_line($in['purge_after_at'] ?? ''),
        '',
        'Envelope counts:',
        email_tpl_block($in['envelope_counts'] ?? '') ?: '  (not available)',
        '',
        'This request came through the guarded in-app danger-zone flow.',
    ], false);
    $m['reply_to'] = $email;
    return $m;
}

/**
 * template: signing_lock_alert. To: each admin.
 * Keys: name, email, attempts, product.
 */
function email_tpl_signing_lock_alert(array $in): array
{
    $p = email_tpl_product($in);
    $name = email_tpl_line($in['name'] ?? '');
    return email_tpl_msg($in, 'Signing locked for ' . $name, [
        $name . ' <' . email_tpl_email($in['email'] ?? '') . '> gave the wrong password '
            . max(1, min(100, (int) ($in['attempts'] ?? 5))) . " times in a row while signing on $p.",
        '',
        'Their account can no longer sign until an administrator unlocks it under Settings, People.',
        'If this was not them, someone may be trying to sign in their name. Check with them before unlocking.',
    ], false);
}

/**
 * template: contact_form. To: support address, reply_to: the visitor.
 * Wire: v3_pages.php contact action (sends inline mail today).
 * Keys: name, email, message.
 */
function email_tpl_contact_form(array $in): array
{
    $p = email_tpl_product($in);
    $email = email_tpl_email($in['email'] ?? '');
    $m = email_tpl_msg($in, 'Contact form: ' . $p, [
        'From ' . email_tpl_line($in['name'] ?? '') . ' <' . $email . '>',
        '',
        email_tpl_block($in['message'] ?? ''),
    ], false);
    $m['reply_to'] = $email;
    return $m;
}

/** template: test_email. Keys: product. To: the address being tested. */
function email_tpl_test_email(array $in): array
{
    return email_tpl_msg($in, 'Test email from ' . email_tpl_product($in), [
        'This is a test email from your signing site. Email is working.',
    ], false);
}

/* ------------------------------------------------------------------ */
/* Envelope lifecycle                                                  */
/* ------------------------------------------------------------------ */

/**
 * template: signing_invitation. To: the signer whose turn it is.
 * Wire: lib.php notify_signer() (sends its own inline mail today).
 * Keys: signer_name, sender_name, title, signing_url,
 * role ('signer'|'approver'), expires_on (display string, optional),
 * shared_address (bool), access_code_required (bool; the code itself
 * is never emailed), link_days (optional).
 */
function email_tpl_signing_invitation(array $in): array
{
    $p = email_tpl_product($in);
    $approver = ($in['role'] ?? 'signer') === 'approver';
    $verb = $approver ? 'approve' : 'sign';
    $title = email_tpl_line($in['title'] ?? '');
    $sender = email_tpl_line($in['sender_name'] ?? '') ?: 'The sender';
    $lines = [
        'Hi ' . email_tpl_name($in, 'signer_name') . ',',
        '',
        "$sender has asked you to $verb \"$title\" through $p.",
    ];
    $lines = array_merge($lines, email_tpl_message_lines($in));
    $lines[] = '';
    $lines[] = ($approver ? 'Review and approve or reject the document' : 'Review and sign the document') . ' here:';
    $lines[] = email_tpl_url($in['signing_url'] ?? '');
    if (!empty($in['shared_address'])) {
        $lines[] = '';
        $lines[] = 'This link is for ' . email_tpl_name($in, 'signer_name')
            . ' only. Anyone else who shares this email address gets their own link.';
    }
    if (!empty($in['access_code_required'])) {
        $lines[] = '';
        $lines[] = 'You will also need the access code the sender gave you separately.';
    }
    if (!empty($in['expires_on'])) {
        $lines[] = '';
        $lines[] = 'This request expires on ' . email_tpl_line($in['expires_on']) . '.';
    } elseif (!empty($in['link_days'])) {
        $lines[] = '';
        $lines[] = 'The link expires in ' . max(1, min(365, (int) $in['link_days'])) . ' days.';
    }
    $lines[] = '';
    $lines[] = "You do not need a $p account to $verb.";
    $custom = email_tpl_line($in['subject'] ?? '');
    $subject = $custom !== '' ? $custom : (($approver ? 'Please approve: ' : 'Please sign: ') . $title);
    $details = [];
    if (!empty($in['access_code_required'])) $details[] = 'You will also need the access code the sender gave you separately.';
    if (!empty($in['expires_on'])) $details[] = 'This request expires on ' . email_tpl_line($in['expires_on']) . '.';
    elseif (!empty($in['link_days'])) $details[] = 'The link expires in ' . max(1, min(365, (int) $in['link_days'])) . ' days.';
    $details[] = "You do not need a $p account to $verb.";
    $html = email_tpl_html($in,
        $approver ? 'Please approve this document' : 'Please sign this document',
        ['Hi ' . email_tpl_name($in, 'signer_name') . ',',
         "$sender has asked you to $verb \"$title\" through $p."],
        $approver ? 'Review and approve' : 'Review and sign',
        (string) ($in['signing_url'] ?? ''),
        $details,
        (string) ($in['message'] ?? ''), $sender);
    return email_tpl_msg($in, email_tpl_for_signer($subject, $in), $lines, true, $html);
}

/**
 * template: signing_code. To: the signer. Keys: signer_name, title,
 * code, expires_minutes (default 15, as in index.php OTP).
 * Wire: index.php OTP action (sends inline mail today).
 */
function email_tpl_signing_code(array $in): array
{
    $title = email_tpl_line($in['title'] ?? '');
    $code = substr(email_tpl_line($in['code'] ?? ''), 0, 32);
    $mins = max(1, min(1440, (int) ($in['expires_minutes'] ?? 15)));
    return email_tpl_msg($in, 'Your signing code: ' . $title, [
        'Hello ' . email_tpl_name($in, 'signer_name') . ',',
        '',
        "Your one-time code to sign \"$title\" is: $code",
        "It expires in $mins minutes.",
        '',
        'If you did not ask for this code, do not share it with anyone.',
    ]);
}

/**
 * template: manual_nudge / automatic_reminder (distinct wording; the
 * app currently re-sends the plain invitation for both).
 * Keys: automatic (bool), signer_name, sender_name, title, signing_url,
 * role ('signer'|'approver'), expires_on (display string, optional),
 * shared_address (bool).
 * Wire: index.php reminder/new_link action; cron.php reminder loop.
 */
function email_tpl_reminder(array $in): array
{
    $p = email_tpl_product($in);
    $approver = ($in['role'] ?? 'signer') === 'approver';
    $noun = $approver ? 'approval' : 'signature';
    $verb = $approver ? 'approve' : 'sign';
    $linkText = $approver ? 'Review and approve or reject the document' : 'Review and sign the document';
    $title = email_tpl_line($in['title'] ?? '');
    $sender = email_tpl_line($in['sender_name'] ?? '') ?: 'The sender';
    $automatic = !empty($in['automatic']);
    $subject = $automatic
        ? "Reminder: $sender is waiting for your $noun on \"$title\""
        : "$sender sent you a reminder to $verb \"$title\"";
    $lines = [
        'Hi ' . email_tpl_name($in, 'signer_name') . ',',
        '',
        $automatic
            ? "$sender is still waiting for your $noun on \"$title\", sent through $p."
            : "$sender sent you a reminder to $verb \"$title\" through $p.",
    ];
    $lines = array_merge($lines, email_tpl_message_lines($in));
    $lines[] = '';
    $lines[] = $linkText . ' here:';
    $lines[] = email_tpl_url($in['signing_url'] ?? '');
    if (!empty($in['shared_address'])) {
        $lines[] = '';
        $lines[] = 'This link is for ' . email_tpl_name($in, 'signer_name')
            . ' only. Anyone else who shares this email address gets their own link.';
    }
    if (!empty($in['access_code_required'])) {
        $lines[] = '';
        $lines[] = 'You will also need the access code the sender gave you separately.';
    }
    if (!empty($in['expires_on'])) {
        $lines[] = '';
        $lines[] = 'This request expires on ' . email_tpl_line($in['expires_on']) . '.';
    }
    $lines[] = '';
    $lines[] = "You do not need a $p account to $verb.";
    $lines[] = 'If you receive a newer invitation or reminder link, use the newest one.';
    $custom = email_tpl_line($in['subject'] ?? '');
    if ($custom !== '') $subject = 'Reminder: ' . $custom;
    $details = [];
    if (!empty($in['access_code_required'])) $details[] = 'You will also need the access code the sender gave you separately.';
    if (!empty($in['expires_on'])) $details[] = 'This request expires on ' . email_tpl_line($in['expires_on']) . '.';
    $details[] = "You do not need a $p account to $verb.";
    $details[] = 'If you receive a newer invitation or reminder link, use the newest one.';
    $html = email_tpl_html($in,
        $approver ? 'Reminder: approval requested' : 'Reminder: signature requested',
        ['Hi ' . email_tpl_name($in, 'signer_name') . ',',
         $automatic
            ? "$sender is still waiting for your $noun on \"$title\", sent through $p."
            : "$sender sent you a reminder to $verb \"$title\" through $p."],
        $approver ? 'Review and approve' : 'Review and sign',
        (string) ($in['signing_url'] ?? ''),
        $details,
        (string) ($in['message'] ?? ''), $sender);
    return email_tpl_msg($in, email_tpl_for_signer($subject, $in), $lines, true, $html);
}

/**
 * template: completion_notification, sender variant. To: envelope owner.
 * Wire: lib.php maybe_complete(). Keys: sender_name, title, envelope_url.
 */
function email_tpl_completion_sender(array $in): array
{
    $p = email_tpl_product($in);
    $title = email_tpl_line($in['title'] ?? '');
    $html = email_tpl_html($in, 'Fully signed',
        ['Hi ' . email_tpl_name($in, 'sender_name') . ',',
         "\"$title\" has been fully signed in $p. The final signed PDF and certificate are ready in your dashboard."],
        'Review the completed envelope', (string) ($in['envelope_url'] ?? ''));
    return email_tpl_msg($in, "\"$title\" is fully signed", [
        'Hi ' . email_tpl_name($in, 'sender_name') . ',',
        '',
        "\"$title\" has been fully signed in $p.",
        'The final signed PDF and certificate are ready in your dashboard.',
        '',
        'Review the completed envelope:',
        email_tpl_url($in['envelope_url'] ?? ''),
    ], true, $html);
}

/**
 * template: completion_notification, signer / copy-recipient variant.
 * To: each signer and copy recipient.
 * Keys: signer_name, sender_name, title, signed_url, certificate_url,
 * ttl_days (default 7, as in the original), copy_only (bool),
 * attached (bool; only true once send_mail supports attachments).
 */
function email_tpl_completion_signer(array $in): array
{
    $p = email_tpl_product($in);
    $title = email_tpl_line($in['title'] ?? '');
    $sender = email_tpl_line($in['sender_name'] ?? '') ?: 'The sender';
    $ttl = max(1, min(365, (int) ($in['ttl_days'] ?? 7)));
    $lines = [
        'Hi ' . email_tpl_name($in, 'signer_name') . ',',
        '',
        "\"$title\" from $sender has been fully signed in $p.",
    ];
    if (!empty($in['copy_only'])) {
        $lines[] = "$sender asked for you to receive a copy.";
    }
    $lines[] = !empty($in['attached'])
        ? 'The completed document and its certificate are attached. Keep them: they are your copy of the agreement.'
        : 'The completed document and its certificate are ready.';
    $lines[] = '';
    $lines[] = "Download links (available for $ttl days; an expired link offers to send a new one):";
    $lines[] = 'Signed PDF: ' . email_tpl_url($in['signed_url'] ?? '');
    $lines[] = 'Certificate: ' . email_tpl_url($in['certificate_url'] ?? '');
    $certUrl = email_tpl_url($in['certificate_url'] ?? '');
    $html = email_tpl_html($in, 'Fully signed',
        ['Hi ' . email_tpl_name($in, 'signer_name') . ',',
         "\"$title\" from $sender has been fully signed in $p."
            . (!empty($in['copy_only']) ? " $sender asked for you to receive a copy." : ''),
         'The completed document and its certificate are ready. Download and keep them: they are your copy of the agreement.'],
        'Download signed PDF', (string) ($in['signed_url'] ?? ''),
        array_filter([
            $certUrl !== '' ? 'Audit certificate: ' . $certUrl : '',
            "Download links are available for $ttl days; an expired link offers to send a new one.",
        ]));
    return email_tpl_msg($in, "\"$title\" is fully signed", $lines, true, $html);
}

/**
 * template: download_links. To: the signer whose link expired.
 * Keys: signer_name, title, signed_url (optional), certificate_url, ttl_days.
 */
function email_tpl_download_links(array $in): array
{
    $p = email_tpl_product($in);
    $title = email_tpl_line($in['title'] ?? '');
    $ttl = max(1, min(365, (int) ($in['ttl_days'] ?? 7)));
    $lines = [
        'Hi ' . email_tpl_name($in, 'signer_name') . ',',
        '',
        "Here are new download links for \"$title\" in $p. They work for $ttl days.",
        '',
    ];
    $signed = email_tpl_url($in['signed_url'] ?? '');
    if ($signed !== '') {
        $lines[] = 'Signed PDF: ' . $signed;
    }
    $lines[] = 'Certificate: ' . email_tpl_url($in['certificate_url'] ?? '');
    $lines[] = '';
    $lines[] = 'Download and keep the files: they are your copy of the record.';
    return email_tpl_msg($in, "New download links for \"$title\"", $lines);
}

/**
 * template: decline_notification. To: envelope owner.
 * Wire: index.php decline action.
 * Keys: sender_name, signer_name, signer_email, title, reason (optional),
 * rejected (bool, approver), envelope_url.
 */
function email_tpl_decline_notification(array $in): array
{
    $p = email_tpl_product($in);
    $title = email_tpl_line($in['title'] ?? '');
    $signer = email_tpl_line($in['signer_name'] ?? '');
    $verb = !empty($in['rejected']) ? 'rejected' : 'declined';
    $lines = [
        'Hi ' . email_tpl_name($in, 'sender_name') . ',',
        '',
        $signer . ' (' . email_tpl_email($in['signer_email'] ?? '') . ") $verb \"$title\" in $p.",
    ];
    $reason = email_tpl_block($in['reason'] ?? '');
    if ($reason !== '') {
        $lines[] = '';
        $lines[] = 'Reason provided:';
        $lines[] = $reason;
    }
    $lines[] = '';
    $lines[] = 'Review the envelope:';
    $lines[] = email_tpl_url($in['envelope_url'] ?? '');
    return email_tpl_msg($in, "\"$title\" was $verb by " . $signer, $lines);
}

/**
 * template: delegation_notice. To: envelope sender (and the original
 * signer, with audience='original'). Keys: title, from_name, from_email,
 * to_name, to_email, reason, envelope_url, audience, product, brand_color.
 * Never contains a signing link: the new signer gets the normal invite.
 */
function email_tpl_delegation_notice(array $in): array
{
    $p = email_tpl_product($in);
    $title = email_tpl_line($in['title'] ?? '');
    $from = email_tpl_line($in['from_name'] ?? '') . ' (' . email_tpl_email($in['from_email'] ?? '') . ')';
    $to = email_tpl_line($in['to_name'] ?? '') . ' (' . email_tpl_email($in['to_email'] ?? '') . ')';
    $original = ($in['audience'] ?? '') === 'original';
    $other = ($in['audience'] ?? '') === 'other';
    $lines = [
        'Hi ' . email_tpl_name($in, $original ? 'from_name' : ($other ? 'signer_name' : 'sender_name')) . ',',
        '',
        $original
            ? 'You assigned "' . $title . '" to ' . $to . '. Your signing link no longer works, and the new signer has been emailed their own link.'
            : ($other
                ? $from . ' assigned "' . $title . '" to ' . $to . ' in ' . $p . '. No action is needed from you; this is only so you know who will sign.'
                : $from . ' assigned "' . $title . '" to ' . $to . ' in ' . $p . '. The original signing link no longer works, and the new signer has been emailed their own link.'),
    ];
    $reason = email_tpl_block($in['reason'] ?? '');
    if ($reason !== '') {
        $lines[] = '';
        $lines[] = 'Reason provided:';
        $lines[] = $reason;
    }
    $url = email_tpl_url($in['envelope_url'] ?? '');
    if (!$original && !$other && $url !== '') {
        $lines[] = '';
        $lines[] = 'Review the envelope:';
        $lines[] = $url;
    }
    $html = email_tpl_html($in, '"' . $title . '" was assigned to someone else',
        array_values(array_filter([$lines[2], $reason !== '' ? 'Reason provided: ' . $reason : ''])),
        ($original || $other) ? '' : 'Review the envelope', ($original || $other) ? '' : $url,
        ['Assigned by: ' . $from, 'Assigned to: ' . $to]);
    return email_tpl_msg($in, '"' . $title . '" was assigned to ' . email_tpl_line($in['to_name'] ?? ''), $lines, true, $html);
}

/**
 * template: void_notification. To: every invited signer.
 * Keys: signer_name, sender_name, title, signer_signed (bool).
 */
function email_tpl_void_notification(array $in): array
{
    $p = email_tpl_product($in);
    $title = email_tpl_line($in['title'] ?? '');
    $sender = email_tpl_line($in['sender_name'] ?? '') ?: 'The sender';
    $outcome = !empty($in['signer_signed'])
        ? 'The signing process has been cancelled, so the document you signed will not be completed. No further action is needed.'
        : 'The signing process has been cancelled. No further action is needed.';
    return email_tpl_msg($in, "\"$title\" was cancelled by $sender", [
        'Hi ' . email_tpl_name($in, 'signer_name') . ',',
        '',
        "$sender cancelled \"$title\" in $p.",
        $outcome,
    ]);
}

/**
 * template: expiry_notice. To: envelope owner.
 * Wire: cron.php expiry step. Keys: owner_name, title, expires_on,
 * waiting_on (optional string), envelope_url (optional; omitted from
 * the body when empty/invalid rather than printing a broken link).
 */
function email_tpl_expiry_notice(array $in): array
{
    $title = email_tpl_line($in['title'] ?? '');
    $waiting = email_tpl_line($in['waiting_on'] ?? '');
    $lines = [
        'Hello ' . email_tpl_name($in, 'owner_name') . ',',
        '',
        "The deadline for \"$title\" passed on " . email_tpl_line($in['expires_on'] ?? '') . '.'
            . ($waiting !== '' ? " It was still waiting on $waiting." : '')
            . ' Nobody can sign it now.',
        '',
        'To give signers more time, open the envelope and set a new deadline, then send the waiting signers a fresh link. If the document is no longer needed, void it.',
    ];
    $url = email_tpl_url($in['envelope_url'] ?? '');
    if ($url !== '') {
        $lines[] = '';
        $lines[] = $url;
    }
    return email_tpl_msg($in, "\"$title\" expired before everyone signed", $lines);
}

/* ------------------------------------------------------------------ */
/* Retention / deletion                                                */
/* ------------------------------------------------------------------ */

/**
 * template: retention_notice. To: envelope owner, ~30 days before the
 * retention deletion. Keys: owner_name, title, delete_on (display
 * date), files_to_keep, envelope_url.
 */
function email_tpl_retention_notice(array $in): array
{
    $title = email_tpl_line($in['title'] ?? '');
    $deleteOn = email_tpl_line($in['delete_on'] ?? '');
    $lines = [
        'Hello ' . email_tpl_name($in, 'owner_name') . ',',
        '',
        'Your organization keeps finished documents for a set time. "' . $title
            . '" and its audit trail will be deleted on or after ' . $deleteOn . '.',
        '',
        'Download ' . (email_tpl_line($in['files_to_keep'] ?? '') ?: 'the signed PDF and its certificate')
            . ' now if you need to keep them.',
    ];
    $url = email_tpl_url($in['envelope_url'] ?? '');
    if ($url !== '') {
        $lines[] = '';
        $lines[] = $url;
    }
    return email_tpl_msg($in, "\"$title\" will be deleted on " . $deleteOn, $lines, false);
}

/**
 * template: deletion_notice (scheduled). To: envelope owner.
 * Keys: owner_name, title, delete_on, requested_by_email, files_to_keep,
 * envelope_url.
 */
function email_tpl_deletion_notice(array $in): array
{
    $title = email_tpl_line($in['title'] ?? '');
    $deleteOn = email_tpl_line($in['delete_on'] ?? '');
    $lines = [
        'Hello ' . email_tpl_name($in, 'owner_name') . ',',
        '',
        'An administrator of your organization (' . email_tpl_email($in['requested_by_email'] ?? '')
            . ') has scheduled "' . $title . '" and its audit trail to be deleted on or after '
            . $deleteOn . '.',
        '',
        'Download ' . (email_tpl_line($in['files_to_keep'] ?? '') ?: 'the signed PDF and its certificate')
            . ' before then if you need to keep them. If this is a mistake, ask an administrator: they can cancel it until that day.',
    ];
    $url = email_tpl_url($in['envelope_url'] ?? '');
    if ($url !== '') {
        $lines[] = '';
        $lines[] = $url;
    }
    return email_tpl_msg($in, "\"$title\" will be deleted on " . $deleteOn, $lines, false);
}

/**
 * template: deletion_notice (cancelled). To: envelope owner.
 * Keys: owner_name, title, cancelled_by_email, envelope_url.
 */
function email_tpl_deletion_cancelled(array $in): array
{
    $title = email_tpl_line($in['title'] ?? '');
    $lines = [
        'Hello ' . email_tpl_name($in, 'owner_name') . ',',
        '',
        'An administrator of your organization (' . email_tpl_email($in['cancelled_by_email'] ?? '')
            . ') has cancelled the deletion of "' . $title . '". It stays as it is.',
    ];
    $url = email_tpl_url($in['envelope_url'] ?? '');
    if ($url !== '') {
        $lines[] = '';
        $lines[] = $url;
    }
    return email_tpl_msg($in, "\"$title\" will not be deleted", $lines, false);
}
