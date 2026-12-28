<?php
declare(strict_types=1);

/**
 * HankoSign inline SVG icons — hand-drawn 24x24 stroke icons in the
 * open-source (Lucide/Feather) style: stroke="currentColor", fill="none",
 * stroke-width 1.5, round caps/joins. No emoji, no icon font, no external
 * request, so they work on shared hosting and inherit link/button colour
 * in both light and dark themes.
 *
 * Usage:  echo icon('home');                 // decorative, aria-hidden
 *         echo icon('search', 'sd-icon');    // extra class
 *         echo icon('trash');                // inside a labelled button/link
 * Always pair an icon-only control with aria-label + title on the control
 * itself; the SVG is aria-hidden and focusable="false" on purpose.
 * Unknown names return '' (never throw, never emit a broken glyph).
 */
function icon(string $name, string $class = 'sd-icon'): string
{
    // Inner SVG geometry only; the wrapper below is shared by every icon.
    static $paths = [
        // House: roof + walls + door.
        'home'     => '<path d="M4 11.5 12 4l8 7.5"/><path d="M6 10v9h12v-9"/><path d="M10 19v-5h4v5"/>',
        'plus'     => '<path d="M12 5v14M5 12h14"/>',
        // Template: stacked pages with a folded corner.
        'template' => '<path d="M8 3h7l4 4v13a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Z"/><path d="M15 3v4h4"/><path d="M4 7v13a1 1 0 0 0 1 1h1"/>',
        'check'    => '<path d="m4.5 12.5 5 5 10-11"/>',
        // Settings: cog — circle plus eight spokes.
        'settings' => '<circle cx="12" cy="12" r="3.2"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1"/>',
        // Users (people list): two heads, two shoulders.
        'users'    => '<circle cx="9" cy="8.5" r="3.5"/><path d="M3 20c.6-3.2 2.9-5 6-5s5.4 1.8 6 5"/><path d="M15.5 5.6a3.5 3.5 0 0 1 0 5.9M17.8 15.4c1.8.7 2.9 2.2 3.2 4.6"/>',
        // Team: one group outline (shield of people) — distinct from users.
        'team'     => '<circle cx="12" cy="8" r="3.5"/><path d="M5.5 20c.7-3.6 3.2-5.5 6.5-5.5s5.8 1.9 6.5 5.5"/><path d="M4 4.5A9 9 0 0 1 12 3a9 9 0 0 1 8 1.5"/>',
        // Webhook: two nodes joined by a hook.
        'webhook'  => '<circle cx="6" cy="6" r="2.6"/><circle cx="18" cy="6" r="2.6"/><circle cx="12" cy="18" r="2.6"/><path d="M8.3 7.3 10.6 15M15.7 7.3 13.4 15M8.6 6h6.8"/>',
        'shield'   => '<path d="M12 3 5 5.8v5.4c0 4.6 2.9 7.7 7 9.3 4.1-1.6 7-4.7 7-9.3V5.8Z"/><path d="m9 11.8 2.2 2.2L15.4 9.8"/>',
        'key'      => '<circle cx="8" cy="15.5" r="4.5"/><path d="m11.3 12.2 8.2-8.2M16.5 7l3 3M13.8 9.7l2.4 2.4"/>',
        'download' => '<path d="M12 4v11M7 11l5 5 5-5"/><path d="M4 20h16"/>',
        'search'   => '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>',
        'sun'      => '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2.5M12 19v2.5M2.5 12H5M19 12h2.5M5 5l1.8 1.8M17.2 17.2 19 19M19 5l-1.8 1.8M6.8 17.2 5 19"/>',
        'moon'     => '<path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5Z"/>',
        // Document: page with folded corner and text lines.
        'document' => '<path d="M7 3h7l4 4v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Z"/><path d="M14 3v4h4"/><path d="M9 12h6M9 16h6"/>',
        // Pen (sign / edit): nib diagonal with a baseline.
        'pen'      => '<path d="m14.5 4.5 5 5L8 21H3v-5Z"/><path d="m12.5 6.5 5 5"/><path d="M14 21h7"/>',
        'eye'      => '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>',
        'trash'    => '<path d="M4 7h16M9.5 7V4.5h5V7M6 7l1 13h10l1-13"/><path d="M10 11v6M14 11v6"/>',
        'mail'     => '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="m3.5 7 8.5 6 8.5-6"/>',
        'chevron'  => '<path d="m6 9 6 6 6-6"/>',
        'menu'     => '<path d="M4 6h16M4 12h16M4 18h16"/>',
        'close'    => '<path d="M6 6l12 12M18 6 6 18"/>',
        // Alert triangle for checklist warnings.
        'alert'    => '<path d="M12 4 2.8 20h18.4Z"/><path d="M12 10v4.5"/><path d="M12 17.4h.01"/>',
        'arrow-left'  => '<path d="M20 12H4"/><path d="m10 6-6 6 6 6"/>',
        'arrow-right' => '<path d="M4 12h16"/><path d="m14 6 6 6-6 6"/>',
        'minus'    => '<path d="M5 12h14"/>',
        'fit'      => '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
        'keyboard' => '<rect x="2.5" y="6" width="19" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M6 14h.01M18 14h.01M9 14h6"/>',
        'copy'     => '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
        'undo'     => '<path d="M8 5 4 9l4 4"/><path d="M4 9h10a6 6 0 0 1 0 12h-3"/>',
        'redo'     => '<path d="m16 5 4 4-4 4"/><path d="M20 9H10a6 6 0 0 0 0 12h3"/>',
        'assign'   => '<circle cx="9" cy="8" r="3.5"/><path d="M3 20c.6-3.2 2.9-5 6-5 1.2 0 2.3.3 3.2.8"/><path d="M15 15h6M18 12.5 20.5 15 18 17.5"/>',
        'phone'    => '<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/>',
        'help'     => '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5A2.5 2.5 0 1 1 12 12.5V14"/><path d="M12 17.5h.01"/>',
        'clock'    => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
        'check-circle' => '<circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.5 2.5 4.5-5.5"/>',
        'x-circle' => '<circle cx="12" cy="12" r="9"/><path d="m9.5 9.5 5 5M14.5 9.5l-5 5"/>',
        'message'  => '<path d="M4 5h16v11H9l-5 4Z"/><path d="M8 9.5h8M8 12.5h5"/>',
        'lock'     => '<rect x="5" y="10.5" width="14" height="9.5" rx="2"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"/><path d="M12 14.5v2"/>',
    ];

    if (!isset($paths[$name])) {
        return '';
    }
    $cls = htmlspecialchars($class, ENT_QUOTES, 'UTF-8');
    // width/height attributes: without them an SVG with no CSS renders at
    // the replaced-element default (300x150), e.g. if theme.css 404s.
    return '<svg class="' . $cls . '" width="24" height="24" viewBox="0 0 24 24" fill="none"'
        . ' stroke="currentColor" stroke-width="1.5" stroke-linecap="round"'
        . ' stroke-linejoin="round" aria-hidden="true" focusable="false">'
        . $paths[$name] . '</svg>';
}

/** Names available, for pickers/tests. Keep in sync with icon() above. */
function icon_names(): array
{
    return ['home', 'plus', 'template', 'check', 'settings', 'users', 'team',
        'webhook', 'shield', 'key', 'download', 'search', 'sun', 'moon',
        'document', 'pen', 'eye', 'trash', 'mail', 'chevron', 'menu', 'close', 'alert',
        'arrow-left', 'arrow-right', 'minus', 'fit', 'assign', 'keyboard', 'copy', 'undo', 'redo', 'phone', 'help',
        'clock', 'check-circle', 'x-circle', 'message', 'lock'];
}
