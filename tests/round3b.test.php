<?php
declare(strict_types=1);
/* Round 3B: Inter bundle, .htaccess compression/cache, webhook audit
   redaction + event_id, full-request idempotency hash (static checks;
   behaviour is proven by the integration fixture run).
   Run: php tests/round3b.test.php */
$root = dirname(__DIR__);
$pass = 0; $fail = 0;
function check(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name\n"; }
}

/* Inter */
$font = $root . '/fonts/inter-variable.woff2';
check('inter variable woff2 bundled', is_file($font));
check('inter subset under 80 KB', is_file($font) && filesize($font) < 81920);
check('inter woff2 magic', is_file($font)
    && file_get_contents($font, false, null, 0, 4) === 'wOF2');
$ofl = (string)@file_get_contents($root . '/fonts/OFL-inter.txt');
check('OFL licence shipped with font',
    str_contains($ofl, 'SIL OPEN FONT LICENSE') && str_contains($ofl, 'Inter Project Authors'));
$css = (string)@file_get_contents($root . '/assets/inter.css');
check('inter.css @font-face swap + variable range',
    str_contains($css, '@font-face') && str_contains($css, 'font-display: swap')
    && str_contains($css, 'font-weight: 100 900')
    && str_contains($css, '../fonts/inter-variable.woff2'));
check('inter.css latin unicode-range only', str_contains($css, 'unicode-range: U+0000-00FF'));
$theme = (string)file_get_contents($root . '/theme.css');
check('theme font stack Inter-first with system fallback',
    str_contains($theme, '--font:Inter,system-ui'));

/* .htaccess performance + safety */
$ht = (string)file_get_contents($root . '/.htaccess');
check('mod_deflate guarded', str_contains($ht, '<IfModule mod_deflate.c>')
    && str_contains($ht, 'AddOutputFilterByType DEFLATE'));
check('deflate excludes compressed formats',
    str_contains($ht, 'no-gzip') && str_contains($ht, 'woff2'));
check('static cache covers css/fonts/images',
    str_contains($ht, '(css|woff2|woff|ttf|png|jpe?g|gif|webp|svg|ico)'));
check('php responses still no-store',
    str_contains($ht, 'Cache-Control "no-store, private"'));
$htCode = implode("\n", array_filter(explode("\n", $ht), fn($l) => !str_starts_with(ltrim($l), '#')));
check('no immutable on unversioned filenames', !str_contains($htCode, 'immutable'));
check('security headers retained',
    str_contains($ht, 'X-Content-Type-Options') && str_contains($ht, 'Referrer-Policy "no-referrer"')
    && str_contains($ht, 'Strict-Transport-Security'));
check('balanced IfModule/FilesMatch blocks',
    substr_count($htCode, '<IfModule') === substr_count($htCode, '</IfModule>')
    && substr_count($htCode, '<FilesMatch') === substr_count($htCode, '</FilesMatch>'));

/* Webhook redaction + event_id */
$lib = (string)file_get_contents($root . '/lib.php');
check('webhook_url_label helper exists', str_contains($lib, 'function webhook_url_label('));
check('webhook audit uses host-only label',
    substr_count($lib, "webhook_url_label((string)\$d['url'])") === 2);
check('webhook payload carries event_id',
    str_contains($lib, "'event_id'=>'evt_'.bin2hex(random_bytes(16))"));
check('webhook event id header sent', str_contains($lib, 'X-Webhook-Event-Id:'));
$gaps = (string)file_get_contents($root . '/api_gaps.php');
check('gap webhook audit uses host-only label',
    substr_count($gaps, 'webhook_url_label(') === 4);
check('gap webhook test payload carries event_id',
    str_contains($gaps, "'event_id' => 'evt_'"));

/* Idempotency full-request hash + release */
$api = (string)file_get_contents($root . '/api.php');
check('create idempotency hashes whole POST + files',
    str_contains($api, 'json_encode($idemPost)') && str_contains($api, "hash_file('sha256',\$idemTmp)"));
check('create claim released on validation failure',
    str_contains($api, "\$GLOBALS['api_idem_release']=[(int)\$apiKey['id'],\$idemKey]"));
check('release cancelled at point of no return',
    str_contains($api, "point of no return"));

/* Generic product: no fixture org hardcoded in owned files */
foreach (['lib.php', 'guards.php', 'api.php', 'api_gaps.php', '.htaccess', 'assets/inter.css'] as $f) {
    check("$f has no hardcoded fixture org",
        !str_contains(strtolower((string)file_get_contents($root . '/' . $f)), 'sunrise'));
}

echo "round3b: $pass passed, $fail failed\n";
exit($fail ? 1 : 0);
