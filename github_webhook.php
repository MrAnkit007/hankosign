<?php
declare(strict_types=1);
/**
 * GitHub release webhook endpoint.
 * Configure in GitHub: Payload URL https://your-site/github_webhook.php,
 * content type application/json, secret = github_update_webhook_secret
 * from config.php, event: Releases only.
 * A valid release/published event only MARKS an update available in
 * Settings — it never downloads or applies code. See docs/AUTO-UPDATE.md.
 */
require __DIR__ . '/lib.php';
require_once __DIR__ . '/github_update.php';

header('Content-Type: text/plain; charset=UTF-8');
header("Content-Security-Policy: default-src 'none'; sandbox");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    exit("Method not allowed\n");
}
$raw = file_get_contents('php://input', false, null, 0, 1048577);
if ($raw === false) $raw = '';
$headers = [
    'x-hub-signature-256' => (string)($_SERVER['HTTP_X_HUB_SIGNATURE_256'] ?? ''),
    'x-github-event' => (string)($_SERVER['HTTP_X_GITHUB_EVENT'] ?? ''),
];
[$status, $message] = gh_update_webhook($raw, $headers);
http_response_code($status);
echo $message . "\n";
