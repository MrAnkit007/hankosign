<?php
declare(strict_types=1);
/**
 * Mock tests for the Brevo HTTP API mailer in lib.php.
 * Run: php tests/swarm-v6/test_brevo_mailer.php (exit 0 = all pass)
 * No network: payload construction and error scrubbing only; the HTTP
 * send path is covered with an injected transport in
 * test_service_tests.php (v6_test_brevo).
 */
require_once __DIR__ . '/../../lib.php';

$PASS = 0; $FAIL = 0; $FAILURES = [];
function ok(bool $cond, string $name): void
{
    global $PASS, $FAIL, $FAILURES;
    if ($cond) { $PASS++; echo "PASS $name\n"; }
    else { $FAIL++; $FAILURES[] = $name; echo "FAIL $name\n"; }
}

$cfg = ['mail_from' => 'sign@example.com', 'brevo_api_key' => 'xkeysib-test-secret'];
$payload = brevo_payload($cfg, 'signer@example.com', 'Please sign', "Hello\nSign here", [
    'html' => '<p>Hello</p>',
    'from_name' => 'HankoSign',
    'to_name' => 'Signer One',
    'reply_to' => 'sender@example.com',
    'cc' => [['email' => 'cc@example.com', 'name' => 'Copy Cat'], 'cc@example.com'],
    'bcc' => 'audit@example.com; second@example.com',
    'attachments' => [['filename' => 'signed.pdf', 'bytes' => "%PDF-test"]],
]);
ok(is_array($payload), 'payload builds');
ok(($payload['sender'] ?? null) === ['email' => 'sign@example.com', 'name' => 'HankoSign'], 'sender email+name');
ok(($payload['to'] ?? null) === [['email' => 'signer@example.com', 'name' => 'Signer One']], 'to email+name');
ok(($payload['subject'] ?? '') === 'Please sign'
   && ($payload['textContent'] ?? '') === "Hello\nSign here"
   && ($payload['htmlContent'] ?? '') === '<p>Hello</p>', 'subject/text/html');
ok(($payload['replyTo'] ?? null) === ['email' => 'sender@example.com'], 'replyTo');
ok(($payload['cc'] ?? null) === [['email' => 'cc@example.com', 'name' => 'Copy Cat']], 'cc deduped with name');
ok(($payload['bcc'] ?? null) === [['email' => 'audit@example.com'], ['email' => 'second@example.com']], 'bcc string list');
ok(($payload['attachment'][0]['name'] ?? '') === 'signed.pdf'
   && base64_decode((string)($payload['attachment'][0]['content'] ?? ''), true) === '%PDF-test', 'attachment base64');

$minimal = brevo_payload($cfg, 'a@example.com', 'Hi', 'Body', ['from_name' => 'HankoSign']);
ok(is_array($minimal) && !isset($minimal['cc'], $minimal['bcc'], $minimal['htmlContent'],
   $minimal['replyTo'], $minimal['attachment']), 'optional fields omitted when empty');

ok(brevo_payload($cfg, 'not-an-email', 'Hi', 'Body') === null, 'invalid to rejected');
ok(brevo_payload(['mail_from' => 'bad'], 'a@example.com', 'Hi', 'Body') === null, 'invalid sender rejected');
ok(brevo_payload($cfg, 'a@example.com', 'Hi', 'Body', ['cc' => ['nope']]) === null, 'invalid cc rejected');
ok(brevo_payload($cfg, 'a@example.com', 'Hi', 'Body',
    ['attachments' => [['filename' => 'x.pdf', 'bytes' => '']]]) === null, 'empty attachment rejected');

$detail = brevo_error_detail('failed api-key: xkeysib-test-secret and xkeysib-test-secret again', 'xkeysib-test-secret');
ok(!str_contains($detail, 'xkeysib-test-secret') && str_contains($detail, '[masked]'), 'error detail masks key');

// Transport precedence is structural: Brevo before SMTP in send_mail(),
// and the attachment path routes to Brevo before SMTP/mail().
$lib = (string)file_get_contents(__DIR__ . '/../../lib.php');
$brevoPos = strpos($lib, "if (!empty(\$c['brevo_api_key'])) return brevo_send");
$smtpPos = strpos($lib, "if (!empty(\$c['smtp_host'])) return smtp_send");
ok($brevoPos !== false && $smtpPos !== false && $brevoPos < $smtpPos, 'send_mail prefers Brevo over SMTP');
ok(str_contains($lib, "'https://api.brevo.com/v3/smtp/email'")
   && str_contains($lib, "'api-key' => \$apiKey"), 'fixed Brevo endpoint + api-key header');
$phase3 = (string)file_get_contents(__DIR__ . '/../../phase3_attach_email.php');
ok(str_contains($phase3, "function_exists('brevo_send')")
   && strpos($phase3, 'brevo_send($to, $subject, $body, $brevoOpts)')
      < strpos($phase3, "p3_smtp_send_mime(\$to"), 'attachment mail routes to Brevo first');
$sample = (string)file_get_contents(__DIR__ . '/../../config.sample.php');
ok(str_contains($sample, "'brevo_api_key' => ''"), 'config sample has empty brevo_api_key');

echo "\n$PASS passed, $FAIL failed\n";
if ($FAILURES) echo 'Failed: ' . implode('; ', $FAILURES) . "\n";
exit($FAIL === 0 ? 0 : 1);
