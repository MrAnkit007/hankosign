<?php
declare(strict_types=1);

/**
 * HankoSign — LOCAL MOCK OpenID Provider. TEST ONLY. NEVER DEPLOY.
 *
 * A minimal but protocol-faithful OIDC provider used by test-oidc.php to
 * exercise oidc.php end to end without real Google/Entra/Okta credentials:
 *
 *   GET  /.well-known/openid-configuration   discovery document
 *   GET  /jwks                               RSA public key (JWK, kid=mock-key-1)
 *   GET  /authorize                          immediately "logs in" a mock user
 *                                            and 302-redirects with a code
 *   POST /token                              code + PKCE verifier -> RS256 id_token
 *   GET  /userinfo                           Bearer access token -> claims
 *
 * Run it as a router script with PHP's built-in server:
 *
 *   php -S 127.0.0.1:8911 mock-idp.php
 *
 * State (generated RSA keypair, outstanding codes, access tokens) lives in a
 * JSON file under the system temp dir, keyed by port, because the built-in
 * server handles each request in a fresh script run. The private key in
 * that file is a throwaway test key.
 *
 * Registered client (override via environment):
 *   MOCK_IDP_CLIENT_ID      default "hankosign-test-client"
 *   MOCK_IDP_CLIENT_SECRET  default "hankosign-test-secret"
 *   MOCK_IDP_REDIRECT_URI   default: any loopback http redirect URI
 *
 * Test hooks (authorize query params, all optional — a real IdP would never
 * accept these, which is exactly why this file must not be deployed):
 *   mock_email=...            email claim        (default alice@example.com)
 *   mock_name=...             name claim         (default "Alice Example")
 *   mock_sub=...              subject            (default "mock-user-1")
 *   mock_email_verified=0|1   email_verified     (default 1)
 *   mock_email_in_id_token=0  omit email/name from id_token (forces the
 *                             client's UserInfo fallback)
 *   mock_aud=...              override id_token aud  (wrong-aud test)
 *   mock_nonce=...            override id_token nonce (wrong-nonce test)
 */

if (PHP_SAPI === 'cli' && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__
    && getenv('MOCK_IDP_ROUTER') !== '1') {
    // Direct CLI run without -S: explain, don't pretend to serve.
    fwrite(STDOUT, "Mock OIDC provider (test only). Start it with:\n"
        . "  php -S 127.0.0.1:8911 " . __FILE__ . "\n"
        . "or simply run: php test-oidc.php  (it starts and stops the mock itself)\n");
    exit(0);
}

const MOCK_KID = 'mock-key-1';

function mock_client_id(): string
{
    return getenv('MOCK_IDP_CLIENT_ID') ?: 'hankosign-test-client';
}
function mock_client_secret(): string
{
    return getenv('MOCK_IDP_CLIENT_SECRET') ?: 'hankosign-test-secret';
}
function mock_issuer(): string
{
    $host = (string)($_SERVER['HTTP_HOST'] ?? '127.0.0.1');
    return 'http://' . $host;
}
function mock_state_path(): string
{
    $port = (string)($_SERVER['SERVER_PORT'] ?? '0');
    return sys_get_temp_dir() . '/hankosign-mock-idp-' . $port . '.json';
}

/**
 * Load-modify-save the state file under an exclusive lock.
 * The callback receives the state by reference and returns the response.
 */
function mock_with_state(callable $fn): mixed
{
    $path = mock_state_path();
    $fp = fopen($path, 'c+');
    if ($fp === false) {
        throw new RuntimeException("Cannot open mock IdP state file $path");
    }
    try {
        flock($fp, LOCK_EX);
        $raw = stream_get_contents($fp);
        $state = ($raw !== false && $raw !== '') ? json_decode($raw, true) : null;
        if (!is_array($state) || empty($state['private_key_pem'])) {
            $state = mock_fresh_state();
        }
        $result = $fn($state);
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, (string)json_encode($state));
        fflush($fp);
        @chmod($path, 0600);
        flock($fp, LOCK_UN);
        return $result;
    } finally {
        fclose($fp);
    }
}

function mock_fresh_state(): array
{
    $key = openssl_pkey_new([
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    if ($key === false) {
        throw new RuntimeException('openssl_pkey_new failed: ' . (string)openssl_error_string());
    }
    openssl_pkey_export($key, $pem);
    $details = openssl_pkey_get_details($key);
    return [
        'private_key_pem' => $pem,
        'n' => mock_b64url($details['rsa']['n']),
        'e' => mock_b64url($details['rsa']['e']),
        'codes' => [],   // code => record
        'tokens' => [],  // access_token => claims
    ];
}

function mock_b64url(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

function mock_json(mixed $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode($data);
}

function mock_error(string $error, string $description, int $status = 400): void
{
    mock_json(['error' => $error, 'error_description' => $description], $status);
}

function mock_redirect_uri_allowed(string $uri): bool
{
    $registered = getenv('MOCK_IDP_REDIRECT_URI');
    if ($registered) {
        return hash_equals($registered, $uri);
    }
    $host = strtolower((string)parse_url($uri, PHP_URL_HOST));
    $scheme = strtolower((string)parse_url($uri, PHP_URL_SCHEME));
    return $scheme === 'http' && in_array($host, ['127.0.0.1', 'localhost', '::1'], true);
}

$path = (string)parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
$method = (string)($_SERVER['REQUEST_METHOD'] ?? 'GET');
$issuer = mock_issuer();

try {
    if ($path === '/.well-known/openid-configuration') {
        mock_json([
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer . '/authorize',
            'token_endpoint' => $issuer . '/token',
            'userinfo_endpoint' => $issuer . '/userinfo',
            'jwks_uri' => $issuer . '/jwks',
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'scopes_supported' => ['openid', 'email', 'profile'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
            'code_challenge_methods_supported' => ['S256'],
            'claims_supported' => ['sub', 'iss', 'aud', 'exp', 'iat', 'nonce', 'email', 'email_verified', 'name'],
        ]);
        exit;
    }

    if ($path === '/jwks') {
        $jwks = mock_with_state(static fn (array &$state) => [
            'keys' => [[
                'kty' => 'RSA',
                'use' => 'sig',
                'alg' => 'RS256',
                'kid' => MOCK_KID,
                'n' => $state['n'],
                'e' => $state['e'],
            ]],
        ]);
        mock_json($jwks);
        exit;
    }

    if ($path === '/authorize') {
        $q = $_GET;
        $redirectUri = (string)($q['redirect_uri'] ?? '');
        // Never redirect errors to an unvalidated URI (open-redirector).
        if (($q['client_id'] ?? '') !== mock_client_id()) {
            mock_error('invalid_client', 'Unknown client_id.');
            exit;
        }
        if ($redirectUri === '' || !mock_redirect_uri_allowed($redirectUri)) {
            mock_error('invalid_request', 'redirect_uri is not registered for this client.');
            exit;
        }
        $stateParam = (string)($q['state'] ?? '');
        $fail = static function (string $error, string $desc) use ($redirectUri, $stateParam): void {
            $sep = str_contains($redirectUri, '?') ? '&' : '?';
            header('Location: ' . $redirectUri . $sep . http_build_query([
                'error' => $error, 'error_description' => $desc, 'state' => $stateParam,
            ]));
            exit;
        };
        if (($q['response_type'] ?? '') !== 'code') {
            $fail('unsupported_response_type', 'Only response_type=code is supported.');
        }
        if (!preg_match('/(^|\s)openid(\s|$)/', (string)($q['scope'] ?? ''))) {
            $fail('invalid_scope', 'The openid scope is required.');
        }
        if ($stateParam === '' || empty($q['nonce'])) {
            $fail('invalid_request', 'state and nonce are required by this mock.');
        }
        if (empty($q['code_challenge']) || ($q['code_challenge_method'] ?? '') !== 'S256') {
            $fail('invalid_request', 'PKCE with code_challenge_method=S256 is required.');
        }

        $code = mock_b64url(random_bytes(32));
        mock_with_state(static function (array &$state) use ($code, $q, $redirectUri): void {
            // Prune expired codes so the state file stays small.
            foreach ($state['codes'] as $c => $rec) {
                if (($rec['expires'] ?? 0) < time()) {
                    unset($state['codes'][$c]);
                }
            }
            $state['codes'][$code] = [
                'client_id' => mock_client_id(),
                'redirect_uri' => $redirectUri,
                'nonce' => (string)$q['nonce'],
                'code_challenge' => (string)$q['code_challenge'],
                'expires' => time() + 300,
                'user' => [
                    'sub' => (string)($q['mock_sub'] ?? 'mock-user-1'),
                    'email' => (string)($q['mock_email'] ?? 'alice@example.com'),
                    'email_verified' => ($q['mock_email_verified'] ?? '1') !== '0',
                    'name' => (string)($q['mock_name'] ?? 'Alice Example'),
                ],
                'email_in_id_token' => ($q['mock_email_in_id_token'] ?? '1') !== '0',
                'aud_override' => isset($q['mock_aud']) ? (string)$q['mock_aud'] : null,
                'nonce_override' => isset($q['mock_nonce']) ? (string)$q['mock_nonce'] : null,
            ];
        });
        $sep = str_contains($redirectUri, '?') ? '&' : '?';
        header('Location: ' . $redirectUri . $sep . http_build_query([
            'code' => $code, 'state' => $stateParam,
        ]));
        exit;
    }

    if ($path === '/token') {
        if ($method !== 'POST') {
            mock_error('invalid_request', 'Token endpoint requires POST.', 405);
            exit;
        }
        // Client authentication: Basic or POST body.
        $clientId = '';
        $clientSecret = '';
        $auth = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? '');
        if (str_starts_with($auth, 'Basic ')) {
            $decoded = base64_decode(substr($auth, 6), true);
            if ($decoded !== false && str_contains($decoded, ':')) {
                [$clientId, $clientSecret] = explode(':', $decoded, 2);
                $clientId = urldecode($clientId);
                $clientSecret = urldecode($clientSecret);
            }
        } else {
            $clientId = (string)($_POST['client_id'] ?? '');
            $clientSecret = (string)($_POST['client_secret'] ?? '');
        }
        if (!hash_equals(mock_client_id(), $clientId) || !hash_equals(mock_client_secret(), $clientSecret)) {
            header('WWW-Authenticate: Basic realm="mock-idp"');
            mock_error('invalid_client', 'Client authentication failed.', 401);
            exit;
        }
        if (($_POST['grant_type'] ?? '') !== 'authorization_code') {
            mock_error('unsupported_grant_type', 'Only authorization_code is supported.');
            exit;
        }
        $code = (string)($_POST['code'] ?? '');
        $verifier = (string)($_POST['code_verifier'] ?? '');

        $result = mock_with_state(static function (array &$state) use ($code, $verifier, $issuer) {
            $rec = $state['codes'][$code] ?? null;
            if ($rec === null) {
                return ['error' => ['invalid_grant', 'Unknown or already-used authorization code.']];
            }
            unset($state['codes'][$code]); // single-use, even on later failure
            if (($rec['expires'] ?? 0) < time()) {
                return ['error' => ['invalid_grant', 'Authorization code has expired.']];
            }
            if (!hash_equals((string)$rec['redirect_uri'], (string)($_POST['redirect_uri'] ?? ''))) {
                return ['error' => ['invalid_grant', 'redirect_uri does not match the authorize request.']];
            }
            $challenge = mock_b64url(hash('sha256', $verifier, true));
            if ($verifier === '' || !hash_equals((string)$rec['code_challenge'], $challenge)) {
                return ['error' => ['invalid_grant', 'PKCE code_verifier does not match code_challenge.']];
            }

            $now = time();
            $claims = [
                'iss' => $issuer,
                'sub' => $rec['user']['sub'],
                'aud' => $rec['aud_override'] ?? mock_client_id(),
                'exp' => $now + 600,
                'iat' => $now,
                'auth_time' => $now,
                'nonce' => $rec['nonce_override'] ?? $rec['nonce'],
            ];
            if ($rec['email_in_id_token']) {
                $claims['email'] = $rec['user']['email'];
                $claims['email_verified'] = $rec['user']['email_verified'];
                $claims['name'] = $rec['user']['name'];
            }
            $header = ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => MOCK_KID];
            $signingInput = mock_b64url((string)json_encode($header)) . '.' . mock_b64url((string)json_encode($claims));
            $signature = '';
            $signed = openssl_sign($signingInput, $signature, $state['private_key_pem'], OPENSSL_ALGO_SHA256);
            if (!$signed) {
                return ['error' => ['server_error', 'Mock IdP failed to sign id_token.']];
            }
            $accessToken = mock_b64url(random_bytes(32));
            $state['tokens'][$accessToken] = [
                'sub' => $rec['user']['sub'],
                'email' => $rec['user']['email'],
                'email_verified' => $rec['user']['email_verified'],
                'name' => $rec['user']['name'],
                'expires' => $now + 3600,
            ];
            return ['tokens' => [
                'access_token' => $accessToken,
                'token_type' => 'Bearer',
                'expires_in' => 3600,
                'scope' => 'openid email profile',
                'id_token' => $signingInput . '.' . mock_b64url($signature),
            ]];
        });

        if (isset($result['error'])) {
            mock_error($result['error'][0], $result['error'][1]);
            exit;
        }
        mock_json($result['tokens']);
        exit;
    }

    if ($path === '/userinfo') {
        $auth = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? '');
        if (!str_starts_with($auth, 'Bearer ')) {
            mock_error('invalid_token', 'Bearer access token required.', 401);
            exit;
        }
        $token = substr($auth, 7);
        $claims = mock_with_state(static function (array &$state) use ($token) {
            $rec = $state['tokens'][$token] ?? null;
            if ($rec === null || ($rec['expires'] ?? 0) < time()) {
                return null;
            }
            unset($rec['expires']);
            return $rec;
        });
        if ($claims === null) {
            mock_error('invalid_token', 'Access token is unknown or expired.', 401);
            exit;
        }
        mock_json($claims);
        exit;
    }

    mock_error('not_found', "No mock IdP endpoint at $path", 404);
} catch (Throwable $ex) {
    mock_error('server_error', $ex->getMessage(), 500);
}
