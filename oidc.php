<?php
declare(strict_types=1);

/**
 * HankoSign — generic OpenID Connect client (authorization code + PKCE).
 *
 * Pure PHP 8.1+, no Composer packages. Uses cURL when the extension is
 * present and PHP streams otherwise (many shared hosts disable one or the
 * other). Requires only openssl + json, which are effectively universal.
 *
 * What this implements (OpenID Connect Core 1.0, the subset a relying party
 * needs for "Sign in with Google / Microsoft Entra ID / Okta / ..."):
 *   - Discovery:  GET {issuer}/.well-known/openid-configuration, cached.
 *   - Authorization request with state, nonce and PKCE (S256).
 *   - Code exchange at the token endpoint (client_secret_basic by default,
 *     client_secret_post selectable).
 *   - id_token validation: RS256 signature verified against the provider
 *     JWKS with openssl_verify (kid-selected RSA key rebuilt from n/e),
 *     plus iss / aud / azp / exp / iat / nbf / nonce / sub checks.
 *   - UserInfo fallback when the id_token lacks email/name claims
 *     (sub must match the id_token sub before claims are merged).
 *   - Optional allowed-email-domain gate and verified-email requirement.
 *   - Account linking helper for the app-v3 `users` table (see
 *     oidc_link_or_create_user() and README.md).
 *
 * Deliberately NOT implemented: implicit/hybrid flows, refresh-token
 * handling (HankoSign keeps its own PHP session), ES256/EdDSA id_tokens
 * (Google/Entra/Okta all issue RS256 by default), dynamic registration,
 * and SAML (see README.md for why SAML is a different problem).
 *
 * Security notes:
 *   - alg=none and HMAC algorithms are rejected outright; only RS256.
 *   - Issuer and discovered endpoints must be https, except loopback
 *     (localhost / 127.0.0.1 / ::1) so the bundled mock IdP can run, or
 *     when 'allow_insecure_http' is explicitly set (never in production).
 *   - TLS peer/host verification is always on for https.
 *   - state and nonce comparisons use hash_equals().
 *   - Account linking by email happens ONLY when email_verified is true.
 *     An unverified email from an IdP must never take over a local account.
 *
 * Typical use (see README.md for full index.php wiring):
 *
 *   $oidc = new OidcClient([
 *       'issuer'          => 'https://accounts.google.com',
 *       'client_id'       => '....apps.googleusercontent.com',
 *       'client_secret'   => '...',            // from config.php, never git
 *       'redirect_uri'    => 'https://example.com/sign/index.php?page=oidc_callback',
 *       'allowed_domains' => ['example.com'],  // [] = any verified email
 *       'cache_dir'       => __DIR__ . '/storage/oidc-cache',
 *   ]);
 *   // login page:
 *   $_SESSION['oidc'] = ['state' => OidcClient::randomToken(),
 *                        'nonce' => OidcClient::randomToken(),
 *                        'verifier' => OidcClient::randomToken(64)];
 *   header('Location: ' . $oidc->authorizeUrl(...$_SESSION['oidc'] values...));
 *   // callback page:
 *   $identity = $oidc->handleCallback($_GET, $savedState, $savedNonce, $savedVerifier);
 *   $result   = oidc_link_or_create_user(db(), $identity, ['issuer' => $oidc->issuer()]);
 *   $_SESSION['uid'] = (int)$result['user']['id'];
 *   session_regenerate_id(true);
 */

final class OidcException extends RuntimeException {}

final class OidcClient
{
    private string $issuer;
    private string $clientId;
    private string $clientSecret;
    private string $redirectUri;
    /** @var string[] lower-case domains, empty = allow any */
    private array $allowedDomains;
    private string $scopes;
    private ?string $cacheDir;
    private int $cacheTtl;
    private int $clockSkew;
    private int $httpTimeout;
    private bool $allowInsecureHttp;
    private string $tokenAuthMethod; // client_secret_basic | client_secret_post
    private bool $requireVerifiedEmail;

    /** @var array<string,mixed>|null */
    private ?array $discoveryDoc = null;

    /**
     * @param array{
     *   issuer:string, client_id:string, client_secret?:string,
     *   redirect_uri:string, allowed_domains?:string[], scopes?:string,
     *   cache_dir?:?string, cache_ttl?:int, clock_skew?:int,
     *   http_timeout?:int, allow_insecure_http?:bool,
     *   token_endpoint_auth_method?:string, require_verified_email?:bool
     * } $config
     */
    public function __construct(array $config)
    {
        $this->issuer = rtrim(trim((string)($config['issuer'] ?? '')), '/');
        $this->clientId = trim((string)($config['client_id'] ?? ''));
        $this->clientSecret = (string)($config['client_secret'] ?? '');
        $this->redirectUri = trim((string)($config['redirect_uri'] ?? ''));
        if ($this->issuer === '' || $this->clientId === '' || $this->redirectUri === '') {
            throw new OidcException('OIDC config requires issuer, client_id and redirect_uri.');
        }
        $this->allowInsecureHttp = (bool)($config['allow_insecure_http'] ?? false);
        $this->assertUrlAllowed($this->issuer, 'issuer');
        $this->assertUrlAllowed($this->redirectUri, 'redirect_uri');

        $domains = $config['allowed_domains'] ?? [];
        if (is_string($domains)) {
            $domains = preg_split('/[\s,]+/', $domains) ?: [];
        }
        $this->allowedDomains = array_values(array_filter(array_map(
            static fn ($d) => is_scalar($d) ? self::normalizeDomain(ltrim(trim((string)$d), '@')) : '',
            (array)$domains
        )));
        $this->scopes = trim((string)($config['scopes'] ?? 'openid email profile'));
        if (!preg_match('/(^|\s)openid(\s|$)/', $this->scopes)) {
            $this->scopes = 'openid ' . $this->scopes;
        }
        // cache_dir: string = use it, null/false/absent = no file cache.
        // No shared-temp default: on shared hosting a predictable cache dir
        // other local users can pre-create would let them poison the
        // discovery/JWKS documents and forge id_tokens.
        $cacheDir = $config['cache_dir'] ?? null;
        $this->cacheDir = ($cacheDir === null || $cacheDir === false || $cacheDir === '')
            ? null : (string)$cacheDir;
        $this->cacheTtl = max(0, (int)($config['cache_ttl'] ?? 3600));
        $this->clockSkew = max(0, (int)($config['clock_skew'] ?? 60));
        $this->httpTimeout = max(1, (int)($config['http_timeout'] ?? 10));
        $method = (string)($config['token_endpoint_auth_method'] ?? 'client_secret_basic');
        if (!in_array($method, ['client_secret_basic', 'client_secret_post'], true)) {
            throw new OidcException("Unsupported token_endpoint_auth_method: $method");
        }
        $this->tokenAuthMethod = $method;
        $this->requireVerifiedEmail = (bool)($config['require_verified_email'] ?? true);
    }

    public function issuer(): string
    {
        return $this->issuer;
    }

    // ------------------------------------------------------------------
    // Random values / PKCE
    // ------------------------------------------------------------------

    /** URL-safe random token for state, nonce or a PKCE verifier. */
    public static function randomToken(int $bytes = 32): string
    {
        return self::b64urlEncode(random_bytes(max(16, $bytes)));
    }

    /** PKCE S256 code_challenge for a verifier (RFC 7636). */
    public static function pkceChallenge(string $verifier): string
    {
        return self::b64urlEncode(hash('sha256', $verifier, true));
    }

    // ------------------------------------------------------------------
    // Discovery
    // ------------------------------------------------------------------

    /**
     * Fetch (and cache) the provider discovery document.
     * Validates that the document's issuer matches the configured issuer —
     * a mismatch means misconfiguration or a substituted document.
     *
     * @return array<string,mixed>
     */
    public function discovery(bool $forceRefresh = false): array
    {
        if ($this->discoveryDoc !== null && !$forceRefresh) {
            return $this->discoveryDoc;
        }
        $url = $this->issuer . '/.well-known/openid-configuration';
        $doc = $this->cachedJson('discovery', $url, $forceRefresh);
        foreach (['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
            if (empty($doc[$key]) || !is_string($doc[$key])) {
                throw new OidcException("Discovery document is missing '$key'.");
            }
        }
        if (rtrim($doc['issuer'], '/') !== $this->issuer) {
            throw new OidcException(
                "Discovery issuer mismatch: configured {$this->issuer}, document says {$doc['issuer']}."
            );
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint'] as $key) {
            if (!empty($doc[$key])) {
                if (!is_string($doc[$key])) {
                    throw new OidcException("Discovery document '$key' is not a string.");
                }
                // Discovered endpoints are IdP-supplied, not admin-configured:
                // stricter SSRF rules than for the configured issuer.
                $this->assertUrlAllowed($doc[$key], $key, true);
            }
        }
        return $this->discoveryDoc = $doc;
    }

    // ------------------------------------------------------------------
    // Authorization request
    // ------------------------------------------------------------------

    /**
     * Build the URL to redirect the browser to. The caller must persist
     * $state, $nonce and $codeVerifier server-side (e.g. in $_SESSION)
     * and pass them back to handleCallback().
     *
     * @param array<string,string> $extra extra authorize params, e.g.
     *        ['hd' => 'example.com'] for Google Workspace, or
     *        ['prompt' => 'select_account']. Core params cannot be overridden.
     */
    public function authorizeUrl(string $state, string $nonce, string $codeVerifier, array $extra = []): string
    {
        self::assertStateNonce($state, 'state');
        self::assertStateNonce($nonce, 'nonce');
        self::assertVerifier($codeVerifier);
        foreach (array_keys($extra) as $k) {
            // request/request_uri make the IdP fetch/accept a request object;
            // response_mode can move the code out of the query flow we check.
            if (in_array(strtolower((string)$k), ['request', 'request_uri', 'response_mode', 'client_secret'], true)) {
                throw new OidcException("Authorize parameter '$k' is not allowed.");
            }
        }
        $doc = $this->discovery();
        $params = array_merge($extra, [
            'response_type' => 'code',
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'scope' => $this->scopes,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => self::pkceChallenge($codeVerifier),
            'code_challenge_method' => 'S256',
        ]);
        $sep = str_contains($doc['authorization_endpoint'], '?') ? '&' : '?';
        return $doc['authorization_endpoint'] . $sep . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    // ------------------------------------------------------------------
    // Callback / code exchange
    // ------------------------------------------------------------------

    /**
     * Full callback handling: validate state, exchange the code, verify the
     * id_token, fall back to UserInfo for missing email/name, then apply the
     * verified-email and allowed-domain gates.
     *
     * @param array<string,mixed> $query typically $_GET
     * @return array{sub:string,email:?string,email_verified:bool,name:?string,
     *               claims:array<string,mixed>,access_token:?string}
     */
    public function handleCallback(array $query, string $expectedState, string $expectedNonce, string $codeVerifier): array
    {
        self::assertStateNonce($expectedState, 'state');
        self::assertStateNonce($expectedNonce, 'nonce');
        self::assertVerifier($codeVerifier);
        if (!empty($query['error'])) {
            $err = is_scalar($query['error']) ? substr((string)$query['error'], 0, 100) : 'error';
            $desc = isset($query['error_description']) && is_scalar($query['error_description'])
                ? ': ' . substr((string)$query['error_description'], 0, 200) : '';
            throw new OidcException('Identity provider returned an error: ' . $err . $desc);
        }
        $state = isset($query['state']) && is_string($query['state']) ? $query['state'] : '';
        if ($state === '' || !hash_equals($expectedState, $state)) {
            throw new OidcException('OIDC state mismatch (possible CSRF or stale login attempt).');
        }
        $code = isset($query['code']) && is_string($query['code']) ? $query['code'] : '';
        if ($code === '') {
            throw new OidcException('OIDC callback is missing the authorization code.');
        }
        return $this->completeLogin($code, $codeVerifier, $expectedNonce);
    }

    /**
     * Exchange a code and return the normalised, gate-checked identity.
     *
     * @return array{sub:string,email:?string,email_verified:bool,name:?string,
     *               claims:array<string,mixed>,access_token:?string}
     */
    public function completeLogin(string $code, string $codeVerifier, string $expectedNonce): array
    {
        $tokens = $this->exchangeCode($code, $codeVerifier, $expectedNonce);
        $claims = $tokens['claims'];
        $accessToken = $tokens['access_token'];

        // UserInfo fallback: some providers omit email/name from the
        // id_token. Only merge when the sub matches the verified id_token.
        $needsUserinfo = empty($claims['email']) || !isset($claims['email_verified']) || empty($claims['name']);
        if ($needsUserinfo && $accessToken !== null && $accessToken !== '') {
            try {
                $info = $this->userinfo($accessToken);
                if (!isset($info['sub']) || (string)$info['sub'] !== (string)$claims['sub']) {
                    throw new OidcException('UserInfo sub does not match id_token sub; refusing to merge claims.');
                }
                $idEmail = isset($claims['email']) && is_scalar($claims['email'])
                    ? strtolower(trim((string)$claims['email'])) : '';
                $infoEmail = isset($info['email']) && is_scalar($info['email'])
                    ? strtolower(trim((string)$info['email'])) : '';
                if ($idEmail === '' && $infoEmail !== '') {
                    // Take the pair together, never verified-status alone.
                    $claims['email'] = $info['email'];
                    if (isset($info['email_verified'])) {
                        $claims['email_verified'] = $info['email_verified'];
                    }
                } elseif ($idEmail !== '' && $infoEmail === $idEmail
                    && !isset($claims['email_verified']) && isset($info['email_verified'])) {
                    // Same address, and the signed id_token was silent:
                    // UserInfo may supply the verification status. An
                    // explicit email_verified=false is never overridden.
                    $claims['email_verified'] = $info['email_verified'];
                }
                // A different UserInfo email must never verify, replace or
                // otherwise bless the id_token email.
                foreach (['name', 'given_name', 'family_name', 'picture'] as $k) {
                    if ((empty($claims[$k]) || !isset($claims[$k])) && isset($info[$k]) && is_scalar($info[$k])) {
                        $claims[$k] = $info[$k];
                    }
                }
            } catch (OidcException $ex) {
                // A sub mismatch is fatal; a merely unavailable UserInfo
                // endpoint is not, provided the id_token already has email.
                if (str_contains($ex->getMessage(), 'sub does not match') || empty($claims['email'])) {
                    throw $ex;
                }
            }
        }

        $email = isset($claims['email']) && is_scalar($claims['email'])
            ? strtolower(trim((string)$claims['email'])) : null;
        if ($email === '') {
            $email = null;
        }
        $verified = self::claimIsTrue($claims['email_verified'] ?? null);

        if ($email === null) {
            throw new OidcException('Identity provider did not return an email address; cannot link an account.');
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new OidcException('Identity provider returned an invalid email address.');
        }
        if ($this->requireVerifiedEmail && !$verified) {
            throw new OidcException("Email $email is not verified by the identity provider; refusing account linking.");
        }
        if (!$this->emailDomainAllowed($email)) {
            throw new OidcException("Email domain of $email is not in the allowed-domains list for SSO.");
        }

        return [
            'sub' => (string)$claims['sub'],
            'email' => $email,
            'email_verified' => $verified,
            'name' => isset($claims['name']) && is_scalar($claims['name']) ? (string)$claims['name'] : null,
            'claims' => $claims,
            'access_token' => $accessToken,
        ];
    }

    /**
     * Raw code exchange + id_token verification (no email gates).
     * Exposed for tests and for callers that need the tokens themselves.
     *
     * @return array{claims:array<string,mixed>,access_token:?string,
     *               id_token:string,token_response:array<string,mixed>}
     */
    public function exchangeCode(string $code, string $codeVerifier, string $expectedNonce): array
    {
        self::assertVerifier($codeVerifier);
        self::assertStateNonce($expectedNonce, 'nonce');
        $doc = $this->discovery();
        $form = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->redirectUri,
            'code_verifier' => $codeVerifier,
        ];
        $headers = ['Accept: application/json'];
        if ($this->tokenAuthMethod === 'client_secret_basic') {
            // RFC 6749 §2.3.1: form-urlencode each part before base64.
            $headers[] = 'Authorization: Basic ' . base64_encode(
                urlencode($this->clientId) . ':' . urlencode($this->clientSecret)
            );
        } else {
            $form['client_id'] = $this->clientId;
            $form['client_secret'] = $this->clientSecret;
        }
        [$status, $body] = $this->httpRequest('POST', (string)$doc['token_endpoint'], $form, $headers);
        $json = json_decode($body, true);
        if ($status < 200 || $status >= 300 || !is_array($json)) {
            $detail = is_array($json)
                ? trim((string)($json['error'] ?? '') . ' ' . (string)($json['error_description'] ?? ''))
                : substr($body, 0, 200);
            throw new OidcException("Token endpoint returned HTTP $status" . ($detail !== '' ? ": $detail" : '.'));
        }
        if (empty($json['id_token']) || !is_string($json['id_token'])) {
            throw new OidcException('Token response contains no id_token (is the openid scope granted?).');
        }
        $claims = $this->verifyIdToken($json['id_token'], $expectedNonce);
        return [
            'claims' => $claims,
            'access_token' => isset($json['access_token']) && is_string($json['access_token']) ? $json['access_token'] : null,
            'id_token' => $json['id_token'],
            'token_response' => $json,
        ];
    }

    /** @return array<string,mixed> */
    public function userinfo(string $accessToken): array
    {
        if ($accessToken === '' || preg_match('/[\s\x00-\x1f\x7f]/', $accessToken)) {
            throw new OidcException('Access token contains invalid characters.');
        }
        $doc = $this->discovery();
        if (empty($doc['userinfo_endpoint'])) {
            throw new OidcException('Provider discovery document has no userinfo_endpoint.');
        }
        [$status, $body] = $this->httpRequest('GET', (string)$doc['userinfo_endpoint'], null, [
            'Accept: application/json',
            'Authorization: Bearer ' . $accessToken,
        ]);
        $json = json_decode($body, true);
        if ($status < 200 || $status >= 300 || !is_array($json)) {
            throw new OidcException("UserInfo endpoint returned HTTP $status.");
        }
        return $json;
    }

    // ------------------------------------------------------------------
    // id_token (JWT) verification
    // ------------------------------------------------------------------

    /**
     * Verify an RS256 id_token against the provider JWKS and validate its
     * claims. Returns the claims on success, throws OidcException otherwise.
     *
     * @return array<string,mixed>
     */
    public function verifyIdToken(string $jwt, ?string $expectedNonce = null): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new OidcException('id_token is not a three-part JWT.');
        }
        [$h64, $p64, $s64] = $parts;
        $header = json_decode(self::b64urlDecode($h64), true);
        $claims = json_decode(self::b64urlDecode($p64), true);
        $signature = self::b64urlDecode($s64);
        if (!is_array($header) || !is_array($claims)) {
            throw new OidcException('id_token header/payload is not valid JSON.');
        }
        // Pin the algorithm. Accepting whatever the token asks for is the
        // classic JWT confusion vulnerability (alg=none, RS256->HS256).
        if (($header['alg'] ?? '') !== 'RS256') {
            throw new OidcException('id_token alg is not RS256; refusing.');
        }
        if (isset($header['crit'])) {
            throw new OidcException('id_token uses crit header extensions; refusing.');
        }
        if (isset($header['typ']) && (!is_string($header['typ'])
            || !in_array(strtolower($header['typ']), ['jwt', 'at+jwt'], true))) {
            throw new OidcException('id_token typ is not JWT; refusing.');
        }
        $kid = isset($header['kid']) && is_string($header['kid']) && strlen($header['kid']) <= 256
            ? $header['kid'] : null;
        if (isset($header['kid']) && $kid === null) {
            throw new OidcException('id_token kid is invalid; refusing.');
        }

        // Try every key matching the kid (rotation overlap can publish two),
        // and refresh JWKS once on unknown kid / failed verify: previously
        // an unknown kid threw before the refresh, so a rotated key was
        // rejected until the cache TTL expired.
        $ok = 0;
        foreach ([false, true] as $forceRefresh) {
            try {
                $pems = $this->signingKeyPems($kid, $forceRefresh);
            } catch (OidcException $ex) {
                if (!$forceRefresh) {
                    continue;
                }
                throw $ex;
            }
            foreach ($pems as $pem) {
                $ok = openssl_verify("$h64.$p64", $signature, $pem, OPENSSL_ALGO_SHA256);
                if ($ok === 1) {
                    break 2;
                }
            }
        }
        if ($ok !== 1) {
            throw new OidcException('id_token signature verification failed.');
        }

        $now = time();
        $doc = $this->discovery();
        if (rtrim((string)($claims['iss'] ?? ''), '/') !== rtrim((string)$doc['issuer'], '/')) {
            throw new OidcException('id_token iss does not match the provider issuer.');
        }
        $aud = $claims['aud'] ?? null;
        $audiences = [];
        foreach (is_array($aud) ? $aud : [$aud] as $a) {
            if (is_string($a) || is_int($a)) {
                $audiences[] = (string)$a;
            }
        }
        if (!in_array($this->clientId, $audiences, true)) {
            throw new OidcException('id_token aud does not contain this client_id.');
        }
        if (isset($claims['azp']) && (!is_scalar($claims['azp']) || (string)$claims['azp'] !== $this->clientId)) {
            throw new OidcException('id_token azp does not match this client_id.');
        }
        if (count($audiences) > 1 && !isset($claims['azp'])) {
            throw new OidcException('id_token has multiple audiences but no azp claim.');
        }
        if (!isset($claims['exp']) || !is_numeric($claims['exp'])) {
            throw new OidcException('id_token has no exp claim.');
        }
        if ((int)$claims['exp'] < $now - $this->clockSkew) {
            throw new OidcException('id_token has expired.');
        }
        if (isset($claims['nbf']) && is_numeric($claims['nbf']) && (int)$claims['nbf'] > $now + $this->clockSkew) {
            throw new OidcException('id_token is not yet valid (nbf).');
        }
        if (!isset($claims['iat']) || !is_numeric($claims['iat'])) {
            throw new OidcException('id_token has no iat claim.');
        }
        if ((int)$claims['iat'] > $now + $this->clockSkew) {
            throw new OidcException('id_token iat is in the future.');
        }
        // A day-plus id_token is a replayable credential, not a login proof.
        if ((int)$claims['exp'] - (int)$claims['iat'] > 86400
            || (int)$claims['exp'] > $now + 86400 + $this->clockSkew) {
            throw new OidcException('id_token lifetime is unreasonably long.');
        }
        if ($expectedNonce !== null) {
            $nonce = isset($claims['nonce']) && is_scalar($claims['nonce']) ? (string)$claims['nonce'] : '';
            if ($nonce === '' || !hash_equals($expectedNonce, $nonce)) {
                throw new OidcException('id_token nonce mismatch (possible replay).');
            }
        }
        if (!isset($claims['sub']) || !is_scalar($claims['sub']) || (string)$claims['sub'] === '') {
            throw new OidcException('id_token has no sub claim.');
        }
        return $claims;
    }

    public function emailDomainAllowed(string $email): bool
    {
        if ($this->allowedDomains === []) {
            return true;
        }
        $at = strrpos($email, '@');
        if ($at === false) {
            return false;
        }
        return in_array(self::normalizeDomain(substr($email, $at + 1)), $this->allowedDomains, true);
    }

    // ------------------------------------------------------------------
    // JWKS handling
    // ------------------------------------------------------------------

    /** @return string[] PEMs for every usable key matching $kid */
    private function signingKeyPems(?string $kid, bool $forceRefresh): array
    {
        $doc = $this->discovery();
        $jwks = $this->cachedJson('jwks', (string)$doc['jwks_uri'], $forceRefresh);
        $keys = $jwks['keys'] ?? null;
        if (!is_array($keys) || $keys === []) {
            throw new OidcException('Provider JWKS contains no keys.');
        }
        $pems = [];
        foreach ($keys as $key) {
            if (!is_array($key) || ($key['kty'] ?? '') !== 'RSA') {
                continue;
            }
            if (isset($key['use']) && $key['use'] !== 'sig') {
                continue;
            }
            if (isset($key['alg']) && $key['alg'] !== 'RS256') {
                continue;
            }
            if (empty($key['n']) || empty($key['e']) || !is_string($key['n']) || !is_string($key['e'])) {
                continue;
            }
            if ($kid !== null && (!isset($key['kid']) || (string)$key['kid'] !== $kid)) {
                continue;
            }
            $modulus = ltrim(self::b64urlDecode($key['n']), "\x00");
            $exponent = ltrim(self::b64urlDecode($key['e']), "\x00");
            // Reject weak/degenerate RSA keys (e=1 makes signatures
            // constructible; <2048-bit moduli are factorable in reach).
            $modBits = strlen($modulus) * 8;
            if ($modulus !== '') {
                $top = ord($modulus[0]);
                while (($top & 0x80) === 0 && $modBits > 0) { $modBits--; $top <<= 1; }
            }
            $expVal = 0;
            foreach (str_split($exponent) as $ch) {
                $expVal = ($expVal << 8) | ord($ch);
                if ($expVal > 0x7fffffff) break;
            }
            if ($modBits < 2048 || $modBits > 8192 || $exponent === ''
                || strlen($exponent) > 8 || $expVal < 3 || ($expVal % 2) === 0) {
                continue;
            }
            $pems[] = self::rsaPublicKeyPem($modulus, $exponent);
        }
        if ($pems === []) {
            throw new OidcException('No usable RSA signing key in provider JWKS matches kid ' . var_export($kid, true) . '.');
        }
        if ($kid === null && count($pems) > 1) {
            throw new OidcException('id_token has no kid and provider JWKS has multiple keys; refusing to guess.');
        }
        return $pems;
    }

    /**
     * Build a SubjectPublicKeyInfo PEM from raw RSA modulus/exponent bytes
     * (the JWK n/e values) so openssl_verify() can consume it. Pure DER
     * encoding — no extensions beyond openssl itself.
     */
    public static function rsaPublicKeyPem(string $modulus, string $exponent): string
    {
        $rsaPublicKey = self::derSequence(
            self::derInteger($modulus) . self::derInteger($exponent)
        );
        // AlgorithmIdentifier: OID 1.2.840.113549.1.1.1 (rsaEncryption) + NULL
        $algorithm = self::derSequence("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
        $spki = self::derSequence($algorithm . self::derBitString($rsaPublicKey));
        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($spki), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    private static function derLength(int $len): string
    {
        if ($len < 128) {
            return chr($len);
        }
        $bytes = '';
        while ($len > 0) {
            $bytes = chr($len & 0xff) . $bytes;
            $len >>= 8;
        }
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '') {
            $bytes = "\x00";
        }
        if (ord($bytes[0]) & 0x80) {
            $bytes = "\x00" . $bytes; // keep it positive
        }
        return "\x02" . self::derLength(strlen($bytes)) . $bytes;
    }

    private static function derSequence(string $content): string
    {
        return "\x30" . self::derLength(strlen($content)) . $content;
    }

    private static function derBitString(string $content): string
    {
        $content = "\x00" . $content; // zero unused bits
        return "\x03" . self::derLength(strlen($content)) . $content;
    }

    // ------------------------------------------------------------------
    // HTTP + cache plumbing
    // ------------------------------------------------------------------

    /**
     * GET a JSON document with an on-disk cache (discovery + JWKS).
     * Cache files hold only public provider metadata — no secrets.
     *
     * @return array<string,mixed>
     */
    private function cachedJson(string $kind, string $url, bool $forceRefresh): array
    {
        $cacheFile = null;
        if ($this->cacheDir !== null && $this->cacheTtl > 0 && $this->cacheDirSafe()) {
            $cacheFile = $this->cacheDir . '/' . $kind . '-' . hash('sha256', $url) . '.json';
            if (!$forceRefresh && is_file($cacheFile) && (time() - (int)filemtime($cacheFile)) < $this->cacheTtl) {
                $cached = json_decode((string)file_get_contents($cacheFile), true);
                if (is_array($cached) && isset($cached['data']) && is_array($cached['data'])) {
                    return $cached['data'];
                }
            }
        }
        [$status, $body] = $this->httpRequest('GET', $url, null, ['Accept: application/json']);
        $json = json_decode($body, true);
        if ($status < 200 || $status >= 300 || !is_array($json)) {
            // Stale cache beats a hard outage for public metadata, but only
            // briefly: indefinitely trusting a revoked/compromised JWKS
            // because the endpoint is down (or being DoSed) is worse.
            if ($cacheFile !== null && is_file($cacheFile)
                && (time() - (int)filemtime($cacheFile)) < 86400) {
                $cached = json_decode((string)file_get_contents($cacheFile), true);
                if (is_array($cached) && isset($cached['data']) && is_array($cached['data'])) {
                    return $cached['data'];
                }
            }
            throw new OidcException("GET $url returned HTTP $status.");
        }
        if ($cacheFile !== null) {
            if (!is_dir($this->cacheDir)) {
                @mkdir($this->cacheDir, 0700, true);
            }
            if ($this->cacheDirSafe()) {
                // Unpredictable name + O_EXCL: a pre-planted symlink at a
                // predictable tmp path must not redirect this write.
                $tmp = $cacheFile . '.' . bin2hex(random_bytes(8)) . '.tmp';
                $fp = @fopen($tmp, 'x');
                if ($fp !== false) {
                    fwrite($fp, (string)json_encode(['fetched_at' => time(), 'data' => $json]));
                    fclose($fp);
                    @chmod($tmp, 0600);
                    @rename($tmp, $cacheFile); // atomic on the same filesystem
                }
            }
        }
        return $json;
    }

    /**
     * Minimal HTTP client: cURL if available, streams otherwise.
     *
     * @param array<string,string>|null $form form fields for POST, null = GET
     * @param string[] $headers
     * @return array{0:int,1:string} [status, body]
     */
    private function httpRequest(string $method, string $url, ?array $form, array $headers): array
    {
        $this->assertUrlAllowed($url, 'endpoint', true);
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            $body = '';
            $tooBig = false;
            curl_setopt_array($ch, [
                CURLOPT_TIMEOUT => $this->httpTimeout,
                CURLOPT_CONNECTTIMEOUT => min(5, $this->httpTimeout),
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body, &$tooBig): int {
                    if (strlen($body) + strlen($chunk) > 1048576) {
                        $tooBig = true;
                        return 0; // abort: discovery/JWKS/token JSON is small
                    }
                    $body .= $chunk;
                    return strlen($chunk);
                },
            ]);
            if ($method === 'POST') {
                curl_setopt($ch, CURLOPT_POST, true);
                curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($form ?? [], '', '&'));
                curl_setopt($ch, CURLOPT_HTTPHEADER, array_merge($headers, [
                    'Content-Type: application/x-www-form-urlencoded',
                ]));
            }
            $execOk = curl_exec($ch);
            if ($tooBig) {
                curl_close($ch);
                throw new OidcException("HTTP response from $url exceeds 1 MiB; refusing.");
            }
            if ($execOk === false) {
                $err = curl_error($ch);
                curl_close($ch);
                throw new OidcException("HTTP request to $url failed: $err");
            }
            $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
            return [$status, (string)$body];
        }

        $headerLines = $headers;
        $content = null;
        if ($method === 'POST') {
            $content = http_build_query($form ?? [], '', '&');
            $headerLines[] = 'Content-Type: application/x-www-form-urlencoded';
            $headerLines[] = 'Content-Length: ' . strlen($content);
        }
        $context = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headerLines),
                'content' => $content,
                'timeout' => $this->httpTimeout,
                'ignore_errors' => true,   // we inspect the status ourselves
                'follow_location' => 0,    // provider endpoints must not redirect POSTs
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'allow_self_signed' => false,
            ],
        ]);
        $body = @file_get_contents($url, false, $context, 0, 1048577);
        if (is_string($body) && strlen($body) > 1048576) {
            throw new OidcException("HTTP response from $url exceeds 1 MiB; refusing.");
        }
        $status = 0;
        foreach ($http_response_header ?? [] as $line) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
                $status = (int)$m[1];
            }
        }
        if ($body === false && $status === 0) {
            throw new OidcException("HTTP request to $url failed (network error or TLS failure).");
        }
        return [$status, (string)$body];
    }

    /**
     * https everywhere, except loopback http for a loopback issuer (mock
     * IdP in tests) or explicit allow_insecure_http. Discovered endpoints
     * ($discovered=true) additionally may not point at private/reserved/
     * loopback/link-local addresses or internal names: the token endpoint
     * receives the client_secret and UserInfo the bearer token, so an
     * IdP-supplied internal URL is SSRF + credential leak. The configured
     * issuer/redirect_uri are admin-chosen and may be private https.
     * Hostnames resolving to private addresses (DNS rebinding) are NOT
     * checked here — resolving then connecting is TOCTOU-prone; see report.
     */
    private function assertUrlAllowed(string $url, string $what, bool $discovered = false): void
    {
        if (preg_match('/[\s\x00-\x1f\x7f]/', $url)) {
            throw new OidcException("OIDC $what URL contains invalid characters.");
        }
        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        if ($host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new OidcException("OIDC $what URL is malformed or carries credentials/fragment (got: $url).");
        }
        if ($what === 'issuer' && isset($parts['query'])) {
            throw new OidcException('OIDC issuer URL must not carry a query string.');
        }
        $loopback = self::isLoopbackHost($host);
        if ($scheme === 'http') {
            $issuerLoopback = self::isLoopbackHost(strtolower(trim((string)parse_url($this->issuer, PHP_URL_HOST), '[]')))
                && strtolower((string)parse_url($this->issuer, PHP_URL_SCHEME)) === 'http';
            if ($loopback && (!$discovered || $issuerLoopback || $this->allowInsecureHttp)) {
                return;
            }
            if ($this->allowInsecureHttp && !$discovered) {
                return;
            }
            if ($this->allowInsecureHttp && $discovered && !$loopback && !self::isPrivateOrReservedHost($host)) {
                return;
            }
            throw new OidcException("OIDC $what must be an https URL (got: $url).");
        }
        if ($scheme !== 'https') {
            throw new OidcException("OIDC $what must be an https URL (got: $url).");
        }
        $issuerHost = strtolower(trim((string)parse_url($this->issuer, PHP_URL_HOST), '[]'));
        if ($discovered && !$this->allowInsecureHttp && $host !== $issuerHost
            && ($loopback || self::isPrivateOrReservedHost($host)
                || str_ends_with($host, '.localhost') || str_ends_with($host, '.local')
                || str_ends_with($host, '.internal') || $host === 'localhost')) {
            throw new OidcException("OIDC $what points at a non-public address; refusing (SSRF guard).");
        }
    }

    private static function isLoopbackHost(string $host): bool
    {
        if (in_array($host, ['localhost', '::1'], true)) {
            return true;
        }
        $ip = self::parseIpLiteral($host);
        return $ip !== null && (str_starts_with($ip, '127.') || $ip === '::1');
    }

    /** Canonical dotted/colon form for IP literals incl. inet_aton forms
     *  (2130706433, 0x7f000001, 0177.0.0.1, 127.1) that cURL also accepts. */
    private static function parseIpLiteral(string $host): ?string
    {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $host;
        }
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return strtolower($host);
        }
        if (preg_match('/^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$/', $host)) {
            $nums = [];
            foreach (explode('.', $host) as $part) {
                $nums[] = str_starts_with($part, '0x') ? hexdec($part)
                    : ((strlen($part) > 1 && $part[0] === '0') ? octdec($part) : (int)$part);
            }
            // inet_aton: last part absorbs the remaining bytes.
            $last = array_pop($nums);
            if (count($nums) > 3 || $last >= 256 ** (4 - count($nums))) {
                return null;
            }
            foreach ($nums as $n) {
                if ($n > 255) return null;
            }
            $bytes = $nums;
            for ($i = 3 - count($nums); $i >= 0; $i--) {
                $bytes[] = ($last >> (8 * $i)) & 0xff;
            }
            return implode('.', $bytes);
        }
        return null;
    }

    private static function isPrivateOrReservedHost(string $host): bool
    {
        $ip = self::parseIpLiteral($host);
        if ($ip === null) {
            return false; // DNS name: not resolved here (see docblock)
        }
        if (str_contains($ip, ':')) {
            $bin = inet_pton($ip); // PHP inet_pton takes address only
            if ($bin === false) return true;
            if ($ip === '::' || $ip === '::1') return true;
            $b0 = ord($bin[0]); $b1 = ord($bin[1]);
            if (($b0 & 0xfe) === 0xfc) return true;              // fc00::/7 ULA
            if ($b0 === 0xfe && ($b1 & 0xc0) === 0x80) return true; // fe80::/10
            if ($b0 === 0xff) return true;                        // multicast
            // IPv4-mapped ::ffff:a.b.c.d
            if (substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
                return self::isPrivateOrReservedHost(implode('.', array_map('ord', str_split(substr($bin, 12)))));
            }
            return false;
        }
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4
            | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }

    private function cacheDirSafe(): bool
    {
        $dir = $this->cacheDir;
        if ($dir === null) return false;
        if (!is_dir($dir)) return true; // created 0700 on write, re-checked then
        if (is_link($dir)) return false;
        $st = @stat($dir);
        if ($st === false) return false;
        if (function_exists('posix_geteuid') && (int)$st['uid'] !== posix_geteuid()) return false;
        return ((int)$st['mode'] & 0022) === 0; // not group/world writable
    }

    private static function normalizeDomain(string $domain): string
    {
        $domain = rtrim(strtolower(trim($domain)), '.');
        if ($domain === '' || preg_match('/[\s@\/:*]/', $domain)) {
            return '';
        }
        if (function_exists('idn_to_ascii')) {
            $ascii = idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if (is_string($ascii) && $ascii !== '') {
                $domain = strtolower($ascii);
            }
        }
        return $domain;
    }

    private static function assertStateNonce(string $value, string $what): void
    {
        if (strlen($value) < 16 || strlen($value) > 512) {
            throw new OidcException("OIDC $what must be 16-512 characters (use OidcClient::randomToken()).");
        }
    }

    private static function assertVerifier(string $verifier): void
    {
        // RFC 7636: 43-128 chars of [A-Za-z0-9-._~]
        if (!preg_match('/^[A-Za-z0-9\-._~]{43,128}$/', $verifier)) {
            throw new OidcException('PKCE code_verifier must be 43-128 unreserved characters.');
        }
    }

    private static function claimIsTrue(mixed $value): bool
    {
        return $value === true || $value === 1 || $value === '1'
            || (is_string($value) && strtolower($value) === 'true');
    }

    public static function b64urlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function b64urlDecode(string $value): string
    {
        if (!preg_match('/^[A-Za-z0-9_-]*$/', $value) || strlen($value) % 4 === 1) {
            throw new OidcException('Invalid base64url data in token or key.');
        }
        $value = strtr($value, '-_', '+/');
        $pad = strlen($value) % 4;
        if ($pad > 0) {
            $value .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode($value, true);
        if ($decoded === false) {
            throw new OidcException('Invalid base64url data in token or key.');
        }
        return $decoded;
    }
}

/**
 * Link a verified OIDC identity to the app-v3 `users` table, or provision
 * a new user. Account-linking rules (documented in README.md):
 *
 *   1. The identity MUST carry a verified email — this helper re-checks,
 *      even though OidcClient::completeLogin() already enforces it.
 *   2. If the optional oidc_issuer / oidc_sub columns exist (recommended
 *      ALTER in README.md), an existing (issuer, sub) binding wins, and a
 *      binding to a DIFFERENT sub for the same email is refused — that is
 *      either an IdP account swap or an attack, never silently re-linked.
 *   3. Otherwise an existing user with the same (verified) email is linked:
 *      SSO then signs into that account, keeping role/teams/envelopes.
 *      Their password and TOTP settings are left untouched.
 *   4. With auto_provision on (default), an unknown verified email creates
 *      a member account with a random, unusable password hash
 *      (users.pass_hash is NOT NULL in app-v3) — SSO-only until the user
 *      sets a password through the normal reset flow. First-ever user of
 *      an empty install becomes admin, mirroring page=setup.
 *   5. Disabled accounts are refused, same as password login.
 *
 * @param array{sub:string,email:?string,email_verified:bool,name:?string} $identity
 * @param array{issuer:string,auto_provision?:bool,default_role?:string} $opts
 * @return array{user:array<string,mixed>,created:bool,linked:bool}
 */
function oidc_link_or_create_user(PDO $pdo, array $identity, array $opts): array
{
    $email = strtolower(trim((string)($identity['email'] ?? '')));
    $sub = (string)($identity['sub'] ?? '');
    $issuer = rtrim((string)($opts['issuer'] ?? ''), '/');
    if ($email === '' || $sub === '' || $issuer === '') {
        throw new OidcException('OIDC identity is missing email, sub or issuer; cannot link account.');
    }
    if (empty($identity['email_verified'])) {
        throw new OidcException('Refusing to link an account from an unverified email.');
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 255
        || strlen($sub) > 255 || strlen($issuer) > 255) {
        throw new OidcException('OIDC identity email/sub/issuer is invalid or too long.');
    }
    $autoProvision = (bool)($opts['auto_provision'] ?? true);
    $defaultRole = (string)($opts['default_role'] ?? 'member');
    if (!in_array($defaultRole, ['member', 'admin'], true)) {
        $defaultRole = 'member';
    }

    // Serialize select-then-insert/link so concurrent first logins cannot
    // both provision (or both become first-user admin on SQLite; on MySQL
    // the UNIQUE(email) constraint is the backstop — see report).
    $ownTxn = !$pdo->inTransaction();
    if ($ownTxn) {
        $pdo->beginTransaction();
    }
    try {
    $hasIdentityCols = oidc_users_has_identity_columns($pdo);
    $user = null;
    $linked = false;

    if ($hasIdentityCols) {
        $st = $pdo->prepare('SELECT * FROM users WHERE oidc_issuer = ? AND oidc_sub = ?');
        $st->execute([$issuer, $sub]);
        $user = $st->fetch(PDO::FETCH_ASSOC) ?: null;
    }
    if ($user === null) {
        $st = $pdo->prepare('SELECT * FROM users WHERE LOWER(email) = ?');
        $st->execute([$email]);
        $user = $st->fetch(PDO::FETCH_ASSOC) ?: null;
        if ($user !== null && $hasIdentityCols
            && !empty($user['oidc_sub'])
            && ((string)$user['oidc_sub'] !== $sub || rtrim((string)$user['oidc_issuer'], '/') !== $issuer)) {
            throw new OidcException(
                'This email is already linked to a different SSO identity; an administrator must unlink it first.'
            );
        }
        $linked = $user !== null;
    }

    if ($user !== null && !empty($user['disabled'])) {
        throw new OidcException('This account has been disabled by an administrator.');
    }
    $created = false;
    if ($user === null) {
        if (!$autoProvision) {
            throw new OidcException('No HankoSign account exists for this email and SSO auto-provisioning is off.');
        }
        $count = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        $role = $count === 0 ? 'admin' : $defaultRole;
        $name = isset($identity['name']) && is_scalar($identity['name'])
            ? substr(trim((string)$identity['name']), 0, 255) : '';
        // Random unusable password: SSO-only account. password_verify()
        // against this hash will simply never match a human password.
        $unusable = password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT);
        if ($hasIdentityCols) {
            $pdo->prepare(
                'INSERT INTO users (email, pass_hash, created_at, role, name, oidc_issuer, oidc_sub)
                 VALUES (?, ?, ?, ?, ?, ?, ?)'
            )->execute([$email, $unusable, gmdate('Y-m-d H:i:s'), $role, $name !== '' ? $name : null, $issuer, $sub]);
        } else {
            $pdo->prepare(
                'INSERT INTO users (email, pass_hash, created_at, role, name) VALUES (?, ?, ?, ?, ?)'
            )->execute([$email, $unusable, gmdate('Y-m-d H:i:s'), $role, $name !== '' ? $name : null]);
        }
        $created = true;
        $st = $pdo->prepare('SELECT * FROM users WHERE id = ?');
        $st->execute([(int)$pdo->lastInsertId()]);
        $user = $st->fetch(PDO::FETCH_ASSOC);
    } elseif ($hasIdentityCols && empty($user['oidc_sub'])) {
        $pdo->prepare('UPDATE users SET oidc_issuer = ?, oidc_sub = ? WHERE id = ?')
            ->execute([$issuer, $sub, (int)$user['id']]);
        $user['oidc_issuer'] = $issuer;
        $user['oidc_sub'] = $sub;
    }

    if (!is_array($user)) {
        throw new OidcException('Account linking failed unexpectedly.');
    }
    if ($ownTxn) {
        $pdo->commit();
    }
    // Caller MUST honour requires_totp (or rely on IdP MFA explicitly):
    // SSO must not silently bypass a locally enabled second factor.
    return ['user' => $user, 'created' => $created, 'linked' => $linked && !$created,
            'requires_totp' => !empty($user['totp_enabled'])];
    } catch (Throwable $ex) {
        if ($ownTxn && $pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $ex;
    }
}

/** True when the recommended oidc_issuer/oidc_sub columns exist on users. */
function oidc_users_has_identity_columns(PDO $pdo): bool
{
    try {
        $driver = (string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $cols = $pdo->query('PRAGMA table_info(users)')->fetchAll(PDO::FETCH_ASSOC);
            $names = array_map(static fn ($c) => (string)$c['name'], $cols);
        } elseif ($driver === 'mysql') {
            $cols = $pdo->query('SHOW COLUMNS FROM users')->fetchAll(PDO::FETCH_ASSOC);
            $names = array_map(static fn ($c) => (string)$c['Field'], $cols);
        } else {
            return false;
        }
        return in_array('oidc_issuer', $names, true) && in_array('oidc_sub', $names, true);
    } catch (Throwable) {
        return false;
    }
}
