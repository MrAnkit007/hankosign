<?php
declare(strict_types=1);

/**
 * HankoSign — SAML 2.0 Web Browser SSO service provider (SP).
 *
 * Pure PHP 8.1+, no Composer packages and no xmlsec1 binary. Requires only
 * the dom/libxml, openssl and zlib extensions, which are effectively
 * universal on shared hosting (the same footprint oidc.php assumes).
 *
 * What this implements (SAML 2.0 Web Browser SSO profile, SP side):
 *   - AuthnRequest via HTTP-Redirect binding (raw DEFLATE + base64),
 *     optionally signed (RSA-SHA256) when an SP private key is configured.
 *   - Assertion Consumer Service (ACS) handling of the HTTP-POST binding:
 *     XXE-safe parsing, XMLDSig enveloped-signature verification with
 *     openssl (exclusive or inclusive canonicalisation via DOM, SHA-256/
 *     384/512 digests, RSA-SHA256/384/512), Conditions / AudienceRestriction
 *     / Recipient / InResponseTo / Issuer checks, NameID + email attribute
 *     mapping, and an assertion-ID replay cache hook.
 *   - SP metadata XML generation for IdP registration.
 *   - Account linking helper for the app `users` table, mirroring
 *     oidc_link_or_create_user() in oidc.php.
 *
 * Deliberately NOT implemented (fail closed / honest limits):
 *   - Encrypted assertions or NameIDs (EncryptedAssertion is rejected).
 *   - Artifact binding, SOAP/ECP bindings, Single Logout (SLO), NameID
 *     management, attribute queries, IdP metadata parsing/auto-refresh.
 *   - ECDSA/DSA/HMAC signatures and SHA-1 digests (rejected outright;
 *     Entra ID, Okta, Google Workspace and ADFS all sign RSA-SHA256).
 *   - KeyInfo trust: the signing certificate embedded in a response is
 *     NEVER trusted. Only the IdP certificate pinned in config is used.
 *
 * Security notes:
 *   - At least one of assertion/response signatures must be required
 *     (default: assertion). Any signature that IS present is verified,
 *     required or not. Signature-wrapping defences: the Signature must be
 *     a direct child of the exact Response/Assertion element being
 *     processed, its single Reference must point at that element's ID,
 *     duplicate IDs anywhere in the document are rejected, there must be
 *     exactly one Assertion, and stray Signature elements are rejected.
 *   - DOCTYPE is rejected outright (SAML responses never need one), so
 *     entity-expansion/XXE payloads die before the parser sees them;
 *     parsing additionally uses LIBXML_NONET with no entity substitution.
 *   - Replay protection is mandatory unless explicitly waived: configure
 *     a replay callback or PDO store (see saml_replay_ddl()), otherwise
 *     handleAcs() refuses. InResponseTo is likewise mandatory unless
 *     IdP-initiated SSO is explicitly allowed.
 *   - A SAML email is an assertion by the configured IdP inside a signed
 *     assertion, not independent proof of mailbox ownership. Only enable
 *     this for an IdP you trust, and prefer allowed_domains.
 *
 * Typical use (coordinator wires the routes; see swarm-v5/saml.md):
 *
 *   $saml = SamlSp::fromAppConfig(cfg());
 *   $saml->setReplayPdo(db());               // + saml_replay_ensure_table(db())
 *   // login page:
 *   $req = $saml->authnRequestUrl();
 *   $_SESSION['saml'] = ['id' => $req['id'], 'relay_state' => $req['relay_state']];
 *   header('Location: ' . $req['url']);
 *   // ACS page (POST):
 *   $identity = $saml->handleAcs($_POST, $_SESSION['saml']['id'] ?? null,
 *                                $_SESSION['saml']['relay_state'] ?? null);
 *   unset($_SESSION['saml']);
 *   $result = saml_link_or_create_user(db(), $identity,
 *               ['idp_entity_id' => $saml->idpEntityId()]);
 *   if ($result['requires_totp']) { // route through local TOTP check first }
 *   $_SESSION['uid'] = (int)$result['user']['id'];
 *   session_regenerate_id(true);
 */

final class SamlException extends RuntimeException {}

final class SamlSp
{
    public const NS_PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol';
    public const NS_ASSERTION = 'urn:oasis:names:tc:SAML:2.0:assertion';
    public const NS_DS = 'http://www.w3.org/2000/09/xmldsig#';
    public const NS_METADATA = 'urn:oasis:names:tc:SAML:2.0:metadata';

    public const BINDING_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
    public const BINDING_REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';
    public const STATUS_SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
    public const CM_BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';

    public const NAMEID_EMAIL = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
    public const NAMEID_PERSISTENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
    public const NAMEID_TRANSIENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
    public const NAMEID_UNSPECIFIED = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

    private const ALG_ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
    private const ALG_EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
    private const ALG_EXC_C14N_COMMENTS = 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments';
    private const ALG_C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
    private const ALG_C14N_COMMENTS = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments';

    /** @var array<string,array{0:string,1:int}> digest URI => [hash alg, openssl alg] */
    private const DIGEST_ALGS = [
        'http://www.w3.org/2001/04/xmlenc#sha256' => ['sha256', OPENSSL_ALGO_SHA256],
        'http://www.w3.org/2001/04/xmldsig-more#sha384' => ['sha384', OPENSSL_ALGO_SHA384],
        'http://www.w3.org/2001/04/xmlenc#sha512' => ['sha512', OPENSSL_ALGO_SHA512],
    ];
    /** @var array<string,int> signature URI => openssl alg */
    private const SIGNATURE_ALGS = [
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' => OPENSSL_ALGO_SHA256,
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384' => OPENSSL_ALGO_SHA384,
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512' => OPENSSL_ALGO_SHA512,
    ];

    private string $idpEntityId;
    private string $idpSsoUrl;
    private string $spEntityId;
    private string $spAcsUrl;
    private string $nameIdFormat;
    /** @var \OpenSSLAsymmetricKey */
    private $idpPublicKey;
    /** @var \OpenSSLAsymmetricKey|null */
    private $spPrivateKey = null;
    private ?string $spCertPem = null;
    private bool $signAuthnRequest;
    private bool $requireAssertionSignature;
    private bool $requireResponseSignature;
    private bool $allowIdpInitiated;
    private bool $allowWithoutReplayCache;
    private bool $requireEmail;
    private int $clockSkew;
    private int $maxResponseBytes;
    /** @var string[] lower-case domains, empty = allow any */
    private array $allowedDomains;
    /** @var string[] attribute Names (case-insensitive) tried for email */
    private array $emailAttributes;
    /** @var string[] attribute Names (case-insensitive) tried for display name */
    private array $nameAttributes;
    /** @var null|callable(string,int):bool true = first use (accept) */
    private $replayCallback = null;
    private ?PDO $replayPdo = null;

    /**
     * @param array{
     *   idp_entity_id:string, idp_sso_url:string,
     *   idp_cert_pem?:string, idp_cert_file?:string,
     *   sp_entity_id:string, sp_acs_url:string, name_id_format?:string,
     *   require_assertion_signature?:bool, require_response_signature?:bool,
     *   allow_idp_initiated?:bool, allow_without_replay_cache?:bool,
     *   require_email?:bool, clock_skew?:int, max_response_bytes?:int,
     *   allowed_domains?:string|string[], email_attributes?:string[],
     *   name_attributes?:string[],
     *   sp_private_key_pem?:string, sp_private_key_file?:string,
     *   sp_private_key_passphrase?:string, sp_cert_pem?:string,
     *   sp_cert_file?:string, sign_authn_request?:?bool,
     *   allow_insecure_http?:bool,
     *   replay_callback?:?callable, replay_pdo?:?PDO
     * } $config
     */
    public function __construct(array $config)
    {
        foreach (['dom', 'openssl', 'zlib'] as $ext) {
            if (!extension_loaded($ext)) {
                throw new SamlException("SAML requires the PHP $ext extension.");
            }
        }
        $this->idpEntityId = self::assertEntityId((string)($config['idp_entity_id'] ?? ''), 'idp_entity_id');
        $this->spEntityId = self::assertEntityId((string)($config['sp_entity_id'] ?? ''), 'sp_entity_id');
        $allowHttp = (bool)($config['allow_insecure_http'] ?? false);
        $this->idpSsoUrl = self::assertUrl((string)($config['idp_sso_url'] ?? ''), 'idp_sso_url', $allowHttp);
        $this->spAcsUrl = self::assertUrl((string)($config['sp_acs_url'] ?? ''), 'sp_acs_url', $allowHttp);

        $format = trim((string)($config['name_id_format'] ?? self::NAMEID_EMAIL));
        if ($format === '' || preg_match('/[\s\x00-\x1f\x7f]/', $format) || strlen($format) > 512) {
            throw new SamlException('SAML name_id_format is invalid.');
        }
        $this->nameIdFormat = $format;

        $idpCertPem = self::loadPem($config, 'idp_cert_pem', 'idp_cert_file', 'IdP certificate');
        $this->idpPublicKey = self::rsaPublicKeyFromCert($idpCertPem, 'IdP certificate');

        $this->requireAssertionSignature = (bool)($config['require_assertion_signature'] ?? true);
        $this->requireResponseSignature = (bool)($config['require_response_signature'] ?? false);
        if (!$this->requireAssertionSignature && !$this->requireResponseSignature) {
            throw new SamlException(
                'SAML config must require an assertion and/or response signature; unsigned SSO is refused.'
            );
        }
        $this->allowIdpInitiated = (bool)($config['allow_idp_initiated'] ?? false);
        $this->allowWithoutReplayCache = (bool)($config['allow_without_replay_cache'] ?? false);
        $this->requireEmail = (bool)($config['require_email'] ?? true);
        $this->clockSkew = max(0, min(900, (int)($config['clock_skew'] ?? 180)));
        $this->maxResponseBytes = max(16384, min(8388608, (int)($config['max_response_bytes'] ?? 1048576)));

        $domains = $config['allowed_domains'] ?? [];
        if (is_string($domains)) {
            $domains = preg_split('/[\s,]+/', $domains) ?: [];
        }
        $this->allowedDomains = array_values(array_filter(array_map(
            static fn ($d) => is_scalar($d) ? strtolower(rtrim(ltrim(trim((string)$d), '@'), '.')) : '',
            (array)$domains
        )));

        $this->emailAttributes = self::attributeNameList($config['email_attributes'] ?? null, [
            'email', 'mail', 'emailaddress', 'e-mail',
            'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
            'urn:oid:0.9.2342.19200300.100.1.3',
        ]);
        $this->nameAttributes = self::attributeNameList($config['name_attributes'] ?? null, [
            'displayname', 'name', 'cn', 'fullname',
            'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
            'urn:oid:2.16.840.1.113730.3.1.241',
        ]);

        // Optional SP key: signs AuthnRequests (redirect binding). A file
        // outside public_html is strongly preferred over an inline PEM.
        $keyPem = self::loadPem($config, 'sp_private_key_pem', 'sp_private_key_file', 'SP private key', true);
        if ($keyPem !== null) {
            $pass = (string)($config['sp_private_key_passphrase'] ?? '');
            $key = openssl_pkey_get_private($keyPem, $pass !== '' ? $pass : null);
            if ($key === false) {
                throw new SamlException('SP private key could not be loaded (bad PEM or passphrase).');
            }
            $details = openssl_pkey_get_details($key);
            if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA
                || (int)($details['bits'] ?? 0) < 2048) {
                throw new SamlException('SP private key must be RSA, at least 2048 bits.');
            }
            $this->spPrivateKey = $key;
        }
        $sign = $config['sign_authn_request'] ?? null;
        $this->signAuthnRequest = $sign === null ? $this->spPrivateKey !== null : (bool)$sign;
        if ($this->signAuthnRequest && $this->spPrivateKey === null) {
            throw new SamlException('sign_authn_request is on but no SP private key is configured.');
        }
        $this->spCertPem = self::loadPem($config, 'sp_cert_pem', 'sp_cert_file', 'SP certificate', true);

        if (isset($config['replay_callback']) && $config['replay_callback'] !== null) {
            $this->setReplayCallback($config['replay_callback']);
        }
        if (isset($config['replay_pdo']) && $config['replay_pdo'] !== null) {
            $this->setReplayPdo($config['replay_pdo']);
        }
    }

    /**
     * Build from the app config array (cfg()). Coordinator adds these keys
     * to config.sample.php / config.php; see swarm-v5/saml.md.
     * sp_entity_id defaults to app_url, sp_acs_url to
     * app_url . '/index.php?page=saml_acs' — both must match the IdP
     * registration exactly, so set them explicitly in production.
     */
    public static function fromAppConfig(array $cfg): self
    {
        $appUrl = rtrim(trim((string)($cfg['app_url'] ?? '')), '/');
        $bool = static function (string $key, ?bool $default) use ($cfg): ?bool {
            if (!array_key_exists($key, $cfg) || $cfg[$key] === '' || $cfg[$key] === null) {
                return $default;
            }
            return filter_var($cfg[$key], FILTER_VALIDATE_BOOLEAN);
        };
        return new self([
            'idp_entity_id' => (string)($cfg['saml_idp_entity_id'] ?? ''),
            'idp_sso_url' => (string)($cfg['saml_idp_sso_url'] ?? ''),
            'idp_cert_pem' => (string)($cfg['saml_idp_cert_pem'] ?? ''),
            'idp_cert_file' => (string)($cfg['saml_idp_cert_file'] ?? ''),
            'sp_entity_id' => (string)($cfg['saml_sp_entity_id'] ?? '') !== ''
                ? (string)$cfg['saml_sp_entity_id'] : $appUrl,
            'sp_acs_url' => (string)($cfg['saml_sp_acs_url'] ?? '') !== ''
                ? (string)$cfg['saml_sp_acs_url']
                : ($appUrl !== '' ? $appUrl . '/index.php?page=saml_acs' : ''),
            'name_id_format' => (string)($cfg['saml_name_id_format'] ?? '') !== ''
                ? (string)$cfg['saml_name_id_format'] : self::NAMEID_EMAIL,
            'require_assertion_signature' => $bool('saml_require_assertion_signature', true),
            'require_response_signature' => $bool('saml_require_response_signature', false),
            'allow_idp_initiated' => $bool('saml_allow_idp_initiated', false),
            'allowed_domains' => (string)($cfg['saml_allowed_domains'] ?? ''),
            'clock_skew' => isset($cfg['saml_clock_skew']) && $cfg['saml_clock_skew'] !== ''
                ? (int)$cfg['saml_clock_skew'] : 180,
            'sp_private_key_file' => (string)($cfg['saml_sp_private_key_file'] ?? ''),
            'sp_private_key_passphrase' => (string)($cfg['saml_sp_private_key_passphrase'] ?? ''),
            'sp_cert_file' => (string)($cfg['saml_sp_cert_file'] ?? ''),
            'sign_authn_request' => $bool('saml_sign_authn_request', null),
        ]);
    }

    /** True when the minimum IdP settings are present (for login-page UI). */
    public static function configured(array $cfg): bool
    {
        return trim((string)($cfg['saml_idp_entity_id'] ?? '')) !== ''
            && trim((string)($cfg['saml_idp_sso_url'] ?? '')) !== ''
            && (trim((string)($cfg['saml_idp_cert_pem'] ?? '')) !== ''
                || trim((string)($cfg['saml_idp_cert_file'] ?? '')) !== '');
    }

    public function idpEntityId(): string
    {
        return $this->idpEntityId;
    }

    public function spEntityId(): string
    {
        return $this->spEntityId;
    }

    public function spAcsUrl(): string
    {
        return $this->spAcsUrl;
    }

    /**
     * Replay hook: callable(string $assertionId, int $expiresAtUnix): bool
     * returning true only the first time an assertion ID is seen. It must
     * be atomic (unique-key insert), not check-then-insert.
     */
    public function setReplayCallback(callable $callback): void
    {
        $this->replayCallback = $callback;
    }

    /** Use the bundled assertion-ID table (saml_replay_ensure_table()). */
    public function setReplayPdo(PDO $pdo): void
    {
        $this->replayPdo = $pdo;
    }

    // ------------------------------------------------------------------
    // AuthnRequest (HTTP-Redirect binding)
    // ------------------------------------------------------------------

    /**
     * Build the IdP redirect URL. Persist the returned id + relay_state in
     * the session and pass them back to handleAcs().
     *
     * @return array{url:string,id:string,relay_state:string}
     */
    public function authnRequestUrl(?string $relayState = null): array
    {
        $id = '_' . bin2hex(random_bytes(16));
        if ($relayState === null || $relayState === '') {
            $relayState = rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '=');
        }
        if (strlen($relayState) > 1024 || preg_match('/[\x00-\x1f\x7f]/', $relayState)) {
            throw new SamlException('RelayState is invalid (max 1024 chars, no control characters).');
        }
        $xml = '<samlp:AuthnRequest xmlns:samlp="' . self::NS_PROTOCOL . '"'
            . ' xmlns:saml="' . self::NS_ASSERTION . '"'
            . ' ID="' . $id . '" Version="2.0"'
            . ' IssueInstant="' . gmdate('Y-m-d\TH:i:s\Z') . '"'
            . ' Destination="' . self::xmlAttr($this->idpSsoUrl) . '"'
            . ' AssertionConsumerServiceURL="' . self::xmlAttr($this->spAcsUrl) . '"'
            . ' ProtocolBinding="' . self::BINDING_POST . '">'
            . '<saml:Issuer>' . self::xmlText($this->spEntityId) . '</saml:Issuer>'
            . '<samlp:NameIDPolicy Format="' . self::xmlAttr($this->nameIdFormat) . '" AllowCreate="true"/>'
            . '</samlp:AuthnRequest>';
        $deflated = gzdeflate($xml, 9);
        if ($deflated === false) {
            throw new SamlException('Could not deflate the AuthnRequest.');
        }
        $samlRequest = base64_encode($deflated);
        $sep = str_contains($this->idpSsoUrl, '?') ? '&' : '?';
        if (!$this->signAuthnRequest) {
            $url = $this->idpSsoUrl . $sep
                . 'SAMLRequest=' . urlencode($samlRequest)
                . '&RelayState=' . urlencode($relayState);
            return ['url' => $url, 'id' => $id, 'relay_state' => $relayState];
        }
        // Redirect-binding signature: sign the URL-encoded query string in
        // SAMLRequest, RelayState, SigAlg order (SAML Bindings §3.4.4.1).
        $sigAlg = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
        $signed = 'SAMLRequest=' . urlencode($samlRequest)
            . '&RelayState=' . urlencode($relayState)
            . '&SigAlg=' . urlencode($sigAlg);
        $signature = '';
        if (!openssl_sign($signed, $signature, $this->spPrivateKey, OPENSSL_ALGO_SHA256)) {
            throw new SamlException('Could not sign the AuthnRequest.');
        }
        $url = $this->idpSsoUrl . $sep . $signed
            . '&Signature=' . urlencode(base64_encode($signature));
        return ['url' => $url, 'id' => $id, 'relay_state' => $relayState];
    }

    /** SP metadata XML for registration at the IdP. */
    public function metadata(): string
    {
        $keyDescriptor = '';
        if ($this->spCertPem !== null) {
            $cert = openssl_x509_read($this->spCertPem);
            if ($cert === false || !openssl_x509_export($cert, $pem)) {
                throw new SamlException('SP certificate could not be parsed for metadata.');
            }
            $b64 = preg_replace('/-----[^-]+-----|\s+/', '', $pem);
            $keyDescriptor = '<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="'
                . self::NS_DS . '"><ds:X509Data><ds:X509Certificate>' . $b64
                . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>';
        }
        return '<?xml version="1.0" encoding="UTF-8"?>'
            . '<md:EntityDescriptor xmlns:md="' . self::NS_METADATA . '"'
            . ' entityID="' . self::xmlAttr($this->spEntityId) . '">'
            . '<md:SPSSODescriptor AuthnRequestsSigned="'
            . ($this->signAuthnRequest ? 'true' : 'false')
            . '" WantAssertionsSigned="'
            . ($this->requireAssertionSignature ? 'true' : 'false')
            . '" protocolSupportEnumeration="' . self::NS_PROTOCOL . '">'
            . $keyDescriptor
            . '<md:NameIDFormat>' . self::xmlText($this->nameIdFormat) . '</md:NameIDFormat>'
            . '<md:AssertionConsumerService Binding="' . self::BINDING_POST . '"'
            . ' Location="' . self::xmlAttr($this->spAcsUrl) . '" index="0" isDefault="true"/>'
            . '</md:SPSSODescriptor></md:EntityDescriptor>';
    }

    // ------------------------------------------------------------------
    // ACS: validate a POSTed SAMLResponse
    // ------------------------------------------------------------------

    /**
     * Validate $_POST from the IdP and return the normalised identity.
     * Throws SamlException on ANY mismatch (fail closed).
     *
     * @param array<string,mixed> $post typically $_POST
     * @param ?string $expectedInResponseTo AuthnRequest ID from the session;
     *        required unless allow_idp_initiated is on.
     * @param ?string $expectedRelayState RelayState from the session; when
     *        given it must match exactly (CSRF binding for the login flow).
     * @return array{name_id:string,name_id_format:?string,email:?string,
     *   email_verified:bool,name:?string,attributes:array<string,string[]>,
     *   assertion_id:string,session_index:?string,in_response_to:?string,
     *   relay_state:?string,authn_instant:?string}
     */
    public function handleAcs(array $post, ?string $expectedInResponseTo = null, ?string $expectedRelayState = null): array
    {
        if ($expectedInResponseTo === null && !$this->allowIdpInitiated) {
            throw new SamlException(
                'No AuthnRequest ID in session and IdP-initiated SSO is not allowed; refusing.'
            );
        }
        if ($expectedInResponseTo !== null
            && !preg_match('/^[A-Za-z_][A-Za-z0-9_.\-]{0,255}$/', $expectedInResponseTo)) {
            throw new SamlException('Expected InResponseTo value is malformed.');
        }
        $relayState = isset($post['RelayState']) && is_string($post['RelayState'])
            ? $post['RelayState'] : null;
        if ($expectedRelayState !== null
            && ($relayState === null || !hash_equals($expectedRelayState, $relayState))) {
            throw new SamlException('SAML RelayState mismatch (possible CSRF or stale login attempt).');
        }
        $encoded = $post['SAMLResponse'] ?? null;
        if (!is_string($encoded) || trim($encoded) === '') {
            throw new SamlException('ACS request is missing SAMLResponse.');
        }
        if (strlen($encoded) > $this->maxResponseBytes * 2) {
            throw new SamlException('SAMLResponse is unreasonably large; refusing.');
        }
        $xml = base64_decode(preg_replace('/\s+/', '', $encoded), true);
        if ($xml === false || $xml === '' || strlen($xml) > $this->maxResponseBytes) {
            throw new SamlException('SAMLResponse is not valid base64 XML within size limits.');
        }
        $doc = self::parseXml($xml);

        $response = $doc->documentElement;
        if ($response === null || $response->namespaceURI !== self::NS_PROTOCOL
            || $response->localName !== 'Response') {
            throw new SamlException('SAMLResponse root is not a samlp:Response.');
        }
        if ($response->getAttribute('Version') !== '2.0') {
            throw new SamlException('SAML Response Version is not 2.0.');
        }
        $responseId = self::assertXmlId($response->getAttribute('ID'), 'Response');
        self::assertNoDuplicateIds($doc);
        $destination = $response->getAttribute('Destination');
        if ($destination !== '' && !hash_equals($this->spAcsUrl, $destination)) {
            throw new SamlException('SAML Response Destination does not match the ACS URL.');
        }
        $responseInResponseTo = $response->getAttribute('InResponseTo');
        $responseInResponseTo = $responseInResponseTo !== '' ? $responseInResponseTo : null;

        // Status must be Success before anything else is trusted.
        $status = self::onlyChild($response, self::NS_PROTOCOL, 'Status', true);
        $statusCode = self::onlyChild($status, self::NS_PROTOCOL, 'StatusCode', true);
        if ($statusCode->getAttribute('Value') !== self::STATUS_SUCCESS) {
            throw new SamlException(
                'Identity provider returned a non-Success status: '
                . substr($statusCode->getAttribute('Value'), 0, 200)
            );
        }

        if (self::children($response, self::NS_ASSERTION, 'EncryptedAssertion') !== []) {
            throw new SamlException('Encrypted SAML assertions are not supported; refusing.');
        }
        $assertions = self::children($response, self::NS_ASSERTION, 'Assertion');
        if (count($assertions) !== 1) {
            throw new SamlException('SAML Response must contain exactly one Assertion.');
        }
        $assertion = $assertions[0];
        if ($assertion->getAttribute('Version') !== '2.0') {
            throw new SamlException('SAML Assertion Version is not 2.0.');
        }
        $assertionId = self::assertXmlId($assertion->getAttribute('ID'), 'Assertion');
        if ($assertionId === $responseId) {
            throw new SamlException('Response and Assertion share an ID; refusing.');
        }

        // Signatures: verify every ds:Signature in the document, each must
        // sign the Response or the Assertion we are about to process.
        $this->verifySignatures($doc, $response, $assertion);

        // Issuer checks (assertion issuer required, response checked if sent).
        $assertionIssuer = self::childText($assertion, self::NS_ASSERTION, 'Issuer');
        if ($assertionIssuer === null || !hash_equals($this->idpEntityId, $assertionIssuer)) {
            throw new SamlException('SAML Assertion Issuer does not match the configured IdP entityID.');
        }
        $responseIssuer = self::childText($response, self::NS_ASSERTION, 'Issuer');
        if ($responseIssuer !== null && !hash_equals($this->idpEntityId, $responseIssuer)) {
            throw new SamlException('SAML Response Issuer does not match the configured IdP entityID.');
        }

        $now = time();
        $conditions = self::onlyChild($assertion, self::NS_ASSERTION, 'Conditions', true);
        $notOnOrAfter = $this->checkConditions($conditions, $now);

        // Subject / NameID / bearer confirmation.
        $subject = self::onlyChild($assertion, self::NS_ASSERTION, 'Subject', true);
        $nameIdEl = self::onlyChild($subject, self::NS_ASSERTION, 'NameID', true);
        $nameId = trim($nameIdEl->textContent);
        if ($nameId === '' || strlen($nameId) > 512 || preg_match('/[\x00-\x1f\x7f]/', $nameId)) {
            throw new SamlException('SAML NameID is empty or invalid.');
        }
        $nameIdFormat = $nameIdEl->getAttribute('Format');
        $nameIdFormat = $nameIdFormat !== '' ? $nameIdFormat : null;
        $scdInResponseTo = $this->checkSubjectConfirmation($subject, $now);

        // InResponseTo: any present value must match the session request,
        // and SP-initiated flow requires at least one matching value.
        foreach ([$responseInResponseTo, $scdInResponseTo] as $seen) {
            if ($seen !== null && $expectedInResponseTo !== null
                && !hash_equals($expectedInResponseTo, $seen)) {
                throw new SamlException('SAML InResponseTo does not match the AuthnRequest ID.');
            }
        }
        if ($expectedInResponseTo !== null
            && $responseInResponseTo === null && $scdInResponseTo === null) {
            throw new SamlException('SAML Response carries no InResponseTo for this SP-initiated login.');
        }

        // Attributes + email/name mapping.
        [$attributes, $byLowerName] = self::parseAttributes($assertion);
        $email = self::firstAttribute($byLowerName, $this->emailAttributes);
        if ($email === null && $nameIdFormat === self::NAMEID_EMAIL) {
            $email = $nameId;
        }
        if ($email !== null) {
            $email = strtolower(trim($email));
            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 255) {
                throw new SamlException('Identity provider returned an invalid email address.');
            }
        }
        if ($this->requireEmail && $email === null) {
            throw new SamlException('Identity provider did not return an email address; cannot link an account.');
        }
        if ($email !== null && !$this->emailDomainAllowed($email)) {
            throw new SamlException("Email domain of $email is not in the allowed-domains list for SSO.");
        }
        $name = self::firstAttribute($byLowerName, $this->nameAttributes);
        if ($name === null) {
            $given = self::firstAttribute($byLowerName, ['givenname', 'firstname',
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname']);
            $family = self::firstAttribute($byLowerName, ['sn', 'surname', 'lastname',
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname']);
            $joined = trim(($given ?? '') . ' ' . ($family ?? ''));
            $name = $joined !== '' ? $joined : null;
        }

        $sessionIndex = null;
        $authnInstant = null;
        foreach (self::children($assertion, self::NS_ASSERTION, 'AuthnStatement') as $stmt) {
            if ($sessionIndex === null && $stmt->getAttribute('SessionIndex') !== '') {
                $sessionIndex = substr($stmt->getAttribute('SessionIndex'), 0, 512);
            }
            if ($authnInstant === null && $stmt->getAttribute('AuthnInstant') !== '') {
                $authnInstant = $stmt->getAttribute('AuthnInstant');
            }
        }

        // Replay: consume the assertion ID only after every other check
        // passed, so a rejected attempt cannot burn a legitimate ID.
        $this->consumeAssertionId($assertionId, $notOnOrAfter + $this->clockSkew);

        return [
            'name_id' => $nameId,
            'name_id_format' => $nameIdFormat,
            'email' => $email,
            // Asserted by the trusted IdP inside the signed assertion;
            // see the class docblock for what this does and does not prove.
            'email_verified' => $email !== null,
            'name' => $name !== null ? substr(trim($name), 0, 255) : null,
            'attributes' => $attributes,
            'assertion_id' => $assertionId,
            'session_index' => $sessionIndex,
            'in_response_to' => $responseInResponseTo ?? $scdInResponseTo,
            'relay_state' => $relayState,
            'authn_instant' => $authnInstant,
        ];
    }

    public function emailDomainAllowed(string $email): bool
    {
        if ($this->allowedDomains === []) {
            return true;
        }
        $at = strrpos($email, '@');
        return $at !== false
            && in_array(strtolower(rtrim(substr($email, $at + 1), '.')), $this->allowedDomains, true);
    }

    // ------------------------------------------------------------------
    // Conditions / subject confirmation
    // ------------------------------------------------------------------

    /** Returns Conditions NotOnOrAfter as a Unix timestamp. */
    private function checkConditions(DOMElement $conditions, int $now): int
    {
        foreach ($conditions->childNodes as $child) {
            if (!$child instanceof DOMElement) {
                continue;
            }
            if ($child->namespaceURI !== self::NS_ASSERTION
                || !in_array($child->localName, ['AudienceRestriction'], true)) {
                // OneTimeUse / ProxyRestriction / foreign conditions: we
                // cannot honour them, so fail closed rather than ignore.
                throw new SamlException('Unsupported SAML Condition: ' . $child->localName);
            }
        }
        $notBefore = $conditions->getAttribute('NotBefore');
        if ($notBefore !== '' && self::parseTime($notBefore) > $now + $this->clockSkew) {
            throw new SamlException('SAML Assertion is not yet valid (Conditions NotBefore).');
        }
        $notOnOrAfterAttr = $conditions->getAttribute('NotOnOrAfter');
        if ($notOnOrAfterAttr === '') {
            throw new SamlException('SAML Conditions has no NotOnOrAfter; refusing an unbounded assertion.');
        }
        $notOnOrAfter = self::parseTime($notOnOrAfterAttr);
        if ($notOnOrAfter <= $now - $this->clockSkew) {
            throw new SamlException('SAML Assertion has expired (Conditions NotOnOrAfter).');
        }
        if ($notBefore !== '' && $notOnOrAfter - self::parseTime($notBefore) > 86400) {
            throw new SamlException('SAML Assertion validity window is unreasonably long.');
        }
        $audiences = [];
        foreach (self::children($conditions, self::NS_ASSERTION, 'AudienceRestriction') as $restriction) {
            foreach (self::children($restriction, self::NS_ASSERTION, 'Audience') as $audience) {
                $audiences[] = trim($audience->textContent);
            }
        }
        if ($audiences === []) {
            throw new SamlException('SAML Assertion has no AudienceRestriction; refusing.');
        }
        $audienceOk = false;
        foreach ($audiences as $audience) {
            if (hash_equals($this->spEntityId, $audience)) {
                $audienceOk = true;
            }
        }
        if (!$audienceOk) {
            throw new SamlException('SAML AudienceRestriction does not contain this SP entityID.');
        }
        return $notOnOrAfter;
    }

    /** Returns SubjectConfirmationData InResponseTo, if any. */
    private function checkSubjectConfirmation(DOMElement $subject, int $now): ?string
    {
        $bearer = null;
        foreach (self::children($subject, self::NS_ASSERTION, 'SubjectConfirmation') as $confirmation) {
            if ($confirmation->getAttribute('Method') === self::CM_BEARER) {
                if ($bearer !== null) {
                    throw new SamlException('Multiple bearer SubjectConfirmations; refusing.');
                }
                $bearer = $confirmation;
            }
        }
        if ($bearer === null) {
            throw new SamlException('SAML Assertion has no bearer SubjectConfirmation.');
        }
        $data = self::onlyChild($bearer, self::NS_ASSERTION, 'SubjectConfirmationData', true);
        $recipient = $data->getAttribute('Recipient');
        if ($recipient === '' || !hash_equals($this->spAcsUrl, $recipient)) {
            throw new SamlException('SAML SubjectConfirmationData Recipient does not match the ACS URL.');
        }
        $notOnOrAfter = $data->getAttribute('NotOnOrAfter');
        if ($notOnOrAfter === '' || self::parseTime($notOnOrAfter) <= $now - $this->clockSkew) {
            throw new SamlException('SAML SubjectConfirmationData is expired or unbounded.');
        }
        $notBefore = $data->getAttribute('NotBefore');
        if ($notBefore !== '' && self::parseTime($notBefore) > $now + $this->clockSkew) {
            throw new SamlException('SAML SubjectConfirmationData is not yet valid.');
        }
        $inResponseTo = $data->getAttribute('InResponseTo');
        return $inResponseTo !== '' ? $inResponseTo : null;
    }

    // ------------------------------------------------------------------
    // XMLDSig verification
    // ------------------------------------------------------------------

    private function verifySignatures(DOMDocument $doc, DOMElement $response, DOMElement $assertion): void
    {
        $xpath = new DOMXPath($doc);
        $xpath->registerNamespace('ds', self::NS_DS);
        $all = $xpath->query('//ds:Signature');
        $total = $all === false ? 0 : $all->length;

        $verified = 0;
        foreach ([['Response', $response, $this->requireResponseSignature],
                  ['Assertion', $assertion, $this->requireAssertionSignature]] as [$label, $element, $required]) {
            $signatures = self::children($element, self::NS_DS, 'Signature');
            if (count($signatures) > 1) {
                throw new SamlException("SAML $label carries multiple Signatures; refusing.");
            }
            if ($signatures === []) {
                if ($required) {
                    throw new SamlException("SAML $label is unsigned but config requires a signature.");
                }
                continue;
            }
            $this->verifyEnvelopedSignature($doc, $element, $signatures[0], $label);
            $verified++;
        }
        if ($total !== $verified) {
            // A Signature somewhere we did not verify (wrapping attempt).
            throw new SamlException('SAML document contains an unexpected Signature element.');
        }
        if ($verified === 0) {
            throw new SamlException('SAML document is unsigned; refusing.');
        }
    }

    private function verifyEnvelopedSignature(
        DOMDocument $doc,
        DOMElement $signedElement,
        DOMElement $signature,
        string $label
    ): void {
        $signedInfo = self::onlyChild($signature, self::NS_DS, 'SignedInfo', true);
        $signatureValueEl = self::onlyChild($signature, self::NS_DS, 'SignatureValue', true);

        $c14nMethod = self::onlyChild($signedInfo, self::NS_DS, 'CanonicalizationMethod', true);
        [$siExclusive, $siComments, $siPrefixes] = self::c14nSpec($c14nMethod, $label);

        $sigMethod = self::onlyChild($signedInfo, self::NS_DS, 'SignatureMethod', true);
        $sigAlgUri = $sigMethod->getAttribute('Algorithm');
        if (!isset(self::SIGNATURE_ALGS[$sigAlgUri])) {
            throw new SamlException("Unsupported SAML $label SignatureMethod: "
                . substr($sigAlgUri, 0, 200) . ' (RSA-SHA256/384/512 only).');
        }

        $references = self::children($signedInfo, self::NS_DS, 'Reference');
        if (count($references) !== 1) {
            throw new SamlException("SAML $label Signature must contain exactly one Reference.");
        }
        $reference = $references[0];
        $expectedUri = '#' . $signedElement->getAttribute('ID');
        if (!hash_equals($expectedUri, $reference->getAttribute('URI'))) {
            throw new SamlException(
                "SAML $label Signature Reference does not point at the $label being processed."
            );
        }

        // Transforms: enveloped-signature required, one c14n allowed,
        // everything else (XPath, XSLT, base64...) refused.
        $exclusive = false;
        $comments = false;
        $prefixes = null;
        $sawEnveloped = false;
        $sawC14n = false;
        $transforms = self::children($reference, self::NS_DS, 'Transforms');
        if (count($transforms) > 1) {
            throw new SamlException("SAML $label Reference has multiple Transforms elements.");
        }
        if ($transforms !== []) {
            foreach (self::children($transforms[0], self::NS_DS, 'Transform') as $transform) {
                $alg = $transform->getAttribute('Algorithm');
                if ($alg === self::ALG_ENVELOPED && !$sawEnveloped) {
                    $sawEnveloped = true;
                } elseif (in_array($alg, [self::ALG_EXC_C14N, self::ALG_EXC_C14N_COMMENTS,
                        self::ALG_C14N, self::ALG_C14N_COMMENTS], true) && !$sawC14n) {
                    [$exclusive, $comments, $prefixes] = self::c14nSpec($transform, $label);
                    $sawC14n = true;
                } else {
                    throw new SamlException("Unsupported SAML $label Signature transform: "
                        . substr($alg, 0, 200));
                }
            }
        }
        if (!$sawEnveloped) {
            throw new SamlException("SAML $label Signature lacks the enveloped-signature transform.");
        }

        $digestMethod = self::onlyChild($reference, self::NS_DS, 'DigestMethod', true);
        $digestAlgUri = $digestMethod->getAttribute('Algorithm');
        if (!isset(self::DIGEST_ALGS[$digestAlgUri])) {
            throw new SamlException("Unsupported SAML $label DigestMethod: "
                . substr($digestAlgUri, 0, 200) . ' (SHA-256/384/512 only).');
        }
        $digestValueEl = self::onlyChild($reference, self::NS_DS, 'DigestValue', true);
        $expectedDigest = base64_decode(preg_replace('/\s+/', '', trim($digestValueEl->textContent)), true);
        if ($expectedDigest === false || $expectedDigest === '') {
            throw new SamlException("SAML $label DigestValue is not valid base64.");
        }

        // Digest over the referenced element with this Signature removed.
        // Work on a clone so the live document is never mutated, and so
        // ancestor namespace context is preserved for canonicalisation.
        $clone = self::parseXml((string)$doc->saveXML());
        $cloneTarget = self::elementById($clone, $signedElement->getAttribute('ID'));
        if ($cloneTarget === null
            || $cloneTarget->namespaceURI !== $signedElement->namespaceURI
            || $cloneTarget->localName !== $signedElement->localName) {
            throw new SamlException("SAML $label could not be isolated for digest verification.");
        }
        $cloneSignatures = self::children($cloneTarget, self::NS_DS, 'Signature');
        if (count($cloneSignatures) !== 1) {
            throw new SamlException("SAML $label Signature could not be isolated for digest verification.");
        }
        $cloneTarget->removeChild($cloneSignatures[0]);
        $canonical = $cloneTarget->C14N($exclusive, $comments, null, $prefixes);
        if ($canonical === false) {
            throw new SamlException("SAML $label canonicalisation failed.");
        }
        $actualDigest = hash(self::DIGEST_ALGS[$digestAlgUri][0], $canonical, true);
        if (!hash_equals($expectedDigest, $actualDigest)) {
            throw new SamlException("SAML $label Signature digest mismatch (content was tampered with).");
        }

        // Signature over the canonicalised SignedInfo, verified ONLY with
        // the pinned IdP certificate. KeyInfo in the message is ignored.
        $signedInfoCanonical = $signedInfo->C14N($siExclusive, $siComments, null, $siPrefixes);
        if ($signedInfoCanonical === false) {
            throw new SamlException("SAML $label SignedInfo canonicalisation failed.");
        }
        $signatureBytes = base64_decode(
            preg_replace('/\s+/', '', trim($signatureValueEl->textContent)), true);
        if ($signatureBytes === false || $signatureBytes === '') {
            throw new SamlException("SAML $label SignatureValue is not valid base64.");
        }
        $ok = openssl_verify($signedInfoCanonical, $signatureBytes,
            $this->idpPublicKey, self::SIGNATURE_ALGS[$sigAlgUri]);
        if ($ok !== 1) {
            throw new SamlException("SAML $label Signature verification failed.");
        }
    }

    /**
     * @return array{0:bool,1:bool,2:?string[]} [exclusive, withComments, prefixList]
     */
    private static function c14nSpec(DOMElement $element, string $label): array
    {
        $alg = $element->getAttribute('Algorithm');
        $map = [
            self::ALG_EXC_C14N => [true, false],
            self::ALG_EXC_C14N_COMMENTS => [true, true],
            self::ALG_C14N => [false, false],
            self::ALG_C14N_COMMENTS => [false, true],
        ];
        if (!isset($map[$alg])) {
            throw new SamlException("Unsupported SAML $label canonicalisation: " . substr($alg, 0, 200));
        }
        $prefixes = null;
        foreach ($element->childNodes as $child) {
            if ($child instanceof DOMElement && $child->localName === 'InclusiveNamespaces') {
                $list = trim($child->getAttribute('PrefixList'));
                $prefixes = $list === '' ? [] : preg_split('/\s+/', $list);
            }
        }
        return [$map[$alg][0], $map[$alg][1], $prefixes];
    }

    // ------------------------------------------------------------------
    // Replay cache
    // ------------------------------------------------------------------

    private function consumeAssertionId(string $assertionId, int $expiresAt): void
    {
        if ($this->replayCallback !== null) {
            $firstUse = ($this->replayCallback)($assertionId, $expiresAt);
            if ($firstUse !== true) {
                throw new SamlException('SAML Assertion has already been used (replay).');
            }
            return;
        }
        if ($this->replayPdo !== null) {
            if (!saml_replay_check_and_store($this->replayPdo, $this->idpEntityId, $assertionId, $expiresAt)) {
                throw new SamlException('SAML Assertion has already been used (replay).');
            }
            return;
        }
        if (!$this->allowWithoutReplayCache) {
            throw new SamlException(
                'No SAML replay cache configured (setReplayPdo/setReplayCallback); refusing login.'
            );
        }
    }

    // ------------------------------------------------------------------
    // XML helpers (XXE-safe)
    // ------------------------------------------------------------------

    private static function parseXml(string $xml): DOMDocument
    {
        if (preg_match('/<!DOCTYPE/i', $xml) || preg_match('/<!ENTITY/i', $xml)) {
            throw new SamlException('SAML XML contains a DOCTYPE/entity declaration; refusing (XXE guard).');
        }
        $previous = libxml_use_internal_errors(true);
        try {
            $doc = new DOMDocument();
            $doc->preserveWhiteSpace = true; // c14n must see the signed bytes
            $doc->formatOutput = false;
            // NONET: no network. No NOENT/DTDLOAD: entities never expand
            // or load. (DOCTYPE is already rejected above.)
            $ok = $doc->loadXML($xml, LIBXML_NONET | LIBXML_COMPACT);
            if (!$ok || $doc->documentElement === null) {
                throw new SamlException('SAML XML could not be parsed.');
            }
            if ($doc->doctype !== null) {
                throw new SamlException('SAML XML contains a DOCTYPE; refusing (XXE guard).');
            }
            return $doc;
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
    }

    /** @return DOMElement[] direct children in $ns with $localName */
    private static function children(DOMElement $parent, string $ns, string $localName): array
    {
        $out = [];
        foreach ($parent->childNodes as $child) {
            if ($child instanceof DOMElement
                && $child->namespaceURI === $ns && $child->localName === $localName) {
                $out[] = $child;
            }
        }
        return $out;
    }

    private static function onlyChild(
        DOMElement $parent,
        string $ns,
        string $localName,
        bool $required
    ): ?DOMElement {
        $found = self::children($parent, $ns, $localName);
        if (count($found) > 1) {
            throw new SamlException("SAML document has multiple $localName elements; refusing.");
        }
        if ($found === []) {
            if ($required) {
                throw new SamlException("SAML document is missing required $localName.");
            }
            return null;
        }
        return $found[0];
    }

    private static function childText(DOMElement $parent, string $ns, string $localName): ?string
    {
        $el = self::onlyChild($parent, $ns, $localName, false);
        if ($el === null) {
            return null;
        }
        $text = trim($el->textContent);
        return $text !== '' ? $text : null;
    }

    private static function assertXmlId(string $id, string $label): string
    {
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_.\-]{0,255}$/', $id)) {
            throw new SamlException("SAML $label ID is missing or malformed.");
        }
        return $id;
    }

    private static function assertNoDuplicateIds(DOMDocument $doc): void
    {
        $xpath = new DOMXPath($doc);
        $nodes = $xpath->query('//@ID');
        $seen = [];
        if ($nodes !== false) {
            foreach ($nodes as $attr) {
                $value = $attr->nodeValue;
                if (isset($seen[$value])) {
                    throw new SamlException('SAML document contains duplicate IDs; refusing (wrapping guard).');
                }
                $seen[$value] = true;
            }
        }
    }

    private static function elementById(DOMDocument $doc, string $id): ?DOMElement
    {
        $xpath = new DOMXPath($doc);
        // $id is already restricted to NCName characters by assertXmlId().
        $nodes = $xpath->query('//*[@ID="' . $id . '"]');
        if ($nodes === false || $nodes->length !== 1) {
            return null;
        }
        $node = $nodes->item(0);
        return $node instanceof DOMElement ? $node : null;
    }

    /**
     * @return array{0:array<string,string[]>,1:array<string,string[]>}
     *         [attributes by Name, attributes by lower-cased Name/FriendlyName]
     */
    private static function parseAttributes(DOMElement $assertion): array
    {
        $attributes = [];
        $byLower = [];
        foreach (self::children($assertion, self::NS_ASSERTION, 'AttributeStatement') as $statement) {
            foreach (self::children($statement, self::NS_ASSERTION, 'Attribute') as $attribute) {
                $name = $attribute->getAttribute('Name');
                if ($name === '' || strlen($name) > 512) {
                    continue;
                }
                $values = [];
                foreach (self::children($attribute, self::NS_ASSERTION, 'AttributeValue') as $valueEl) {
                    // Simple text values only; structured values are skipped.
                    $hasElementChild = false;
                    foreach ($valueEl->childNodes as $child) {
                        if ($child instanceof DOMElement) {
                            $hasElementChild = true;
                            break;
                        }
                    }
                    if (!$hasElementChild) {
                        $values[] = trim($valueEl->textContent);
                    }
                }
                if ($values === []) {
                    continue;
                }
                $attributes[$name] = array_merge($attributes[$name] ?? [], $values);
                $byLower[strtolower($name)] = array_merge($byLower[strtolower($name)] ?? [], $values);
                $friendly = $attribute->getAttribute('FriendlyName');
                if ($friendly !== '') {
                    $byLower[strtolower($friendly)] = array_merge(
                        $byLower[strtolower($friendly)] ?? [], $values);
                }
            }
        }
        return [$attributes, $byLower];
    }

    /**
     * @param array<string,string[]> $byLower
     * @param string[] $names lower-cased candidate names, in priority order
     */
    private static function firstAttribute(array $byLower, array $names): ?string
    {
        foreach ($names as $name) {
            foreach ($byLower[$name] ?? [] as $value) {
                if (trim($value) !== '') {
                    return trim($value);
                }
            }
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Config / misc helpers
    // ------------------------------------------------------------------

    private static function assertEntityId(string $value, string $what): string
    {
        $value = trim($value);
        if ($value === '' || strlen($value) > 1024 || preg_match('/[\s\x00-\x1f\x7f]/', $value)) {
            throw new SamlException("SAML $what is required and must be a single URI/URN without whitespace.");
        }
        return $value;
    }

    private static function assertUrl(string $url, string $what, bool $allowHttp): string
    {
        $url = trim($url);
        if ($url === '' || preg_match('/[\s\x00-\x1f\x7f]/', $url)) {
            throw new SamlException("SAML $what is required and must be a valid URL.");
        }
        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        if ($host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new SamlException("SAML $what URL is malformed or carries credentials/fragment.");
        }
        $loopback = in_array($host, ['localhost', '::1'], true) || str_starts_with($host, '127.');
        if ($scheme === 'https' || ($scheme === 'http' && ($loopback || $allowHttp))) {
            return $url;
        }
        throw new SamlException("SAML $what must be an https URL (got: $url).");
    }

    /**
     * Load a PEM from inline config or a file. Bare base64 DER (as IdP
     * admin consoles often display certificates) is wrapped into PEM.
     */
    private static function loadPem(
        array $config,
        string $pemKey,
        string $fileKey,
        string $label,
        bool $optional = false
    ): ?string {
        $pem = trim((string)($config[$pemKey] ?? ''));
        $file = trim((string)($config[$fileKey] ?? ''));
        if ($pem === '' && $file !== '') {
            if (!is_file($file) || !is_readable($file)) {
                throw new SamlException("$label file is not readable: $file");
            }
            $pem = trim((string)file_get_contents($file));
        }
        if ($pem === '') {
            if ($optional) {
                return null;
            }
            throw new SamlException("$label is required (set $pemKey or $fileKey).");
        }
        if (!str_contains($pem, '-----BEGIN')) {
            $b64 = preg_replace('/\s+/', '', $pem);
            if (!preg_match('/^[A-Za-z0-9+\/=]+$/', $b64)) {
                throw new SamlException("$label is neither PEM nor bare base64 DER.");
            }
            $kind = str_contains($label, 'private key') ? 'PRIVATE KEY' : 'CERTIFICATE';
            $pem = "-----BEGIN $kind-----\n" . chunk_split($b64, 64, "\n") . "-----END $kind-----\n";
        }
        return $pem;
    }

    /** @return \OpenSSLAsymmetricKey */
    private static function rsaPublicKeyFromCert(string $certPem, string $label)
    {
        $cert = openssl_x509_read($certPem);
        if ($cert === false) {
            throw new SamlException("$label could not be parsed as an X.509 certificate.");
        }
        $key = openssl_pkey_get_public($cert);
        if ($key === false) {
            throw new SamlException("$label has no usable public key.");
        }
        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA
            || (int)($details['bits'] ?? 0) < 2048) {
            throw new SamlException("$label must carry an RSA key of at least 2048 bits.");
        }
        return $key;
    }

    /** @param mixed $value @param string[] $default @return string[] */
    private static function attributeNameList($value, array $default): array
    {
        if (!is_array($value) || $value === []) {
            return $default;
        }
        $out = [];
        foreach ($value as $name) {
            if (is_string($name) && trim($name) !== '') {
                $out[] = strtolower(trim($name));
            }
        }
        return $out !== [] ? $out : $default;
    }

    private static function parseTime(string $value): int
    {
        if (!preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/', $value)) {
            throw new SamlException('SAML timestamp is not a valid xs:dateTime: ' . substr($value, 0, 64));
        }
        try {
            return (new DateTimeImmutable($value))->getTimestamp();
        } catch (Throwable) {
            throw new SamlException('SAML timestamp could not be parsed: ' . substr($value, 0, 64));
        }
    }

    private static function xmlAttr(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_XML1, 'UTF-8');
    }

    private static function xmlText(string $value): string
    {
        return htmlspecialchars($value, ENT_NOQUOTES | ENT_XML1, 'UTF-8');
    }
}

// ----------------------------------------------------------------------
// Replay store (assertion IDs)
// ----------------------------------------------------------------------

/** DDL for the replay table. $mysql selects MySQL vs SQLite dialect. */
function saml_replay_ddl(bool $mysql): string
{
    $engine = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    return 'CREATE TABLE IF NOT EXISTS saml_assertion_replay ('
        . 'assertion_key VARCHAR(64) PRIMARY KEY, '
        . 'idp_entity_id VARCHAR(512) NOT NULL, '
        . 'expires_at INT NOT NULL, '
        . 'created_at INT NOT NULL)'
        . $engine;
}

/** Create the replay table if missing (safe to call on every ACS hit). */
function saml_replay_ensure_table(PDO $pdo): void
{
    $driver = (string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
    $pdo->exec(saml_replay_ddl($driver === 'mysql'));
}

/**
 * Atomically record an assertion ID. Returns true on first use, false on
 * replay. The PRIMARY KEY insert is the atomicity mechanism — concurrent
 * replays cannot both win. Expired rows are pruned opportunistically.
 */
function saml_replay_check_and_store(PDO $pdo, string $idpEntityId, string $assertionId, int $expiresAt): bool
{
    saml_replay_ensure_table($pdo);
    try {
        $pdo->prepare('DELETE FROM saml_assertion_replay WHERE expires_at < ?')
            ->execute([time() - 86400]);
    } catch (Throwable) {
        // Pruning is housekeeping; never block a login on it.
    }
    $key = hash('sha256', $idpEntityId . "\0" . $assertionId);
    try {
        $pdo->prepare(
            'INSERT INTO saml_assertion_replay (assertion_key, idp_entity_id, expires_at, created_at)
             VALUES (?, ?, ?, ?)'
        )->execute([$key, substr($idpEntityId, 0, 512), $expiresAt, time()]);
        return true;
    } catch (PDOException $ex) {
        // Integrity-constraint violation = already seen = replay.
        // Anything else is a real DB failure and must not fail open.
        $code = (string)$ex->getCode();
        if ($code === '23000' || str_contains(strtolower($ex->getMessage()), 'unique')
            || str_contains(strtolower($ex->getMessage()), 'duplicate')) {
            return false;
        }
        throw $ex;
    }
}

/** Recommended users-table columns for a durable SAML identity binding. */
function saml_users_columns_ddl(bool $mysql): array
{
    return [
        'ALTER TABLE users ADD COLUMN saml_idp_entity_id VARCHAR(512) NULL',
        'ALTER TABLE users ADD COLUMN saml_name_id VARCHAR(512) NULL',
    ];
}

function saml_users_has_identity_columns(PDO $pdo): bool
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
        return in_array('saml_idp_entity_id', $names, true)
            && in_array('saml_name_id', $names, true);
    } catch (Throwable) {
        return false;
    }
}

/**
 * Link a verified SAML identity to the app `users` table, or provision a
 * new user. Mirrors oidc_link_or_create_user() rules:
 *   1. A verified (IdP-asserted, signed) email is required.
 *   2. An existing (IdP entityID, NameID) binding wins when the optional
 *      saml_* columns exist (saml_users_columns_ddl()); a binding to a
 *      DIFFERENT NameID for the same email is refused, never re-linked.
 *      Without those columns it falls back to the oidc_issuer/oidc_sub
 *      columns with a 'saml:' issuer prefix, else email-only linking.
 *   3. An existing user with the same email is linked, keeping
 *      role/teams/envelopes; password and TOTP settings are untouched.
 *   4. Auto-provision (default on) creates a member with a random,
 *      unusable password hash; first-ever user becomes admin.
 *   5. Disabled accounts are refused. Caller MUST honour requires_totp.
 *
 * @param array{name_id:string,email:?string,email_verified:bool,name:?string} $identity
 * @param array{idp_entity_id:string,auto_provision?:bool,default_role?:string} $opts
 * @return array{user:array<string,mixed>,created:bool,linked:bool,requires_totp:bool}
 */
function saml_link_or_create_user(PDO $pdo, array $identity, array $opts): array
{
    $email = strtolower(trim((string)($identity['email'] ?? '')));
    $nameId = (string)($identity['name_id'] ?? '');
    $idpEntityId = trim((string)($opts['idp_entity_id'] ?? ''));
    if ($email === '' || $nameId === '' || $idpEntityId === '') {
        throw new SamlException('SAML identity is missing email, NameID or IdP entityID; cannot link account.');
    }
    if (empty($identity['email_verified'])) {
        throw new SamlException('Refusing to link an account from an unverified email.');
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 255
        || strlen($nameId) > 512 || strlen($idpEntityId) > 512) {
        throw new SamlException('SAML identity email/NameID/IdP entityID is invalid or too long.');
    }
    $autoProvision = (bool)($opts['auto_provision'] ?? true);
    $defaultRole = (string)($opts['default_role'] ?? 'member');
    if (!in_array($defaultRole, ['member', 'admin'], true)) {
        $defaultRole = 'member';
    }

    $ownTxn = !$pdo->inTransaction();
    if ($ownTxn) {
        $pdo->beginTransaction();
    }
    try {
        $hasSamlCols = saml_users_has_identity_columns($pdo);
        $hasOidcCols = !$hasSamlCols && function_exists('oidc_users_has_identity_columns')
            && oidc_users_has_identity_columns($pdo);
        // Binding columns actually used, if any.
        [$idpCol, $subCol, $idpValue] = $hasSamlCols
            ? ['saml_idp_entity_id', 'saml_name_id', $idpEntityId]
            : ($hasOidcCols ? ['oidc_issuer', 'oidc_sub', 'saml:' . $idpEntityId] : [null, null, null]);
        if ($idpCol !== null && strlen($idpValue) > 255 && $hasOidcCols) {
            // oidc_issuer is VARCHAR(255); a longer entityID cannot bind there.
            [$idpCol, $subCol, $idpValue] = [null, null, null];
        }

        $user = null;
        $linked = false;
        if ($idpCol !== null) {
            $st = $pdo->prepare("SELECT * FROM users WHERE $idpCol = ? AND $subCol = ?");
            $st->execute([$idpValue, $nameId]);
            $user = $st->fetch(PDO::FETCH_ASSOC) ?: null;
        }
        if ($user === null) {
            $st = $pdo->prepare('SELECT * FROM users WHERE LOWER(email) = ?');
            $st->execute([$email]);
            $user = $st->fetch(PDO::FETCH_ASSOC) ?: null;
            if ($user !== null && $idpCol !== null && !empty($user[$subCol])
                && ((string)$user[$subCol] !== $nameId || (string)$user[$idpCol] !== $idpValue)) {
                throw new SamlException(
                    'This email is already linked to a different SSO identity; an administrator must unlink it first.'
                );
            }
            $linked = $user !== null;
        }
        if ($user !== null && !empty($user['disabled'])) {
            throw new SamlException('This account has been disabled by an administrator.');
        }

        $created = false;
        if ($user === null) {
            if (!$autoProvision) {
                throw new SamlException('No HankoSign account exists for this email and SSO auto-provisioning is off.');
            }
            $count = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
            $role = $count === 0 ? 'admin' : $defaultRole;
            $name = isset($identity['name']) && is_scalar($identity['name'])
                ? substr(trim((string)$identity['name']), 0, 255) : '';
            $unusable = password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT);
            if ($idpCol !== null) {
                $pdo->prepare(
                    "INSERT INTO users (email, pass_hash, created_at, role, name, $idpCol, $subCol)
                     VALUES (?, ?, ?, ?, ?, ?, ?)"
                )->execute([$email, $unusable, gmdate('Y-m-d H:i:s'), $role,
                    $name !== '' ? $name : null, $idpValue, $nameId]);
            } else {
                $pdo->prepare(
                    'INSERT INTO users (email, pass_hash, created_at, role, name) VALUES (?, ?, ?, ?, ?)'
                )->execute([$email, $unusable, gmdate('Y-m-d H:i:s'), $role,
                    $name !== '' ? $name : null]);
            }
            $created = true;
            $st = $pdo->prepare('SELECT * FROM users WHERE id = ?');
            $st->execute([(int)$pdo->lastInsertId()]);
            $user = $st->fetch(PDO::FETCH_ASSOC);
        } elseif ($idpCol !== null && empty($user[$subCol])) {
            $pdo->prepare("UPDATE users SET $idpCol = ?, $subCol = ? WHERE id = ?")
                ->execute([$idpValue, $nameId, (int)$user['id']]);
            $user[$idpCol] = $idpValue;
            $user[$subCol] = $nameId;
        }

        if (!is_array($user)) {
            throw new SamlException('Account linking failed unexpectedly.');
        }
        if ($ownTxn) {
            $pdo->commit();
        }
        return ['user' => $user, 'created' => $created, 'linked' => $linked && !$created,
                'requires_totp' => !empty($user['totp_enabled'])];
    } catch (Throwable $ex) {
        if ($ownTxn && $pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $ex;
    }
}
