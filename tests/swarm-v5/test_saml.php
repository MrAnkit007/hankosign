<?php
declare(strict_types=1);

/**
 * Standalone SAML SP test with a mock IdP. No web server, no network.
 * Run: php swarm-v5/test_saml.php   (exit 0 = all pass)
 *
 * The mock IdP generates a real RSA key + self-signed certificate and
 * produces enveloped XMLDSig signatures (exclusive/inclusive c14n,
 * SHA-256/384) the same way Entra ID / Okta / Google Workspace do, so
 * v5_saml.php verification is exercised against genuine signatures —
 * and against tampered, expired, mis-addressed, unsigned and XXE
 * variants that must all be rejected.
 */

require __DIR__ . '/../../oidc.php';    // coexistence: no name clashes
require __DIR__ . '/../../v5_saml.php';

$PASS = 0;
$FAIL = 0;
$FAILURES = [];

function check(string $name, bool $cond, string $detail = ''): void
{
    global $PASS, $FAIL, $FAILURES;
    if ($cond) {
        $PASS++;
        echo "ok   $name\n";
    } else {
        $FAIL++;
        $FAILURES[] = $name . ($detail !== '' ? " ($detail)" : '');
        echo "FAIL $name" . ($detail !== '' ? " — $detail" : '') . "\n";
    }
}

function expectReject(string $name, callable $fn, string $needle = ''): void
{
    try {
        $fn();
        check($name, false, 'was accepted, expected rejection');
    } catch (SamlException $ex) {
        check($name, $needle === '' || str_contains($ex->getMessage(), $needle),
            'rejected with: ' . $ex->getMessage());
    } catch (Throwable $ex) {
        check($name, false, 'wrong exception: ' . get_class($ex) . ': ' . $ex->getMessage());
    }
}

// ----------------------------------------------------------------------
// Mock IdP
// ----------------------------------------------------------------------

const IDP_ENTITY = 'https://idp.example.com/metadata';
const IDP_SSO = 'https://idp.example.com/sso';
const SP_ENTITY = 'https://sign.example.com';
const SP_ACS = 'https://sign.example.com/index.php?page=saml_acs';
const REQ_ID = '_req123abc';
const RELAY = 'relay-state-xyz';

/** @return array{key:string,cert:string} PEM pair */
function makeKeyCert(string $cn): array
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    if ($key === false) {
        throw new RuntimeException('openssl_pkey_new failed');
    }
    $csr = openssl_csr_new(['commonName' => $cn], $key, ['digest_alg' => 'sha256']);
    $cert = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
    if ($csr === false || $cert === false) {
        throw new RuntimeException('certificate generation failed');
    }
    openssl_pkey_export($key, $keyPem);
    openssl_x509_export($cert, $certPem);
    return ['key' => $keyPem, 'cert' => $certPem];
}

$idp = makeKeyCert('Mock IdP');
$otherIdp = makeKeyCert('Other IdP');
$spKeys = makeKeyCert('Mock SP');

function ts(int $offsetSeconds): string
{
    return gmdate('Y-m-d\TH:i:s\Z', time() + $offsetSeconds);
}

function xe(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES | ENT_XML1, 'UTF-8');
}

/**
 * Build a SAML Response XML string (unsigned), then sign per options.
 * Options override individual fields to build the negative cases.
 */
function buildResponseXml(array $o = []): string
{
    $o = array_merge([
        'sign_assertion' => true,
        'sign_response' => false,
        'signing_key' => null,          // default: mock IdP key (set by caller via $GLOBALS)
        'email' => 'alice@example.com',
        'email_attribute' => true,
        'name' => 'Alice Example',
        'name_id' => 'alice@example.com',
        'name_id_format' => SamlSp::NAMEID_EMAIL,
        'issuer' => IDP_ENTITY,
        'audience' => SP_ENTITY,
        'recipient' => SP_ACS,
        'destination' => SP_ACS,
        'in_response_to' => REQ_ID,     // null = omit everywhere
        'not_before' => -60,
        'not_on_or_after' => 300,
        'scd_not_on_or_after' => 300,
        'status' => SamlSp::STATUS_SUCCESS,
        'hash' => 'sha256',             // sha256 | sha384
        'c14n' => 'exclusive',          // exclusive | inclusive
        'inclusive_prefixes' => null,   // e.g. 'saml'
        'assertion_id' => '_' . bin2hex(random_bytes(8)),
        'response_id' => '_' . bin2hex(random_bytes(8)),
    ], $o);

    $irt = $o['in_response_to'] !== null
        ? ' InResponseTo="' . xe((string)$o['in_response_to']) . '"' : '';
    $attrs = '';
    if ($o['email_attribute']) {
        $attrs .= '<saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress">'
            . '<saml:AttributeValue>' . xe((string)$o['email']) . '</saml:AttributeValue></saml:Attribute>';
    }
    $attrs .= '<saml:Attribute Name="displayName" FriendlyName="displayName">'
        . '<saml:AttributeValue>' . xe((string)$o['name']) . '</saml:AttributeValue></saml:Attribute>'
        . '<saml:Attribute Name="groups">'
        . '<saml:AttributeValue>staff</saml:AttributeValue>'
        . '<saml:AttributeValue>signers</saml:AttributeValue></saml:Attribute>';

    $xml = '<samlp:Response xmlns:samlp="' . SamlSp::NS_PROTOCOL . '"'
        . ' xmlns:saml="' . SamlSp::NS_ASSERTION . '"'
        . ' ID="' . xe((string)$o['response_id']) . '" Version="2.0"'
        . ' IssueInstant="' . ts(0) . '"'
        . ' Destination="' . xe((string)$o['destination']) . '"' . $irt . '>'
        . '<saml:Issuer>' . xe((string)$o['issuer']) . '</saml:Issuer>'
        . '<samlp:Status><samlp:StatusCode Value="' . xe((string)$o['status']) . '"/></samlp:Status>'
        . '<saml:Assertion ID="' . xe((string)$o['assertion_id']) . '" Version="2.0"'
        . ' IssueInstant="' . ts(0) . '">'
        . '<saml:Issuer>' . xe((string)$o['issuer']) . '</saml:Issuer>'
        . '<saml:Subject>'
        . '<saml:NameID Format="' . xe((string)$o['name_id_format']) . '">'
        . xe((string)$o['name_id']) . '</saml:NameID>'
        . '<saml:SubjectConfirmation Method="' . SamlSp::CM_BEARER . '">'
        . '<saml:SubjectConfirmationData' . $irt
        . ' NotOnOrAfter="' . ts((int)$o['scd_not_on_or_after']) . '"'
        . ' Recipient="' . xe((string)$o['recipient']) . '"/>'
        . '</saml:SubjectConfirmation></saml:Subject>'
        . '<saml:Conditions NotBefore="' . ts((int)$o['not_before']) . '"'
        . ' NotOnOrAfter="' . ts((int)$o['not_on_or_after']) . '">'
        . '<saml:AudienceRestriction><saml:Audience>' . xe((string)$o['audience'])
        . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
        . '<saml:AuthnStatement AuthnInstant="' . ts(0) . '" SessionIndex="sess-1">'
        . '<saml:AuthnContext><saml:AuthnContextClassRef>'
        . 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'
        . '</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
        . '<saml:AttributeStatement>' . $attrs . '</saml:AttributeStatement>'
        . '</saml:Assertion></samlp:Response>';

    $doc = new DOMDocument();
    $doc->preserveWhiteSpace = true;
    if (!$doc->loadXML($xml, LIBXML_NONET)) {
        throw new RuntimeException('mock IdP built unparseable XML');
    }
    $key = $o['signing_key'] ?? $GLOBALS['idp']['key'];
    $assertion = $doc->getElementsByTagNameNS(SamlSp::NS_ASSERTION, 'Assertion')->item(0);
    if ($o['sign_assertion']) {
        signElement($doc, $assertion, $key, $o);
    }
    if ($o['sign_response']) {
        signElement($doc, $doc->documentElement, $key, $o);
    }
    return (string)$doc->saveXML();
}

/** Enveloped XMLDSig signing, as a real IdP does it. */
function signElement(DOMDocument $doc, DOMElement $element, string $keyPem, array $o): void
{
    $ds = SamlSp::NS_DS;
    $hash = (string)$o['hash'];
    $digestUri = $hash === 'sha384'
        ? 'http://www.w3.org/2001/04/xmldsig-more#sha384'
        : 'http://www.w3.org/2001/04/xmlenc#sha256';
    $sigUri = 'http://www.w3.org/2001/04/xmldsig-more#rsa-' . $hash;
    $c14nUri = $o['c14n'] === 'inclusive'
        ? 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315'
        : 'http://www.w3.org/2001/10/xml-exc-c14n#';
    $exclusive = $o['c14n'] !== 'inclusive';
    $prefixes = $o['inclusive_prefixes'] !== null
        ? preg_split('/\s+/', trim((string)$o['inclusive_prefixes'])) : null;

    $signature = $doc->createElementNS($ds, 'ds:Signature');
    $signedInfo = $doc->createElementNS($ds, 'ds:SignedInfo');
    $signature->appendChild($signedInfo);
    $cm = $doc->createElementNS($ds, 'ds:CanonicalizationMethod');
    $cm->setAttribute('Algorithm', 'http://www.w3.org/2001/10/xml-exc-c14n#');
    $signedInfo->appendChild($cm);
    $sm = $doc->createElementNS($ds, 'ds:SignatureMethod');
    $sm->setAttribute('Algorithm', $sigUri);
    $signedInfo->appendChild($sm);
    $reference = $doc->createElementNS($ds, 'ds:Reference');
    $reference->setAttribute('URI', '#' . $element->getAttribute('ID'));
    $signedInfo->appendChild($reference);
    $transforms = $doc->createElementNS($ds, 'ds:Transforms');
    $reference->appendChild($transforms);
    $t1 = $doc->createElementNS($ds, 'ds:Transform');
    $t1->setAttribute('Algorithm', 'http://www.w3.org/2000/09/xmldsig#enveloped-signature');
    $transforms->appendChild($t1);
    $t2 = $doc->createElementNS($ds, 'ds:Transform');
    $t2->setAttribute('Algorithm', $c14nUri);
    if ($prefixes !== null) {
        $inc = $doc->createElementNS('http://www.w3.org/2001/10/xml-exc-c14n#', 'ec:InclusiveNamespaces');
        $inc->setAttribute('PrefixList', implode(' ', $prefixes));
        $t2->appendChild($inc);
    }
    $transforms->appendChild($t2);
    $dm = $doc->createElementNS($ds, 'ds:DigestMethod');
    $dm->setAttribute('Algorithm', $digestUri);
    $reference->appendChild($dm);
    $digestValue = $doc->createElementNS($ds, 'ds:DigestValue');
    $reference->appendChild($digestValue);
    $signatureValue = $doc->createElementNS($ds, 'ds:SignatureValue');
    $signature->appendChild($signatureValue);

    // Insert after Issuer (schema order for both Response and Assertion).
    $issuer = null;
    foreach ($element->childNodes as $child) {
        if ($child instanceof DOMElement && $child->localName === 'Issuer') {
            $issuer = $child;
            break;
        }
    }
    if ($issuer !== null && $issuer->nextSibling !== null) {
        $element->insertBefore($signature, $issuer->nextSibling);
    } elseif ($issuer !== null) {
        $element->appendChild($signature);
    } else {
        $element->insertBefore($signature, $element->firstChild);
    }

    // Digest: canonicalise a clone with the Signature removed.
    $clone = new DOMDocument();
    $clone->preserveWhiteSpace = true;
    $clone->loadXML((string)$doc->saveXML(), LIBXML_NONET);
    $xpath = new DOMXPath($clone);
    $target = $xpath->query('//*[@ID="' . $element->getAttribute('ID') . '"]')->item(0);
    foreach (iterator_to_array($target->childNodes) as $child) {
        if ($child instanceof DOMElement && $child->namespaceURI === $ds
            && $child->localName === 'Signature') {
            $target->removeChild($child);
        }
    }
    $canonical = $target->C14N($exclusive, false, null, $prefixes);
    $digestValue->appendChild($doc->createTextNode(base64_encode(hash($hash, $canonical, true))));

    $signedInfoCanonical = $signedInfo->C14N(true, false);
    $sig = '';
    $opensslAlg = $hash === 'sha384' ? OPENSSL_ALGO_SHA384 : OPENSSL_ALGO_SHA256;
    if (!openssl_sign($signedInfoCanonical, $sig, $keyPem, $opensslAlg)) {
        throw new RuntimeException('mock IdP signing failed');
    }
    $signatureValue->appendChild($doc->createTextNode(base64_encode($sig)));
}

/** SP under test with a fresh in-memory replay store. */
function makeSp(array $overrides = []): SamlSp
{
    global $idp;
    $seen = [];
    $config = array_merge([
        'idp_entity_id' => IDP_ENTITY,
        'idp_sso_url' => IDP_SSO,
        'idp_cert_pem' => $idp['cert'],
        'sp_entity_id' => SP_ENTITY,
        'sp_acs_url' => SP_ACS,
        'replay_callback' => static function (string $id, int $exp) use (&$seen): bool {
            if (isset($seen[$id])) {
                return false;
            }
            $seen[$id] = $exp;
            return true;
        },
    ], $overrides);
    return new SamlSp($config);
}

function post(string $xml, ?string $relay = RELAY): array
{
    $post = ['SAMLResponse' => base64_encode($xml)];
    if ($relay !== null) {
        $post['RelayState'] = $relay;
    }
    return $post;
}

// ----------------------------------------------------------------------
// Happy paths
// ----------------------------------------------------------------------

$identity = makeSp()->handleAcs(post(buildResponseXml()), REQ_ID, RELAY);
check('valid assertion-signed response accepted',
    $identity['email'] === 'alice@example.com' && $identity['name_id'] === 'alice@example.com');
check('display name + session index + attributes mapped',
    $identity['name'] === 'Alice Example' && $identity['session_index'] === 'sess-1'
    && ($identity['attributes']['groups'] ?? []) === ['staff', 'signers']);

$identity = makeSp(['require_response_signature' => true])
    ->handleAcs(post(buildResponseXml(['sign_response' => true])), REQ_ID, RELAY);
check('assertion+response signed accepted when both required',
    $identity['email'] === 'alice@example.com');

$identity = makeSp(['require_assertion_signature' => false, 'require_response_signature' => true])
    ->handleAcs(post(buildResponseXml(['sign_assertion' => false, 'sign_response' => true])),
        REQ_ID, RELAY);
check('response-only signed accepted when only response signature required',
    $identity['email'] === 'alice@example.com');

$identity = makeSp()->handleAcs(
    post(buildResponseXml(['email_attribute' => false])), REQ_ID, RELAY);
check('email falls back to emailAddress NameID', $identity['email'] === 'alice@example.com');

$identity = makeSp(['allowed_domains' => ['example.com']])
    ->handleAcs(post(buildResponseXml()), REQ_ID, RELAY);
check('allowed_domains accepts listed domain', $identity['email'] === 'alice@example.com');

$identity = makeSp()->handleAcs(post(buildResponseXml(['hash' => 'sha384'])), REQ_ID, RELAY);
check('RSA-SHA384 / SHA-384 digest accepted', $identity['email'] === 'alice@example.com');

$identity = makeSp()->handleAcs(post(buildResponseXml(['c14n' => 'inclusive'])), REQ_ID, RELAY);
check('inclusive c14n transform accepted', $identity['email'] === 'alice@example.com');

$identity = makeSp()->handleAcs(
    post(buildResponseXml(['inclusive_prefixes' => 'saml'])), REQ_ID, RELAY);
check('exclusive c14n with InclusiveNamespaces PrefixList accepted',
    $identity['email'] === 'alice@example.com');

$bareCert = preg_replace('/-----[^-]+-----|\s+/', '', $idp['cert']);
$identity = makeSp(['idp_cert_pem' => $bareCert])
    ->handleAcs(post(buildResponseXml()), REQ_ID, RELAY);
check('bare base64 DER IdP cert config accepted', $identity['email'] === 'alice@example.com');

$identity = makeSp(['allow_idp_initiated' => true])
    ->handleAcs(post(buildResponseXml(['in_response_to' => null])), null, RELAY);
check('IdP-initiated accepted only when explicitly allowed',
    $identity['email'] === 'alice@example.com');

// ----------------------------------------------------------------------
// Rejections: signature / wrapping
// ----------------------------------------------------------------------

expectReject('unsigned response rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['sign_assertion' => false])), REQ_ID, RELAY), 'unsigned');

expectReject('response-signed but assertion unsigned rejected by default',
    static fn () => makeSp()->handleAcs(
        post(buildResponseXml(['sign_assertion' => false, 'sign_response' => true])),
        REQ_ID, RELAY), 'Assertion is unsigned');

$tampered = str_replace('alice@example.com', 'mallory@evil.example', buildResponseXml());
expectReject('tampered email after signing rejected (digest)',
    static fn () => makeSp()->handleAcs(post($tampered), REQ_ID, RELAY), 'digest mismatch');

expectReject('signed by a different IdP key rejected',
    static fn () => makeSp()->handleAcs(
        post(buildResponseXml(['signing_key' => $GLOBALS['otherIdp']['key']])),
        REQ_ID, RELAY), 'verification failed');

// Signature wrapping: genuine signed assertion hidden in Extensions,
// forged unsigned assertion presented as the direct child.
$wrapped = (static function (): string {
    $doc = new DOMDocument();
    $doc->preserveWhiteSpace = true;
    $doc->loadXML(buildResponseXml(), LIBXML_NONET);
    $assertion = $doc->getElementsByTagNameNS(SamlSp::NS_ASSERTION, 'Assertion')->item(0);
    $forged = $assertion->cloneNode(true);
    $forged->setAttribute('ID', '_forged123');
    foreach (iterator_to_array($forged->childNodes) as $child) {
        if ($child instanceof DOMElement && $child->localName === 'Signature') {
            $forged->removeChild($child);
        }
    }
    $extensions = $doc->createElementNS(SamlSp::NS_PROTOCOL, 'samlp:Extensions');
    $doc->documentElement->appendChild($extensions);
    $extensions->appendChild($assertion); // moves the genuine one away
    $doc->documentElement->appendChild($forged);
    return str_replace('alice@example.com', 'mallory@evil.example', (string)$doc->saveXML());
})();
expectReject('signature-wrapping (hidden genuine + forged assertion) rejected',
    static fn () => makeSp()->handleAcs(post($wrapped), REQ_ID, RELAY));

$xxe = '<?xml version="1.0"?><!DOCTYPE samlp:Response [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    . buildResponseXml();
expectReject('XXE DOCTYPE/entity payload rejected',
    static fn () => makeSp()->handleAcs(post($xxe), REQ_ID, RELAY), 'DOCTYPE');

// ----------------------------------------------------------------------
// Rejections: semantic checks
// ----------------------------------------------------------------------

expectReject('expired Conditions rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['not_before' => -3600, 'not_on_or_after' => -1800])),
    REQ_ID, RELAY), 'expired');

expectReject('not-yet-valid Conditions rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['not_before' => 3600, 'not_on_or_after' => 7200])),
    REQ_ID, RELAY), 'not yet valid');

expectReject('wrong Audience rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['audience' => 'https://other.example.com'])),
    REQ_ID, RELAY), 'AudienceRestriction');

expectReject('wrong Recipient rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['recipient' => 'https://sign.example.com/other'])),
    REQ_ID, RELAY), 'Recipient');

expectReject('wrong Destination rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['destination' => 'https://sign.example.com/other'])),
    REQ_ID, RELAY), 'Destination');

expectReject('wrong Issuer rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['issuer' => 'https://evil.example.com/metadata'])),
    REQ_ID, RELAY), 'Issuer');

expectReject('wrong InResponseTo rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['in_response_to' => '_someone-elses-request'])),
    REQ_ID, RELAY), 'InResponseTo');

expectReject('missing InResponseTo rejected for SP-initiated login',
    static fn () => makeSp()->handleAcs(
        post(buildResponseXml(['in_response_to' => null])), REQ_ID, RELAY), 'InResponseTo');

expectReject('no session request ID rejected by default (IdP-initiated off)',
    static fn () => makeSp()->handleAcs(post(buildResponseXml()), null, RELAY),
    'IdP-initiated');

expectReject('RelayState mismatch rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(), 'attacker-relay'), REQ_ID, RELAY), 'RelayState');

expectReject('non-Success status rejected', static fn () => makeSp()->handleAcs(
    post(buildResponseXml(['status' => 'urn:oasis:names:tc:SAML:2.0:status:Responder'])),
    REQ_ID, RELAY), 'non-Success');

expectReject('allowed_domains rejects unlisted domain',
    static fn () => makeSp(['allowed_domains' => ['corp.example']])->handleAcs(
        post(buildResponseXml()), REQ_ID, RELAY), 'allowed-domains');

expectReject('expired SubjectConfirmationData rejected',
    static fn () => makeSp()->handleAcs(
        post(buildResponseXml(['scd_not_on_or_after' => -1800])), REQ_ID, RELAY),
    'SubjectConfirmationData');

// Replay: same assertion twice through the same SP/store.
$sp = makeSp();
$xml = buildResponseXml();
$sp->handleAcs(post($xml), REQ_ID, RELAY);
expectReject('replayed assertion rejected on second use',
    static fn () => $sp->handleAcs(post($xml), REQ_ID, RELAY), 'replay');

expectReject('no replay cache configured fails closed',
    static fn () => makeSp(['replay_callback' => null])->handleAcs(
        post(buildResponseXml()), REQ_ID, RELAY), 'replay cache');

expectReject('config requiring no signature at all refused',
    static fn () => makeSp(['require_assertion_signature' => false,
        'require_response_signature' => false]), 'unsigned SSO is refused');

$badReference = preg_replace('/URI="#_[0-9a-f]+"/', 'URI="#_elsewhere"', buildResponseXml(), 1);
expectReject('Signature Reference pointing elsewhere rejected',
    static fn () => makeSp()->handleAcs(post((string)$badReference), REQ_ID, RELAY),
    'Reference does not point');

$encrypted = str_replace(['<saml:Assertion ', '</saml:Assertion>'],
    ['<saml:EncryptedAssertion><saml:Assertion ', '</saml:Assertion></saml:EncryptedAssertion>'],
    buildResponseXml());
expectReject('EncryptedAssertion rejected (unsupported, fail closed)',
    static fn () => makeSp()->handleAcs(post($encrypted), REQ_ID, RELAY), 'Encrypted');

$dupId = buildResponseXml(['assertion_id' => '_sameid', 'response_id' => '_sameid']);
expectReject('duplicate Response/Assertion IDs rejected',
    static fn () => makeSp()->handleAcs(post($dupId), REQ_ID, RELAY));

// ----------------------------------------------------------------------
// AuthnRequest + metadata
// ----------------------------------------------------------------------

$req = makeSp()->authnRequestUrl();
$query = [];
parse_str((string)parse_url($req['url'], PHP_URL_QUERY), $query);
$inflated = gzinflate(base64_decode((string)($query['SAMLRequest'] ?? ''), true));
check('AuthnRequest redirect binding deflates to AuthnRequest XML',
    is_string($inflated) && str_contains($inflated, 'samlp:AuthnRequest')
    && str_contains($inflated, 'ID="' . $req['id'] . '"')
    && str_contains($inflated, SP_ENTITY) && str_contains($inflated, SP_ACS)
    && str_contains($inflated, SamlSp::NAMEID_EMAIL)
    && ($query['RelayState'] ?? '') === $req['relay_state']
    && !isset($query['Signature']));

$req = makeSp(['sp_private_key_pem' => $spKeys['key'], 'sp_cert_pem' => $spKeys['cert']])
    ->authnRequestUrl('fixed-relay');
$rawQuery = (string)parse_url($req['url'], PHP_URL_QUERY);
parse_str($rawQuery, $query);
$signedString = 'SAMLRequest=' . urlencode((string)$query['SAMLRequest'])
    . '&RelayState=' . urlencode((string)$query['RelayState'])
    . '&SigAlg=' . urlencode((string)$query['SigAlg']);
$verify = openssl_verify($signedString, base64_decode((string)$query['Signature'], true),
    openssl_pkey_get_public(openssl_x509_read($spKeys['cert'])), OPENSSL_ALGO_SHA256);
check('signed AuthnRequest verifies with SP cert (RSA-SHA256)',
    $verify === 1 && str_contains((string)$query['SigAlg'], 'rsa-sha256'));

$metadata = makeSp(['sp_cert_pem' => $spKeys['cert']])->metadata();
check('SP metadata carries entityID, ACS, NameIDFormat, cert',
    str_contains($metadata, 'entityID="' . SP_ENTITY . '"')
    && str_contains($metadata, 'Location="' . SP_ACS . '"')
    && str_contains($metadata, SamlSp::NAMEID_EMAIL)
    && str_contains($metadata, 'X509Certificate')
    && str_contains($metadata, 'WantAssertionsSigned="true"'));

// ----------------------------------------------------------------------
// PDO replay store + account linking (needs pdo_sqlite)
// ----------------------------------------------------------------------

if (extension_loaded('pdo_sqlite')) {
    $pdo = new PDO('sqlite::memory:', null, null,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    check('PDO replay store: first use accepted',
        saml_replay_check_and_store($pdo, IDP_ENTITY, '_assert1', time() + 300) === true);
    check('PDO replay store: second use is replay',
        saml_replay_check_and_store($pdo, IDP_ENTITY, '_assert1', time() + 300) === false);

    $spPdo = makeSp(['replay_callback' => null]);
    $spPdo->setReplayPdo($pdo);
    $xml = buildResponseXml();
    $spPdo->handleAcs(post($xml), REQ_ID, RELAY);
    expectReject('PDO-backed replay cache rejects second ACS use',
        static fn () => $spPdo->handleAcs(post($xml), REQ_ID, RELAY), 'replay');

    $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, '
        . 'email VARCHAR(255) UNIQUE NOT NULL, pass_hash VARCHAR(255) NOT NULL, '
        . 'created_at VARCHAR(32) NOT NULL, role VARCHAR(32) NOT NULL DEFAULT \'member\', '
        . 'name VARCHAR(255) NULL, disabled INT NOT NULL DEFAULT 0, '
        . 'totp_enabled INT NOT NULL DEFAULT 0, '
        . 'saml_idp_entity_id VARCHAR(512) NULL, saml_name_id VARCHAR(512) NULL)');
    $identity = ['name_id' => 'alice@example.com', 'email' => 'alice@example.com',
        'email_verified' => true, 'name' => 'Alice Example'];
    $first = saml_link_or_create_user($pdo, $identity, ['idp_entity_id' => IDP_ENTITY]);
    check('link helper provisions first user as admin',
        $first['created'] === true && $first['user']['role'] === 'admin');
    $second = saml_link_or_create_user($pdo, $identity, ['idp_entity_id' => IDP_ENTITY]);
    check('link helper re-login returns same user, not created',
        $second['created'] === false
        && (int)$second['user']['id'] === (int)$first['user']['id']);
    expectReject('link helper refuses different NameID for same email',
        static fn () => saml_link_or_create_user($pdo,
            ['name_id' => 'mallory', 'email' => 'alice@example.com',
             'email_verified' => true, 'name' => 'Mallory'],
            ['idp_entity_id' => IDP_ENTITY]), 'different SSO identity');
    $pdo->exec('UPDATE users SET disabled = 1');
    expectReject('link helper refuses disabled account',
        static fn () => saml_link_or_create_user($pdo, $identity,
            ['idp_entity_id' => IDP_ENTITY]), 'disabled');
} else {
    echo "skip PDO replay/link tests (pdo_sqlite not loaded)\n";
}

echo "\n$PASS passed, $FAIL failed\n";
if ($FAILURES !== []) {
    echo "Failures:\n - " . implode("\n - ", $FAILURES) . "\n";
}
exit($FAIL === 0 ? 0 : 1);
