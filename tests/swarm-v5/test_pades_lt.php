<?php
declare(strict_types=1);

/**
 * PAdES B-LT/B-LTA tests for v5_pades_lt.php.
 * Run: php swarm-v5/test_pades_lt.php   (exit 0 = all passed)
 *
 * Fixtures are generated locally with ext-openssl: a test CA, signer,
 * TSA and OCSP responder certificate; a hand-built CRL signed by the CA;
 * a hand-built OCSP response signed by the responder; and RFC 3161
 * tokens signed by the TSA cert (inserted as the CMS signature
 * timestamp, and via timestamp_provider / a local php -S TSA for the
 * document timestamp). No network, no live CA/TSA/OCSP trust is claimed:
 * this proves structure, cryptography and tamper detection only.
 */

$appDir = getenv('HANKOSIGN_APP_DIR') ?: dirname(__DIR__, 2);
require $appDir . '/seal.php';
require $appDir . '/v5_pades_lt.php';

$pass = 0; $fail = 0; $skip = 0;
function check(string $name, bool $cond, string $detail = ''): void
{
    global $pass, $fail;
    if ($cond) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name" . ($detail !== '' ? " — $detail" : '') . "\n"; }
}
function checkThrows(string $name, callable $fn, string $needle = ''): void
{
    try {
        $fn();
        check($name, false, 'no exception thrown');
    } catch (Throwable $ex) {
        check($name, $needle === '' || str_contains($ex->getMessage(), $needle), $ex->getMessage());
    }
}

/* ---------------------------------------------------------- fixtures -- */

function make_key(): OpenSSLAsymmetricKey
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    if ($key === false) throw new RuntimeException('keygen failed');
    return $key;
}

/** Issue a certificate. $issuerCert/$issuerKey null = self-signed. */
function make_cert(string $cn, OpenSSLAsymmetricKey $key, ?OpenSSLCertificate $issuerCert,
                   ?OpenSSLAsymmetricKey $issuerKey, string $extSection, int $serial): array
{
    $cnf = tempnam(sys_get_temp_dir(), 'sdlt');
    file_put_contents($cnf, "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\n"
        . "[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:1\n"
        . "keyUsage=critical,keyCertSign,cRLSign,digitalSignature\nsubjectKeyIdentifier=hash\n"
        . "[signer]\nbasicConstraints=critical,CA:FALSE\n"
        . "keyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=emailProtection\n"
        . "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
        . "authorityInfoAccess=OCSP;URI:https://ocsp.example.test/responder\n"
        . "crlDistributionPoints=URI:https://crl.example.test/ca.crl\n"
        . "[tsa]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        . "extendedKeyUsage=critical,timeStamping\nsubjectKeyIdentifier=hash\n"
        . "[ocsp]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        . "extendedKeyUsage=critical,OCSPSigning\nsubjectKeyIdentifier=hash\n");
    try {
        $csr = openssl_csr_new(['commonName' => $cn, 'organizationName' => 'HankoSign Test',
                                'countryName' => 'AU'], $key,
                               ['digest_alg' => 'sha256', 'config' => $cnf]);
        $cert = openssl_csr_sign($csr, $issuerCert, $issuerKey ?? $key, 365,
            ['digest_alg' => 'sha256', 'x509_extensions' => $extSection, 'config' => $cnf], $serial);
        if ($cert === false) throw new RuntimeException("cert $cn failed: " . openssl_error_string());
    } finally {
        @unlink($cnf);
    }
    openssl_x509_export($cert, $certPem);
    openssl_pkey_export($key, $keyPem);
    return ['cert' => $cert, 'cert_pem' => $certPem, 'key_pem' => $keyPem,
            'cert_der' => sdseal_pem_to_der($certPem)];
}

function make_pdf(): string
{
    $content = "BT /F1 18 Tf 72 720 Td (Hello HankoSign) Tj ET";
    $objects = [
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] '
             . '/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
        4 => '<< /Length ' . strlen($content) . " >>\nstream\n$content\nendstream",
        5 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ];
    $pdf = "%PDF-1.7\n";
    $offsets = [];
    foreach ($objects as $num => $body) {
        $offsets[$num] = strlen($pdf);
        $pdf .= "$num 0 obj\n$body\nendobj\n";
    }
    $xref = strlen($pdf);
    $pdf .= "xref\n0 6\n0000000000 65535 f \n";
    for ($i = 1; $i <= 5; $i++) $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
    $pdf .= "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n";
    return $pdf;
}

/** RFC 3161 TimeStampToken over SHA-256($data), signed by the TSA fixture. */
function make_tsa_token(string $data, array $tsa, array $ca, ?string $nonceBytes = null): string
{
    $sha256Alg = sdseal_der_seq(sdseal_der_oid('2.16.840.1.101.3.4.2.1') . sdseal_der_null());
    $tst = sdseal_der_seq(
        sdseal_der_int(1)
        . sdseal_der_oid('1.2.3.4.1')
        . sdseal_der_seq($sha256Alg . sdseal_der_octet(hash('sha256', $data, true)))
        . sdseal_der_int(random_int(1, PHP_INT_MAX - 1))
        . sdseal_der_tlv(0x18, gmdate('YmdHis') . 'Z')
        . ($nonceBytes !== null ? sdseal_der_int_bytes($nonceBytes) : '')
    );
    $attr = fn(string $oid, string $v): string =>
        sdseal_der_seq(sdseal_der_oid($oid) . sdseal_der_set([$v]));
    $signedAttrs = sdseal_der_set([
        $attr('1.2.840.113549.1.9.3', sdseal_der_oid('1.2.840.113549.1.9.16.1.4')),
        $attr('1.2.840.113549.1.9.5', sdseal_der_utctime(time())),
        $attr('1.2.840.113549.1.9.4', sdseal_der_octet(hash('sha256', $tst, true))),
    ]);
    $key = openssl_pkey_get_private($tsa['key_pem']);
    openssl_sign($signedAttrs, $signature, $key, OPENSSL_ALGO_SHA256);
    $parts = sdseal_cert_parts($tsa['cert_der']);
    $setNode = sdseal_der_parse($signedAttrs, 0);
    $signerInfo = sdseal_der_seq(
        sdseal_der_int(1)
        . sdseal_der_seq($parts['issuer_raw'] . sdseal_der_int_bytes($parts['serial_bytes']))
        . $sha256Alg
        . sdseal_der_context(0, true, sdseal_der_content($signedAttrs, $setNode))
        . sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.1.1') . sdseal_der_null())
        . sdseal_der_octet($signature)
    );
    $signedData = sdseal_der_seq(
        sdseal_der_int(1)
        . sdseal_der_set([$sha256Alg])
        . sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.9.16.1.4')
            . sdseal_der_context(0, true, sdseal_der_octet($tst)))
        . sdseal_der_context(0, true, $tsa['cert_der'] . $ca['cert_der'])
        . sdseal_der_set([$signerInfo])
    );
    return sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.7.2')
        . sdseal_der_context(0, true, $signedData));
}

/** Splice a signatureTimeStampToken into a sealed PDF's CMS (B-B -> B-T). */
function insert_signature_timestamp(string $pdf, array $tsa, array $ca): string
{
    $sigs = sdlt_signatures($pdf);
    $sig = $sigs[0];
    $cmsDer = $sig['contents_der'];
    $ciKids = sdseal_der_children($cmsDer, sdseal_der_parse($cmsDer, 0));
    $sd = sdseal_der_children($cmsDer, $ciKids[1])[0];
    $sdKids = sdseal_der_children($cmsDer, $sd);
    $siSet = end($sdKids);
    $si = sdseal_der_children($cmsDer, $siSet)[0];
    $siKids = sdseal_der_children($cmsDer, $si);
    // version, sid, digestAlg, [0] signedAttrs, sigAlg, signature
    $signatureValue = sdseal_der_content($cmsDer, $siKids[5]);
    $token = make_tsa_token($signatureValue, $tsa, $ca);
    $unsigned = sdseal_der_context(1, true,
        sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.9.16.2.14') . sdseal_der_set([$token])));
    $newSi = sdseal_der_seq(implode('', array_map(
        fn($n) => sdseal_der_raw($cmsDer, $n), $siKids)) . $unsigned);
    $sdParts = [];
    foreach ($sdKids as $kid) {
        $sdParts[] = $kid === $siSet ? sdseal_der_set([$newSi]) : sdseal_der_raw($cmsDer, $kid);
    }
    $newCms = sdseal_der_seq(sdseal_der_raw($cmsDer, $ciKids[0])
        . sdseal_der_context(0, true, sdseal_der_seq(implode('', $sdParts))));
    $reserved = strlen($sig['contents_padded_der']);
    if (strlen($newCms) > $reserved) throw new RuntimeException('CMS+token exceeds reserved Contents');
    $hex = str_pad(bin2hex($newCms), $reserved * 2, '0');
    $hexStart = $sig['byte_range'][0] + $sig['byte_range'][1] + 1;
    return substr_replace($pdf, $hex, $hexStart, $reserved * 2);
}

/** CRL signed by the CA; $revokedSerialHex listed as revoked. */
function make_crl(array $ca, string $revokedSerialHex = 'deadbeef'): string
{
    $alg = sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.1.11') . sdseal_der_null());
    $tbs = sdseal_der_seq(
        sdseal_der_int(1)
        . $alg
        . sdlt_cert_subject_raw($ca['cert_der'])
        . sdseal_der_utctime(time() - 3600)
        . sdseal_der_utctime(time() + 30 * 86400)
        . sdseal_der_seq(sdseal_der_seq(
            sdseal_der_int_bytes(hex2bin($revokedSerialHex))
            . sdseal_der_utctime(time() - 1800)))
    );
    openssl_sign($tbs, $signature, openssl_pkey_get_private($ca['key_pem']), OPENSSL_ALGO_SHA256);
    return sdseal_der_seq($tbs . $alg . sdseal_der_tlv(0x03, "\x00" . $signature));
}

/** OCSPResponse (good/revoked) for the signer, signed by the responder. */
function make_ocsp(array $signer, array $ca, array $responder, string $status = 'good'): string
{
    $hashes = sdlt_cert_id_hashes($signer['cert_der'], $ca['cert_der'], 'sha256');
    $parts = sdseal_cert_parts($signer['cert_der']);
    $certId = sdseal_der_seq(
        sdseal_der_seq(sdseal_der_oid('2.16.840.1.101.3.4.2.1') . sdseal_der_null())
        . sdseal_der_octet(hex2bin($hashes['issuer_name_hash_hex']))
        . sdseal_der_octet(hex2bin($hashes['issuer_key_hash_hex']))
        . sdseal_der_int_bytes($parts['serial_bytes']));
    $statusDer = $status === 'good'
        ? sdseal_der_tlv(0x80, '')
        : sdseal_der_context(1, true, sdseal_der_tlv(0x18, gmdate('YmdHis', time() - 600) . 'Z'));
    $single = sdseal_der_seq(
        $certId . $statusDer
        . sdseal_der_tlv(0x18, gmdate('YmdHis', time() - 300) . 'Z')
        . sdseal_der_context(0, true,
            sdseal_der_tlv(0x18, gmdate('YmdHis', time() + 7 * 86400) . 'Z')));
    $tbs = sdseal_der_seq(
        sdseal_der_context(1, true, sdlt_cert_subject_raw($responder['cert_der']))
        . sdseal_der_tlv(0x18, gmdate('YmdHis') . 'Z')
        . sdseal_der_seq($single));
    $alg = sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.1.11') . sdseal_der_null());
    openssl_sign($tbs, $signature, openssl_pkey_get_private($responder['key_pem']), OPENSSL_ALGO_SHA256);
    $basic = sdseal_der_seq($tbs . $alg . sdseal_der_tlv(0x03, "\x00" . $signature)
        . sdseal_der_context(0, true, sdseal_der_seq($responder['cert_der'])));
    return sdseal_der_seq(
        sdseal_der_tlv(0x0a, "\x00")
        . sdseal_der_context(0, true, sdseal_der_seq(
            sdseal_der_oid('1.3.6.1.5.5.7.48.1.1') . sdseal_der_octet($basic))));
}

/* ---------------------------------------------------------- run ------- */

$tmp = sys_get_temp_dir() . '/sdlt-test-' . bin2hex(random_bytes(4));
mkdir($tmp, 0700, true);

$caKey = make_key();
$ca = make_cert('HankoSign Test CA', $caKey, null, null, 'ca', 1001);
$signer = make_cert('HankoSign Test Signer', make_key(), $ca['cert'], $caKey, 'signer', 1002);
$tsa = make_cert('HankoSign Test TSA', make_key(), $ca['cert'], $caKey, 'tsa', 1003);
$responder = make_cert('HankoSign Test OCSP', make_key(), $ca['cert'], $caKey, 'ocsp', 1004);
$identity = ['cert_pem' => $signer['cert_pem'], 'key_pem' => $signer['key_pem'],
             'key_password' => null, 'chain_pem' => [$ca['cert_pem']]];
$crlDer = make_crl($ca);
$ocspDer = make_ocsp($signer, $ca, $responder);
file_put_contents("$tmp/ca.crl.pem", sdseal_der_to_pem($crlDer, 'X509 CRL'));
file_put_contents("$tmp/signer.ocsp.der", $ocspDer);

// Revocation fixtures parse and validate standalone.
$ocspParsed = hankosign_pades_lt_parse_ocsp($ocspDer);
check('OCSP fixture parses, status good',
    $ocspParsed['status'] === 0 && ($ocspParsed['singles'][0]['status'] ?? '') === 'good');
$crlParsed = hankosign_pades_lt_parse_crl($crlDer);
check('CRL fixture parses with revoked entry',
    in_array('deadbeef', $crlParsed['revoked_serials_hex'], true));
$ocspVal = sdlt_validate_ocsp($ocspDer, $signer['cert_der'], $ca['cert_der'], [], ['require_fresh' => true]);
check('OCSP validates (responder sig, EKU, delegation, CertID)', $ocspVal['valid'],
    implode('; ', $ocspVal['errors']));
$crlVal = sdlt_validate_crl($crlDer, $signer['cert_der'], $ca['cert_der'], ['require_fresh' => true]);
check('CRL validates (issuer sig, signer not revoked)', $crlVal['valid'],
    implode('; ', $crlVal['errors']));
$revokedOcsp = make_ocsp($signer, $ca, $responder, 'revoked');
check('revoked OCSP status detected',
    !sdlt_validate_ocsp($revokedOcsp, $signer['cert_der'], $ca['cert_der'])['valid']);
$urls = sdlt_cert_revocation_urls($signer['cert_pem']);
check('AIA/CRLDP https URLs discovered from signer cert',
    ($urls['ocsp'][0] ?? '') === 'https://ocsp.example.test/responder'
    && ($urls['crl'][0] ?? '') === 'https://crl.example.test/ca.crl',
    json_encode($urls));
$req = sdlt_build_ocsp_request($signer['cert_der'], $ca['cert_der']);
check('OCSP request DER builds as one TLV',
    sdseal_der_parse($req, 0)['total'] === strlen($req));

// SSRF guards (no network touched: all rejected before connecting).
checkThrows('OCSP fetch rejects plain http',
    fn() => hankosign_pades_lt_fetch_ocsp($signer['cert_pem'], $ca['cert_pem'],
        ['ocsp_url' => 'http://ocsp.example.test/']), 'https');
checkThrows('OCSP fetch rejects loopback IP literal',
    fn() => hankosign_pades_lt_fetch_ocsp($signer['cert_pem'], $ca['cert_pem'],
        ['ocsp_url' => 'https://127.0.0.1/ocsp']), 'SSRF');
checkThrows('CRL fetch rejects IPv6 loopback',
    fn() => hankosign_pades_lt_fetch_crl('https://[::1]/ca.crl'), 'SSRF');
checkThrows('OCSP fetch rejects embedded credentials',
    fn() => hankosign_pades_lt_fetch_ocsp($signer['cert_pem'], $ca['cert_pem'],
        ['ocsp_url' => 'https://user:pass@ocsp.example.test/']), 'https');
checkThrows('allowed_revocation_hosts pin enforced',
    fn() => hankosign_pades_lt_fetch_crl('https://crl.example.test/ca.crl', null,
        ['allowed_revocation_hosts' => ['other.example.test']]), 'allowed_revocation_hosts');

// Seal B-B, verify levels step by step.
$pdf = make_pdf();
$sealed = hankosign_seal_pdf_bytes($pdf, $identity, ['contents_size' => 32768]);
$bb = $sealed['pdf'];
$v = hankosign_pades_lt_verify_bytes($bb);
check('sealed PDF verifies as B-B', $v['valid'] && $v['level'] === 'B-B',
    json_encode($v['errors']) . ' level=' . var_export($v['level'], true));

checkThrows('require_revocation with no evidence refused',
    fn() => hankosign_pades_lt_add_dss_bytes($bb,
        ['identity' => $identity, 'require_revocation' => true]), 'require_revocation');
checkThrows('revoked OCSP evidence refused at DSS build',
    fn() => hankosign_pades_lt_add_dss_bytes($bb,
        ['identity' => $identity, 'ocsp_ders' => [$revokedOcsp]]), 'REVOKED');
checkThrows('archive timestamp without TSA config refused',
    fn() => hankosign_pades_lt_add_archive_timestamp_bytes($bb, []), 'timestamp_url');

// DSS on a B-B signature: valid, but honestly not B-LT.
$dssOnly = hankosign_pades_lt_add_dss_bytes($bb, [
    'identity' => $identity,
    'ocsp_files' => ["$tmp/signer.ocsp.der"],
    'crl_files' => ["$tmp/ca.crl.pem"],
    'require_revocation' => true,
]);
check('DSS added: certs+OCSP+CRL embedded',
    $dssOnly['dss']['certs'] >= 2 && $dssOnly['dss']['ocsps'] === 1 && $dssOnly['dss']['crls'] === 1,
    json_encode($dssOnly['dss']));
check('DSS structure present in PDF',
    str_contains($dssOnly['pdf'], '/DSS') && str_contains($dssOnly['pdf'], '/Certs')
    && str_contains($dssOnly['pdf'], '/OCSPs') && str_contains($dssOnly['pdf'], '/CRLs')
    && str_contains($dssOnly['pdf'], '/VRI') && str_contains($dssOnly['pdf'], '/TU'));
$v = hankosign_pades_lt_verify_bytes($dssOnly['pdf']);
check('B-B + DSS verifies but level stays B-B (not B-LT)',
    $v['valid'] && $v['level'] === 'B-B', json_encode($v['errors']));
check('VRI key is SHA-1 of exact CMS DER and present',
    ($v['signatures'][0]['vri_present'] ?? false)
    && ($v['signatures'][0]['vri_key'] ?? '') === ($dssOnly['dss']['vri_keys'][0] ?? 'x'));
check('chain embedded: signer + CA in DSS, VRI revocation evidence valid',
    ($v['dss']['certs'] ?? 0) >= 2
    && ($v['signatures'][0]['revocation']['evidence_valid'] ?? false));
check('seal.php verify alone rejects trailing DSS (wiring must use LT verify)',
    !hankosign_seal_verify_bytes($dssOnly['pdf'])['valid']);

// B-T via inserted signature timestamp, then DSS => B-LT.
$bt = insert_signature_timestamp($bb, $tsa, $ca);
$v = hankosign_pades_lt_verify_bytes($bt);
check('signature timestamp verifies as B-T', $v['valid'] && $v['level'] === 'B-T',
    json_encode($v['errors']) . ' level=' . var_export($v['level'], true));
$blt = hankosign_pades_lt_add_dss_bytes($bt, [
    'identity' => $identity, 'ocsp_ders' => [$ocspDer], 'crl_ders' => [$crlDer],
])['pdf'];
$v = hankosign_pades_lt_verify_bytes($blt);
check('B-T + DSS verifies as B-LT', $v['valid'] && $v['level'] === 'B-LT',
    json_encode($v['errors']) . ' level=' . var_export($v['level'], true));

// DSS refresh merges without duplicating material.
$refreshed = hankosign_pades_lt_add_dss_bytes($blt, [
    'identity' => $identity, 'ocsp_ders' => [$ocspDer], 'crl_ders' => [$crlDer],
]);
$v = hankosign_pades_lt_verify_bytes($refreshed['pdf']);
check('DSS refresh dedupes and stays B-LT',
    $v['valid'] && $v['level'] === 'B-LT' && $refreshed['dss']['certs'] === 2
    && $refreshed['dss']['ocsps'] === 1, json_encode($refreshed['dss']));

// Archive timestamp => B-LTA; second one chains.
$provider = fn(string $data): string => make_tsa_token($data, $tsa, $ca);
$blta = hankosign_pades_lt_add_archive_timestamp_bytes($blt,
    ['timestamp_provider' => $provider])['pdf'];
check('DocTimeStamp structure present',
    str_contains($blta, '/DocTimeStamp') && str_contains($blta, '/ETSI.RFC3161'));
$v = hankosign_pades_lt_verify_bytes($blta);
check('B-LT + DocTimeStamp verifies as B-LTA',
    $v['valid'] && $v['level'] === 'B-LTA' && count($v['archive_timestamps']) === 1
    && $v['archive_timestamps'][0]['valid'], json_encode($v['errors']));
$blta2 = hankosign_pades_lt_add_archive_timestamp_bytes($blta,
    ['timestamp_provider' => $provider])['pdf'];
$v = hankosign_pades_lt_verify_bytes($blta2);
check('second archive timestamp chains, still B-LTA',
    $v['valid'] && $v['level'] === 'B-LTA' && count($v['archive_timestamps']) === 2
    && $v['archive_timestamps'][1]['covered_end'] > $v['archive_timestamps'][0]['covered_end'],
    json_encode($v['errors']));

// Upgrade convenience: DSS + archive TS in one call.
$upgraded = hankosign_pades_lt_upgrade_bytes($bt, [
    'identity' => $identity, 'ocsp_ders' => [$ocspDer], 'crl_ders' => [$crlDer],
    'timestamp_provider' => $provider, 'require_revocation' => true,
]);
$v = hankosign_pades_lt_verify_bytes($upgraded['pdf']);
check('upgrade_bytes reaches B-LTA in one call',
    $v['valid'] && $v['level'] === 'B-LTA', json_encode($v['errors']));

// File variants round-trip.
file_put_contents("$tmp/in.pdf", $bt);
hankosign_pades_lt_upgrade_file("$tmp/in.pdf", "$tmp/out.pdf", [
    'identity' => $identity, 'ocsp_files' => ["$tmp/signer.ocsp.der"],
    'crl_files' => ["$tmp/ca.crl.pem"], 'timestamp_provider' => $provider,
]);
$v = hankosign_pades_lt_verify_file("$tmp/out.pdf");
check('file variants round-trip to B-LTA', $v['valid'] && $v['level'] === 'B-LTA',
    json_encode($v['errors']));

// Tamper detection.
$tamperedContent = str_replace('Hello HankoSign', 'Jello HankoSign', $blta);
$v = hankosign_pades_lt_verify_bytes($tamperedContent);
check('tampered page content rejected', !$v['valid'] && $v['level'] === null);

$ocspPos = strpos($blt, $ocspDer);
$tamperedDss = $blt;
$tamperedDss[$ocspPos + strlen($ocspDer) - 5] =
    chr(ord($tamperedDss[$ocspPos + strlen($ocspDer) - 5]) ^ 0x01);
$v = hankosign_pades_lt_verify_bytes($tamperedDss);
check('tampered DSS OCSP stream rejected', !$v['valid'],
    json_encode($v['errors']));

$vriKey = hankosign_pades_lt_verify_bytes($blt)['signatures'][0]['vri_key'];
$badKey = ($vriKey[0] === 'A' ? 'B' : 'A') . substr($vriKey, 1);
$tamperedVri = str_replace('/' . $vriKey, '/' . $badKey, $blt);
$v = hankosign_pades_lt_verify_bytes($tamperedVri);
check('VRI hash mismatch rejected',
    !$v['valid'] && str_contains(implode(' ', $v['errors']), 'VRI'));

$tamperedAfterLta = $blta;
$pos = strpos($tamperedAfterLta, $crlDer);
$tamperedAfterLta[$pos + 20] = chr(ord($tamperedAfterLta[$pos + 20]) ^ 0x01);
$v = hankosign_pades_lt_verify_bytes($tamperedAfterLta);
check('DSS tamper after archive timestamp rejected (imprint + CRL)',
    !$v['valid'], json_encode($v['errors']));

$v = hankosign_pades_lt_verify_bytes($blta . "\n% appended junk\n");
check('appended junk after B-LTA rejected', !$v['valid']);
$v = hankosign_pades_lt_verify_bytes($blt . "\n% appended junk\n");
check('appended junk after B-LT (non-DSS update) rejected', !$v['valid']);

// Real HTTP TSA path via php -S (seal.php B-T + archive timestamp_url),
// when a local server can be started. The token builder above already
// covers the cryptography; this covers the RFC 3161 wire pattern.
$server = null;
if (function_exists('proc_open')) {
    file_put_contents("$tmp/tsa-cert.pem", $tsa['cert_pem']);
    file_put_contents("$tmp/tsa-key.pem", $tsa['key_pem']);
    file_put_contents("$tmp/ca-cert.pem", $ca['cert_pem']);
    $router = <<<'PHP'
<?php
$appDir = getenv('HANKOSIGN_APP_DIR');
require $appDir . '/seal.php';
$req = file_get_contents('php://input');
$kids = sdseal_der_children($req, sdseal_der_parse($req, 0));
// version, messageImprint, [policy], nonce, certReq
$imprintKids = sdseal_der_children($req, $kids[1]);
$imprint = sdseal_der_content($req, $imprintKids[1]);
$nonce = null;
foreach (array_slice($kids, 2) as $k) {
    if ($k['tag'] === 0x02) $nonce = sdseal_der_content($req, $k);
}
$tsaCertPem = file_get_contents(__DIR__ . '/tsa-cert.pem');
$tsaKeyPem = file_get_contents(__DIR__ . '/tsa-key.pem');
$caCertPem = file_get_contents(__DIR__ . '/ca-cert.pem');
$tsaDer = sdseal_pem_to_der($tsaCertPem);
$sha256Alg = sdseal_der_seq(sdseal_der_oid('2.16.840.1.101.3.4.2.1') . sdseal_der_null());
$tst = sdseal_der_seq(sdseal_der_int(1) . sdseal_der_oid('1.2.3.4.1')
    . sdseal_der_seq($sha256Alg . sdseal_der_octet($imprint))
    . sdseal_der_int(random_int(1, PHP_INT_MAX - 1))
    . sdseal_der_tlv(0x18, gmdate('YmdHis') . 'Z')
    . ($nonce !== null ? sdseal_der_int_bytes($nonce) : ''));
$attr = fn($oid, $v) => sdseal_der_seq(sdseal_der_oid($oid) . sdseal_der_set([$v]));
$signedAttrs = sdseal_der_set([
    $attr('1.2.840.113549.1.9.3', sdseal_der_oid('1.2.840.113549.1.9.16.1.4')),
    $attr('1.2.840.113549.1.9.5', sdseal_der_utctime(time())),
    $attr('1.2.840.113549.1.9.4', sdseal_der_octet(hash('sha256', $tst, true))),
]);
openssl_sign($signedAttrs, $signature, openssl_pkey_get_private($tsaKeyPem), OPENSSL_ALGO_SHA256);
$parts = sdseal_cert_parts($tsaDer);
$setNode = sdseal_der_parse($signedAttrs, 0);
$signerInfo = sdseal_der_seq(sdseal_der_int(1)
    . sdseal_der_seq($parts['issuer_raw'] . sdseal_der_int_bytes($parts['serial_bytes']))
    . $sha256Alg
    . sdseal_der_context(0, true, sdseal_der_content($signedAttrs, $setNode))
    . sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.1.1') . sdseal_der_null())
    . sdseal_der_octet($signature));
$signedData = sdseal_der_seq(sdseal_der_int(1) . sdseal_der_set([$sha256Alg])
    . sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.9.16.1.4')
        . sdseal_der_context(0, true, sdseal_der_octet($tst)))
    . sdseal_der_context(0, true, $tsaDer . sdseal_pem_to_der($caCertPem))
    . sdseal_der_set([$signerInfo]));
$token = sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.7.2')
    . sdseal_der_context(0, true, $signedData));
header('Content-Type: application/timestamp-reply');
echo sdseal_der_seq(sdseal_der_seq(sdseal_der_int(0)) . $token);
PHP;
    file_put_contents("$tmp/router.php", $router);
    $port = random_int(20000, 45000);
    $env = array_merge(getenv(), ['HANKOSIGN_APP_DIR' => $appDir]);
    $server = @proc_open(
        [PHP_BINARY, '-S', "127.0.0.1:$port", '-t', $tmp, "$tmp/router.php"],
        [['pipe', 'r'], ['file', "$tmp/server.log", 'a'], ['file', "$tmp/server.log", 'a']],
        $pipes, null, $env);
    $up = false;
    if (is_resource($server)) {
        for ($i = 0; $i < 50; $i++) {
            $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
            if ($sock) { fclose($sock); $up = true; break; }
            usleep(100000);
        }
    }
    if ($up) {
        $tsaUrl = "http://127.0.0.1:$port/tsa";
        $sealedBt = hankosign_seal_pdf_bytes($pdf, $identity,
            ['timestamp_url' => $tsaUrl, 'timestamp_required' => true]);
        check('seal.php B-T via local HTTP TSA', $sealedBt['mode'] === 'pades-b-t',
            json_encode($sealedBt['timestamp']));
        $httpLta = hankosign_pades_lt_upgrade_bytes($sealedBt['pdf'], [
            'identity' => $identity, 'ocsp_ders' => [$ocspDer], 'crl_ders' => [$crlDer],
            'timestamp_url' => $tsaUrl, 'require_revocation' => true,
        ]);
        $v = hankosign_pades_lt_verify_bytes($httpLta['pdf']);
        check('HTTP TSA archive timestamp reaches B-LTA',
            $v['valid'] && $v['level'] === 'B-LTA', json_encode($v['errors']));
    } else {
        $skip++;
        echo "skip local HTTP TSA (php -S did not start)\n";
    }
    if (is_resource($server)) {
        proc_terminate($server);
        proc_close($server);
    }
} else {
    $skip++;
    echo "skip local HTTP TSA (proc_open unavailable)\n";
}

foreach (glob("$tmp/*") ?: [] as $f) @unlink($f);
@rmdir($tmp);

echo "\n$pass passed, $fail failed, $skip skipped\n";
exit($fail === 0 ? 0 : 1);
