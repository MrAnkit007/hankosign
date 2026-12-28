<?php
declare(strict_types=1);

/**
 * HankoSign PAdES B-LT / B-LTA — DSS + document (archive) timestamps.
 *
 * Builds on seal.php (B-B / B-T). This file is NOT wired in by itself:
 * the coordinator calls it after hankosign_seal_pdf_*() at completion time
 * and uses hankosign_pades_lt_verify_*() instead of (or in addition to)
 * hankosign_seal_verify_*() at verify time. See swarm-v5/pades-lt.md.
 *
 * What it adds, per ETSI EN 319 142-1 / ISO 32000-2 §12.8.4.3:
 *   1. B-LT: an incremental update carrying a Document Security Store
 *      (/DSS in the catalog) with /Certs, /OCSPs and /CRLs stream arrays
 *      (DER-encoded certificates, OCSP responses, CRLs) and a /VRI
 *      dictionary keyed by the uppercase hex SHA-1 hash of each
 *      signature's /Contents CMS DER (zero padding excluded), each VRI
 *      entry referencing the validation material for that signature
 *      (/Cert /OCSP /CRL) plus /TU (time of update). Certificates come
 *      from the signer identity (cert + chain), from the CMS already
 *      embedded in each signature, and/or from supplied files. OCSP/CRL
 *      data comes from supplied DER/PEM files/blobs, or is fetched from
 *      a configured responder / CRL URL (https only, SSRF-guarded,
 *      timeout + size caps, no redirects), or auto-discovered from the
 *      signer certificate's AIA / CRLDistributionPoints extensions.
 *      Fetched/supplied OCSP and CRL data is cryptographically checked
 *      (responder/issuer signature, CertID/issuer match, status,
 *      freshness) before it is embedded; bad data is refused, not stored.
 *   2. B-LTA: a /DocTimeStamp incremental update (ETSI.RFC3161) whose
 *      RFC 3161 token's message imprint is SHA-256 over the ByteRange
 *      data, i.e. over everything before it including the DSS. Uses the
 *      existing seal.php TSA pattern (sdseal_rfc3161_timestamp). Calling
 *      it again adds a second, chainable archive timestamp covering the
 *      first (renew before the TSA certificate / hash algorithm ages out).
 *   3. Verification: parses the DSS, checks VRI keys against the actual
 *      signature Contents hashes, resolves every VRI/DSS reference,
 *      re-validates embedded OCSP/CRL signatures and status, verifies
 *      document timestamps, detects tampering (covered-byte changes,
 *      DSS stream corruption, VRI key mismatch, unsigned appended
 *      content), and reports the level honestly per signature:
 *      B-B, B-T, B-LT or B-LTA, with the reasons a higher level was
 *      NOT claimed. A DSS without a signature timestamp is reported as
 *      B-B + DSS, not B-LT. A document timestamp over a document
 *      without complete DSS material is not B-LTA.
 *
 * What this is NOT: code cannot create trust. B-LT/B-LTA structure with
 * a self-signed certificate or a private TSA is still not trusted by
 * Adobe (no AATL claim) or qualified in the EU (no QTSP/EUTL claim).
 * Trust depends entirely on the external CA chain, OCSP responder, CRL
 * issuer and TSA the operator configures. chain_trusted is only ever
 * evaluated against a caller-supplied CA bundle (opts ca_bundle) and
 * never implies Adobe/AATL trust. Revocation checking here validates
 * the embedded evidence; it is not a full ETSI validation-policy engine
 * (no path validation to a trust anchor, no policy OIDs, no proof-of-
 * existence modelling beyond the timestamps present).
 *
 * Public API:
 *   hankosign_pades_lt_add_dss_bytes(string $pdf, array $opts = []): array // + ['pdf'=>bytes]
 *   hankosign_pades_lt_add_dss_file(string $in, string $out, array $opts = []): array
 *   hankosign_pades_lt_add_archive_timestamp_bytes(string $pdf, array $opts = []): array
 *   hankosign_pades_lt_add_archive_timestamp_file(string $in, string $out, array $opts = []): array
 *   hankosign_pades_lt_upgrade_bytes(string $pdf, array $opts = []): array // DSS, then archive TS if configured
 *   hankosign_pades_lt_upgrade_file(string $in, string $out, array $opts = []): array
 *   hankosign_pades_lt_verify_bytes(string $pdf, array $opts = []): array
 *   hankosign_pades_lt_verify_file(string $path, array $opts = []): array
 *   hankosign_pades_lt_fetch_ocsp(string $signerCertPem, string $issuerCertPem, array $opts = []): array
 *   hankosign_pades_lt_fetch_crl(string $url, ?string $issuerCertPem = null, array $opts = []): array
 *   hankosign_pades_lt_parse_ocsp(string $der): array   // OCSPResponse or BasicOCSPResponse
 *   hankosign_pades_lt_parse_crl(string $der): array
 *   hankosign_pades_lt_vri_key(string $cmsDer): string  // uppercase hex SHA-1
 *   hankosign_pades_lt_audit_summary(array $result): string
 *        // human-readable, whitelist only: no output path, VRI keys or JSON
 *
 * Requires seal.php to be loaded first (DER/PDF/TSA helpers are reused,
 * seal.php itself is not modified).
 */

if (!function_exists('hankosign_seal_verify_bytes')) {
    throw new RuntimeException('v5_pades_lt.php requires seal.php to be loaded first');
}

/* ============================================================ small utils = */

function sdlt_pdf_date(int $ts): string
{
    return "(D:" . gmdate('YmdHis', $ts) . "+00'00')";
}

/** Parse a PDF date string body "D:20260101120000+00'00'" to epoch, or null. */
function sdlt_parse_pdf_date(string $raw): ?int
{
    $raw = trim($raw, " \t\r\n()");
    if (!preg_match('/^D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?/', $raw, $m)) return null;
    $epoch = gmmktime((int)($m[4] ?? 0), (int)($m[5] ?? 0), (int)($m[6] ?? 0),
        (int)$m[2], (int)$m[3], (int)$m[1]);
    if (preg_match("/([+-])(\d{2})'(\d{2})'/", $raw, $tz)) {
        $offset = ((int)$tz[2] * 3600 + (int)$tz[3] * 60) * ($tz[1] === '-' ? -1 : 1);
        $epoch -= $offset;
    }
    return $epoch;
}

/** Parse UTCTime / GeneralizedTime DER content to epoch, or null. */
function sdlt_parse_asn1_time(string $raw, int $tag): ?int
{
    if ($tag === 0x17 && preg_match('/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/', $raw, $m)) {
        $year = (int)$m[1] < 50 ? 2000 + (int)$m[1] : 1900 + (int)$m[1];
        return gmmktime((int)$m[4], (int)$m[5], (int)($m[6] ?? 0), (int)$m[2], (int)$m[3], $year);
    }
    if ($tag === 0x18 && preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/', $raw, $m)) {
        return gmmktime((int)$m[4], (int)$m[5], (int)$m[6], (int)$m[2], (int)$m[3], (int)$m[1]);
    }
    return null;
}

function sdlt_iso(?int $epoch): ?string
{
    return $epoch === null ? null : gmdate('Y-m-d\TH:i:s\Z', $epoch);
}

/** Signature-algorithm OID => [hash name, openssl algo] for CRL/OCSP checks. */
function sdlt_sig_alg(string $oid): ?array
{
    static $map = [
        '1.2.840.113549.1.1.11' => ['sha256', OPENSSL_ALGO_SHA256], // sha256WithRSAEncryption
        '1.2.840.113549.1.1.12' => ['sha384', OPENSSL_ALGO_SHA384],
        '1.2.840.113549.1.1.13' => ['sha512', OPENSSL_ALGO_SHA512],
        '1.2.840.113549.1.1.14' => ['sha224', OPENSSL_ALGO_SHA224],
        '1.2.840.113549.1.1.5'  => ['sha1', OPENSSL_ALGO_SHA1],     // reported weak by callers
        '1.2.840.10045.4.3.2'   => ['sha256', OPENSSL_ALGO_SHA256], // ecdsa-with-SHA256
        '1.2.840.10045.4.3.3'   => ['sha384', OPENSSL_ALGO_SHA384],
        '1.2.840.10045.4.3.4'   => ['sha512', OPENSSL_ALGO_SHA512],
        '1.2.840.10045.4.1'     => ['sha1', OPENSSL_ALGO_SHA1],
        '1.2.840.113549.1.1.10' => null, // RSASSA-PSS: openssl_verify needs padding opts; unsupported here
    ];
    return $map[$oid] ?? null;
}

/** BIT STRING content => raw bytes (unused-bits byte must be 0 for signatures). */
function sdlt_bit_string_bytes(string $content): string
{
    if ($content === '' || $content[0] !== "\x00") {
        throw new RuntimeException('BIT STRING with non-zero unused bits where a signature was expected');
    }
    return substr($content, 1);
}

/** SubjectPublicKeyInfo public-key bytes (BIT STRING contents) of a cert. */
function sdlt_cert_pubkey_bytes(string $certDer): string
{
    $cert = sdseal_der_parse($certDer, 0);
    $top = sdseal_der_children($certDer, $cert);
    $tbs = sdseal_der_children($certDer, $top[0]);
    $i = (($tbs[0]['tag'] ?? 0) === 0xa0) ? 1 : 0;
    // serial, signature, issuer, validity, subject, spki
    $spki = sdseal_der_children($certDer, $tbs[$i + 5]);
    if (count($spki) !== 2 || $spki[1]['tag'] !== 0x03) {
        throw new RuntimeException('Certificate: bad subjectPublicKeyInfo');
    }
    return sdlt_bit_string_bytes(sdseal_der_content($certDer, $spki[1]));
}

function sdlt_cert_subject_raw(string $certDer): string
{
    return sdseal_cert_parts($certDer)['subject_raw'];
}

/** Accept DER or PEM (any label) and return DER. */
function sdlt_to_der(string $blob, string $what): string
{
    $blob = trim($blob);
    if (str_starts_with($blob, '-----BEGIN')) {
        return sdseal_pem_to_der($blob);
    }
    if ($blob === '') throw new RuntimeException("$what: empty data");
    // DER must be exactly one TLV.
    $node = sdseal_der_parse($blob, 0);
    if ($node['total'] !== strlen($blob)) {
        throw new RuntimeException("$what: trailing bytes after DER structure");
    }
    return $blob;
}

function sdlt_read_file_capped(string $path, int $maxBytes, string $what): string
{
    if (!is_file($path)) throw new RuntimeException("$what file not readable: " . basename($path));
    if (filesize($path) > $maxBytes) throw new RuntimeException("$what file exceeds size cap: " . basename($path));
    $data = @file_get_contents($path);
    if ($data === false) throw new RuntimeException("$what file not readable: " . basename($path));
    return $data;
}

/* ============================================================ PDF reading = */

/**
 * Enumerate every /ByteRange signature dictionary: document signatures
 * and document timestamps, in file order of their ByteRange.
 * @return array[] each: type, sub_filter, byte_range, contents_der (exact
 *         DER, padding trimmed), contents_padded_der, covered_end, dict
 */
function sdlt_signatures(string $pdf): array
{
    $out = [];
    $fileLen = strlen($pdf);
    if (!preg_match_all('/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/',
            $pdf, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        return $out;
    }
    if (count($m) > 64) throw new RuntimeException('Implausibly many /ByteRange occurrences');
    $seen = [];
    foreach ($m as $match) {
        $digits = [$match[1][0], $match[2][0], $match[3][0], $match[4][0]];
        if (max(array_map('strlen', $digits)) > 10) continue;
        $br = array_map('intval', $digits);
        $dict = sdseal_pdf_sig_dict_for($pdf, $match[0][1], $br);
        if ($dict === null) continue;
        $key = implode(',', $br);
        if (isset($seen[$key])) continue;
        $seen[$key] = true;
        $contentsOpen = $br[0] + $br[1];
        $contentsClose = $br[2] - 1;
        $entry = [
            'type' => isset($dict['/Type']) ? ltrim($dict['/Type'], '/') : null,
            'sub_filter' => isset($dict['/SubFilter']) ? ltrim($dict['/SubFilter'], '/') : null,
            'byte_range' => $br,
            'covered_end' => $br[2] + $br[3],
            'dict' => $dict,
            'contents_der' => null,
            'contents_padded_der' => null,
            'errors' => [],
        ];
        if ($br[0] !== 0) $entry['errors'][] = 'ByteRange does not start at 0: prefix bytes are unsigned';
        if ($br[1] <= 0 || $br[3] <= 0 || $contentsClose <= $contentsOpen
            || $entry['covered_end'] > $fileLen || $contentsOpen >= $fileLen
            || ($pdf[$contentsOpen] ?? '') !== '<' || ($pdf[$contentsClose] ?? '') !== '>') {
            $entry['errors'][] = 'ByteRange ranges are out of bounds or do not bracket a /Contents hex string';
            $out[] = $entry;
            continue;
        }
        if ($contentsClose - $contentsOpen > 4194304) {
            $entry['errors'][] = '/Contents is implausibly large';
            $out[] = $entry;
            continue;
        }
        $hex = preg_replace('/\s+/', '', substr($pdf, $contentsOpen + 1, $contentsClose - $contentsOpen - 1));
        if ($hex === '' || strlen($hex) % 2 !== 0 || !ctype_xdigit($hex)) {
            $entry['errors'][] = '/Contents is not valid hex';
            $out[] = $entry;
            continue;
        }
        $dictHex = preg_replace('/\s+/', '', trim($dict['/Contents'] ?? '', '<>'));
        if (!hash_equals(strtolower((string)$dictHex), strtolower($hex))) {
            $entry['errors'][] = 'ByteRange gap does not match the signature dict /Contents';
        }
        $padded = hex2bin($hex);
        $entry['contents_padded_der'] = $padded;
        try {
            $top = sdseal_der_parse($padded, 0);
            $padding = substr($padded, $top['total']);
            if ($padding !== '' && trim($padding, "\x00") !== '') {
                $entry['errors'][] = 'Non-zero data after DER structure inside /Contents';
            }
            $entry['contents_der'] = substr($padded, 0, $top['total']);
        } catch (Throwable $ex) {
            $entry['errors'][] = 'Contents DER unparseable: ' . $ex->getMessage();
        }
        $out[] = $entry;
    }
    usort($out, fn($a, $b) => $a['covered_end'] <=> $b['covered_end']);
    return $out;
}

function sdlt_is_doc_timestamp(array $sig): bool
{
    return ($sig['type'] ?? null) === 'DocTimeStamp'
        || ($sig['sub_filter'] ?? null) === 'ETSI.RFC3161';
}

/** ByteRange-covered bytes of a signature entry. */
function sdlt_covered_bytes(string $pdf, array $sig): string
{
    $br = $sig['byte_range'];
    return substr($pdf, $br[0], $br[1]) . substr($pdf, $br[2], $br[3]);
}

/** Catalog entries of the newest revision. @return array{0:array,1:array} [entries, trailer] */
function sdlt_catalog(string $pdf): array
{
    $trailer = sdseal_pdf_trailer($pdf);
    [$rootNum, $rootGen] = $trailer['root'];
    $body = sdseal_pdf_object_body($pdf, $rootNum, $rootGen, $trailer['xref_offsets'] ?? null);
    $dict = $body !== null ? sdseal_pdf_dict_at($body) : null;
    if ($dict === null) {
        throw new RuntimeException('PDF: catalog is not a plain object (object streams unsupported; re-save via FPDI first)');
    }
    return [sdseal_pdf_dict_entries($dict), $trailer];
}

/** Resolve a dict-or-ref PDF value to its dict entries, or null. */
function sdlt_resolve_dict(string $pdf, ?string $value, ?array $xrefOffsets): ?array
{
    if ($value === null) return null;
    $value = trim($value);
    if (($r = sdseal_pdf_ref($value)) !== null) {
        $body = sdseal_pdf_object_body($pdf, $r[0], $r[1], $xrefOffsets);
        if ($body === null) return null;
        $dict = sdseal_pdf_dict_at($body);
        return $dict !== null ? sdseal_pdf_dict_entries($dict) : null;
    }
    if (str_starts_with($value, '<<')) return sdseal_pdf_dict_entries($value);
    return null;
}

/**
 * Extract the stream bytes of an indirect stream object.
 * Uncompressed and FlateDecode streams are supported (our writer emits
 * uncompressed). /Length is authoritative when present and sane.
 */
function sdlt_stream_bytes(string $pdf, int $num, int $gen, ?array $xrefOffsets): ?string
{
    $body = sdseal_pdf_object_body($pdf, $num, $gen, $xrefOffsets);
    if ($body === null) return null;
    $dictStr = sdseal_pdf_dict_at($body);
    if ($dictStr === null) return null;
    $dict = sdseal_pdf_dict_entries($dictStr);
    $streamPos = strpos($body, 'stream');
    if ($streamPos === false) return null;
    $dataStart = $streamPos + strlen('stream');
    // EOL after the stream keyword is not part of the data.
    if (substr($body, $dataStart, 2) === "\r\n") $dataStart += 2;
    elseif (($body[$dataStart] ?? '') === "\n" || ($body[$dataStart] ?? '') === "\r") $dataStart += 1;
    $length = isset($dict['/Length']) && preg_match('/^\d+$/', trim($dict['/Length']))
        ? (int)$dict['/Length'] : null;
    if ($length !== null && $dataStart + $length <= strlen($body)) {
        $data = substr($body, $dataStart, $length);
    } else {
        $end = strrpos($body, 'endstream');
        if ($end === false || $end < $dataStart) return null;
        $data = substr($body, $dataStart, $end - $dataStart);
        $data = rtrim($data, "\r\n");
        if ($length !== null && strlen($data) !== $length) return null;
    }
    $filter = $dict['/Filter'] ?? '';
    if ($filter !== '' && $filter !== '/FlateDecode' && !str_contains($filter, 'FlateDecode')) {
        return null; // unsupported filter: caller reports unresolvable stream
    }
    if (str_contains($filter, 'FlateDecode')) {
        $inflated = @gzuncompress($data);
        if ($inflated === false) $inflated = @gzinflate($data);
        return $inflated === false ? null : $inflated;
    }
    return $data;
}

/**
 * Parse the newest catalog /DSS, if any.
 * @return ?array{certs:array,ocsps:array,crls:array,vri:array,object_offsets:int[],errors:string[]}
 *   certs/ocsps/crls: list of ['ref'=>'N G R','der'=>?string]
 *   vri: KEY => ['cert_refs'=>[],'ocsp_refs'=>[],'crl_refs'=>[],'tu'=>?int,'tu_raw'=>?string]
 */
function sdlt_parse_dss(string $pdf): ?array
{
    [$catalog, $trailer] = sdlt_catalog($pdf);
    if (!isset($catalog['/DSS'])) return null;
    $xrefOffsets = $trailer['xref_offsets'] ?? null;
    $errors = [];
    $objectOffsets = [];
    $dssValue = trim($catalog['/DSS']);
    if (($r = sdseal_pdf_ref($dssValue)) !== null && isset($xrefOffsets[$r[0]])) {
        $objectOffsets[] = $xrefOffsets[$r[0]];
    }
    $dss = sdlt_resolve_dict($pdf, $dssValue, $xrefOffsets);
    if ($dss === null) {
        return ['certs' => [], 'ocsps' => [], 'crls' => [], 'vri' => [],
                'object_offsets' => $objectOffsets,
                'errors' => ['/DSS in catalog does not resolve to a dictionary']];
    }
    $readStreams = function (?string $arrayValue, string $label) use ($pdf, $xrefOffsets, &$errors, &$objectOffsets): array {
        $out = [];
        if ($arrayValue === null) return $out;
        $arrayValue = trim($arrayValue);
        if (($r = sdseal_pdf_ref($arrayValue)) !== null) {
            $body = sdseal_pdf_object_body($pdf, $r[0], $r[1], $xrefOffsets);
            $arrayValue = $body !== null ? trim($body) : '';
        }
        foreach (sdseal_pdf_refs_in($arrayValue) as $refStr) {
            $ref = sdseal_pdf_ref($refStr);
            if (isset($xrefOffsets[$ref[0]])) $objectOffsets[] = $xrefOffsets[$ref[0]];
            $der = sdlt_stream_bytes($pdf, $ref[0], $ref[1], $xrefOffsets);
            if ($der === null || $der === '') {
                $errors[] = "DSS /$label stream $refStr does not resolve to stream data";
            }
            $out[] = ['ref' => $refStr, 'der' => $der];
        }
        if ($out === [] && trim($arrayValue, "[] \t\r\n") !== '') {
            $errors[] = "DSS /$label is not an array of stream references";
        }
        return $out;
    };
    $vri = [];
    if (isset($dss['/VRI'])) {
        $vriDict = sdlt_resolve_dict($pdf, $dss['/VRI'], $xrefOffsets);
        if ($vriDict === null) {
            $errors[] = 'DSS /VRI does not resolve to a dictionary';
        } else {
            foreach ($vriDict as $key => $value) {
                $entry = sdlt_resolve_dict($pdf, $value, $xrefOffsets);
                if ($entry === null) {
                    $errors[] = "DSS /VRI entry $key does not resolve to a dictionary";
                    continue;
                }
                $refs = function (?string $v) use ($pdf, $xrefOffsets): array {
                    if ($v === null) return [];
                    $v = trim($v);
                    if (($r = sdseal_pdf_ref($v)) !== null) {
                        $body = sdseal_pdf_object_body($pdf, $r[0], $r[1], $xrefOffsets);
                        $v = $body !== null ? trim($body) : '';
                    }
                    return sdseal_pdf_refs_in($v);
                };
                $tuRaw = $entry['/TU'] ?? null;
                $vri[ltrim($key, '/')] = [
                    'cert_refs' => $refs($entry['/Cert'] ?? null),
                    'ocsp_refs' => $refs($entry['/OCSP'] ?? null),
                    'crl_refs' => $refs($entry['/CRL'] ?? null),
                    'tu_raw' => $tuRaw,
                    'tu' => $tuRaw !== null ? sdlt_parse_pdf_date($tuRaw) : null,
                ];
            }
        }
    }
    return [
        'certs' => $readStreams($dss['/Certs'] ?? null, 'Certs'),
        'ocsps' => $readStreams($dss['/OCSPs'] ?? null, 'OCSPs'),
        'crls' => $readStreams($dss['/CRLs'] ?? null, 'CRLs'),
        'vri' => $vri,
        'object_offsets' => $objectOffsets,
        'errors' => $errors,
    ];
}

/** Embedded certificates (DER list) inside a CMS SignedData blob. */
function sdlt_cms_certs(string $cmsDer): array
{
    try {
        $ciKids = sdseal_der_children($cmsDer, sdseal_der_parse($cmsDer, 0));
        $sd = sdseal_der_children($cmsDer, $ciKids[1])[0];
        $sdKids = sdseal_der_children($cmsDer, $sd);
        $certs = [];
        foreach (array_slice($sdKids, 3) as $kid) {
            if ($kid['tag'] === 0xa0) {
                foreach (sdseal_der_children($cmsDer, $kid) as $cn) {
                    if ($cn['tag'] === 0x30) $certs[] = sdseal_der_raw($cmsDer, $cn);
                }
            }
        }
        return $certs;
    } catch (Throwable) {
        return [];
    }
}

/** VRI key for a signature: uppercase hex SHA-1 of its exact CMS DER. */
function hankosign_pades_lt_vri_key(string $cmsDer): string
{
    return strtoupper(sha1($cmsDer));
}

/* ============================================================ OCSP ======== */

/**
 * Parse an OCSPResponse (RFC 6960) or a bare BasicOCSPResponse.
 * @return array{form:string,status:?int,produced_at:?int,responder_name_raw:?string,
 *   responder_key_hash_hex:?string,singles:array[],embedded_certs:string[],
 *   signature_alg_oid:string,tbs_der:string,signature:string,errors:string[]}
 * singles[]: cert_id{hash_alg_oid,issuer_name_hash_hex,issuer_key_hash_hex,serial_hex},
 *   status 'good'|'revoked'|'unknown', revocation_time, this_update, next_update
 */
function hankosign_pades_lt_parse_ocsp(string $der): array
{
    $r = ['form' => 'basic', 'status' => null, 'produced_at' => null,
          'responder_name_raw' => null, 'responder_key_hash_hex' => null,
          'singles' => [], 'embedded_certs' => [], 'signature_alg_oid' => '',
          'tbs_der' => '', 'signature' => '', 'errors' => []];
    $top = sdseal_der_parse($der, 0);
    if ($top['total'] !== strlen($der)) throw new RuntimeException('OCSP: trailing bytes');
    $kids = sdseal_der_children($der, $top);
    $basicDer = $der;
    // OCSPResponse ::= SEQ { responseStatus ENUMERATED, [0] EXPLICIT ResponseBytes OPTIONAL }
    // BasicOCSPResponse ::= SEQ { tbsResponseData SEQ, signatureAlgorithm SEQ, ... }
    if (count($kids) >= 1 && $kids[0]['tag'] === 0x0a) {
        $r['form'] = 'response';
        $statusBytes = sdseal_der_content($der, $kids[0]);
        $r['status'] = $statusBytes === '' ? null : ord($statusBytes[strlen($statusBytes) - 1]);
        if ($r['status'] !== 0) {
            $r['errors'][] = 'OCSP responseStatus is not successful (' . var_export($r['status'], true) . ')';
            return $r;
        }
        if (count($kids) !== 2 || $kids[1]['tag'] !== 0xa0) {
            throw new RuntimeException('OCSP: successful response without responseBytes');
        }
        $rbWrap = sdseal_der_children($der, $kids[1]);
        if (count($rbWrap) !== 1) throw new RuntimeException('OCSP: bad responseBytes wrapper');
        $rb = sdseal_der_children($der, $rbWrap[0]); // responseType OID, response OCTET STRING
        if (count($rb) !== 2) throw new RuntimeException('OCSP: bad ResponseBytes');
        $oid = sdseal_oid_decode(sdseal_der_content($der, $rb[0]));
        if ($oid !== '1.3.6.1.5.5.7.48.1.1') {
            throw new RuntimeException("OCSP: responseType is not id-pkix-ocsp-basic ($oid)");
        }
        $basicDer = sdseal_der_content($der, $rb[1]);
    }
    $basic = sdseal_der_parse($basicDer, 0);
    if ($basic['total'] !== strlen($basicDer)) throw new RuntimeException('OCSP: BasicOCSPResponse trailing bytes');
    $bk = sdseal_der_children($basicDer, $basic);
    if (count($bk) < 3) throw new RuntimeException('OCSP: BasicOCSPResponse too short');
    $r['tbs_der'] = sdseal_der_raw($basicDer, $bk[0]);
    $algKids = sdseal_der_children($basicDer, $bk[1]);
    $r['signature_alg_oid'] = $algKids !== []
        ? sdseal_oid_decode(sdseal_der_content($basicDer, $algKids[0])) : '';
    if ($bk[2]['tag'] !== 0x03) throw new RuntimeException('OCSP: signature is not a BIT STRING');
    $r['signature'] = sdlt_bit_string_bytes(sdseal_der_content($basicDer, $bk[2]));
    if (isset($bk[3]) && $bk[3]['tag'] === 0xa0) { // certs [0] EXPLICIT SEQUENCE OF
        foreach (sdseal_der_children($basicDer, $bk[3]) as $seqNode) {
            foreach (sdseal_der_children($basicDer, $seqNode) as $certNode) {
                if ($certNode['tag'] === 0x30) $r['embedded_certs'][] = sdseal_der_raw($basicDer, $certNode);
            }
        }
    }
    // tbsResponseData: [0] version?, responderID, producedAt, responses, [1] extensions?
    $tbs = sdseal_der_children($basicDer, $bk[0]);
    $i = 0;
    if (($tbs[0]['tag'] ?? 0) === 0xa0) $i++;
    if (!isset($tbs[$i + 2])) throw new RuntimeException('OCSP: tbsResponseData too short');
    $responderId = $tbs[$i];
    if ($responderId['tag'] === 0xa1) { // byName [1] Name (constructed, content is the Name TLV)
        $r['responder_name_raw'] = sdseal_der_content($basicDer, $responderId);
    } elseif ($responderId['tag'] === 0x82) { // byKey [2] OCTET STRING implicit
        $r['responder_key_hash_hex'] = bin2hex(sdseal_der_content($basicDer, $responderId));
    } else {
        throw new RuntimeException('OCSP: unknown responderID form');
    }
    $produced = $tbs[$i + 1];
    $r['produced_at'] = sdlt_parse_asn1_time(sdseal_der_content($basicDer, $produced), $produced['tag']);
    foreach (sdseal_der_children($basicDer, $tbs[$i + 2]) as $singleNode) {
        $sk = sdseal_der_children($basicDer, $singleNode);
        if (count($sk) < 3) throw new RuntimeException('OCSP: SingleResponse too short');
        $cid = sdseal_der_children($basicDer, $sk[0]);
        if (count($cid) !== 4) throw new RuntimeException('OCSP: CertID malformed');
        $cidAlgKids = sdseal_der_children($basicDer, $cid[0]);
        $single = [
            'cert_id' => [
                'hash_alg_oid' => $cidAlgKids !== []
                    ? sdseal_oid_decode(sdseal_der_content($basicDer, $cidAlgKids[0])) : '',
                'issuer_name_hash_hex' => bin2hex(sdseal_der_content($basicDer, $cid[1])),
                'issuer_key_hash_hex' => bin2hex(sdseal_der_content($basicDer, $cid[2])),
                'serial_hex' => bin2hex(ltrim(sdseal_der_content($basicDer, $cid[3]), "\x00")),
            ],
            'status' => 'unknown',
            'revocation_time' => null,
            'this_update' => null,
            'next_update' => null,
        ];
        $statusNode = $sk[1];
        if ($statusNode['tag'] === 0x80) {
            $single['status'] = 'good'; // [0] IMPLICIT NULL
        } elseif ($statusNode['tag'] === 0xa1) { // [1] IMPLICIT RevokedInfo
            $single['status'] = 'revoked';
            $revKids = sdseal_der_children($basicDer, $statusNode);
            if ($revKids !== []) {
                $single['revocation_time'] = sdlt_parse_asn1_time(
                    sdseal_der_content($basicDer, $revKids[0]), $revKids[0]['tag']);
            }
        } elseif ($statusNode['tag'] === 0xa2 || $statusNode['tag'] === 0x82) {
            $single['status'] = 'unknown'; // [2] IMPLICIT UnknownInfo (NULL)
        }
        $single['this_update'] = sdlt_parse_asn1_time(
            sdseal_der_content($basicDer, $sk[2]), $sk[2]['tag']);
        for ($j = 3; $j < count($sk); $j++) {
            if ($sk[$j]['tag'] === 0xa0) { // nextUpdate [0] EXPLICIT GeneralizedTime
                $inner = sdseal_der_children($basicDer, $sk[$j]);
                if ($inner !== []) {
                    $single['next_update'] = sdlt_parse_asn1_time(
                        sdseal_der_content($basicDer, $inner[0]), $inner[0]['tag']);
                }
            }
        }
        $r['singles'][] = $single;
    }
    if ($r['singles'] === []) $r['errors'][] = 'OCSP response contains no SingleResponse';
    return $r;
}

/** CertID hashes for (signer, issuer) under a hash algorithm name. */
function sdlt_cert_id_hashes(string $signerCertDer, string $issuerCertDer, string $hashName): array
{
    $parts = sdseal_cert_parts($signerCertDer);
    return [
        'issuer_name_hash_hex' => hash($hashName, $parts['issuer_raw']),
        'issuer_key_hash_hex' => hash($hashName, sdlt_cert_pubkey_bytes($issuerCertDer)),
        'serial_hex' => bin2hex(ltrim($parts['serial_bytes'], "\x00")),
    ];
}

/**
 * Validate an OCSP response for a signer certificate.
 * $candidateCertDers: pool that may contain the responder certificate
 * (embedded certs are always considered) plus the issuer certificate.
 * @return array{valid:bool,status:?string,errors:string[],warnings:string[],single:?array,
 *               responder_subject:?array,produced_at:?int,this_update:?int,next_update:?int}
 */
function sdlt_validate_ocsp(string $ocspDer, string $signerCertDer, ?string $issuerCertDer,
                            array $candidateCertDers = [], array $opts = []): array
{
    $r = ['valid' => false, 'status' => null, 'errors' => [], 'warnings' => [],
          'single' => null, 'responder_subject' => null,
          'produced_at' => null, 'this_update' => null, 'next_update' => null];
    try {
        $parsed = hankosign_pades_lt_parse_ocsp($ocspDer);
    } catch (Throwable $ex) {
        $r['errors'][] = 'OCSP unparseable: ' . $ex->getMessage();
        return $r;
    }
    $r['errors'] = array_merge($r['errors'], $parsed['errors']);
    $r['produced_at'] = $parsed['produced_at'];
    if ($parsed['errors'] !== []) return $r;

    // Find the SingleResponse for this signer certificate.
    $hashNames = ['2.16.840.1.101.3.4.2.1' => 'sha256', '2.16.840.1.101.3.4.2.2' => 'sha384',
                  '2.16.840.1.101.3.4.2.3' => 'sha512', '1.3.14.3.2.26' => 'sha1'];
    $matched = null;
    foreach ($parsed['singles'] as $single) {
        $hashName = $hashNames[$single['cert_id']['hash_alg_oid']] ?? null;
        if ($hashName === null) continue;
        if ($issuerCertDer === null) {
            // Without the issuer cert we can still match serial + issuer-name hash.
            $parts = sdseal_cert_parts($signerCertDer);
            $expect = [
                'issuer_name_hash_hex' => hash($hashName, $parts['issuer_raw']),
                'serial_hex' => bin2hex(ltrim($parts['serial_bytes'], "\x00")),
            ];
            if (hash_equals($expect['issuer_name_hash_hex'], $single['cert_id']['issuer_name_hash_hex'])
                && hash_equals($expect['serial_hex'], $single['cert_id']['serial_hex'])) {
                $matched = $single;
                break;
            }
            continue;
        }
        $expect = sdlt_cert_id_hashes($signerCertDer, $issuerCertDer, $hashName);
        if (hash_equals($expect['issuer_name_hash_hex'], $single['cert_id']['issuer_name_hash_hex'])
            && hash_equals($expect['issuer_key_hash_hex'], $single['cert_id']['issuer_key_hash_hex'])
            && hash_equals($expect['serial_hex'], $single['cert_id']['serial_hex'])) {
            $matched = $single;
            break;
        }
    }
    if ($matched === null) {
        $r['errors'][] = 'OCSP response has no SingleResponse matching the signer certificate (CertID mismatch)';
        return $r;
    }
    $r['single'] = $matched;
    $r['status'] = $matched['status'];
    $r['this_update'] = $matched['this_update'];
    $r['next_update'] = $matched['next_update'];
    if ($matched['status'] === 'revoked') {
        $r['errors'][] = 'OCSP status is REVOKED'
            . ($matched['revocation_time'] ? ' at ' . sdlt_iso($matched['revocation_time']) : '');
    } elseif ($matched['status'] !== 'good') {
        $r['errors'][] = 'OCSP status is unknown for the signer certificate';
    }

    // Verify the responder signature.
    $alg = sdlt_sig_alg($parsed['signature_alg_oid']);
    if ($alg === null) {
        $r['errors'][] = 'OCSP signature algorithm unsupported: ' . $parsed['signature_alg_oid'];
        return $r;
    }
    if ($alg[0] === 'sha1') $r['warnings'][] = 'OCSP response signed with SHA-1 (weak)';
    $pool = array_values(array_unique(array_merge(
        $parsed['embedded_certs'], $candidateCertDers,
        $issuerCertDer !== null ? [$issuerCertDer] : [])));
    $verifiedWith = null;
    foreach ($pool as $certDer) {
        // Responder must be the named responder (byName/byKey) when stated.
        if ($parsed['responder_name_raw'] !== null
            && sdlt_cert_subject_raw($certDer) !== $parsed['responder_name_raw']) continue;
        if ($parsed['responder_key_hash_hex'] !== null
            && !hash_equals($parsed['responder_key_hash_hex'], sha1(sdlt_cert_pubkey_bytes($certDer)))) continue;
        $pem = sdseal_der_to_pem($certDer);
        $pub = openssl_pkey_get_public($pem);
        if ($pub !== false && openssl_verify($parsed['tbs_der'], $parsed['signature'], $pub, $alg[1]) === 1) {
            $verifiedWith = $certDer;
            break;
        }
    }
    if ($verifiedWith === null) {
        $r['errors'][] = 'OCSP responder signature does not verify with any embedded/known certificate';
        return $r;
    }
    $responderPem = sdseal_der_to_pem($verifiedWith);
    $responderParsed = openssl_x509_parse($responderPem);
    $r['responder_subject'] = $responderParsed['subject'] ?? null;
    $isIssuer = $issuerCertDer !== null && $verifiedWith === $issuerCertDer;
    if (!$isIssuer) {
        // Delegated responder: must be issued by the issuer CA and carry
        // the OCSP Signing EKU (RFC 6960 §3.2). Without the issuer cert
        // we cannot establish delegation: say so instead of assuming.
        if ($issuerCertDer === null) {
            $r['errors'][] = 'OCSP responder is not the issuer and no issuer certificate is available to check delegation';
        } else {
            if (openssl_x509_verify($responderPem, sdseal_der_to_pem($issuerCertDer)) !== 1) {
                $r['errors'][] = 'OCSP responder certificate was not issued by the signer issuer CA';
            }
            $eku = (string)($responderParsed['extensions']['extendedKeyUsage'] ?? '');
            if (!str_contains($eku, 'OCSP Signing') && !str_contains($eku, '1.3.6.1.5.5.7.3.9')) {
                $r['errors'][] = 'OCSP responder certificate lacks the OCSP Signing extended key usage';
            }
        }
    }
    $at = $parsed['produced_at'] ?? $matched['this_update'];
    if ($at !== null && isset($responderParsed['validFrom_time_t'], $responderParsed['validTo_time_t'])
        && ($at < $responderParsed['validFrom_time_t'] || $at > $responderParsed['validTo_time_t'])) {
        $r['errors'][] = 'OCSP responder certificate was not valid at producedAt';
    }
    // Freshness (only when caller asks for "now" semantics; historical
    // DSS evidence is judged against signing/timestamp time by verify).
    if (!empty($opts['require_fresh'])) {
        $now = (int)($opts['now'] ?? time());
        $skew = 300;
        if ($matched['this_update'] !== null && $matched['this_update'] > $now + $skew) {
            $r['errors'][] = 'OCSP thisUpdate is in the future';
        }
        if ($matched['next_update'] !== null && $matched['next_update'] < $now - $skew) {
            $r['errors'][] = 'OCSP response is stale (nextUpdate ' . sdlt_iso($matched['next_update']) . ' has passed)';
        }
        if ($matched['next_update'] === null && $matched['this_update'] !== null) {
            $maxAge = (int)($opts['ocsp_max_age_seconds'] ?? 30 * 86400);
            if ($now - $matched['this_update'] > $maxAge) {
                $r['errors'][] = 'OCSP response has no nextUpdate and thisUpdate is older than the configured max age';
            }
        }
    }
    $r['valid'] = $r['errors'] === [] && $r['status'] === 'good';
    return $r;
}

/* ============================================================ CRL ========= */

/**
 * Parse a DER CertificateList (CRL).
 * @return array{issuer_raw:string,this_update:?int,next_update:?int,
 *   revoked_serials_hex:string[],signature_alg_oid:string,tbs_der:string,signature:string}
 */
function hankosign_pades_lt_parse_crl(string $der): array
{
    $top = sdseal_der_parse($der, 0);
    if ($top['total'] !== strlen($der)) throw new RuntimeException('CRL: trailing bytes');
    $kids = sdseal_der_children($der, $top);
    if (count($kids) !== 3) throw new RuntimeException('CRL: CertificateList must have 3 components');
    $tbsDer = sdseal_der_raw($der, $kids[0]);
    $algKids = sdseal_der_children($der, $kids[1]);
    $algOid = $algKids !== [] ? sdseal_oid_decode(sdseal_der_content($der, $algKids[0])) : '';
    if ($kids[2]['tag'] !== 0x03) throw new RuntimeException('CRL: signature is not a BIT STRING');
    $signature = sdlt_bit_string_bytes(sdseal_der_content($der, $kids[2]));
    // tbsCertList: version?, signature, issuer, thisUpdate, nextUpdate?,
    //             revokedCertificates?, extensions [0]?
    $tbs = sdseal_der_children($der, $kids[0]);
    $i = 0;
    if (($tbs[0]['tag'] ?? 0) === 0x02) $i++; // version
    if (!isset($tbs[$i + 2])) throw new RuntimeException('CRL: tbsCertList too short');
    $issuerRaw = sdseal_der_raw($der, $tbs[$i + 1]);
    $thisUpdate = sdlt_parse_asn1_time(sdseal_der_content($der, $tbs[$i + 2]), $tbs[$i + 2]['tag']);
    $nextUpdate = null;
    $revoked = [];
    for ($j = $i + 3; $j < count($tbs); $j++) {
        $node = $tbs[$j];
        if ($node['tag'] === 0x17 || $node['tag'] === 0x18) {
            $nextUpdate = sdlt_parse_asn1_time(sdseal_der_content($der, $node), $node['tag']);
        } elseif ($node['tag'] === 0x30) { // revokedCertificates SEQUENCE OF
            foreach (sdseal_der_children($der, $node) as $entryNode) {
                $entry = sdseal_der_children($der, $entryNode);
                if ($entry !== [] && $entry[0]['tag'] === 0x02) {
                    $revoked[] = bin2hex(ltrim(sdseal_der_content($der, $entry[0]), "\x00"));
                }
            }
            if (count($revoked) > 1000000) throw new RuntimeException('CRL: implausibly many revoked entries');
        }
    }
    return ['issuer_raw' => $issuerRaw, 'this_update' => $thisUpdate,
            'next_update' => $nextUpdate, 'revoked_serials_hex' => $revoked,
            'signature_alg_oid' => $algOid, 'tbs_der' => $tbsDer, 'signature' => $signature];
}

/**
 * Validate a CRL for a signer certificate (issuer match, signature,
 * signer not listed, freshness when requested).
 */
function sdlt_validate_crl(string $crlDer, string $signerCertDer, ?string $issuerCertDer,
                           array $opts = []): array
{
    $r = ['valid' => false, 'errors' => [], 'warnings' => [], 'this_update' => null,
          'next_update' => null, 'revoked_count' => 0, 'signer_revoked' => false];
    try {
        $parsed = hankosign_pades_lt_parse_crl($crlDer);
    } catch (Throwable $ex) {
        $r['errors'][] = 'CRL unparseable: ' . $ex->getMessage();
        return $r;
    }
    $r['this_update'] = $parsed['this_update'];
    $r['next_update'] = $parsed['next_update'];
    $r['revoked_count'] = count($parsed['revoked_serials_hex']);
    $parts = sdseal_cert_parts($signerCertDer);
    if ($parsed['issuer_raw'] !== $parts['issuer_raw']) {
        $r['errors'][] = 'CRL issuer does not match the signer certificate issuer';
        return $r;
    }
    $serialHex = bin2hex(ltrim($parts['serial_bytes'], "\x00"));
    $r['signer_revoked'] = in_array($serialHex, $parsed['revoked_serials_hex'], true);
    if ($r['signer_revoked']) $r['errors'][] = 'Signer certificate serial is listed as revoked on the CRL';
    $alg = sdlt_sig_alg($parsed['signature_alg_oid']);
    if ($alg === null) {
        $r['errors'][] = 'CRL signature algorithm unsupported: ' . $parsed['signature_alg_oid'];
        return $r;
    }
    if ($alg[0] === 'sha1') $r['warnings'][] = 'CRL signed with SHA-1 (weak)';
    if ($issuerCertDer === null) {
        $r['errors'][] = 'No issuer certificate available to verify the CRL signature';
        return $r;
    }
    if (sdlt_cert_subject_raw($issuerCertDer) !== $parsed['issuer_raw']) {
        $r['errors'][] = 'Issuer certificate subject does not match CRL issuer';
        return $r;
    }
    $pub = openssl_pkey_get_public(sdseal_der_to_pem($issuerCertDer));
    if ($pub === false || openssl_verify($parsed['tbs_der'], $parsed['signature'], $pub, $alg[1]) !== 1) {
        $r['errors'][] = 'CRL signature does not verify with the issuer certificate';
        return $r;
    }
    if (!empty($opts['require_fresh'])) {
        $now = (int)($opts['now'] ?? time());
        if ($parsed['this_update'] !== null && $parsed['this_update'] > $now + 300) {
            $r['errors'][] = 'CRL thisUpdate is in the future';
        }
        if ($parsed['next_update'] !== null && $parsed['next_update'] < $now - 300) {
            $r['errors'][] = 'CRL is stale (nextUpdate ' . sdlt_iso($parsed['next_update']) . ' has passed)';
        }
    }
    $r['valid'] = $r['errors'] === [] && !$r['signer_revoked'];
    return $r;
}

/* ============================================================ fetching ==== */

/**
 * SSRF guard for OCSP/CRL endpoints. https only (no plain http, ever:
 * revocation data fetched over http could be spoofed by a network
 * attacker even though it is signature-checked afterwards — and the
 * request itself would leak which certificate is being checked).
 * No embedded credentials, no fragment, no redirects. Host must not be
 * localhost / a private, loopback, link-local or reserved IP literal,
 * and every DNS answer must be public (unless the admin explicitly
 * sets allow_private_revocation_hosts for a LAN responder). An optional
 * allowed_revocation_hosts list pins the endpoint hostnames.
 * @return array{url:string,host:string,port:int,ips:string[]}
 */
function sdlt_guard_https_url(string $url, array $opts, string $what): array
{
    $parts = parse_url($url);
    if ($parts === false || strtolower((string)($parts['scheme'] ?? '')) !== 'https'
        || empty($parts['host']) || isset($parts['user']) || isset($parts['pass'])
        || isset($parts['fragment'])) {
        throw new RuntimeException("$what URL must be an https URL without embedded credentials");
    }
    $host = trim(strtolower((string)$parts['host']), '[]');
    $port = (int)($parts['port'] ?? 443);
    if ($port < 1 || $port > 65535) throw new RuntimeException("$what URL port out of range");
    $allowed = array_map(fn($h) => strtolower(trim((string)$h)), (array)($opts['allowed_revocation_hosts'] ?? []));
    if ($allowed !== [] && !in_array($host, $allowed, true)) {
        throw new RuntimeException("$what host $host is not in allowed_revocation_hosts");
    }
    $allowPrivate = !empty($opts['allow_private_revocation_hosts']);
    // Explicit non-public ranges (filter_var's priv/res flags do not
    // cover loopback/link-local/CGNAT consistently across versions).
    $isPublicIp = function (string $ip): bool {
        $packed = @inet_pton($ip);
        if ($packed === false) return false;
        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
            $packed = substr($packed, 12); // IPv4-mapped IPv6: judge the IPv4
        }
        $inRange = function (string $packed, string $cidr): bool {
            [$net, $bits] = explode('/', $cidr);
            $netPacked = inet_pton($net);
            if ($netPacked === false || strlen($netPacked) !== strlen($packed)) return false;
            $fullBytes = intdiv((int)$bits, 8);
            $remBits = (int)$bits % 8;
            if ($fullBytes > 0 && substr($packed, 0, $fullBytes) !== substr($netPacked, 0, $fullBytes)) return false;
            if ($remBits === 0) return true;
            $mask = (0xff << (8 - $remBits)) & 0xff;
            return (ord($packed[$fullBytes]) & $mask) === (ord($netPacked[$fullBytes]) & $mask);
        };
        $blocked = strlen($packed) === 4
            ? ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
               '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
               '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
               '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4']
            : ['::/128', '::1/128', '64:ff9b::/96', '100::/64', '2001:db8::/32',
               'fc00::/7', 'fe80::/10', 'ff00::/8'];
        foreach ($blocked as $cidr) {
            if ($inRange($packed, $cidr)) return false;
        }
        return true;
    };
    $ips = [];
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips = [$host];
    } else {
        if ($host === 'localhost' || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            if (!$allowPrivate) throw new RuntimeException("$what host $host is a local/internal name (SSRF guard)");
        }
        $v4 = @gethostbynamel($host);
        if (is_array($v4)) $ips = array_merge($ips, $v4);
        $aaaa = @dns_get_record($host, DNS_AAAA);
        if (is_array($aaaa)) {
            foreach ($aaaa as $rec) if (!empty($rec['ipv6'])) $ips[] = $rec['ipv6'];
        }
        $ips = array_values(array_unique($ips));
        if ($ips === []) throw new RuntimeException("$what host $host does not resolve");
    }
    if (!$allowPrivate) {
        foreach ($ips as $ip) {
            if (!$isPublicIp($ip)) {
                throw new RuntimeException("$what host $host resolves to a non-public address $ip (SSRF guard)");
            }
        }
    }
    return ['url' => $url, 'host' => $host, 'port' => $port, 'ips' => $ips];
}

/**
 * HTTPS request with timeout/size caps, no redirects, TLS verification.
 * With ext-curl the connection is pinned to a validated IP
 * (CURLOPT_RESOLVE) so DNS cannot rebind between check and connect,
 * while SNI / certificate verification still use the hostname.
 */
function sdlt_https_request(string $url, ?string $postBody, array $headers, array $opts, string $what): string
{
    $guard = sdlt_guard_https_url($url, $opts, $what);
    $timeout = max(1, min(60, (int)($opts['revocation_timeout'] ?? 15)));
    $maxBytes = max(1024, min(20971520, (int)($opts['revocation_max_bytes'] ?? 1048576)));
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $buf = '';
        curl_setopt_array($ch, [
            CURLOPT_POST => $postBody !== null,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_CONNECTTIMEOUT => min(10, $timeout),
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_WRITEFUNCTION => function ($ch, string $chunk) use (&$buf, $maxBytes): int {
                if (strlen($buf) + strlen($chunk) > $maxBytes) return 0; // abort: oversized
                $buf .= $chunk;
                return strlen($chunk);
            },
        ]);
        if ($postBody !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, $postBody);
        // Pin DNS to the first validated address (hostname kept for TLS).
        $pinIp = $guard['ips'][0];
        if (!filter_var($guard['host'], FILTER_VALIDATE_IP)) {
            curl_setopt($ch, CURLOPT_RESOLVE,
                [strtolower($guard['host']) . ':' . $guard['port'] . ':' . $pinIp]);
        }
        $proxy = (string)($opts['revocation_proxy'] ?? '');
        if ($proxy !== '') {
            $pp = parse_url($proxy);
            if (empty($pp['host']) || !in_array(strtolower((string)($pp['scheme'] ?? 'http')),
                    ['http', 'https', 'socks5', 'socks5h'], true)) {
                curl_close($ch);
                throw new RuntimeException('revocation_proxy is not a valid proxy URL');
            }
            curl_setopt($ch, CURLOPT_PROXY, $proxy);
            // Through a proxy the proxy resolves DNS; pinning is moot and
            // the SSRF check above still rejected private targets by name.
            curl_setopt($ch, CURLOPT_RESOLVE, []);
        }
        $ok = curl_exec($ch);
        $httpCode = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        curl_close($ch);
        if ($ok === false) throw new RuntimeException("$what request failed (curl error $errno)");
        if ($httpCode !== 200) throw new RuntimeException("$what HTTP $httpCode");
        if ($buf === '' || strlen($buf) > $maxBytes) throw new RuntimeException("$what response empty or oversized");
        return $buf;
    }
    // Stream fallback: DNS was checked above, but cannot be pinned here;
    // a rebinding attacker with control of the responder's DNS could
    // still redirect the connection. TLS verification still applies and
    // the returned data is signature-checked before use. Prefer curl.
    $httpOpts = [
        'method' => $postBody !== null ? 'POST' : 'GET',
        'header' => implode("\r\n", $headers),
        'timeout' => $timeout,
        'ignore_errors' => true,
        'follow_location' => 0,
        'max_redirects' => 1,
    ];
    if ($postBody !== null) $httpOpts['content'] = $postBody;
    $resp = @file_get_contents($url, false, stream_context_create([
        'http' => $httpOpts,
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
    ]), 0, $maxBytes + 1);
    if ($resp === false) throw new RuntimeException("$what request failed (stream transport)");
    $httpCode = 0;
    foreach ($http_response_header ?? [] as $h) {
        if (preg_match('#^HTTP/\S+ (\d+)#', $h, $m)) $httpCode = (int)$m[1];
    }
    if ($httpCode !== 200) throw new RuntimeException("$what HTTP $httpCode");
    if ($resp === '' || strlen($resp) > $maxBytes) throw new RuntimeException("$what response empty or oversized");
    return $resp;
}

/** OCSP responder / CRL URLs advertised in a certificate's extensions. */
function sdlt_cert_revocation_urls(string $certPem): array
{
    $parsed = openssl_x509_parse($certPem);
    $ext = $parsed['extensions'] ?? [];
    $ocsp = [];
    $aia = (string)($ext['authorityInfoAccess'] ?? '');
    if (preg_match_all('/OCSP\s*-\s*URI:(\S+)/', $aia, $m)) $ocsp = $m[1];
    $crl = [];
    $cdp = (string)($ext['crlDistributionPoints'] ?? '');
    if (preg_match_all('/URI:(\S+)/', $cdp, $m)) $crl = $m[1];
    return ['ocsp' => $ocsp, 'crl' => $crl];
}

/** Build a DER OCSPRequest for one certificate (no nonce, unsigned). */
function sdlt_build_ocsp_request(string $signerCertDer, string $issuerCertDer, string $hashName = 'sha256'): string
{
    $oids = ['sha256' => '2.16.840.1.101.3.4.2.1', 'sha384' => '2.16.840.1.101.3.4.2.2',
             'sha512' => '2.16.840.1.101.3.4.2.3', 'sha1' => '1.3.14.3.2.26'];
    if (!isset($oids[$hashName])) throw new InvalidArgumentException("Unsupported OCSP CertID hash: $hashName");
    $hashes = sdlt_cert_id_hashes($signerCertDer, $issuerCertDer, $hashName);
    $parts = sdseal_cert_parts($signerCertDer);
    $certId = sdseal_der_seq(
        sdseal_der_seq(sdseal_der_oid($oids[$hashName]) . sdseal_der_null())
        . sdseal_der_octet(hex2bin($hashes['issuer_name_hash_hex']))
        . sdseal_der_octet(hex2bin($hashes['issuer_key_hash_hex']))
        . sdseal_der_int_bytes($parts['serial_bytes'])
    );
    // OCSPRequest ::= SEQ { tbsRequest SEQ { requestList SEQ OF SEQ { reqCert CertID } } }
    return sdseal_der_seq(sdseal_der_seq(sdseal_der_seq(sdseal_der_seq($certId))));
}

/**
 * Fetch + validate an OCSP response for the signer certificate.
 * $opts: ocsp_url (required, or 'auto' for the cert's AIA responder),
 *        ocsp_hash_alg ('sha256' default; 'sha1' for legacy responders),
 *        revocation_timeout, revocation_max_bytes, allowed_revocation_hosts,
 *        allow_private_revocation_hosts, revocation_proxy.
 * @return array{der:string,url:string,validation:array}
 */
function hankosign_pades_lt_fetch_ocsp(string $signerCertPem, string $issuerCertPem, array $opts = []): array
{
    $url = (string)($opts['ocsp_url'] ?? '');
    if ($url === 'auto') {
        $urls = sdlt_cert_revocation_urls($signerCertPem)['ocsp'];
        $https = array_values(array_filter($urls, fn($u) => str_starts_with(strtolower($u), 'https://')));
        if ($https === []) {
            throw new RuntimeException('Signer certificate AIA advertises no https OCSP responder'
                . ($urls !== [] ? ' (only non-https: ' . implode(', ', $urls) . ')' : ''));
        }
        $url = $https[0];
    }
    if ($url === '') throw new RuntimeException('No ocsp_url configured');
    $signerDer = sdseal_pem_to_der($signerCertPem);
    $issuerDer = sdseal_pem_to_der($issuerCertPem);
    $request = sdlt_build_ocsp_request($signerDer, $issuerDer,
        strtolower((string)($opts['ocsp_hash_alg'] ?? 'sha256')));
    $der = sdlt_https_request($url, $request,
        ['Content-Type: application/ocsp-request', 'Accept: application/ocsp-response'],
        $opts, 'OCSP');
    $validation = sdlt_validate_ocsp($der, $signerDer, $issuerDer, [],
        array_merge($opts, ['require_fresh' => true]));
    if (!$validation['valid']) {
        throw new RuntimeException('Fetched OCSP response failed validation: '
            . implode('; ', $validation['errors']));
    }
    return ['der' => $der, 'url' => $url, 'validation' => $validation];
}

/**
 * Fetch + validate a CRL. $url may be 'auto' only via opts crl_cert_pem.
 * @return array{der:string,url:string,validation:?array}
 */
function hankosign_pades_lt_fetch_crl(string $url, ?string $issuerCertPem = null, array $opts = []): array
{
    if ($url === 'auto') {
        $certPem = (string)($opts['crl_cert_pem'] ?? '');
        if ($certPem === '') throw new RuntimeException("crl_url 'auto' needs opts crl_cert_pem");
        $urls = sdlt_cert_revocation_urls($certPem)['crl'];
        $https = array_values(array_filter($urls, fn($u) => str_starts_with(strtolower($u), 'https://')));
        if ($https === []) {
            throw new RuntimeException('Certificate CRLDistributionPoints advertises no https CRL'
                . ($urls !== [] ? ' (only non-https: ' . implode(', ', $urls) . ')' : ''));
        }
        $url = $https[0];
    }
    if ($url === '') throw new RuntimeException('No crl_url configured');
    $opts = array_merge(['revocation_max_bytes' => 5242880], $opts); // CRLs can be MBs
    $blob = sdlt_https_request($url, null, ['Accept: application/pkix-crl'], $opts, 'CRL');
    $der = sdlt_to_der($blob, 'CRL');
    hankosign_pades_lt_parse_crl($der); // structural check before returning
    $validation = null;
    if ($issuerCertPem !== null && !empty($opts['crl_signer_cert_pem'])) {
        $validation = sdlt_validate_crl($der,
            sdseal_pem_to_der((string)$opts['crl_signer_cert_pem']),
            sdseal_pem_to_der($issuerCertPem),
            array_merge($opts, ['require_fresh' => true]));
        if (!$validation['valid']) {
            throw new RuntimeException('Fetched CRL failed validation: '
                . implode('; ', $validation['errors']));
        }
    }
    return ['der' => $der, 'url' => $url, 'validation' => $validation];
}

/* ============================================================ PDF writing = */

/** Next free object number for an incremental update. */
function sdlt_next_obj(string $pdf, array $trailer): int
{
    $maxExisting = 0;
    if (preg_match_all('/(?<!\d)(\d{1,7})\s+\d{1,5}\s+obj\b/', $pdf, $om)) {
        $maxExisting = max(array_map('intval', $om[1]));
    }
    return max((int)($trailer['size'] ?? 0), $maxExisting + 1, ($trailer['root'][0] ?? 0) + 1);
}

/**
 * Append an incremental update with the given objects.
 * $objects: num => [gen, body]. Returns [newPdf, offsetsByNum].
 */
function sdlt_append_incremental(string $pdf, array $objects, array $trailer, int $size): array
{
    ksort($objects);
    $out = rtrim($pdf, "\r\n") . "\n";
    $offsets = [];
    foreach ($objects as $num => [$gen, $body]) {
        $offsets[$num] = strlen($out);
        $out .= "$num $gen obj\n$body\nendobj\n";
    }
    $xrefPos = strlen($out);
    $nums = array_keys($objects);
    sort($nums);
    $xref = "xref\n";
    $run = [$nums[0]];
    $flush = function (array $run) use (&$xref, $objects, $offsets) {
        $xref .= $run[0] . ' ' . count($run) . "\n";
        foreach ($run as $num) {
            $xref .= sprintf("%010d %05d n \n", $offsets[$num], $objects[$num][0]);
        }
    };
    for ($i = 1; $i < count($nums); $i++) {
        if ($nums[$i] === $nums[$i - 1] + 1) { $run[] = $nums[$i]; continue; }
        $flush($run); $run = [$nums[$i]];
    }
    $flush($run);
    [$rootNum, $rootGen] = $trailer['root'];
    $trailerEntries = ['/Size' => (string)$size, '/Root' => "$rootNum $rootGen R",
                       '/Prev' => (string)$trailer['prev']];
    if (($trailer['info'] ?? null) !== null) $trailerEntries['/Info'] = $trailer['info'];
    if (($trailer['id'] ?? null) !== null) $trailerEntries['/ID'] = $trailer['id'];
    $out .= $xref . "trailer\n" . sdseal_pdf_dict_build($trailerEntries)
        . "\nstartxref\n$xrefPos\n%%EOF\n";
    return [$out, $offsets];
}

function sdlt_stream_object(string $der): string
{
    return '<< /Length ' . strlen($der) . " >>\nstream\n" . $der . "\nendstream";
}

/** Dedupe DER blobs by SHA-256, preserving order. @return string[] */
function sdlt_dedupe_ders(array $ders): array
{
    $seen = [];
    $out = [];
    foreach ($ders as $der) {
        if (!is_string($der) || $der === '') continue;
        $h = hash('sha256', $der);
        if (isset($seen[$h])) continue;
        $seen[$h] = true;
        $out[] = $der;
    }
    return $out;
}

/**
 * Collect validation material for add_dss from opts + the document.
 * Returns [certDers, ocspDers, crlDers, notes[]] — all DER, deduped,
 * OCSP/CRL already validated against the signer/issuer when known.
 */
function sdlt_collect_material(string $pdf, array $sigs, array $opts): array
{
    $notes = [];
    $certDers = [];
    $identity = $opts['identity'] ?? null;
    $signerCertDer = null;
    $issuerCertDer = null;
    if (is_array($identity) && !empty($identity['cert_pem'])) {
        $signerCertDer = sdseal_pem_to_der((string)$identity['cert_pem']);
        $certDers[] = $signerCertDer;
        foreach ((array)($identity['chain_pem'] ?? []) as $chainPem) {
            foreach (sdseal_pem_blocks((string)$chainPem) as $block) {
                $certDers[] = sdseal_pem_to_der($block);
            }
        }
    }
    foreach ((array)($opts['cert_pems'] ?? []) as $pem) {
        foreach (sdseal_pem_blocks((string)$pem) as $block) $certDers[] = sdseal_pem_to_der($block);
    }
    foreach ((array)($opts['cert_files'] ?? []) as $file) {
        $blob = sdlt_read_file_capped((string)$file, 1048576, 'Certificate');
        foreach (sdseal_pem_blocks($blob) ?: [$blob] as $block) {
            $certDers[] = sdlt_to_der($block, 'Certificate');
        }
    }
    foreach ((array)($opts['cert_ders'] ?? []) as $der) $certDers[] = (string)$der;
    // Certificates already embedded in each signature CMS (signer + chain
    // as sealed) belong in the DSS too: that is the chain a validator
    // will path-build from in 10 years when the CA directory is gone.
    foreach ($sigs as $sig) {
        if (sdlt_is_doc_timestamp($sig) || $sig['contents_der'] === null) continue;
        foreach (sdlt_cms_certs($sig['contents_der']) as $der) $certDers[] = $der;
    }
    // Merge material from an existing DSS (refresh/renewal must not lose it).
    $existing = null;
    try { $existing = sdlt_parse_dss($pdf); } catch (Throwable) { $existing = null; }
    if ($existing !== null) {
        foreach ($existing['certs'] as $c) if ($c['der'] !== null) $certDers[] = $c['der'];
    }
    $certDers = sdlt_dedupe_ders($certDers);
    foreach ($certDers as $der) {
        if (openssl_x509_parse(sdseal_der_to_pem($der)) === false) {
            throw new RuntimeException('A certificate supplied for the DSS does not parse');
        }
    }
    if (count($certDers) > 64) throw new RuntimeException('Implausibly many DSS certificates');

    // Identify signer + issuer for revocation validation. The signer is
    // the identity cert if given, else the CMS signer cert of the newest
    // document signature; the issuer is the pool cert whose subject is
    // the signer's issuer (and which verifies the signer cert).
    if ($signerCertDer === null) {
        foreach (array_reverse($sigs) as $sig) {
            if (sdlt_is_doc_timestamp($sig) || $sig['contents_der'] === null) continue;
            $cmsCerts = sdlt_cms_certs($sig['contents_der']);
            if ($cmsCerts !== []) { $signerCertDer = $cmsCerts[0]; break; }
        }
    }
    if ($signerCertDer !== null) {
        $issuerRaw = sdseal_cert_parts($signerCertDer)['issuer_raw'];
        foreach ($certDers as $der) {
            if ($der === $signerCertDer) continue;
            if (sdlt_cert_subject_raw($der) === $issuerRaw
                && openssl_x509_verify(sdseal_der_to_pem($signerCertDer), sdseal_der_to_pem($der)) === 1) {
                $issuerCertDer = $der;
                break;
            }
        }
        if ($issuerCertDer === null
            && sdlt_cert_subject_raw($signerCertDer) === $issuerRaw) {
            $issuerCertDer = $signerCertDer; // self-signed seal: it is its own issuer
            $notes[] = 'Signer certificate is self-signed; revocation evidence can only come from supplied files, not a CA responder';
        }
    }

    $ocspDers = [];
    foreach ((array)($opts['ocsp_ders'] ?? []) as $der) $ocspDers[] = sdlt_to_der((string)$der, 'OCSP response');
    foreach ((array)($opts['ocsp_files'] ?? []) as $file) {
        $ocspDers[] = sdlt_to_der(sdlt_read_file_capped((string)$file, 1048576, 'OCSP response'), 'OCSP response');
    }
    $crlDers = [];
    foreach ((array)($opts['crl_ders'] ?? []) as $der) $crlDers[] = sdlt_to_der((string)$der, 'CRL');
    foreach ((array)($opts['crl_files'] ?? []) as $file) {
        $crlDers[] = sdlt_to_der(sdlt_read_file_capped((string)$file, 10485760, 'CRL'), 'CRL');
    }
    if ($existing !== null) {
        foreach ($existing['ocsps'] as $o) if ($o['der'] !== null) $ocspDers[] = $o['der'];
        foreach ($existing['crls'] as $c) if ($c['der'] !== null) $crlDers[] = $c['der'];
    }

    // Fetch fresh evidence when configured (after supplied/existing, so a
    // refresh adds new evidence without dropping the old).
    if (!empty($opts['ocsp_url'])) {
        if ($signerCertDer === null || $issuerCertDer === null) {
            throw new RuntimeException('ocsp_url fetching needs the signer and issuer certificates '
                . '(pass opts identity with chain_pem, or cert_files covering the chain)');
        }
        $fetched = hankosign_pades_lt_fetch_ocsp(
            sdseal_der_to_pem($signerCertDer), sdseal_der_to_pem($issuerCertDer), $opts);
        $ocspDers[] = $fetched['der'];
        $notes[] = 'OCSP response fetched from ' . $fetched['url'];
    }
    if (!empty($opts['crl_url'])) {
        $fetchOpts = $opts;
        if ($signerCertDer !== null) $fetchOpts['crl_cert_pem'] = sdseal_der_to_pem($signerCertDer);
        if ($signerCertDer !== null) $fetchOpts['crl_signer_cert_pem'] = sdseal_der_to_pem($signerCertDer);
        $fetched = hankosign_pades_lt_fetch_crl((string)$opts['crl_url'],
            $issuerCertDer !== null ? sdseal_der_to_pem($issuerCertDer) : null, $fetchOpts);
        $crlDers[] = $fetched['der'];
        $notes[] = 'CRL fetched from ' . $fetched['url'];
    }
    $ocspDers = sdlt_dedupe_ders($ocspDers);
    $crlDers = sdlt_dedupe_ders($crlDers);
    if (count($ocspDers) > 64 || count($crlDers) > 64) {
        throw new RuntimeException('Implausibly many DSS OCSP/CRL objects');
    }

    // Validate every piece of revocation evidence before embedding it:
    // a DSS full of unparseable or wrong-certificate data is worse than
    // no DSS, because it invites a B-LT claim the evidence cannot support.
    // Existing-DSS evidence is re-validated too, but without freshness
    // (it is historical evidence; verify judges it against signing time).
    if ($signerCertDer !== null) {
        foreach ($ocspDers as $der) {
            $v = sdlt_validate_ocsp($der, $signerCertDer, $issuerCertDer, $certDers);
            if (!$v['valid']) {
                throw new RuntimeException('OCSP evidence refused: ' . implode('; ', $v['errors']));
            }
        }
        foreach ($crlDers as $der) {
            $v = sdlt_validate_crl($der, $signerCertDer, $issuerCertDer);
            if (!$v['valid']) {
                throw new RuntimeException('CRL evidence refused: ' . implode('; ', $v['errors']));
            }
        }
    } else {
        foreach ($ocspDers as $der) hankosign_pades_lt_parse_ocsp($der);
        foreach ($crlDers as $der) hankosign_pades_lt_parse_crl($der);
        if ($ocspDers !== [] || $crlDers !== []) {
            $notes[] = 'Revocation evidence embedded without signer-certificate matching (no signer cert identified)';
        }
    }
    return [$certDers, $ocspDers, $crlDers, $notes, $signerCertDer, $issuerCertDer];
}

/**
 * Add (or refresh) the DSS in an incremental update. This is the B-LT
 * step; on its own (without a signature timestamp in the CMS) the
 * document is B-B + DSS, which verify reports as such.
 *
 * $opts: identity (seal identity array), cert_pems[], cert_files[],
 *        cert_ders[], ocsp_ders[], ocsp_files[], ocsp_url (https|'auto'),
 *        crl_ders[], crl_files[], crl_url (https|'auto'),
 *        ocsp_hash_alg, revocation_timeout, revocation_max_bytes,
 *        allowed_revocation_hosts[], allow_private_revocation_hosts,
 *        revocation_proxy, tu_time (epoch, default now),
 *        require_revocation (bool: fail if no OCSP and no CRL evidence),
 *        max_pdf_bytes.
 * @return array result + ['pdf'=>bytes]
 */
function hankosign_pades_lt_add_dss_bytes(string $pdf, array $opts = []): array
{
    if (!str_starts_with($pdf, '%PDF-')) throw new RuntimeException('Input is not a PDF');
    $maxBytes = max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864));
    if (strlen($pdf) > $maxBytes) throw new RuntimeException('Input PDF exceeds size limit');
    $sigs = sdlt_signatures($pdf);
    $docSigs = array_values(array_filter($sigs, fn($s) => !sdlt_is_doc_timestamp($s)));
    if ($docSigs === []) {
        throw new RuntimeException('No document signature found: seal the PDF first (B-B/B-T), then add the DSS');
    }
    foreach ($docSigs as $sig) {
        if ($sig['contents_der'] === null || $sig['errors'] !== []) {
            throw new RuntimeException('Existing signature is malformed: ' . implode('; ', $sig['errors']));
        }
    }
    [$certDers, $ocspDers, $crlDers, $notes] = sdlt_collect_material($pdf, $sigs, $opts);
    if ($certDers === []) throw new RuntimeException('No certificates available for the DSS');
    if (!empty($opts['require_revocation']) && $ocspDers === [] && $crlDers === []) {
        throw new RuntimeException('require_revocation is set but no OCSP or CRL evidence was supplied or fetched');
    }

    [$catalog, $trailer] = sdlt_catalog($pdf);
    [$rootNum, $rootGen] = $trailer['root'];
    $next = sdlt_next_obj($pdf, $trailer);

    $objects = [];
    $certRefs = [];
    foreach ($certDers as $der) {
        $objects[$next] = [0, sdlt_stream_object($der)];
        $certRefs[] = "$next 0 R";
        $next++;
    }
    $ocspRefs = [];
    foreach ($ocspDers as $der) {
        $objects[$next] = [0, sdlt_stream_object($der)];
        $ocspRefs[] = "$next 0 R";
        $next++;
    }
    $crlRefs = [];
    foreach ($crlDers as $der) {
        $objects[$next] = [0, sdlt_stream_object($der)];
        $crlRefs[] = "$next 0 R";
        $next++;
    }
    $tu = (int)($opts['tu_time'] ?? time());
    // VRI per document signature. /Cert lists the DSS certs relevant to
    // that signature (its CMS certs, matched into the DSS pool); /OCSP
    // and /CRL list all validated evidence (validated against the
    // signer; with several different signers the coordinator should add
    // the DSS per signer — see pades-lt.md limitations).
    $certRefByHash = [];
    foreach ($certDers as $idx => $der) $certRefByHash[hash('sha256', $der)] = $certRefs[$idx];
    $vriEntries = [];
    $vriKeys = [];
    foreach ($docSigs as $sig) {
        $key = hankosign_pades_lt_vri_key($sig['contents_der']);
        $vriKeys[] = $key;
        $sigCertRefs = [];
        foreach (sdlt_cms_certs($sig['contents_der']) as $der) {
            $ref = $certRefByHash[hash('sha256', $der)] ?? null;
            if ($ref !== null && !in_array($ref, $sigCertRefs, true)) $sigCertRefs[] = $ref;
        }
        if ($sigCertRefs === []) $sigCertRefs = $certRefs;
        $entry = ['/TU' => sdlt_pdf_date($tu), '/Cert' => '[' . implode(' ', $sigCertRefs) . ']'];
        if ($ocspRefs !== []) $entry['/OCSP'] = '[' . implode(' ', $ocspRefs) . ']';
        if ($crlRefs !== []) $entry['/CRL'] = '[' . implode(' ', $crlRefs) . ']';
        $vriEntries['/' . $key] = sdseal_pdf_dict_build($entry);
    }
    $dssEntries = ['/Type' => '/DSS', '/Certs' => '[' . implode(' ', $certRefs) . ']'];
    if ($ocspRefs !== []) $dssEntries['/OCSPs'] = '[' . implode(' ', $ocspRefs) . ']';
    if ($crlRefs !== []) $dssEntries['/CRLs'] = '[' . implode(' ', $crlRefs) . ']';
    $dssEntries['/VRI'] = sdseal_pdf_dict_build($vriEntries);
    $dssNum = $next++;
    $objects[$dssNum] = [0, sdseal_pdf_dict_build($dssEntries)];
    $catalog['/DSS'] = "$dssNum 0 R";
    $objects[$rootNum] = [$rootGen, sdseal_pdf_dict_build($catalog)];

    [$out] = sdlt_append_incremental($pdf, $objects, $trailer, $next);
    return [
        'pdf' => $out,
        'dss' => [
            'certs' => count($certDers),
            'ocsps' => count($ocspDers),
            'crls' => count($crlDers),
            'vri_keys' => $vriKeys,
            'tu' => sdlt_iso($tu),
        ],
        'notes' => $notes,
        'warnings' => ($ocspDers === [] && $crlDers === [])
            ? ['DSS contains certificates only, no revocation evidence: this alone does not reach B-LT']
            : [],
    ];
}

function hankosign_pades_lt_add_dss_file(string $in, string $out, array $opts = []): array
{
    $pdf = sdlt_read_file_capped($in, max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864)), 'Input PDF');
    $result = hankosign_pades_lt_add_dss_bytes($pdf, $opts);
    $tmp = $out . '.tmp-' . bin2hex(random_bytes(4));
    if (file_put_contents($tmp, $result['pdf']) === false || !rename($tmp, $out)) {
        @unlink($tmp);
        throw new RuntimeException('Cannot write PDF: ' . basename($out));
    }
    unset($result['pdf']);
    $result['output'] = $out;
    $result['output_bytes'] = filesize($out);
    return $result;
}

/**
 * Add a document (archive) timestamp: the B-LTA step. Chainable — call
 * again to add a further archive timestamp covering this one.
 *
 * $opts: timestamp_url / timestamp_username / timestamp_password /
 *        timestamp_timeout / timestamp_policy / timestamp_proxy
 *        (same TSA pattern as seal.php), OR timestamp_provider:
 *        callable(string $byteRangeData): string tokenDer (admin code,
 *        e.g. a local TSA/HSM client; the token is verified before use),
 *        contents_size (bytes reserved for the token, default 32768),
 *        field_name, max_pdf_bytes.
 * @return array result + ['pdf'=>bytes]
 */
function hankosign_pades_lt_add_archive_timestamp_bytes(string $pdf, array $opts = []): array
{
    if (!str_starts_with($pdf, '%PDF-')) throw new RuntimeException('Input is not a PDF');
    $maxBytes = max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864));
    if (strlen($pdf) > $maxBytes) throw new RuntimeException('Input PDF exceeds size limit');
    if (empty($opts['timestamp_url']) && empty($opts['timestamp_provider'])) {
        throw new RuntimeException('Archive timestamp needs timestamp_url or timestamp_provider');
    }
    [$catalog, $trailer] = sdlt_catalog($pdf);
    $xrefOffsets = $trailer['xref_offsets'] ?? null;
    [$rootNum, $rootGen] = $trailer['root'];
    [$pageNum, $pageGen] = sdseal_pdf_first_page($pdf, $catalog, $xrefOffsets);
    $pageBody = sdseal_pdf_object_body($pdf, $pageNum, $pageGen, $xrefOffsets);
    $pageDict = $pageBody !== null ? sdseal_pdf_dict_at($pageBody) : null;
    if ($pageDict === null) throw new RuntimeException('PDF: first page is not a plain object');
    $page = sdseal_pdf_dict_entries($pageDict);

    $appendToArray = function (?string $rawArray, string $ref): string {
        $rawArray = trim((string)$rawArray);
        if ($rawArray === '' || $rawArray[0] !== '[' || !str_ends_with($rawArray, ']')) {
            return '[' . $ref . ']';
        }
        $inner = trim(substr($rawArray, 1, -1));
        return '[' . ($inner === '' ? $ref : $inner . ' ' . $ref) . ']';
    };
    $resolveArray = function (?string $value) use ($pdf, $xrefOffsets): ?string {
        if ($value === null) return null;
        if (($r = sdseal_pdf_ref($value)) !== null) {
            $body = sdseal_pdf_object_body($pdf, $r[0], $r[1], $xrefOffsets);
            return $body !== null ? trim($body) : null;
        }
        return $value;
    };
    $acroFormEntries = [];
    if (isset($catalog['/AcroForm'])) {
        $af = sdlt_resolve_dict($pdf, $catalog['/AcroForm'], $xrefOffsets);
        if ($af !== null) $acroFormEntries = $af;
    }
    $existingFieldsRaw = $resolveArray($acroFormEntries['/Fields'] ?? null);
    $existingAnnotsRaw = $resolveArray($page['/Annots'] ?? null);

    $next = sdlt_next_obj($pdf, $trailer);
    $sigNum = $next;
    $widgetNum = $next + 1;
    $size = $next + 2;
    $contentsSize = (int)($opts['contents_size'] ?? 32768);
    if ($contentsSize < 4096 || $contentsSize > 1048576) {
        throw new InvalidArgumentException('contents_size must be 4096..1048576');
    }
    $now = (int)($opts['signing_time'] ?? time());
    $fieldName = (string)($opts['field_name']
        ?? 'DocTS_' . gmdate('YmdHis', $now) . '_' . bin2hex(random_bytes(3)));
    $sigEntries = [
        '/Type' => '/DocTimeStamp',
        '/Filter' => '/Adobe.PPKLite',
        '/SubFilter' => '/ETSI.RFC3161',
        '/ByteRange' => '[0 0000000000 0000000000 0000000000]',
        '/Contents' => '<' . str_repeat('0', $contentsSize * 2) . '>',
        '/M' => sdlt_pdf_date($now),
        '/Prop_Build' => '<< /App << /Name /DocumentSigning >> >>',
    ];
    $widget = sdseal_pdf_dict_build([
        '/Type' => '/Annot', '/Subtype' => '/Widget', '/FT' => '/Sig',
        '/Rect' => '[0 0 0 0]',
        '/V' => "$sigNum 0 R",
        '/T' => sdseal_pdf_text_string($fieldName),
        '/F' => '132',
        '/P' => "$pageNum $pageGen R",
    ]);
    $acroFormEntries['/Fields'] = $appendToArray($existingFieldsRaw, "$widgetNum 0 R");
    $acroFormEntries['/SigFlags'] = (string)(((int)($acroFormEntries['/SigFlags'] ?? 0)) | 3);
    $catalog['/AcroForm'] = sdseal_pdf_dict_build($acroFormEntries);
    $page['/Annots'] = $appendToArray($existingAnnotsRaw, "$widgetNum 0 R");

    $objects = [
        $sigNum => [0, sdseal_pdf_dict_build($sigEntries)],
        $widgetNum => [0, $widget],
        $rootNum => [$rootGen, sdseal_pdf_dict_build($catalog)],
        $pageNum => [$pageGen, sdseal_pdf_dict_build($page)],
    ];
    [$out, $offsets] = sdlt_append_incremental($pdf, $objects, $trailer, $size);

    // Patch ByteRange in place (same fixed-width trick as seal.php).
    $sigBody = $objects[$sigNum][1];
    $sigBodyStart = $offsets[$sigNum] + strlen("$sigNum 0 obj\n");
    $contentsInBody = strpos($sigBody, '<' . str_repeat('0', $contentsSize * 2) . '>');
    $brPlaceholder = '/ByteRange [0 0000000000 0000000000 0000000000]';
    $brInBody = strpos($sigBody, $brPlaceholder);
    if ($contentsInBody === false || $brInBody === false) {
        throw new RuntimeException('Internal: DocTimeStamp placeholders not found');
    }
    $contentsOpen = $sigBodyStart + $contentsInBody;
    $hexStart = $contentsOpen + 1;
    $contentsClose = $hexStart + $contentsSize * 2;
    if (($out[$contentsClose] ?? '') !== '>') throw new RuntimeException('Internal: Contents placeholder malformed');
    $byteRange = [0, $contentsOpen, $contentsClose + 1, strlen($out) - ($contentsClose + 1)];
    $brText = sprintf('/ByteRange [0 %010d %010d %010d]', $byteRange[1], $byteRange[2], $byteRange[3]);
    $out = substr_replace($out, $brText, $sigBodyStart + $brInBody, strlen($brPlaceholder));

    $coveredData = substr($out, 0, $byteRange[1]) . substr($out, $byteRange[2], $byteRange[3]);
    // RFC 3161 imprint is over the ByteRange data. seal.php's TSA helper
    // hashes whatever value it is given, so pass the covered data.
    if (!empty($opts['timestamp_provider'])) {
        if (!is_callable($opts['timestamp_provider'])) {
            throw new InvalidArgumentException('timestamp_provider must be callable');
        }
        $tokenDer = ($opts['timestamp_provider'])($coveredData);
        if (!is_string($tokenDer) || $tokenDer === '') {
            throw new RuntimeException('timestamp_provider returned no token');
        }
        $info = sdseal_parse_timestamp_token($tokenDer);
        $genTime = $info['gen_time'];
        $policy = $info['policy'];
    } else {
        $ts = sdseal_rfc3161_timestamp($coveredData, $opts);
        $tokenDer = $ts['token_der'];
        $genTime = $ts['gen_time'];
        $policy = $ts['policy'];
    }
    // Never embed a token that does not verify against the covered data,
    // whichever route produced it.
    $check = sdseal_verify_timestamp_token($tokenDer, $coveredData);
    if (empty($check['valid'])) {
        throw new RuntimeException('Archive timestamp token failed verification: '
            . implode('; ', $check['errors']));
    }
    if (strlen($tokenDer) > $contentsSize) {
        throw new RuntimeException('Timestamp token (' . strlen($tokenDer)
            . " bytes) exceeds reserved Contents ($contentsSize bytes); increase contents_size");
    }
    $hex = str_pad(bin2hex($tokenDer), $contentsSize * 2, '0');
    $out = substr_replace($out, $hex, $hexStart, $contentsSize * 2);
    return [
        'pdf' => $out,
        'archive_timestamp' => [
            'gen_time' => $genTime,
            'policy' => $policy,
            'byte_range' => $byteRange,
            'token_bytes' => strlen($tokenDer),
            'field_name' => $fieldName,
            'tsa_subject' => $check['tsa_subject'] ?? null,
            'tsa_trust_evaluated' => false,
        ],
        'warnings' => [],
    ];
}

function hankosign_pades_lt_add_archive_timestamp_file(string $in, string $out, array $opts = []): array
{
    $pdf = sdlt_read_file_capped($in, max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864)), 'Input PDF');
    $result = hankosign_pades_lt_add_archive_timestamp_bytes($pdf, $opts);
    $tmp = $out . '.tmp-' . bin2hex(random_bytes(4));
    if (file_put_contents($tmp, $result['pdf']) === false || !rename($tmp, $out)) {
        @unlink($tmp);
        throw new RuntimeException('Cannot write PDF: ' . basename($out));
    }
    unset($result['pdf']);
    $result['output'] = $out;
    $result['output_bytes'] = filesize($out);
    return $result;
}

/**
 * Full upgrade: DSS first (B-LT material), then — when a TSA is
 * configured via timestamp_url / timestamp_provider — an archive
 * timestamp over the DSS (B-LTA). Set opts archive_timestamp=false to
 * stop at the DSS even when a TSA is configured.
 */
function hankosign_pades_lt_upgrade_bytes(string $pdf, array $opts = []): array
{
    $dss = hankosign_pades_lt_add_dss_bytes($pdf, $opts);
    $result = ['pdf' => $dss['pdf'], 'dss' => $dss['dss'],
               'notes' => $dss['notes'], 'warnings' => $dss['warnings'],
               'archive_timestamp' => null];
    $wantTs = ($opts['archive_timestamp'] ?? true)
        && (!empty($opts['timestamp_url']) || !empty($opts['timestamp_provider']));
    if ($wantTs) {
        $ts = hankosign_pades_lt_add_archive_timestamp_bytes($result['pdf'], $opts);
        $result['pdf'] = $ts['pdf'];
        $result['archive_timestamp'] = $ts['archive_timestamp'];
        $result['warnings'] = array_merge($result['warnings'], $ts['warnings']);
    } elseif (!empty($opts['archive_timestamp_required'])) {
        throw new RuntimeException('archive_timestamp_required is set but no timestamp_url/timestamp_provider is configured');
    }
    return $result;
}

function hankosign_pades_lt_upgrade_file(string $in, string $out, array $opts = []): array
{
    $pdf = sdlt_read_file_capped($in, max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864)), 'Input PDF');
    $result = hankosign_pades_lt_upgrade_bytes($pdf, $opts);
    $tmp = $out . '.tmp-' . bin2hex(random_bytes(4));
    if (file_put_contents($tmp, $result['pdf']) === false || !rename($tmp, $out)) {
        @unlink($tmp);
        throw new RuntimeException('Cannot write PDF: ' . basename($out));
    }
    unset($result['pdf']);
    $result['output'] = $out;
    $result['output_bytes'] = filesize($out);
    return $result;
}

/**
 * Human-readable long-term-validation summary for the audit trail /
 * certificate. Accepts a verify result, an upgrade result, or the small
 * legacy audit array {level, dss, valid}. Whitelist only (level, validity,
 * embedded-evidence counts, archive-timestamp presence, file size): result
 * arrays also carry the output path and VRI keys, which must never be
 * json_encode()d into an audit detail or printed for signers.
 */
function hankosign_pades_lt_audit_summary(array $result): string
{
    // seal.php is required before this file loads, so the shared whitelist
    // renderer is available; it also covers legacy stored audit rows.
    return sdseal_pades_lt_audit_summary($result);
}

/* ============================================================ verify ===== */

/**
 * Is the trailing region after $from a DSS-only incremental update?
 * Allowed objects: the catalog (root), the DSS dictionary and the
 * streams the DSS references. Anything else (page, content, annot,
 * another signature) means the document changed after signing.
 */
function sdlt_trailing_is_dss_only(string $pdf, int $from, ?array $dss): bool
{
    if ($dss === null) return false;
    try {
        [$catalog, $trailer] = sdlt_catalog($pdf);
    } catch (Throwable) {
        return false;
    }
    $allowedNums = [($trailer['root'][0] ?? -1) => true];
    $dssRef = isset($catalog['/DSS']) ? sdseal_pdf_ref(trim($catalog['/DSS'])) : null;
    if ($dssRef !== null) $allowedNums[$dssRef[0]] = true;
    foreach (['certs', 'ocsps', 'crls'] as $kind) {
        foreach ($dss[$kind] as $item) {
            $ref = sdseal_pdf_ref($item['ref']);
            if ($ref !== null) $allowedNums[$ref[0]] = true;
        }
    }
    $tail = substr($pdf, $from);
    if (str_contains($tail, '/ByteRange')) return false;
    // A DSS refresh appends a second DSS update: objects from earlier
    // DSS revisions in the tail are allowed too. Collect every object
    // a /Type /DSS dictionary in the tail references, plus those DSS
    // dictionary objects themselves.
    if (preg_match_all('/(?<!\d)(\d{1,7})\s+\d{1,5}\s+obj\b(.*?)\bendobj\b/s', $tail, $objs, PREG_SET_ORDER)) {
        foreach ($objs as $obj) {
            if (str_contains($obj[2], '/DSS') && str_contains($obj[2], '/VRI')) {
                $allowedNums[(int)$obj[1]] = true;
                foreach (sdseal_pdf_refs_in($obj[2]) as $refStr) {
                    $ref = sdseal_pdf_ref($refStr);
                    if ($ref !== null) $allowedNums[$ref[0]] = true;
                }
            }
        }
    }
    if (!preg_match_all('/(?<!\d)(\d{1,7})\s+\d{1,5}\s+obj\b/', $tail, $om)) return false;
    foreach ($om[1] as $num) {
        if (!isset($allowedNums[(int)$num])) return false;
    }
    // Nothing may follow the final %%EOF of the DSS update.
    return str_contains($tail, '/DSS') && str_ends_with(rtrim($tail), '%%EOF');
}

/**
 * Verify a (possibly B-LT/B-LTA) PDF and report the PAdES level honestly.
 *
 * $opts: ca_bundle (PEM path; chain check only, never Adobe trust),
 *        max_pdf_bytes.
 * @return array{
 *   valid:bool, level:?string, signature_count:int, signatures:array[],
 *   archive_timestamps:array[], dss:?array, errors:string[], warnings:string[],
 *   unsigned_bytes_after_last_signature:int, trust_evaluated:bool }
 * valid = every document signature and document timestamp verifies,
 * DSS/VRI structure and embedded revocation evidence check out, and no
 * unsigned content follows the newest covering signature/timestamp
 * (a trailing DSS-only update is the one allowed exception, and only
 * when no archive timestamp exists — after B-LTA the archive timestamp
 * must be the last word). valid never implies signer/TSA trust.
 * level = lowest per-signature level (B-B < B-T < B-LT < B-LTA).
 */
function hankosign_pades_lt_verify_bytes(string $pdf, array $opts = []): array
{
    $result = ['valid' => false, 'level' => null, 'signature_count' => 0,
               'signatures' => [], 'archive_timestamps' => [], 'dss' => null,
               'errors' => [], 'warnings' => [],
               'unsigned_bytes_after_last_signature' => 0,
               'trust_evaluated' => !empty($opts['ca_bundle'])];
    $fileLen = strlen($pdf);
    $maxBytes = max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864));
    if ($fileLen > $maxBytes) {
        $result['errors'][] = 'PDF exceeds size limit for verification';
        return $result;
    }
    if (!str_starts_with($pdf, '%PDF-')) {
        $result['errors'][] = 'Not a PDF';
        return $result;
    }
    try {
        $sigs = sdlt_signatures($pdf);
    } catch (Throwable $ex) {
        $result['errors'][] = $ex->getMessage();
        return $result;
    }
    $docSigs = array_values(array_filter($sigs, fn($s) => !sdlt_is_doc_timestamp($s)));
    $docTss = array_values(array_filter($sigs, fn($s) => sdlt_is_doc_timestamp($s)));
    if ($docSigs === []) {
        $result['errors'][] = 'No document signature found';
        return $result;
    }

    // ---- DSS structure -------------------------------------------------
    $dss = null;
    try {
        $dss = sdlt_parse_dss($pdf);
    } catch (Throwable $ex) {
        $result['errors'][] = 'DSS/catalog unparseable: ' . $ex->getMessage();
    }
    $dssCertDers = [];
    $dssOcspByRef = [];
    $dssCrlByRef = [];
    if ($dss !== null) {
        foreach ($dss['errors'] as $e) $result['errors'][] = $e;
        foreach ($dss['certs'] as $c) {
            if ($c['der'] === null) continue;
            if (openssl_x509_parse(sdseal_der_to_pem($c['der'])) === false) {
                $result['errors'][] = "DSS /Certs stream {$c['ref']} is not a parseable certificate (tampered DSS?)";
                continue;
            }
            $dssCertDers[$c['ref']] = $c['der'];
        }
        foreach ($dss['ocsps'] as $o) if ($o['der'] !== null) $dssOcspByRef[$o['ref']] = $o['der'];
        foreach ($dss['crls'] as $c) if ($c['der'] !== null) $dssCrlByRef[$c['ref']] = $c['der'];
        $result['dss'] = [
            'certs' => count($dss['certs']),
            'ocsps' => count($dss['ocsps']),
            'crls' => count($dss['crls']),
            'vri_keys' => array_keys($dss['vri']),
        ];
    }

    // ---- document timestamps -------------------------------------------
    $maxCoveredEnd = 0;
    $validDocTs = [];
    foreach ($docTss as $ts) {
        $entry = ['byte_range' => $ts['byte_range'], 'covered_end' => $ts['covered_end'],
                  'valid' => false, 'gen_time' => null, 'policy' => null,
                  'tsa_subject' => null, 'tsa_trust_evaluated' => false, 'errors' => $ts['errors']];
        $maxCoveredEnd = max($maxCoveredEnd, min($ts['covered_end'], $fileLen));
        if ($ts['contents_der'] !== null && $ts['errors'] === []) {
            $check = sdseal_verify_timestamp_token($ts['contents_der'], sdlt_covered_bytes($pdf, $ts));
            $entry['gen_time'] = $check['gen_time'] ?? null;
            $entry['policy'] = $check['policy'] ?? null;
            $entry['tsa_subject'] = $check['tsa_subject'] ?? null;
            foreach ($check['errors'] as $e) $entry['errors'][] = 'DocTimeStamp: ' . $e;
            $entry['valid'] = !empty($check['valid']);
            if ($entry['valid']) $validDocTs[] = $entry + ['covered_end' => $ts['covered_end']];
        }
        if (!$entry['valid']) {
            foreach ($entry['errors'] as $e) $result['errors'][] = $e;
            if ($entry['errors'] === []) $result['errors'][] = 'DocTimeStamp does not verify';
        }
        $result['archive_timestamps'][] = $entry;
    }

    // ---- document signatures + level ------------------------------------
    $levels = ['B-B' => 0, 'B-T' => 1, 'B-LT' => 2, 'B-LTA' => 3];
    $docLevel = null;
    foreach ($docSigs as $sig) {
        $maxCoveredEnd = max($maxCoveredEnd, min($sig['covered_end'], $fileLen));
        $entry = ['byte_range' => $sig['byte_range'], 'sub_filter' => $sig['sub_filter'],
                  'valid' => false, 'level' => null, 'level_notes' => [],
                  'errors' => $sig['errors'], 'warnings' => [],
                  'vri_key' => null, 'vri_present' => false, 'vri_tu' => null,
                  'revocation' => null];
        if (!in_array($sig['sub_filter'], ['adbe.pkcs7.detached', 'ETSI.CAdES.detached'], true)) {
            $entry['errors'][] = 'Unsupported /SubFilter: ' . ($sig['sub_filter'] ?? '(missing)');
        }
        if ($sig['contents_der'] === null) {
            $result['signatures'][] = $entry;
            foreach ($entry['errors'] as $e) $result['errors'][] = $e;
            continue;
        }
        $entry['vri_key'] = hankosign_pades_lt_vri_key($sig['contents_der']);
        $cms = sdseal_verify_cms($sig['contents_der'], sdlt_covered_bytes($pdf, $sig), $opts);
        foreach (['signer_subject', 'signer_issuer', 'serial_hex', 'signing_time',
                  'cert_valid_from', 'cert_valid_to', 'self_signed', 'chain_trusted',
                  'digest_match', 'signature_valid', 'timestamp'] as $k) {
            if (array_key_exists($k, $cms)) $entry[$k] = $cms[$k];
        }
        foreach ($cms['errors'] as $e) $entry['errors'][] = $e;
        $sigValid = !empty($cms['valid']) && $sig['errors'] === []
            && in_array($sig['sub_filter'], ['adbe.pkcs7.detached', 'ETSI.CAdES.detached'], true);
        $hasSigTs = !empty($cms['timestamp']['present']) && !empty($cms['timestamp']['valid']);

        // Signer / issuer certs from CMS + DSS pool.
        $cmsCerts = sdlt_cms_certs($sig['contents_der']);
        $signerCertDer = $cmsCerts[0] ?? null;
        // Prefer the cert matching the CMS sid via subject/serial is
        // already enforced inside sdseal_verify_cms; cmsCerts[0] is the
        // signer as sealed by seal.php, but match by serial to be safe.
        if (isset($cms['serial_hex'])) {
            foreach ($cmsCerts as $der) {
                $p = openssl_x509_parse(sdseal_der_to_pem($der));
                if (($p['serialNumberHex'] ?? null) === $cms['serial_hex']) { $signerCertDer = $der; break; }
            }
        }
        $pool = sdlt_dedupe_ders(array_merge($cmsCerts, array_values($dssCertDers)));
        $issuerCertDer = null;
        if ($signerCertDer !== null) {
            $issuerRaw = sdseal_cert_parts($signerCertDer)['issuer_raw'];
            foreach ($pool as $der) {
                if ($der === $signerCertDer) continue;
                if (sdlt_cert_subject_raw($der) === $issuerRaw
                    && openssl_x509_verify(sdseal_der_to_pem($signerCertDer), sdseal_der_to_pem($der)) === 1) {
                    $issuerCertDer = $der;
                    break;
                }
            }
            if ($issuerCertDer === null && sdlt_cert_subject_raw($signerCertDer) === $issuerRaw) {
                $issuerCertDer = $signerCertDer;
            }
        }

        // ---- VRI + revocation evidence ---------------------------------
        $dssComplete = false;
        $revocation = ['ocsp' => [], 'crl' => [], 'evidence_valid' => false];
        if ($dss === null) {
            $entry['level_notes'][] = 'No /DSS in catalog: no long-term validation material';
        } else {
            $vri = $dss['vri'][$entry['vri_key']] ?? null;
            if ($vri === null) {
                // Some producers hash the zero-padded Contents. Accept it
                // as a match but flag it: our writer never does this.
                $paddedKey = $sig['contents_padded_der'] !== null
                    ? strtoupper(sha1($sig['contents_padded_der'])) : null;
                if ($paddedKey !== null && isset($dss['vri'][$paddedKey])) {
                    $vri = $dss['vri'][$paddedKey];
                    $entry['warnings'][] = 'VRI key hashes the zero-padded /Contents instead of the exact CMS DER (non-standard producer)';
                }
            }
            if ($vri === null) {
                $entry['errors'][] = 'DSS /VRI has no entry for this signature '
                    . '(expected key ' . $entry['vri_key'] . '): DSS does not belong to this signature (tampered or mismatched DSS)';
            } else {
                $entry['vri_present'] = true;
                $entry['vri_tu'] = sdlt_iso($vri['tu']);
                if ($vri['tu'] === null) {
                    $entry['warnings'][] = 'VRI entry has no parseable /TU time of update';
                }
                // VRI /Cert must include the signer certificate.
                $signerInVri = false;
                foreach ($vri['cert_refs'] as $ref) {
                    if (!isset($dssCertDers[$ref])) {
                        $entry['errors'][] = "VRI /Cert reference $ref does not resolve to a DSS certificate";
                        continue;
                    }
                    if ($signerCertDer !== null && $dssCertDers[$ref] === $signerCertDer) $signerInVri = true;
                }
                if (!$signerInVri) {
                    $entry['level_notes'][] = 'VRI /Cert does not include the signer certificate';
                }
                $evidenceOk = false;
                foreach ($vri['ocsp_refs'] as $ref) {
                    if (!isset($dssOcspByRef[$ref])) {
                        $entry['errors'][] = "VRI /OCSP reference $ref does not resolve to a DSS OCSP stream";
                        continue;
                    }
                    if ($signerCertDer === null) continue;
                    $v = sdlt_validate_ocsp($dssOcspByRef[$ref], $signerCertDer, $issuerCertDer, $pool);
                    $revocation['ocsp'][] = ['ref' => $ref, 'valid' => $v['valid'],
                        'status' => $v['status'], 'this_update' => sdlt_iso($v['this_update']),
                        'next_update' => sdlt_iso($v['next_update']),
                        'responder_subject' => $v['responder_subject'],
                        'errors' => $v['errors'], 'warnings' => $v['warnings']];
                    if ($v['valid']) $evidenceOk = true;
                    foreach ($v['errors'] as $e) $entry['errors'][] = "DSS OCSP $ref: $e";
                    foreach ($v['warnings'] as $w) $entry['warnings'][] = "DSS OCSP $ref: $w";
                }
                foreach ($vri['crl_refs'] as $ref) {
                    if (!isset($dssCrlByRef[$ref])) {
                        $entry['errors'][] = "VRI /CRL reference $ref does not resolve to a DSS CRL stream";
                        continue;
                    }
                    if ($signerCertDer === null) continue;
                    $v = sdlt_validate_crl($dssCrlByRef[$ref], $signerCertDer, $issuerCertDer);
                    $revocation['crl'][] = ['ref' => $ref, 'valid' => $v['valid'],
                        'this_update' => sdlt_iso($v['this_update']),
                        'next_update' => sdlt_iso($v['next_update']),
                        'revoked_count' => $v['revoked_count'],
                        'errors' => $v['errors'], 'warnings' => $v['warnings']];
                    if ($v['valid']) $evidenceOk = true;
                    foreach ($v['errors'] as $e) $entry['errors'][] = "DSS CRL $ref: $e";
                    foreach ($v['warnings'] as $w) $entry['warnings'][] = "DSS CRL $ref: $w";
                }
                if ($vri['ocsp_refs'] === [] && $vri['crl_refs'] === []) {
                    $entry['level_notes'][] = 'VRI references no OCSP or CRL revocation evidence';
                }
                $revocation['evidence_valid'] = $evidenceOk;
                $dssComplete = $signerInVri && $evidenceOk && $entry['errors'] === [];
            }
        }
        $entry['revocation'] = $revocation;

        // ---- level ------------------------------------------------------
        if (!$sigValid) {
            $entry['level'] = null;
            $entry['level_notes'][] = 'Signature does not verify: no PAdES level claimed';
        } elseif (!$hasSigTs) {
            $entry['level'] = 'B-B';
            $entry['level_notes'][] = $dss !== null
                ? 'DSS present but no signature timestamp: B-B + DSS, not B-LT (B-LT builds on B-T)'
                : 'No signature timestamp: B-B, not B-T';
        } elseif (!$dssComplete) {
            $entry['level'] = 'B-T';
            $entry['level_notes'][] = 'Signature timestamp valid but DSS/VRI/revocation evidence incomplete: B-T, not B-LT';
        } else {
            $entry['level'] = 'B-LT';
            // B-LTA needs a valid DocTimeStamp covering the DSS objects.
            $dssEnd = $dss !== null && $dss['object_offsets'] !== []
                ? max($dss['object_offsets']) : 0;
            $covering = null;
            foreach ($validDocTs as $tsEntry) {
                if ($tsEntry['covered_end'] > $dssEnd && $tsEntry['covered_end'] > $sig['covered_end']) {
                    $covering = $tsEntry;
                }
            }
            if ($covering !== null) {
                $entry['level'] = 'B-LTA';
                $entry['archive_timestamp_gen_time'] = $covering['gen_time'];
            } else {
                $entry['level_notes'][] = $validDocTs === []
                    ? 'No valid document (archive) timestamp: B-LT, not B-LTA'
                    : 'Document timestamp does not cover the DSS: B-LT, not B-LTA';
            }
        }
        $entry['valid'] = $sigValid && $entry['errors'] === [];
        if ($entry['level'] !== null
            && ($docLevel === null || $levels[$entry['level']] < $levels[$docLevel])) {
            $docLevel = $entry['level'];
        }
        if (!$entry['valid']) $docLevel = null;
        foreach ($entry['errors'] as $e) {
            if (!in_array($e, $result['errors'], true)) $result['errors'][] = $e;
        }
        foreach ($entry['warnings'] as $w) $result['warnings'][] = $w;
        $result['signatures'][] = $entry;
    }
    $result['signature_count'] = count($result['signatures']);
    $result['level'] = $docLevel;

    // ---- unsigned trailing content --------------------------------------
    $tail = $maxCoveredEnd < $fileLen ? substr($pdf, $maxCoveredEnd) : '';
    $result['unsigned_bytes_after_last_signature'] = strlen($tail);
    if (trim($tail) !== '') {
        if ($docTss !== []) {
            $result['errors'][] = 'Unsigned content appended after the last document timestamp ('
                . strlen($tail) . ' bytes): document was modified after archiving';
            $result['level'] = null;
        } elseif (sdlt_trailing_is_dss_only($pdf, $maxCoveredEnd, $dss)) {
            // The standard B-LT shape: DSS incremental update after the
            // signature. The DSS evidence is self-authenticating (CA /
            // responder signatures checked above); the signature itself
            // does not cover it, which is exactly why B-LTA adds a
            // document timestamp over the DSS.
            $result['warnings'][] = 'DSS incremental update follows the signature and is not covered by it '
                . '(normal for B-LT; add an archive timestamp for B-LTA coverage)';
            $result['unsigned_bytes_after_last_signature'] = 0;
        } else {
            $result['errors'][] = 'Unsigned content appended after the last signature ('
                . strlen($tail) . ' bytes) that is not a DSS-only update: document was modified after signing';
            $result['level'] = null;
        }
    }

    $allSigsValid = array_reduce($result['signatures'],
        fn($carry, $s) => $carry && !empty($s['valid']), true);
    $allTsValid = array_reduce($result['archive_timestamps'],
        fn($carry, $t) => $carry && !empty($t['valid']), true);
    $result['valid'] = $result['errors'] === [] && $allSigsValid && $allTsValid
        && $result['signature_count'] > 0;
    if (!$result['valid']) $result['level'] = null;
    return $result;
}

function hankosign_pades_lt_verify_file(string $path, array $opts = []): array
{
    if (!is_file($path)) throw new RuntimeException('PDF not readable: ' . basename($path));
    $maxBytes = max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864));
    if (filesize($path) > $maxBytes) {
        return ['valid' => false, 'level' => null, 'signature_count' => 0, 'signatures' => [],
                'archive_timestamps' => [], 'dss' => null,
                'errors' => ['PDF exceeds size limit for verification'], 'warnings' => []];
    }
    $pdf = @file_get_contents($path);
    if ($pdf === false) throw new RuntimeException('PDF not readable: ' . basename($path));
    return hankosign_pades_lt_verify_bytes($pdf, $opts);
}
