<?php
declare(strict_types=1);

/**
 * HankoSign PAdES seal — pure PHP (8.1+) PDF incremental digital signing.
 *
 * What this is:
 *   The same mechanism @signpdf / node-signpdf use in the original HankoSign,
 *   re-implemented with PHP + ext-openssl only (no Node, no shell, no Composer):
 *     1. Append an incremental update to the PDF containing a /Sig dictionary
 *        with a reserved /Contents placeholder and a fixed-width /ByteRange,
 *        an invisible signature widget annotation, and updated Catalog/Page.
 *     2. Hash everything except the /Contents value (the ByteRange).
 *     3. Build a detached CMS (PKCS#7) SignedData by hand (ASN.1 DER) with
 *        PAdES signed attributes: contentType, signingTime, messageDigest and
 *        signingCertificateV2; sign the signed attributes with openssl_sign().
 *     4. Optionally request an RFC 3161 signature timestamp over the signature
 *        value and embed the returned token as the unsigned attribute
 *        signatureTimeStampToken (that is what upgrades B-B to B-T).
 *     5. Splice the CMS DER (hex, zero padded) into the reserved placeholder.
 *        Nothing else in the file moves, so the ByteRange stays true.
 *
 * What this is NOT:
 *   Code can create a signature; code cannot create trust. With a self-signed
 *   certificate Adobe will show the signature as cryptographically valid but
 *   the signer identity as unknown / not trusted. Trusted display requires a
 *   certificate chaining to a root Adobe trusts (AATL) or, in the EU, a
 *   qualified certificate from a QTSP on the EUTL — a paid, identity-vetted
 *   product, ideally with the key in an HSM / cloud-signing service rather
 *   than a file on shared hosting. See README.md.
 *
 * Achieved level: PAdES B-B always; B-T when a TSA is configured and answers
 * with a token whose TSA signature/EKU/imprint/nonce verify (chain trust to
 * a root is not evaluated). Not B-LT / B-LTA (no embedded revocation data /
 * DSS / archive timestamp).
 *
 * Verify semantics: valid=true requires every signature to verify AND no
 * unsigned non-whitespace bytes after the newest signature's ByteRange.
 * It never implies signer trust: anyone can re-seal a tampered document
 * with their own certificate, so callers must surface signer identity /
 * chain_trusted / self_signed alongside valid. Seal/verify input is capped
 * at 64 MiB by default (opts max_pdf_bytes).
 *
 * Input PDF constraints (documented, enforced with clear exceptions):
 *   - Not encrypted (/Encrypt in trailer -> exception).
 *   - Catalog and first Page objects must be plain indirect objects (not
 *     inside compressed object streams). FPDI/FPDF output and make_text_pdf()
 *     output satisfy this; i.e. seal AFTER the FPDI stamp, which is exactly
 *     where generate_signed_pdf() produces its file. A raw uploaded PDF with
 *     object streams must be re-saved first (the FPDI pass already does that).
 *   - RSA (PKCS#1 v1.5) or EC keys, SHA-256. DSA / Ed25519 are rejected.
 *
 * Public API:
 *   hankosign_seal_generate_self_signed(array $dn, int $days, array $opts): array
 *   hankosign_seal_load_pkcs12(string $path, string $password): array
 *   hankosign_seal_load_pem(string $certFile, string $keyFile, ?string $chainFile, ?string $keyPassword): array
 *   hankosign_seal_identity_from_config(array $cfg): ?array   // null = sealing off
 *   hankosign_seal_pdf_file(string $in, string $out, array $identity, array $opts = []): array
 *   hankosign_seal_pdf_bytes(string $pdf, array $identity, array $opts = []): array  // + ['pdf'=>bytes]
 *   hankosign_seal_verify_file(string $path, array $opts = []): array
 *   hankosign_seal_verify_bytes(string $pdf, array $opts = []): array
 *   hankosign_seal_audit_summary(array $sealResult): string  // human-readable, no paths/JSON
 *   hankosign_audit_detail_display(string $event, string $detail): string
 *        // render a stored audit detail safely (summarises JSON, removes paths)
 *
 * An "identity" is: ['cert_pem'=>string, 'key_pem'=>string,
 *                     'key_password'=>?string, 'chain_pem'=>string[] (extra certs)]
 */

if (!extension_loaded('openssl')) {
    throw new RuntimeException('HankoSign seal requires ext-openssl');
}

/* ============================================================ ASN.1 DER == */

function sdseal_der_len(int $len): string
{
    if ($len < 0x80) return chr($len);
    $b = '';
    while ($len > 0) { $b = chr($len & 0xff) . $b; $len >>= 8; }
    return chr(0x80 | strlen($b)) . $b;
}
function sdseal_der_tlv(int $tag, string $content): string
{
    return chr($tag) . sdseal_der_len(strlen($content)) . $content;
}
function sdseal_der_seq(string $content): string { return sdseal_der_tlv(0x30, $content); }
function sdseal_der_set(array $items): string
{
    sort($items, SORT_STRING); // DER SET OF: sort by encoded bytes
    return sdseal_der_tlv(0x31, implode('', $items));
}
function sdseal_der_octet(string $s): string { return sdseal_der_tlv(0x04, $s); }
function sdseal_der_null(): string { return "\x05\x00"; }
function sdseal_der_bool(bool $v): string { return sdseal_der_tlv(0x01, $v ? "\xff" : "\x00"); }
function sdseal_der_int_bytes(string $bigEndian): string
{
    $b = ltrim($bigEndian, "\x00");
    if ($b === '') $b = "\x00";
    if (ord($b[0]) & 0x80) $b = "\x00" . $b;
    return sdseal_der_tlv(0x02, $b);
}
function sdseal_der_int(int $n): string
{
    if ($n < 0) throw new InvalidArgumentException('DER int: negative not supported');
    if ($n === 0) return sdseal_der_tlv(0x02, "\x00");
    $b = '';
    while ($n > 0) { $b = chr($n & 0xff) . $b; $n >>= 8; }
    return sdseal_der_int_bytes($b);
}
function sdseal_der_oid(string $oid): string
{
    $parts = array_map('intval', explode('.', $oid));
    $out = chr($parts[0] * 40 + $parts[1]);
    foreach (array_slice($parts, 2) as $p) {
        $enc = chr($p & 0x7f);
        $p >>= 7;
        while ($p > 0) { $enc = chr(0x80 | ($p & 0x7f)) . $enc; $p >>= 7; }
        $out .= $enc;
    }
    return sdseal_der_tlv(0x06, $out);
}
function sdseal_der_utctime(int $ts): string
{
    return sdseal_der_tlv(0x17, gmdate('ymdHis', $ts) . 'Z');
}
function sdseal_der_context(int $n, bool $constructed, string $content): string
{
    return sdseal_der_tlv(0xa0 | ($constructed ? 0x20 : 0) | $n, $content);
}

/** Parse one TLV at $off. Returns node array; content is at ['coff'] length ['clen']. */
function sdseal_der_parse(string $buf, int $off): array
{
    $n = strlen($buf);
    if ($off + 2 > $n) throw new RuntimeException('DER: truncated');
    $tag = ord($buf[$off]);
    $p = $off + 1;
    if (($tag & 0x1f) === 0x1f) { // multi-byte tag (rare here); consume it
        while ($p < $n && (ord($buf[$p]) & 0x80)) $p++;
        $p++;
    }
    if ($p >= $n) throw new RuntimeException('DER: truncated length');
    $lb = ord($buf[$p++]);
    if ($lb & 0x80) {
        $num = $lb & 0x7f;
        if ($num === 0 || $num > 4 || $p + $num > $n) throw new RuntimeException('DER: bad length');
        $len = 0;
        for ($i = 0; $i < $num; $i++) $len = ($len << 8) | ord($buf[$p++]);
    } else {
        $len = $lb;
    }
    if ($p + $len > $n) throw new RuntimeException('DER: content overruns buffer');
    return ['tag' => $tag, 'start' => $off, 'coff' => $p, 'clen' => $len, 'total' => ($p - $off) + $len];
}
/** @return array[] child nodes of a constructed node's content */
function sdseal_der_children(string $buf, array $node): array
{
    $out = [];
    $p = $node['coff'];
    $end = $node['coff'] + $node['clen'];
    while ($p < $end) {
        $child = sdseal_der_parse($buf, $p);
        $out[] = $child;
        $p += $child['total'];
    }
    if ($p !== $end) throw new RuntimeException('DER: children do not fill parent');
    return $out;
}
function sdseal_der_raw(string $buf, array $node): string
{
    return substr($buf, $node['start'], $node['total']);
}
function sdseal_der_content(string $buf, array $node): string
{
    return substr($buf, $node['coff'], $node['clen']);
}
function sdseal_oid_decode(string $content): string
{
    if ($content === '') return '';
    $first = ord($content[0]);
    $parts = [intdiv($first, 40), $first % 40];
    $val = 0;
    for ($i = 1; $i < strlen($content); $i++) {
        $b = ord($content[$i]);
        if ($val > (PHP_INT_MAX >> 7)) return ''; // arc overflow: not a sane OID
        $val = ($val << 7) | ($b & 0x7f);
        if (!($b & 0x80)) { $parts[] = $val; $val = 0; }
    }
    return implode('.', $parts);
}

/* ============================================================ PEM helpers = */

function sdseal_pem_to_der(string $pem): string
{
    if (!preg_match('/-----BEGIN [^-]+-----(.+?)-----END/s', $pem, $m)) {
        throw new RuntimeException('Not a PEM block');
    }
    $der = base64_decode(preg_replace('/\s+/', '', $m[1]), true);
    if ($der === false || $der === '') throw new RuntimeException('PEM base64 decode failed');
    return $der;
}
function sdseal_der_to_pem(string $der, string $label = 'CERTIFICATE'): string
{
    return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
}
/** Split a PEM bundle into individual PEM blocks. @return string[] */
function sdseal_pem_blocks(string $pem): array
{
    preg_match_all('/-----BEGIN [^-]+-----.+?-----END [^-]+-----/s', $pem, $m);
    return $m[0];
}

/** Issuer Name raw DER, serial content bytes, subject Name raw DER from a cert. */
function sdseal_cert_parts(string $certDer): array
{
    $cert = sdseal_der_parse($certDer, 0);
    $top = sdseal_der_children($certDer, $cert);
    if (count($top) < 1 || $top[0]['tag'] !== 0x30) throw new RuntimeException('Certificate: bad structure');
    $tbs = sdseal_der_children($certDer, $top[0]);
    $i = 0;
    if (($tbs[0]['tag'] ?? 0) === 0xa0) $i++; // [0] version
    // tbs: serial, signature, issuer, validity, subject, spki, ...
    return [
        'serial_bytes' => sdseal_der_content($certDer, $tbs[$i]),
        'issuer_raw'   => sdseal_der_raw($certDer, $tbs[$i + 2]),
        'subject_raw'  => sdseal_der_raw($certDer, $tbs[$i + 4]),
    ];
}

/* ============================================================ Identities == */

/**
 * Generate a self-signed signing identity in memory.
 * $dn keys: commonName, organizationName, organizationalUnitName, localityName,
 *           stateOrProvinceName, countryName (2 letters), emailAddress.
 * $opts: key_type 'rsa'|'ec', key_bits (default 2048), curve (default prime256v1).
 * @return array identity + ['cert_der'=>string]
 */
function hankosign_seal_generate_self_signed(array $dn, int $days = 1095, array $opts = []): array
{
    if ($days < 1 || $days > 3650) throw new InvalidArgumentException('Seal certificate days must be 1..3650');
    if (isset($dn['countryName']) && $dn['countryName'] !== ''
        && !preg_match('/^[A-Za-z]{2}$/', (string)$dn['countryName'])) {
        throw new InvalidArgumentException('Seal certificate countryName must be 2 letters');
    }
    $keyType = strtolower((string)($opts['key_type'] ?? 'rsa'));
    if ($keyType === 'ec') {
        $curve = (string)($opts['curve'] ?? 'prime256v1');
        if (!in_array($curve, ['prime256v1', 'secp384r1', 'secp521r1'], true)) {
            throw new InvalidArgumentException('Unsupported EC curve for seal key');
        }
        $keyArgs = ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve];
    } elseif ($keyType === 'rsa') {
        $bits = (int)($opts['key_bits'] ?? 2048);
        if ($bits < 2048 || $bits > 8192) throw new InvalidArgumentException('Seal RSA key_bits must be 2048..8192');
        $keyArgs = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits];
    } else {
        throw new InvalidArgumentException('Seal key_type must be rsa or ec');
    }
    $key = openssl_pkey_new($keyArgs);
    if ($key === false) throw new RuntimeException('openssl_pkey_new failed: ' . openssl_error_string());

    $dn = array_filter(array_merge([
        'commonName' => (function_exists('org_name')?org_name():'Document signing').' Seal',
        'organizationName' => function_exists('org_name')?org_name():'Document signing',
        'countryName' => 'AU',
    ], $dn), fn($v) => $v !== '' && $v !== null);

    // Extensions need an openssl config section; use a temp file (shared-hosting safe).
    $cnf = tempnam(sys_get_temp_dir(), 'sdseal');
    if ($cnf === false) throw new RuntimeException('Cannot create temp openssl config');
    file_put_contents($cnf, "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\n[v3_seal]\nbasicConstraints=critical,CA:FALSE\n"
        . "keyUsage=critical,digitalSignature,nonRepudiation\n"
        . "extendedKeyUsage=emailProtection\nsubjectKeyIdentifier=hash\n");
    try {
        $csr = openssl_csr_new($dn, $key, ['digest_alg' => 'sha256', 'config' => $cnf]);
        if ($csr === false) throw new RuntimeException('openssl_csr_new failed: ' . openssl_error_string());
        $serial = random_int(1, PHP_INT_MAX - 1);
        $cert = openssl_csr_sign($csr, null, $key, $days, [
            'digest_alg' => 'sha256', 'x509_extensions' => 'v3_seal', 'config' => $cnf,
        ], $serial);
        if ($cert === false) throw new RuntimeException('openssl_csr_sign failed: ' . openssl_error_string());
    } finally {
        @unlink($cnf);
    }
    openssl_x509_export($cert, $certPem);
    if (!openssl_pkey_export($key, $keyPem)) {
        throw new RuntimeException('openssl_pkey_export failed: ' . openssl_error_string());
    }
    return [
        'cert_pem' => $certPem, 'key_pem' => $keyPem,
        'key_password' => null, 'chain_pem' => [],
        'cert_der' => sdseal_pem_to_der($certPem),
        'self_signed' => true,
    ];
}

/** Load a CA-issued identity from a PKCS#12 (.p12/.pfx) file. */
/** Validate cert parses, key parses, they match, chain blocks are certs. */
function sdseal_validate_identity(array $id): array
{
    if (openssl_x509_parse((string)($id['cert_pem'] ?? '')) === false) {
        throw new RuntimeException('Seal certificate does not parse');
    }
    $key = openssl_pkey_get_private((string)($id['key_pem'] ?? ''), $id['key_password'] ?? null);
    if ($key === false) throw new RuntimeException('Seal private key does not parse (wrong key password?)');
    if (!openssl_x509_check_private_key((string)$id['cert_pem'], $key)) {
        throw new RuntimeException('Seal private key does not match seal certificate');
    }
    foreach ($id['chain_pem'] ?? [] as $chainPem) {
        foreach (sdseal_pem_blocks((string)$chainPem) as $block) {
            if (!str_contains($block, 'CERTIFICATE') || openssl_x509_parse($block) === false) {
                throw new RuntimeException('Seal chain contains a non-certificate block');
            }
        }
    }
    return $id;
}

function hankosign_seal_load_pkcs12(string $path, string $password): array
{
    if (!is_file($path)) throw new RuntimeException('PKCS#12 file not readable: ' . basename($path));
    $blob = @file_get_contents($path);
    if ($blob === false) throw new RuntimeException('PKCS#12 file not readable: ' . basename($path));
    if (!openssl_pkcs12_read($blob, $out, $password)) {
        throw new RuntimeException('openssl_pkcs12_read failed (wrong password?): ' . openssl_error_string());
    }
    return sdseal_validate_identity([
        'cert_pem' => $out['cert'] ?? '', 'key_pem' => $out['pkey'] ?? '',
        'key_password' => null, 'chain_pem' => $out['extracerts'] ?? [],
        'self_signed' => false,
    ]);
}

/** Load a CA-issued identity from PEM files (+ optional chain bundle). */
function hankosign_seal_load_pem(string $certFile, string $keyFile, ?string $chainFile = null, ?string $keyPassword = null): array
{
    foreach ([$certFile, $keyFile] as $f) {
        if (!is_file($f)) throw new RuntimeException('Seal identity file not readable: ' . basename($f));
    }
    $cert = @file_get_contents($certFile);
    $key = @file_get_contents($keyFile);
    if ($cert === false) throw new RuntimeException('Certificate file not readable: ' . basename($certFile));
    if ($key === false) throw new RuntimeException('Key file not readable: ' . basename($keyFile));
    $chain = [];
    if ($chainFile !== null && $chainFile !== '') {
        if (!is_file($chainFile)) throw new RuntimeException('Chain file not readable: ' . basename($chainFile));
        $bundle = @file_get_contents($chainFile);
        if ($bundle === false) throw new RuntimeException('Chain file not readable: ' . basename($chainFile));
        $chain = sdseal_pem_blocks($bundle);
    }
    $warnings = [];
    $perms = @fileperms($keyFile);
    if ($perms !== false && ($perms & 0077) !== 0) {
        $warnings[] = 'Seal private key file is group/world accessible (mode '
            . decoct($perms & 0777) . '); chmod 0600 recommended';
    }
    // A cert file that itself contains a bundle: first block is the signer, rest is chain.
    $blocks = sdseal_pem_blocks($cert);
    if (count($blocks) > 1) {
        $chain = array_merge(array_slice($blocks, 1), $chain);
        $cert = $blocks[0];
    }
    return sdseal_validate_identity([
        'cert_pem' => $cert, 'key_pem' => $key,
        'key_password' => $keyPassword, 'chain_pem' => $chain,
        'self_signed' => false, 'warnings' => $warnings,
    ]);
}

/**
 * Resolve an identity from app config. Returns null when sealing is off.
 * Keys (see README.md): seal_mode ''|'self_signed'|'pkcs12'|'pem',
 * seal_cert_file, seal_key_file, seal_chain_file, seal_key_password,
 * seal_pkcs12_file, seal_pkcs12_password, seal_cn, seal_org, seal_country,
 * seal_email, seal_days, seal_key_type, seal_key_bits.
 * self_signed mode persists cert/key at seal_cert_file/seal_key_file
 * (created once, under a lock, key chmod 0600) so every document carries
 * the SAME signer certificate instead of a fresh one per document.
 */
function hankosign_seal_identity_from_config(array $cfg): ?array
{
    $mode = strtolower(trim((string)($cfg['seal_mode'] ?? '')));
    if ($mode === '' || $mode === 'off' || $mode === 'none') return null;

    if ($mode === 'pkcs12') {
        return hankosign_seal_load_pkcs12(
            (string)($cfg['seal_pkcs12_file'] ?? ''),
            (string)($cfg['seal_pkcs12_password'] ?? ''));
    }
    if ($mode === 'pem') {
        return hankosign_seal_load_pem(
            (string)($cfg['seal_cert_file'] ?? ''),
            (string)($cfg['seal_key_file'] ?? ''),
            (string)($cfg['seal_chain_file'] ?? '') ?: null,
            (string)($cfg['seal_key_password'] ?? '') ?: null);
    }
    if ($mode === 'self_signed') {
        $certFile = (string)($cfg['seal_cert_file'] ?? '');
        $keyFile = (string)($cfg['seal_key_file'] ?? '');
        if ($certFile === '' || $keyFile === '') {
            throw new RuntimeException('seal_mode=self_signed needs seal_cert_file and seal_key_file paths');
        }
        // Config paths are admin-trusted, but never let a typo destroy files:
        // cert and key must be different files, and generation only ever
        // happens when BOTH are absent (one present = misconfiguration,
        // not a licence to overwrite the survivor).
        $norm = fn(string $f): string => rtrim(str_replace('\\', '/', $f), '/');
        if ($norm($certFile) === $norm($keyFile)) {
            throw new RuntimeException('seal_cert_file and seal_key_file must be different files');
        }
        $certExists = file_exists($certFile) || is_link($certFile);
        $keyExists = file_exists($keyFile) || is_link($keyFile);
        if ($certExists && $keyExists) {
            $id = hankosign_seal_load_pem($certFile, $keyFile);
            $id['self_signed'] = true;
            return $id;
        }
        if ($certExists !== $keyExists) {
            throw new RuntimeException('Seal identity incomplete: only one of seal_cert_file/seal_key_file '
                . 'exists; refusing to overwrite it. Remove both to regenerate.');
        }
        foreach ([$certFile, $keyFile] as $f) {
            $d = dirname($f);
            if (!is_dir($d) || !is_writable($d)) {
                throw new RuntimeException('Seal identity directory not writable: ' . basename($d));
            }
        }
        $dir = dirname($keyFile);
        $lock = @fopen($dir . '/.seal-identity.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            throw new RuntimeException('Cannot lock seal identity directory');
        }
        try {
            if (is_file($certFile) && is_file($keyFile)) { // another request created it
                $id = hankosign_seal_load_pem($certFile, $keyFile);
                $id['self_signed'] = true;
                return $id;
            }
            if (file_exists($certFile) || file_exists($keyFile)) {
                throw new RuntimeException('Seal identity appeared incomplete during creation; refusing to overwrite');
            }
            $id = hankosign_seal_generate_self_signed([
                'commonName' => (string)((!empty($cfg['seal_cn'])&&stripos((string)$cfg['seal_cn'],'hankosign')===false)?$cfg['seal_cn']:((function_exists('org_name')?org_name():'Document signing').' Seal')),
                'organizationName' => (string)((!empty($cfg['seal_org'])&&stripos((string)$cfg['seal_org'],'hankosign')===false)?$cfg['seal_org']:(function_exists('org_name')?org_name():'Document signing')),
                'countryName' => (string)($cfg['seal_country'] ?? 'AU'),
                'emailAddress' => (string)($cfg['seal_email'] ?? ''),
            ], (int)($cfg['seal_days'] ?? 1095), [
                'key_type' => (string)($cfg['seal_key_type'] ?? 'rsa'),
                'key_bits' => (int)($cfg['seal_key_bits'] ?? 2048),
            ]);
            // Exclusive-create random temp names in the target directory:
            // a pre-planted symlink at a predictable .tmp path must not be
            // followed, and the key file is 0600 before any key bytes land.
            $writeAtomic = function (string $target, string $data, int $mode): void {
                $tmp = dirname($target) . '/.sdseal-' . bin2hex(random_bytes(8)) . '.tmp';
                $fh = @fopen($tmp, 'x');
                if ($fh === false) throw new RuntimeException('Cannot create seal identity temp file');
                try {
                    @chmod($tmp, $mode);
                    $off = 0;
                    while ($off < strlen($data)) {
                        $w = fwrite($fh, substr($data, $off));
                        if ($w === false || $w === 0) throw new RuntimeException('Cannot write seal identity file');
                        $off += $w;
                    }
                    if (!fflush($fh)) throw new RuntimeException('Cannot write seal identity file');
                } catch (Throwable $ex) {
                    fclose($fh); @unlink($tmp); throw $ex;
                }
                fclose($fh);
                if (!@rename($tmp, $target)) {
                    @unlink($tmp);
                    throw new RuntimeException('Cannot install seal identity file: ' . basename($target));
                }
            };
            $writeAtomic($keyFile, $id['key_pem'], 0600);
            try {
                $writeAtomic($certFile, $id['cert_pem'], 0644);
            } catch (Throwable $ex) {
                @unlink($keyFile); // do not leave a half-identity behind
                throw $ex;
            }
            return $id;
        } finally {
            flock($lock, LOCK_UN); fclose($lock);
        }
    }
    throw new RuntimeException("Unknown seal_mode: $mode");
}

/* ============================================================ RFC 3161 === */

/** Parse a TimeStampToken ContentInfo; returns gen_time/imprint/policy or throws. */
function sdseal_parse_timestamp_token(string $tokenDer): array
{
    $ci = sdseal_der_parse($tokenDer, 0);
    if ($ci['total'] !== strlen($tokenDer)) throw new RuntimeException('TSA token: trailing bytes');
    $ciKids = sdseal_der_children($tokenDer, $ci);           // oid, [0] SignedData
    if (count($ciKids) !== 2 || $ciKids[1]['tag'] !== 0xa0) throw new RuntimeException('TSA token: bad ContentInfo');
    if (sdseal_oid_decode(sdseal_der_content($tokenDer, $ciKids[0])) !== '1.2.840.113549.1.7.2') {
        throw new RuntimeException('TSA token: not SignedData');
    }
    $sdKids0 = sdseal_der_children($tokenDer, $ciKids[1]);
    if (count($sdKids0) !== 1) throw new RuntimeException('TSA token: bad SignedData wrapper');
    $sdKids = sdseal_der_children($tokenDer, $sdKids0[0]);
    if (count($sdKids) < 4) throw new RuntimeException('TSA token: SignedData too short');
    // version, digestAlgorithms, encapContentInfo, [certs], signerInfos
    $encap = sdseal_der_children($tokenDer, $sdKids[2]);     // oid, [0] eContent
    if (count($encap) !== 2) throw new RuntimeException('TSA token: no eContent');
    $encapOid = sdseal_oid_decode(sdseal_der_content($tokenDer, $encap[0]));
    if ($encapOid !== '1.2.840.113549.1.9.16.1.4') throw new RuntimeException('TSA token: eContent is not TSTInfo');
    $octets = sdseal_der_children($tokenDer, $encap[1]);
    if (count($octets) !== 1 || $octets[0]['tag'] !== 0x04) throw new RuntimeException('TSA token: bad eContent');
    $tstDer = sdseal_der_content($tokenDer, $octets[0]);
    $tstTop = sdseal_der_parse($tstDer, 0);
    if ($tstTop['total'] !== strlen($tstDer)) throw new RuntimeException('TSA token: TSTInfo trailing bytes');
    $tst = sdseal_der_children($tstDer, $tstTop);
    // version, policy, messageImprint, serial, genTime, [accuracy, ordering, nonce, ...]
    if (count($tst) < 5) throw new RuntimeException('TSA token: TSTInfo too short');
    $imprintKids = sdseal_der_children($tstDer, $tst[2]);
    if (count($imprintKids) !== 2) throw new RuntimeException('TSA token: bad messageImprint');
    $imprintAlgKids = sdseal_der_children($tstDer, $imprintKids[0]);
    if ($imprintAlgKids === []) throw new RuntimeException('TSA token: bad imprint algorithm');
    $genRaw = sdseal_der_content($tstDer, $tst[4]);          // GeneralizedTime
    $gen = null; $genEpoch = null;
    if (preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/', $genRaw, $m)
        && checkdate((int)$m[2], (int)$m[3], (int)$m[1])
        && (int)$m[4] < 24 && (int)$m[5] < 60 && (int)$m[6] < 61) {
        $gen = "$m[1]-$m[2]-$m[3]T$m[4]:$m[5]:$m[6]Z";
        $genEpoch = gmmktime((int)$m[4], (int)$m[5], (int)$m[6], (int)$m[2], (int)$m[3], (int)$m[1]);
    } else {
        throw new RuntimeException('TSA token: unparseable genTime');
    }
    // nonce is the first INTEGER after genTime (accuracy is a SEQUENCE,
    // ordering a BOOLEAN, tsa a [0]); scan the optional tail for it.
    $nonceHex = null;
    for ($i = 5; $i < count($tst); $i++) {
        if ($tst[$i]['tag'] === 0x02) {
            $nonceHex = bin2hex(ltrim(sdseal_der_content($tstDer, $tst[$i]), "\x00"));
            break;
        }
        if ($tst[$i]['tag'] === 0xa0) break; // tsa [0]: nonce would have preceded it
    }
    return [
        'policy' => sdseal_oid_decode(sdseal_der_content($tstDer, $tst[1])),
        'imprint_hex' => bin2hex(sdseal_der_content($tstDer, $imprintKids[1])),
        'imprint_alg_oid' => sdseal_oid_decode(sdseal_der_content($tstDer, $imprintAlgKids[0])),
        'gen_time' => $gen,
        'gen_time_epoch' => $genEpoch,
        'gen_time_raw' => $genRaw,
        'nonce_hex' => $nonceHex,
        'tst_der' => $tstDer,
    ];
}

/**
 * Cryptographically verify a timestamp token: TSA CMS signature over the
 * signed attributes, messageDigest over TSTInfo, contentType, imprint over
 * the signature value, TSA cert EKU=timeStamping and validity at genTime.
 * Chain trust to a root is NOT evaluated (reported separately by callers).
 */
function sdseal_verify_timestamp_token(string $tokenDer, ?string $signatureValue): array
{
    $info = sdseal_parse_timestamp_token($tokenDer);
    $r = ['present' => true, 'gen_time' => $info['gen_time'], 'policy' => $info['policy'],
          'signature_valid' => false, 'imprint_match' => false, 'tsa_subject' => null,
          'tsa_trust_evaluated' => false, 'errors' => []];
    $alg = SDSEAL_DIGEST_OIDS[$info['imprint_alg_oid']] ?? null;
    if ($alg === null || $alg[0] === 'sha1') {
        $r['errors'][] = 'Timestamp imprint algorithm unsupported/weak: ' . $info['imprint_alg_oid'];
    } elseif ($signatureValue !== null) {
        $r['imprint_match'] = hash_equals(hash($alg[0], $signatureValue), $info['imprint_hex']);
        if (!$r['imprint_match']) $r['errors'][] = 'Timestamp imprint does not match signature value';
    }
    try {
        $ciKids = sdseal_der_children($tokenDer, sdseal_der_parse($tokenDer, 0));
        $sd = sdseal_der_children($tokenDer, $ciKids[1])[0];
        $sdKids = sdseal_der_children($tokenDer, $sd);
        $certDers = []; $signerInfos = null;
        foreach (array_slice($sdKids, 3) as $kid) {
            if ($kid['tag'] === 0xa0) {
                foreach (sdseal_der_children($tokenDer, $kid) as $cn) {
                    if ($cn['tag'] === 0x30) $certDers[] = sdseal_der_raw($tokenDer, $cn);
                }
            } elseif ($kid['tag'] === 0x31) {
                $signerInfos = sdseal_der_children($tokenDer, $kid);
            }
        }
        if ($signerInfos === null || count($signerInfos) !== 1) throw new RuntimeException('TSA token: need exactly one SignerInfo');
        if ($certDers === []) throw new RuntimeException('TSA token: embeds no certificate');
        $si = sdseal_der_children($tokenDer, $signerInfos[0]);
        if (count($si) < 5) throw new RuntimeException('TSA token: SignerInfo too short');
        $idx = 1;
        $sidNode = $si[$idx++];
        $digestAlgNode = $si[$idx++];
        $signedAttrsNode = ($si[$idx]['tag'] ?? 0) === 0xa0 ? $si[$idx++] : null;
        $sigAlgNode = $si[$idx++] ?? null; // signatureAlgorithm
        if (!isset($si[$idx])) throw new RuntimeException('TSA token: no signature value');
        $tsaSignature = sdseal_der_content($tokenDer, $si[$idx]);
        if ($signedAttrsNode === null) throw new RuntimeException('TSA token: no signed attributes');
        $digestOid = sdseal_oid_decode(sdseal_der_content($tokenDer,
            sdseal_der_children($tokenDer, $digestAlgNode)[0] ?? throw new RuntimeException('TSA token: bad digest alg')));
        [$hashName, $opensslAlgo] = SDSEAL_DIGEST_OIDS[$digestOid] ?? [null, null];
        if ($hashName === null || $hashName === 'sha1') throw new RuntimeException("TSA token: weak/unsupported digest $digestOid");
        $declaredAlgs = [];
        foreach (sdseal_der_children($tokenDer, $sdKids[1]) as $algNode) {
            $ak2 = sdseal_der_children($tokenDer, $algNode);
            if ($ak2 !== []) $declaredAlgs[] = sdseal_oid_decode(sdseal_der_content($tokenDer, $ak2[0]));
        }
        if (!in_array($digestOid, $declaredAlgs, true)) {
            throw new RuntimeException('TSA token: digest algorithm not declared in SignedData');
        }
        $sigAlgKids = $sigAlgNode !== null ? sdseal_der_children($tokenDer, $sigAlgNode) : [];
        $sigAlgOid = $sigAlgKids !== [] ? sdseal_oid_decode(sdseal_der_content($tokenDer, $sigAlgKids[0])) : '';
        if (!in_array($sigAlgOid, ['1.2.840.113549.1.1.1', '1.2.840.113549.1.1.11',
                '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4', '1.2.840.10045.2.1'], true)) {
            throw new RuntimeException("TSA token: unsupported signature algorithm $sigAlgOid");
        }

        $attrs = []; $rawAttrs = [];
        foreach (sdseal_der_children($tokenDer, $signedAttrsNode) as $attrNode) {
            $ak = sdseal_der_children($tokenDer, $attrNode);
            if (count($ak) !== 2) throw new RuntimeException('TSA token: bad signed attribute');
            $aOid = sdseal_oid_decode(sdseal_der_content($tokenDer, $ak[0]));
            if (isset($attrs[$aOid])) throw new RuntimeException('TSA token: duplicate signed attribute');
            $values = sdseal_der_children($tokenDer, $ak[1]);
            if (count($values) !== 1) throw new RuntimeException('TSA token: attribute must have one value');
            $attrs[$aOid] = $values[0];
            $rawAttrs[] = sdseal_der_raw($tokenDer, $attrNode);
        }
        $sorted = $rawAttrs; sort($sorted, SORT_STRING);
        if ($sorted !== $rawAttrs) throw new RuntimeException('TSA token: signed attributes not DER-sorted');
        $ctOid = isset($attrs['1.2.840.113549.1.9.3'])
            ? sdseal_oid_decode(sdseal_der_content($tokenDer, $attrs['1.2.840.113549.1.9.3'])) : '';
        if ($ctOid !== '1.2.840.113549.1.9.16.1.4') throw new RuntimeException('TSA token: contentType is not TSTInfo');
        $claimed = isset($attrs['1.2.840.113549.1.9.4'])
            ? sdseal_der_content($tokenDer, $attrs['1.2.840.113549.1.9.4']) : '';
        if (!hash_equals($claimed, hash($hashName, $info['tst_der'], true))) {
            throw new RuntimeException('TSA token: messageDigest does not match TSTInfo');
        }
        // Candidate TSA certs: by issuer+serial when sid says so, else all.
        $candidates = $certDers;
        if ($sidNode['tag'] === 0x30) {
            $sidKids = sdseal_der_children($tokenDer, $sidNode);
            if (count($sidKids) !== 2) throw new RuntimeException('TSA token: bad sid');
            $sidIssuer = sdseal_der_raw($tokenDer, $sidKids[0]);
            $sidSerial = ltrim(sdseal_der_content($tokenDer, $sidKids[1]), "\x00");
            $candidates = array_values(array_filter($certDers, function ($der) use ($sidIssuer, $sidSerial) {
                $p = sdseal_cert_parts($der);
                return $p['issuer_raw'] === $sidIssuer && ltrim($p['serial_bytes'], "\x00") === $sidSerial;
            }));
            if ($candidates === []) throw new RuntimeException('TSA token: signer certificate not embedded');
        }
        $attrsContent = sdseal_der_content($tokenDer, $signedAttrsNode);
        $setEncoding = "\x31" . sdseal_der_len(strlen($attrsContent)) . $attrsContent;
        foreach ($candidates as $der) {
            $pem = sdseal_der_to_pem($der);
            $pub = openssl_pkey_get_public($pem);
            if ($pub === false || openssl_verify($setEncoding, $tsaSignature, $pub, $opensslAlgo) !== 1) continue;
            $parsed = openssl_x509_parse($pem);
            $r['tsa_subject'] = $parsed['subject'] ?? null;
            $eku = (string)($parsed['extensions']['extendedKeyUsage'] ?? '');
            $ekuParts = array_map('trim', explode(',', $eku));
            $ekuOk = $ekuParts !== [] && array_reduce($ekuParts,
                fn($c, $e) => $c && in_array($e, ['Time Stamping', '1.3.6.1.5.5.7.3.8'], true), true);
            if (!$ekuOk) { $r['errors'][] = 'TSA certificate EKU is not solely timeStamping'; continue; }
            $from = $parsed['validFrom_time_t'] ?? null;
            $to = $parsed['validTo_time_t'] ?? null;
            if ($from === null || $to === null || $info['gen_time_epoch'] < $from || $info['gen_time_epoch'] > $to) {
                $r['errors'][] = 'TSA certificate not valid at genTime'; continue;
            }
            $r['signature_valid'] = true;
            break;
        }
        if (!$r['signature_valid'] && $r['errors'] === []) {
            $r['errors'][] = 'TSA CMS signature does not verify';
        }
    } catch (Throwable $ex) {
        $r['errors'][] = $ex->getMessage();
    }
    $r['valid'] = $r['signature_valid'] && ($signatureValue === null || $r['imprint_match']) && $r['errors'] === [];
    return $r;
}

/**
 * Request an RFC 3161 signature timestamp over SHA-256($signatureValue).
 * $opts: timestamp_url (required), timestamp_username, timestamp_password,
 *        timestamp_timeout (s, default 15), timestamp_policy (OID, optional).
 * @return array{token_der:string, gen_time:?string, policy:string}
 */
function sdseal_rfc3161_timestamp(string $signatureValue, array $opts): array
{
    $url = (string)($opts['timestamp_url'] ?? '');
    if ($url === '') throw new RuntimeException('No timestamp_url configured');
    // SSRF guard: the TSA URL is admin config, but it must still be a plain
    // http(s) endpoint — never file://, php://, dict:// etc., never with
    // embedded credentials, and credentials we send require TLS. (A TSA on
    // a private LAN address remains possible: that is the admin's choice,
    // and the returned token is now cryptographically verified below.)
    $urlParts = parse_url($url);
    $scheme = strtolower((string)($urlParts['scheme'] ?? ''));
    if (!in_array($scheme, ['http', 'https'], true) || empty($urlParts['host'])
        || isset($urlParts['user']) || isset($urlParts['pass']) || isset($urlParts['fragment'])) {
        throw new RuntimeException('timestamp_url must be an http(s) URL without embedded credentials');
    }
    if (!empty($opts['timestamp_username']) && $scheme !== 'https') {
        throw new RuntimeException('Refusing to send TSA credentials over plain http');
    }
    if (!empty($opts['timestamp_policy'])
        && !preg_match('/^\d+(\.\d+)+$/', (string)$opts['timestamp_policy'])) {
        throw new RuntimeException('timestamp_policy must be an OID');
    }
    $imprint = hash('sha256', $signatureValue, true);
    $req = sdseal_der_seq(
        sdseal_der_int(1)
        . sdseal_der_seq(sdseal_der_seq(sdseal_der_oid('2.16.840.1.101.3.4.2.1') . sdseal_der_null())
            . sdseal_der_octet($imprint))
        . (!empty($opts['timestamp_policy']) ? sdseal_der_oid((string)$opts['timestamp_policy']) : '')
        . sdseal_der_int_bytes($nonce = random_bytes(8)) // nonce, checked in the reply
        . sdseal_der_bool(true)                    // certReq: embed TSA chain
    );
    $timeout = max(1, min(60, (int)($opts['timestamp_timeout'] ?? 15)));
    $headers = ['Content-Type: application/timestamp-query', 'Accept: application/timestamp-reply'];
    if (!empty($opts['timestamp_username'])) {
        $headers[] = 'Authorization: Basic ' . base64_encode(
            $opts['timestamp_username'] . ':' . (string)($opts['timestamp_password'] ?? ''));
    }
    $proxy = (string)($opts['timestamp_proxy'] ?? '');
    if ($proxy === '' && !isset($opts['timestamp_proxy'])) {
        $host = strtolower((string)parse_url($url, PHP_URL_HOST));
        $noProxy = strtolower((string)(getenv('no_proxy') ?: getenv('NO_PROXY') ?: ''));
        $bypass = false;
        foreach (array_filter(array_map('trim', explode(',', $noProxy))) as $entry) {
            $entry = ltrim($entry, '.');
            if ($entry === '*' || $host === $entry || str_ends_with($host, '.' . $entry)) $bypass = true;
        }
        if (!$bypass) {
            $proxy = (string)(str_starts_with($url, 'https:')
                ? (getenv('https_proxy') ?: getenv('HTTPS_PROXY'))
                : (getenv('http_proxy') ?: getenv('HTTP_PROXY'))) ?: '';
        }
    }
    if ($proxy !== '') {
        $pp = parse_url($proxy);
        if (empty($pp['host']) || !in_array(strtolower((string)($pp['scheme'] ?? 'http')),
                ['http', 'https', 'socks5', 'socks5h'], true)) {
            throw new RuntimeException('timestamp_proxy is not a valid proxy URL');
        }
    }
    $resp = null; $httpCode = 0;
    $maxResp = 1048576; // a timestamp token with chain is a few KB; cap at 1 MiB
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $buf = '';
        curl_setopt_array($ch, [
            CURLOPT_POST => true, CURLOPT_POSTFIELDS => $req,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => min(10, $timeout),
            CURLOPT_FOLLOWLOCATION => false, // no redirect to somewhere else
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_WRITEFUNCTION => function ($ch, string $chunk) use (&$buf, $maxResp): int {
                if (strlen($buf) + strlen($chunk) > $maxResp) return 0; // abort: oversized
                $buf .= $chunk;
                return strlen($chunk);
            },
        ]);
        if ($proxy !== '') curl_setopt($ch, CURLOPT_PROXY, $proxy);
        $ok = curl_exec($ch);
        $httpCode = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        curl_close($ch);
        if ($ok === false) throw new RuntimeException("TSA request failed (curl error $errno)");
        $resp = $buf;
    } else {
        $httpOpts = [
            'method' => 'POST', 'header' => implode("\r\n", $headers),
            'content' => $req, 'timeout' => $timeout, 'ignore_errors' => true,
            'follow_location' => 0, 'max_redirects' => 1,
        ];
        if ($proxy !== '') {
            $pu = parse_url($proxy);
            if (isset($pu['host'], $pu['port'])) {
                // PHP streams want tcp://host:port. Note: HTTPS-through-proxy
                // CONNECT is unreliable in PHP streams; ext-curl is preferred
                // for https TSA endpoints behind a proxy.
                $httpOpts['proxy'] = 'tcp://' . $pu['host'] . ':' . $pu['port'];
                $httpOpts['request_fulluri'] = true;
            }
        }
        $resp = @file_get_contents($url, false, stream_context_create([
            'http' => $httpOpts,
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]), 0, $maxResp + 1);
        if ($resp === false) throw new RuntimeException('TSA request failed (stream transport)');
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('#^HTTP/\S+ (\d+)#', $h, $m)) $httpCode = (int)$m[1];
        }
    }
    if ($httpCode !== 200) throw new RuntimeException("TSA HTTP $httpCode");
    if ($resp === '' || strlen($resp) > $maxResp) throw new RuntimeException('TSA response empty or oversized');
    // TimeStampResp ::= SEQ { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL }
    $respTop = sdseal_der_parse($resp, 0);
    if ($respTop['total'] !== strlen($resp)) throw new RuntimeException('TSA response has trailing bytes');
    $top = sdseal_der_children($resp, $respTop);
    if ($top === []) throw new RuntimeException('TSA response malformed');
    $statusKids = sdseal_der_children($resp, $top[0]);
    if ($statusKids === [] || $statusKids[0]['tag'] !== 0x02) throw new RuntimeException('TSA response malformed status');
    $status = 0;
    foreach (str_split(sdseal_der_content($resp, $statusKids[0])) as $c) $status = ($status << 8) | ord($c);
    if ($status !== 0 && $status !== 1) { // granted / grantedWithMods
        throw new RuntimeException("TSA rejected request, PKIStatus=$status");
    }
    if (count($top) !== 2) throw new RuntimeException('TSA response has no token');
    $tokenDer = sdseal_der_raw($resp, $top[1]);
    $info = sdseal_parse_timestamp_token($tokenDer);
    if ($info['imprint_alg_oid'] !== '2.16.840.1.101.3.4.2.1'
        || !hash_equals(bin2hex($imprint), $info['imprint_hex'])) {
        throw new RuntimeException('TSA token imprint does not match signature hash');
    }
    if ($info['nonce_hex'] === null
        || !hash_equals(bin2hex(ltrim($nonce, "\x00")), $info['nonce_hex'])) {
        throw new RuntimeException('TSA token nonce does not match request');
    }
    if (!empty($opts['timestamp_policy']) && $info['policy'] !== (string)$opts['timestamp_policy']) {
        throw new RuntimeException('TSA token policy does not match requested policy');
    }
    if (abs(time() - (int)$info['gen_time_epoch']) > 86400) {
        throw new RuntimeException('TSA token genTime is implausibly far from now');
    }
    // Do not embed (and claim B-T for) a token whose TSA signature, EKU or
    // messageDigest does not verify — a hostile/broken endpoint or MITM on
    // a plain-http TSA must not be able to mint backdated timestamps.
    $tokenCheck = sdseal_verify_timestamp_token($tokenDer, $signatureValue);
    if (empty($tokenCheck['valid'])) {
        throw new RuntimeException('TSA token failed verification: ' . implode('; ', $tokenCheck['errors']));
    }
    return ['token_der' => $tokenDer, 'gen_time' => $info['gen_time'], 'policy' => $info['policy']];
}

/* ============================================================ CMS build == */

/**
 * Build detached CMS SignedData over $data. Returns
 * ['cms_der'=>..., 'timestamp'=>['status'=>'none'|'embedded'|'failed', ...], 'warnings'=>[]]
 */
function sdseal_build_cms(string $data, array $identity, array $opts): array
{
    sdseal_validate_identity($identity); // cert/key parse + match, chain sane
    $certDer = sdseal_pem_to_der($identity['cert_pem']);
    $parts = sdseal_cert_parts($certDer);
    $key = openssl_pkey_get_private($identity['key_pem'], $identity['key_password'] ?? null);
    if ($key === false) throw new RuntimeException('Cannot load signing key: ' . openssl_error_string());
    $details = openssl_pkey_get_details($key);
    $keyType = $details['type'] ?? -1;
    if ($keyType === OPENSSL_KEYTYPE_RSA) {
        if (($details['bits'] ?? 0) < 2048) throw new RuntimeException('Seal RSA key is weaker than 2048 bits; refusing to sign');
        $sigAlg = sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.1.1') . sdseal_der_null()); // rsaEncryption
    } elseif ($keyType === OPENSSL_KEYTYPE_EC) {
        if (($details['bits'] ?? 0) < 256) throw new RuntimeException('Seal EC key is weaker than 256 bits; refusing to sign');
        $sigAlg = sdseal_der_seq(sdseal_der_oid('1.2.840.10045.4.3.2')); // ecdsa-with-SHA256
    } else {
        throw new RuntimeException('Unsupported key type (need RSA or EC)');
    }
    $sha256Alg = sdseal_der_seq(sdseal_der_oid('2.16.840.1.101.3.4.2.1') . sdseal_der_null());
    $signingTime = (int)($opts['signing_time'] ?? time());
    $certParsed = openssl_x509_parse($identity['cert_pem']);
    $validFrom = $certParsed['validFrom_time_t'] ?? null;
    $validTo = $certParsed['validTo_time_t'] ?? null;
    if ($validFrom !== null && $validTo !== null
        && ($signingTime < $validFrom || $signingTime > $validTo)) {
        throw new RuntimeException('Signing time is outside the seal certificate validity period');
    }
    // UTCTime only covers 1950..2049; use GeneralizedTime beyond that
    // instead of silently wrapping the year.
    $signingTimeDer = ($signingTime >= 0 && (int)gmdate('Y', $signingTime) <= 2049)
        ? sdseal_der_utctime($signingTime)
        : sdseal_der_tlv(0x18, gmdate('YmdHis', $signingTime) . 'Z');

    $attr = fn(string $oid, string $valueDer): string =>
        sdseal_der_seq(sdseal_der_oid($oid) . sdseal_der_set([$valueDer]));
    $signedAttrs = [
        $attr('1.2.840.113549.1.9.3', sdseal_der_oid('1.2.840.113549.1.7.1')),       // contentType = data
        $attr('1.2.840.113549.1.9.5', $signingTimeDer),                             // signingTime
        $attr('1.2.840.113549.1.9.4', sdseal_der_octet(hash('sha256', $data, true))), // messageDigest
        // signingCertificateV2 (PAdES B-B requirement)
        $attr('1.2.840.113549.1.9.16.2.47', sdseal_der_seq(sdseal_der_seq(
            sdseal_der_seq($sha256Alg . sdseal_der_octet(hash('sha256', $certDer, true))
                . sdseal_der_seq( // issuerSerial
                    sdseal_der_seq(sdseal_der_context(4, true, $parts['issuer_raw'])) // GeneralNames: [4] directoryName
                    . sdseal_der_int_bytes($parts['serial_bytes'])))))),
    ];
    $signedAttrsSet = sdseal_der_set($signedAttrs); // signature is over the SET OF encoding
    if (!openssl_sign($signedAttrsSet, $signature, $key, OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('openssl_sign failed: ' . openssl_error_string());
    }

    $warnings = array_values((array)($identity['warnings'] ?? []));
    $timestamp = ['status' => 'none'];
    $unsignedAttrs = '';
    if (!empty($opts['timestamp_url'])) {
        try {
            $ts = sdseal_rfc3161_timestamp($signature, $opts);
            $unsignedAttrs = sdseal_der_context(1, true,
                $attr('1.2.840.113549.1.9.16.2.14', $ts['token_der'])); // signatureTimeStampToken
            $timestamp = ['status' => 'embedded', 'gen_time' => $ts['gen_time'], 'policy' => $ts['policy']];
        } catch (Throwable $ex) {
            if (!empty($opts['timestamp_required'])) throw $ex;
            $timestamp = ['status' => 'failed', 'error' => $ex->getMessage()];
            $warnings[] = 'Timestamp failed, sealed as B-B instead of B-T: ' . $ex->getMessage();
        }
    }

    $certs = $certDer;
    foreach ($identity['chain_pem'] ?? [] as $chainPem) {
        foreach (sdseal_pem_blocks($chainPem) as $block) $certs .= sdseal_pem_to_der($block);
    }
    // signedAttrs is [0] IMPLICIT SET OF: same content bytes as the SET, tag A0.
    $setNode = sdseal_der_parse($signedAttrsSet, 0);
    $signedAttrsImplicit = sdseal_der_context(0, true, sdseal_der_content($signedAttrsSet, $setNode));
    $signerInfo = sdseal_der_seq(
        sdseal_der_int(1)
        . sdseal_der_seq($parts['issuer_raw'] . sdseal_der_int_bytes($parts['serial_bytes']))
        . $sha256Alg
        . $signedAttrsImplicit
        . $sigAlg
        . sdseal_der_octet($signature)
        . $unsignedAttrs
    );
    $signedData = sdseal_der_seq(
        sdseal_der_int(1)
        . sdseal_der_set([$sha256Alg])
        . sdseal_der_seq(sdseal_der_oid('1.2.840.113549.1.7.1')) // encapContentInfo: data, detached
        . sdseal_der_context(0, true, $certs)                     // certificates [0] IMPLICIT
        . sdseal_der_set([$signerInfo])
    );
    $cms = sdseal_der_seq(
        sdseal_der_oid('1.2.840.113549.1.7.2')                    // id-signedData
        . sdseal_der_context(0, true, $signedData)
    );
    return ['cms_der' => $cms, 'timestamp' => $timestamp, 'warnings' => $warnings];
}

/* ============================================================ PDF surgery = */

/** Extract the balanced << ... >> dict starting at/after $from, or null. */
function sdseal_pdf_dict_at(string $s, int $from = 0): ?string
{
    $start = strpos($s, '<<', $from);
    if ($start === false) return null;
    $depth = 0; $i = $start; $n = strlen($s);
    while ($i < $n) {
        $c = $s[$i];
        if ($c === '(') { // literal string: skip, honouring escapes/nesting
            $d = 1; $i++;
            while ($i < $n && $d > 0) {
                if ($s[$i] === '\\') { $i += 2; continue; }
                if ($s[$i] === '(') $d++;
                if ($s[$i] === ')') $d--;
                $i++;
            }
            continue;
        }
        if ($c === '<' && ($s[$i + 1] ?? '') === '<') { $depth++; $i += 2; continue; }
        if ($c === '>' && ($s[$i + 1] ?? '') === '>') {
            $depth--; $i += 2;
            if ($depth === 0) return substr($s, $start, $i - $start);
            continue;
        }
        if ($c === '<') { // hex string
            $end = strpos($s, '>', $i);
            if ($end === false) return null;
            $i = $end + 1;
            continue;
        }
        $i++;
    }
    return null;
}

/**
 * Split a PDF dict's TOP-LEVEL entries: ['/Pages' => '2 0 R', ...].
 * Values are raw strings. Nested dicts/arrays/strings are kept intact.
 */
function sdseal_pdf_dict_entries(string $dict): array
{
    $inner = trim(substr($dict, 2, -2));
    $entries = [];
    $i = 0; $n = strlen($inner);
    while ($i < $n) {
        if (!preg_match('/\G\s*(\/[^\s\/<>\[\](){}%]+)\s*/', $inner, $m, 0, $i)) break;
        $key = $m[1];
        $i += strlen($m[0]);
        $valStart = $i;
        // Scan one value: dict, array, string, hex string, ref (N G R), name, number, bool, null.
        if (substr($inner, $i, 2) === '<<') {
            $d = sdseal_pdf_dict_at($inner, $i);
            $i += strlen((string)$d);
        } elseif (($inner[$i] ?? '') === '[') {
            $depth = 0;
            while ($i < $n) {
                $c = $inner[$i];
                if ($c === '(') {
                    $dd = 1; $i++;
                    while ($i < $n && $dd > 0) {
                        if ($inner[$i] === '\\') { $i += 2; continue; }
                        if ($inner[$i] === '(') $dd++;
                        if ($inner[$i] === ')') $dd--;
                        $i++;
                    }
                    continue;
                }
                if (substr($inner, $i, 2) === '<<') { $i += strlen((string)sdseal_pdf_dict_at($inner, $i)); continue; }
                if ($c === '[') $depth++;
                if ($c === ']') { $depth--; $i++; if ($depth === 0) break; continue; }
                $i++;
            }
        } elseif (($inner[$i] ?? '') === '(') {
            $dd = 1; $i++;
            while ($i < $n && $dd > 0) {
                if ($inner[$i] === '\\') { $i += 2; continue; }
                if ($inner[$i] === '(') $dd++;
                if ($inner[$i] === ')') $dd--;
                $i++;
            }
        } elseif (($inner[$i] ?? '') === '<') {
            $end = strpos($inner, '>', $i);
            $i = $end === false ? $n : $end + 1;
        } elseif (preg_match('/\G\d+\s+\d+\s+R\b/', $inner, $m2, 0, $i)) {
            $i += strlen($m2[0]);
        } elseif (preg_match('/\G[^\s\/<>\[\](){}%]+/', $inner, $m2, 0, $i)) {
            $i += strlen($m2[0]);
        } elseif (($inner[$i] ?? '') === '/') {
            preg_match('/\G\/[^\s\/<>\[\](){}%]+/', $inner, $m2, 0, $i);
            $i += strlen($m2[0]);
        } else {
            break;
        }
        $entries[$key] = trim(substr($inner, $valStart, $i - $valStart));
    }
    if (trim(substr($inner, $i)) !== '') {
        // Never silently drop catalog/page entries we cannot parse: the
        // rewritten dict would lose them (Perms, AcroForm, Annots, ...).
        throw new RuntimeException('PDF: unparseable dictionary entry');
    }
    return $entries;
}

function sdseal_pdf_dict_build(array $entries): string
{
    $out = '<<';
    foreach ($entries as $k => $v) $out .= " $k $v";
    return $out . ' >>';
}

/** Body (between obj/endobj) of the LAST occurrence of object $num $gen, or null. */
function sdseal_pdf_object_body(string $pdf, int $num, int $gen, ?array $xrefOffsets = null): ?string
{
    // Prefer the xref-declared offset: a fake "N G obj" inside a content
    // stream must not shadow the real catalog/page object.
    if ($xrefOffsets !== null && isset($xrefOffsets[$num])) {
        $off = $xrefOffsets[$num];
        if (preg_match('/\G' . $num . '\s+' . $gen . '\s+obj\b/', $pdf, $hm, 0, $off)) {
            $start = $off + strlen($hm[0]);
            $end = strpos($pdf, 'endobj', $start);
            if ($end !== false) return substr($pdf, $start, $end - $start);
        }
        // xref lied / gen mismatch: fall through to the scan.
    }
    $needle = $num . ' ' . $gen . ' obj';
    $body = null;
    $pos = 0;
    $n = strlen($pdf);
    while (($pos = strpos($pdf, $needle, $pos)) !== false) {
        $before = $pos > 0 ? $pdf[$pos - 1] : "\n";
        $after = $pdf[$pos + strlen($needle)] ?? '';
        if (!ctype_digit($before) && ($after === '' || ctype_space($after) || $after === '<' || $after === '[')) {
            $start = $pos + strlen($needle);
            $end = strpos($pdf, 'endobj', $start);
            if ($end !== false) $body = substr($pdf, $start, $end - $start);
        }
        $pos += strlen($needle);
        if ($pos >= $n) break;
    }
    return $body;
}

/**
 * Object offsets from classic xref tables, newest section first, following
 * /Prev. Xref streams are not decoded (callers fall back to scanning).
 * @return array<int,int> objNum => offset
 */
function sdseal_pdf_xref_offsets(string $pdf, int $prev): array
{
    $offsets = [];
    $seen = [];
    for ($hop = 0; $hop < 20 && $prev >= 0 && $prev < strlen($pdf) && !isset($seen[$prev]); $hop++) {
        $seen[$prev] = true;
        if (!preg_match('/\Gxref\b\s*/', $pdf, $m, 0, $prev)) break; // xref stream: stop
        $pos = $prev + strlen($m[0]);
        $nextPrev = null;
        while (preg_match('/\G(\d+)\s+(\d+)\s*\r?\n/', $pdf, $sm, 0, $pos)) {
            $first = (int)$sm[1]; $count = (int)$sm[2];
            if ($count > 1000000) break 2;
            $pos += strlen($sm[0]);
            for ($i = 0; $i < $count; $i++) {
                if (!preg_match('/\G(\d{10})\s(\d{5})\s([nf])/', $pdf, $em, 0, $pos)) break 3;
                if ($em[3] === 'n' && !isset($offsets[$first + $i])) {
                    $offsets[$first + $i] = (int)$em[1];
                }
                // entries are 20 bytes incl. EOL; tolerate \n-only writers
                $eol = strpos($pdf, "\n", $pos);
                if ($eol === false) break 3;
                $pos = $eol + 1;
            }
        }
        $tPos = strpos($pdf, 'trailer', $pos);
        if ($tPos === false || $tPos - $pos > 64) break;
        $dict = sdseal_pdf_dict_at($pdf, $tPos);
        if ($dict === null) break;
        try { $e = sdseal_pdf_dict_entries($dict); } catch (Throwable) { break; }
        if (!isset($e['/Prev'])) break;
        $nextPrev = (int)$e['/Prev'];
        if ($nextPrev === $prev) break;
        $prev = $nextPrev;
    }
    return $offsets;
}

/** @return array{0:int,1:int}|null [num, gen] from a "N G R" value */
function sdseal_pdf_ref(string $value): ?array
{
    return preg_match('/^(\d+)\s+(\d+)\s+R$/', trim($value), $m) ? [(int)$m[1], (int)$m[2]] : null;
}

/** All "N G R" refs inside a raw array/dict string. @return string[] */
function sdseal_pdf_refs_in(string $s): array
{
    preg_match_all('/\b(\d+)\s+(\d+)\s+R\b/', $s, $m, PREG_SET_ORDER);
    return array_map(fn($r) => $r[1] . ' ' . $r[2] . ' R', $m);
}

function sdseal_pdf_text_string(string $s): string
{
    // UTF-16BE hex string with BOM: safe for any signer name/reason text.
    $utf16 = mb_convert_encoding($s, 'UTF-16BE', 'UTF-8');
    return '<FEFF' . strtoupper(bin2hex($utf16)) . '>';
}

/** Parse trailer info: root ref, size, prev xref offset, info/id raw values. */
function sdseal_pdf_trailer(string $pdf): array
{
    // Anchor at the FINAL %%EOF: a "startxref ... %%EOF" inside a content
    // stream or appended junk must not redirect us to a fake trailer.
    $eof = strrpos($pdf, '%%EOF');
    if ($eof === false) throw new RuntimeException('PDF: no %%EOF (not a complete PDF?)');
    $windowStart = max(0, $eof - 2048);
    $window = substr($pdf, $windowStart, $eof - $windowStart);
    if (!preg_match_all('/startxref\s+(\d+)\s*$/', rtrim($window), $m)) {
        throw new RuntimeException('PDF: no startxref before final %%EOF');
    }
    $prevDigits = end($m[1]);
    if (strlen($prevDigits) > 10) throw new RuntimeException('PDF: startxref out of range');
    $prev = (int)$prevDigits;
    if ($prev < 0 || $prev >= strlen($pdf)) throw new RuntimeException('PDF: startxref out of range');
    $dict = null;
    $at = substr($pdf, $prev, 64);
    if (preg_match('/^xref\b/', ltrim($at))) {
        $tPos = strpos($pdf, 'trailer', $prev);
        if ($tPos !== false) $dict = sdseal_pdf_dict_at($pdf, $tPos);
    } elseif (preg_match('/^\d+\s+\d+\s+obj\b/', ltrim($at))) {
        // xref stream object: its dict carries /Root /Size /Info /ID
        $dict = sdseal_pdf_dict_at($pdf, $prev);
    } else {
        throw new RuntimeException('PDF: startxref does not point at an xref table/stream');
    }
    if ($dict === null) throw new RuntimeException('PDF: trailer dictionary not found');
    $e = sdseal_pdf_dict_entries($dict);
    if (isset($e['/Encrypt'])) throw new RuntimeException('PDF is encrypted; sealing encrypted PDFs is not supported');
    $root = isset($e['/Root']) ? sdseal_pdf_ref($e['/Root']) : null;
    if ($root === null) throw new RuntimeException('PDF: trailer has no /Root reference');
    return [
        'root' => $root,
        'size' => isset($e['/Size']) ? (int)$e['/Size'] : 0,
        'prev' => $prev,
        'info' => $e['/Info'] ?? null,
        'id' => $e['/ID'] ?? null,
        'xref_offsets' => sdseal_pdf_xref_offsets($pdf, $prev),
    ];
}

/** First page object ref, walking the /Pages tree. @return array{0:int,1:int} */
function sdseal_pdf_first_page(string $pdf, array $catalogEntries, ?array $xrefOffsets = null): array
{
    $pagesRef = isset($catalogEntries['/Pages']) ? sdseal_pdf_ref($catalogEntries['/Pages']) : null;
    if ($pagesRef === null) throw new RuntimeException('PDF: catalog has no /Pages reference');
    $ref = $pagesRef;
    $visited = [];
    for ($depth = 0; $depth < 20; $depth++) {
        $key = $ref[0] . ' ' . $ref[1];
        if (isset($visited[$key])) throw new RuntimeException('PDF: /Pages tree has a cycle');
        $visited[$key] = true;
        $body = sdseal_pdf_object_body($pdf, $ref[0], $ref[1], $xrefOffsets);
        if ($body === null) {
            throw new RuntimeException("PDF: pages/page object {$ref[0]} {$ref[1]} not found as a plain object "
                . '(object streams are not supported; re-save via FPDI first)');
        }
        $dict = sdseal_pdf_dict_at($body);
        $e = $dict !== null ? sdseal_pdf_dict_entries($dict) : [];
        if (!isset($e['/Kids'])) return $ref; // leaf = page
        $kids = sdseal_pdf_refs_in($e['/Kids']);
        if ($kids === []) throw new RuntimeException('PDF: /Kids is empty');
        $ref = sdseal_pdf_ref($kids[0]);
    }
    throw new RuntimeException('PDF: /Pages tree too deep');
}

/**
 * Seal PDF bytes. $opts: name, reason, location, contact_info, signing_time,
 * contents_size (bytes reserved for CMS; default auto), timestamp_* (see
 * sdseal_rfc3161_timestamp), timestamp_required (bool),
 * certify (bool: DocMDP certification signature), docmdp_permission (1|2|3).
 * @return array result + ['pdf' => sealed bytes]
 */
function hankosign_seal_pdf_bytes(string $pdf, array $identity, array $opts = []): array
{
    if (!str_starts_with($pdf, '%PDF-')) throw new RuntimeException('Input is not a PDF');
    $maxBytes = max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864)); // 64 MiB default
    if (strlen($pdf) > $maxBytes) throw new RuntimeException('Input PDF exceeds size limit for sealing');
    if (!str_contains(substr($pdf, -2048), '%%EOF')) throw new RuntimeException('Input PDF has no %%EOF');
    $trailer = sdseal_pdf_trailer($pdf);
    $xrefOffsets = $trailer['xref_offsets'] ?? null;
    [$rootNum, $rootGen] = $trailer['root'];

    $catalogBody = sdseal_pdf_object_body($pdf, $rootNum, $rootGen, $xrefOffsets);
    $catalogDict = $catalogBody !== null ? sdseal_pdf_dict_at($catalogBody) : null;
    if ($catalogDict === null) {
        throw new RuntimeException('PDF: catalog is not a plain object (object streams unsupported; re-save via FPDI first)');
    }
    $catalog = sdseal_pdf_dict_entries($catalogDict);
    [$pageNum, $pageGen] = sdseal_pdf_first_page($pdf, $catalog, $xrefOffsets);
    $pageBody = sdseal_pdf_object_body($pdf, $pageNum, $pageGen, $xrefOffsets);
    $pageDict = $pageBody !== null ? sdseal_pdf_dict_at($pageBody) : null;
    if ($pageDict === null) throw new RuntimeException('PDF: first page is not a plain object');
    $page = sdseal_pdf_dict_entries($pageDict);

    // Existing AcroForm fields / page annots must survive (stacking seals),
    // including direct-dict annots/fields and AcroForm entries such as
    // /DA, /DR, /NeedAppearances, /XFA — append the widget ref to the raw
    // array instead of rebuilding the array from refs only.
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
        $af = $catalog['/AcroForm'];
        if (($r = sdseal_pdf_ref($af)) !== null) {
            $afBody = sdseal_pdf_object_body($pdf, $r[0], $r[1], $xrefOffsets);
            $af = $afBody !== null ? (sdseal_pdf_dict_at($afBody) ?? '') : '';
        }
        if ($af !== '') $acroFormEntries = sdseal_pdf_dict_entries($af);
    }
    $existingFieldsRaw = $resolveArray($acroFormEntries['/Fields'] ?? null);
    $existingAnnotsRaw = $resolveArray($page['/Annots'] ?? null);

    $maxExistingObj = 0;
    if (preg_match_all('/(?<!\d)(\d{1,7})\s+\d{1,5}\s+obj\b/', $pdf, $om)) {
        $maxExistingObj = max(array_map('intval', $om[1]));
    }
    $nextObj = max($trailer['size'], $rootNum + 1, $pageNum + 1, $maxExistingObj + 1);
    $sigNum = $nextObj;
    $widgetNum = $nextObj + 1;
    $size = $nextObj + 2;

    // Reserve enough room for the CMS (cert + chain + optional TSA token).
    $certBytes = strlen(sdseal_pem_to_der($identity['cert_pem']));
    foreach ($identity['chain_pem'] ?? [] as $c) {
        foreach (sdseal_pem_blocks((string)$c) as $block) $certBytes += strlen(sdseal_pem_to_der($block));
    }
    $contentsSize = (int)($opts['contents_size'] ?? 0);
    if ($contentsSize > 1048576) throw new InvalidArgumentException('contents_size exceeds 1 MiB cap');
    if ($contentsSize <= 0) {
        $contentsSize = $certBytes + 4096 + (!empty($opts['timestamp_url']) ? 16384 : 0);
        $contentsSize = max(8192, (int)(ceil($contentsSize / 1024) * 1024));
    }

    $signingTime = (int)($opts['signing_time'] ?? time());
    $opts['signing_time'] = $signingTime;
    $fieldName = 'DocumentSeal_' . gmdate('YmdHis', $signingTime) . '_' . bin2hex(random_bytes(3));
    $certParsed = openssl_x509_parse($identity['cert_pem']);
    $signerName = (string)($opts['name'] ?? ($certParsed['subject']['CN'] ?? 'Document Seal'));

    $sigEntries = [
        '/Type' => '/Sig',
        '/Filter' => '/Adobe.PPKLite',
        '/SubFilter' => '/adbe.pkcs7.detached',
        // Fixed-width placeholders, patched in place below (same byte length).
        '/ByteRange' => '[0 0000000000 0000000000 0000000000]',
        '/Contents' => '<' . str_repeat('0', $contentsSize * 2) . '>',
        '/M' => "(D:" . gmdate('YmdHis', $signingTime) . "+00'00')",
        '/Name' => sdseal_pdf_text_string($signerName),
        '/Reason' => sdseal_pdf_text_string((string)($opts['reason'] ?? 'Document sealed')),
        '/Prop_Build' => '<< /App << /Name /DocumentSigning >> >>',
    ];
    if (!empty($opts['location'])) $sigEntries['/Location'] = sdseal_pdf_text_string((string)$opts['location']);
    if (!empty($opts['contact_info'])) $sigEntries['/ContactInfo'] = sdseal_pdf_text_string((string)$opts['contact_info']);
    if (!empty($opts['certify'])) {
        $p = max(1, min(3, (int)($opts['docmdp_permission'] ?? 2)));
        $sigEntries['/Reference'] = "[<< /Type /SigRef /TransformMethod /DocMDP "
            . "/TransformParams << /Type /TransformParams /P $p /V /1.2 >> >>]";
    }

    $widget = sdseal_pdf_dict_build([
        '/Type' => '/Annot', '/Subtype' => '/Widget', '/FT' => '/Sig',
        '/Rect' => '[0 0 0 0]', // invisible: the FPDI stamp is the visible mark
        '/V' => "$sigNum 0 R",
        '/T' => sdseal_pdf_text_string($fieldName),
        '/F' => '132', // print + locked
        '/P' => "$pageNum $pageGen R",
    ]);

    $acroFormEntries['/Fields'] = $appendToArray($existingFieldsRaw, "$widgetNum 0 R");
    $acroFormEntries['/SigFlags'] = (string)(((int)($acroFormEntries['/SigFlags'] ?? 0)) | 3);
    $catalog['/AcroForm'] = sdseal_pdf_dict_build($acroFormEntries);
    if (!empty($opts['certify'])) {
        $perms = [];
        if (isset($catalog['/Perms'])) {
            $permsRaw = $catalog['/Perms'];
            if (($r = sdseal_pdf_ref($permsRaw)) !== null) {
                $permsBody = sdseal_pdf_object_body($pdf, $r[0], $r[1], $xrefOffsets);
                $permsRaw = $permsBody !== null ? (sdseal_pdf_dict_at($permsBody) ?? '') : '';
            }
            if ($permsRaw !== '') $perms = sdseal_pdf_dict_entries($permsRaw);
        }
        if (isset($perms['/DocMDP'])) {
            throw new RuntimeException('PDF already carries a DocMDP certification signature; cannot certify again');
        }
        $perms['/DocMDP'] = "$sigNum 0 R";
        $catalog['/Perms'] = sdseal_pdf_dict_build($perms);
    }
    if (isset($catalog['/Perms']) && empty($opts['certify'])) {
        $permsRaw = $catalog['/Perms'];
        if (($r = sdseal_pdf_ref($permsRaw)) !== null) {
            $permsBody = sdseal_pdf_object_body($pdf, $r[0], $r[1], $xrefOffsets);
            $permsRaw = $permsBody !== null ? (sdseal_pdf_dict_at($permsBody) ?? '') : '';
        }
        $permsEntries = $permsRaw !== '' ? sdseal_pdf_dict_entries($permsRaw) : [];
        if (isset($permsEntries['/DocMDP']) && ($dr = sdseal_pdf_ref($permsEntries['/DocMDP'])) !== null) {
            $docMdpBody = sdseal_pdf_object_body($pdf, $dr[0], $dr[1], $xrefOffsets) ?? '';
            if (preg_match('/\/TransformParams\s*<<[^>]*\/P\s+1\b/', $docMdpBody)) {
                throw new RuntimeException('PDF is certified with DocMDP permission 1 (no changes allowed); refusing to seal');
            }
        }
    }
    $page['/Annots'] = $appendToArray($existingAnnotsRaw, "$widgetNum 0 R");

    $objects = [
        $sigNum => [0, sdseal_pdf_dict_build($sigEntries)],
        $widgetNum => [0, $widget],
        $rootNum => [$rootGen, sdseal_pdf_dict_build($catalog)],
        $pageNum => [$pageGen, sdseal_pdf_dict_build($page)],
    ];
    ksort($objects);

    $base = rtrim($pdf, "\r\n") . "\n";
    $out = $base;
    $offsets = [];
    foreach ($objects as $num => [$gen, $body]) {
        $offsets[$num] = strlen($out);
        $out .= "$num $gen obj\n$body\nendobj\n";
    }
    $xrefPos = strlen($out);
    // xref subsections of consecutive object numbers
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
    $trailerEntries = ['/Size' => (string)$size, '/Root' => "$rootNum $rootGen R", '/Prev' => (string)$trailer['prev']];
    if ($trailer['info'] !== null) $trailerEntries['/Info'] = $trailer['info'];
    if ($trailer['id'] !== null) $trailerEntries['/ID'] = $trailer['id'];
    $out .= $xref . "trailer\n" . sdseal_pdf_dict_build($trailerEntries)
        . "\nstartxref\n$xrefPos\n%%EOF\n";

    // Locate the reserved Contents hex and patch ByteRange in place.
    // Offsets are computed from the sig object we just wrote — searching
    // the file for a run of zeros could land in a catalog/page hex string
    // that happens to contain one.
    $sigBody = $objects[$sigNum][1];
    $sigBodyStart = $offsets[$sigNum] + strlen("$sigNum 0 obj\n");
    $contentsInBody = strpos($sigBody, '<' . str_repeat('0', $contentsSize * 2) . '>');
    $brPlaceholder = '/ByteRange [0 0000000000 0000000000 0000000000]';
    $brInBody = strpos($sigBody, $brPlaceholder);
    if ($contentsInBody === false || $brInBody === false) {
        throw new RuntimeException('Internal: signature placeholders not found');
    }
    $contentsOpen = $sigBodyStart + $contentsInBody; // position of '<'
    $hexStart = $contentsOpen + 1;
    $contentsClose = $hexStart + $contentsSize * 2;  // position of '>'
    if (($out[$contentsClose] ?? '') !== '>') throw new RuntimeException('Internal: Contents placeholder malformed');
    $byteRange = [0, $contentsOpen, $contentsClose + 1, strlen($out) - ($contentsClose + 1)];
    $brPos = $sigBodyStart + $brInBody;
    $brText = sprintf('/ByteRange [0 %010d %010d %010d]', $byteRange[1], $byteRange[2], $byteRange[3]);
    if (strlen($brText) !== strlen($brPlaceholder)) throw new RuntimeException('Internal: ByteRange width mismatch');
    $out = substr_replace($out, $brText, $brPos, strlen($brPlaceholder));

    $signedData = substr($out, 0, $byteRange[1]) . substr($out, $byteRange[2], $byteRange[3]);
    $cms = sdseal_build_cms($signedData, $identity, $opts);
    $cmsDer = $cms['cms_der'];
    if (strlen($cmsDer) > $contentsSize) {
        throw new RuntimeException('CMS signature (' . strlen($cmsDer) . " bytes) exceeds reserved Contents "
            . "($contentsSize bytes); increase contents_size");
    }
    $hex = str_pad(bin2hex($cmsDer), $contentsSize * 2, '0');
    $out = substr_replace($out, $hex, $hexStart, $contentsSize * 2);

    return [
        'pdf' => $out,
        'mode' => $cms['timestamp']['status'] === 'embedded' ? 'pades-b-t' : 'pades-b-b',
        'byte_range' => $byteRange,
        'cms_bytes' => strlen($cmsDer),
        'contents_reserved' => $contentsSize,
        'signer_name' => $signerName,
        'signer_subject' => $certParsed['subject'] ?? null,
        'signer_issuer' => $certParsed['issuer'] ?? null,
        'self_signed' => ($certParsed['subject'] ?? null) === ($certParsed['issuer'] ?? false),
        'field_name' => $fieldName,
        'timestamp' => $cms['timestamp'],
        'warnings' => $cms['warnings'],
    ];
}

function hankosign_seal_pdf_file(string $in, string $out, array $identity, array $opts = []): array
{
    if (!is_file($in)) throw new RuntimeException('Input PDF not readable: ' . basename($in));
    $maxBytes = max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864));
    if (filesize($in) > $maxBytes) throw new RuntimeException('Input PDF exceeds size limit for sealing');
    $pdf = @file_get_contents($in);
    if ($pdf === false) throw new RuntimeException('Input PDF not readable: ' . basename($in));
    $result = hankosign_seal_pdf_bytes($pdf, $identity, $opts);
    $tmp = $out . '.tmp-' . bin2hex(random_bytes(4));
    if (file_put_contents($tmp, $result['pdf']) === false || !rename($tmp, $out)) {
        @unlink($tmp);
        throw new RuntimeException('Cannot write sealed PDF: ' . basename($out));
    }
    unset($result['pdf']);
    $result['output'] = $out;
    $result['output_bytes'] = filesize($out);
    return $result;
}

/* ============================================ Audit-safe summaries ====== */
/*
 * Seal/LT result arrays are internal: they carry the output file path,
 * certificate subject/issuer arrays, byte ranges and warning text that can
 * name server files. They must never be json_encode()d into an audit detail
 * or printed on an audit certificate / signed-PDF appendix, where signers
 * read them. The helpers below are the only sanctioned rendering: a short
 * human-readable summary built from a whitelist of fields.
 *
 * hankosign_audit_detail_display() is defence in depth for audit rows
 * already stored by older versions (raw JSON, absolute paths): rendering
 * summarises/redacts them without touching the stored row, so the audit
 * hash chain over the stored detail stays verifiable.
 */

/** Clean one free-text piece for an audit certificate: no control chars,
 *  no absolute or storage-relative server paths, bounded length. */
function sdseal_audit_clean_text(string $s, int $max = 300): string
{
    $s = str_replace('\\/', '/', $s); // JSON-escaped slashes in legacy details
    $s = (string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', $s);
    // Windows drive and UNC paths.
    $s = (string)preg_replace('#\b[A-Za-z]:[\\\\/][^\s"\']*#', '[path removed]', $s);
    $s = (string)preg_replace('#\\\\\\\\[^\s"\']+#', '[path removed]', $s);
    // Unix absolute paths (at least two segments). The lookbehind keeps
    // URLs (https://host/path), dates (15/12/2026) and words (and/or) intact.
    $s = (string)preg_replace('#(?<![\w:/.\-])/(?:[\w.\-]+/)+[\w.\-]*#', '[path removed]', $s);
    $s = (string)preg_replace('#(?<![\w:/.\-])~/(?:[\w.\-]+/)*[\w.\-]*#', '[path removed]', $s);
    // Storage-relative internal filenames, e.g. storage/signed-2-ab12.pdf.
    $s = (string)preg_replace('#\bstorage/[\w.\-]+#', '[path removed]', $s);
    $s = trim((string)preg_replace('/\s+/', ' ', $s));
    if (strlen($s) > $max) $s = rtrim(substr($s, 0, $max - 3)) . '...';
    return $s;
}

/**
 * Human-readable seal summary for the audit trail / certificate.
 * Whitelist only: mode, seal name, self-signed/trusted status, timestamp
 * status, sealed file size. Never the output path, subject/issuer arrays,
 * byte range, field name or raw warnings.
 */
function hankosign_seal_audit_summary(array $res): string
{
    $parts = [];
    $mode = (string)($res['mode'] ?? '');
    $parts[] = 'Seal applied' . (preg_match('/^[a-z0-9][a-z0-9\-]*$/', $mode) ? ' (mode ' . $mode . ')' : '');
    $name = sdseal_audit_clean_text((string)($res['signer_name'] ?? ''), 120);
    if ($name !== '') $parts[] = 'seal name: ' . $name;
    if (!empty($res['self_signed'])) {
        $parts[] = 'certificate: self-signed (identity not verified by an authority)';
    } elseif (!empty($res['chain_trusted'])) {
        $parts[] = 'certificate: chains to the configured trusted bundle';
    } else {
        $issuer = is_array($res['signer_issuer'] ?? null)
            ? sdseal_audit_clean_text((string)($res['signer_issuer']['CN'] ?? ''), 120) : '';
        $parts[] = 'certificate: not self-signed'
            . ($issuer !== '' ? ', issued by ' . $issuer : '')
            . ' (chain trust not evaluated at sealing)';
    }
    $ts = is_array($res['timestamp'] ?? null) ? $res['timestamp'] : [];
    $tsStatus = (string)($ts['status'] ?? (!empty($ts['present']) ? 'embedded' : 'none'));
    if ($tsStatus === 'embedded') {
        $gen = (string)($ts['gen_time'] ?? '');
        $parts[] = 'timestamp: embedded'
            . (preg_match('/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/', $gen) ? ' at ' . $gen . ' UTC' : '');
    } elseif ($tsStatus === 'failed') {
        $parts[] = 'timestamp: could not be added';
    } else {
        $parts[] = 'timestamp: none';
    }
    $bytes = (int)($res['output_bytes'] ?? 0);
    if ($bytes > 0) $parts[] = 'sealed file size: ' . $bytes . ' bytes';
    return implode('; ', $parts);
}

/**
 * Human-readable long-term-validation summary. Accepts a
 * hankosign_pades_lt_verify_*() result, an upgrade result, or the small
 * legacy audit array {level, dss, valid}. Whitelist only: level, validity,
 * embedded-evidence counts, archive-timestamp presence, file size. Never
 * VRI keys, output paths, notes or warnings.
 */
function sdseal_pades_lt_audit_summary(array $res): string
{
    $parts = ['Long-term validation data recorded'];
    $level = (string)($res['level'] ?? '');
    if (preg_match('/^[A-Za-z0-9][A-Za-z0-9\-]*$/', $level)) $parts[] = 'PAdES level: ' . $level;
    if (array_key_exists('valid', $res) && $res['valid'] !== null) {
        $parts[] = 'seal check: ' . (!empty($res['valid']) ? 'valid' : 'not valid');
    }
    $dss = is_array($res['dss'] ?? null) ? $res['dss'] : null;
    if ($dss !== null) {
        $counts = [];
        foreach (['certs' => 'certificate', 'ocsps' => 'OCSP response', 'crls' => 'CRL'] as $k => $label) {
            if (isset($dss[$k]) && is_numeric($dss[$k])) {
                $n = (int)$dss[$k];
                $counts[] = $n . ' ' . $label . ($n === 1 ? '' : 's');
            }
        }
        $parts[] = 'embedded evidence: ' . ($counts !== [] ? implode(', ', $counts) : 'none recorded');
    }
    if (array_key_exists('archive_timestamp', $res)) {
        $parts[] = 'archive timestamp: ' . (!empty($res['archive_timestamp']) ? 'present' : 'none');
    } elseif (!empty($res['archive_timestamps']) && is_array($res['archive_timestamps'])) {
        $parts[] = 'archive timestamp: present';
    }
    $bytes = (int)($res['output_bytes'] ?? 0);
    if ($bytes > 0) $parts[] = 'file size: ' . $bytes . ' bytes';
    return implode('; ', $parts);
}

/** Summarise a decoded documents-manifest audit detail without internal
 *  stored filenames. Returns '' when the shape is not a manifest. */
function sdseal_manifest_audit_summary(array $data): string
{
    if (!isset($data['documents']) || !is_array($data['documents'])) return '';
    $docs = [];
    foreach ($data['documents'] as $d) {
        if (!is_array($d)) continue;
        $name = sdseal_audit_clean_text(basename(str_replace('\\', '/', (string)($d['original_name'] ?? ''))), 160);
        $sha = (string)($d['sha256'] ?? '');
        $docs[] = ($name !== '' ? $name : 'document')
            . (preg_match('/^[a-f0-9]{64}$/', $sha) ? ' (SHA-256 ' . $sha . ')' : '');
    }
    if ($docs === []) return '';
    $out = 'Documents in this envelope (' . count($docs) . '): ' . implode('; ', $docs);
    $msha = (string)($data['manifest_sha256'] ?? '');
    if (preg_match('/^[a-f0-9]{64}$/', $msha)) $out .= '; manifest SHA-256 ' . $msha;
    return $out;
}

/**
 * Render a stored audit detail for the audit certificate, the signed-PDF
 * appendix and the envelope audit table. Plain details pass through with
 * server paths removed; JSON details (including rows stored by older
 * versions) are summarised from whitelisted fields or omitted, never
 * printed raw. The stored row is not modified.
 */
function hankosign_audit_detail_display(string $event, string $detail): string
{
    $trim = trim($detail);
    if ($trim === '') return '';
    if ($trim[0] === '{' || $trim[0] === '[') {
        $data = json_decode($trim, true);
        if (is_array($data)) {
            if ($event === 'pades_sealed' || isset($data['mode'], $data['signer_name']) || isset($data['output'], $data['output_bytes'])) {
                return hankosign_seal_audit_summary($data);
            }
            if ($event === 'pades_lt' || isset($data['level']) || (isset($data['dss']) && array_key_exists('valid', $data))) {
                return sdseal_pades_lt_audit_summary($data);
            }
            $manifest = sdseal_manifest_audit_summary($data);
            if ($manifest !== '') return $manifest;
            return 'Recorded details omitted from this certificate.';
        }
        return 'Recorded details omitted from this certificate.';
    }
    // A JSON blob embedded in otherwise plain text: keep the plain lead-in,
    // drop the blob (it can carry paths and internal fields).
    if (preg_match('/\{\s*"/', $trim, $m, PREG_OFFSET_CAPTURE)) {
        $lead = sdseal_audit_clean_text(substr($trim, 0, $m[0][1]), 500);
        return ($lead !== '' ? $lead . ' ' : '') . '(recorded details omitted)';
    }
    return sdseal_audit_clean_text($trim, 1000);
}

/* ============================================================ Verify ===== */

const SDSEAL_DIGEST_OIDS = [
    '2.16.840.1.101.3.4.2.1' => ['sha256', OPENSSL_ALGO_SHA256],
    '2.16.840.1.101.3.4.2.2' => ['sha384', OPENSSL_ALGO_SHA384],
    '2.16.840.1.101.3.4.2.3' => ['sha512', OPENSSL_ALGO_SHA512],
    '1.3.14.3.2.26'          => ['sha1', OPENSSL_ALGO_SHA1],
];

/** Verify one CMS blob against the ByteRange data it claims to cover. */
function sdseal_verify_cms(string $cmsDer, string $signedData, array $opts): array
{
    $r = ['cms_parsed' => false, 'digest_match' => false, 'signature_valid' => false,
          'signer_subject' => null, 'signer_issuer' => null, 'serial_hex' => null,
          'signing_time' => null, 'cert_valid_from' => null, 'cert_valid_to' => null,
          'self_signed' => false, 'chain_trusted' => false,
          'timestamp' => ['present' => false], 'errors' => []];
    try {
        $ci = sdseal_der_parse($cmsDer, 0);
        if ($ci['total'] !== strlen($cmsDer)) throw new RuntimeException('CMS has trailing bytes');
        $ciKids = sdseal_der_children($cmsDer, $ci);
        if (count($ciKids) !== 2 || $ciKids[1]['tag'] !== 0xa0) throw new RuntimeException('CMS ContentInfo malformed');
        $oid = sdseal_oid_decode(sdseal_der_content($cmsDer, $ciKids[0]));
        if ($oid !== '1.2.840.113549.1.7.2') throw new RuntimeException("Contents is not CMS SignedData (OID $oid)");
        $sdWrap = sdseal_der_children($cmsDer, $ciKids[1]);
        if (count($sdWrap) !== 1) throw new RuntimeException('CMS SignedData wrapper malformed');
        $sdKids = sdseal_der_children($cmsDer, $sdWrap[0]);
        if (count($sdKids) < 4) throw new RuntimeException('CMS SignedData too short');
        $encapKids = sdseal_der_children($cmsDer, $sdKids[2]);
        $encapOid = $encapKids !== [] ? sdseal_oid_decode(sdseal_der_content($cmsDer, $encapKids[0])) : '';
        if ($encapOid !== '1.2.840.113549.1.7.1' || count($encapKids) !== 1) {
            // Detached PDF signatures encapsulate id-data with no eContent.
            throw new RuntimeException('CMS encapsulated content is not detached id-data');
        }
        // version, digestAlgorithms, encapContentInfo, [0] certs?, [1] crls?, signerInfos
        $certDers = [];
        $signerInfos = null;
        foreach (array_slice($sdKids, 3) as $kid) {
            if ($kid['tag'] === 0xa0) {
                foreach (sdseal_der_children($cmsDer, $kid) as $certNode) {
                    if ($certNode['tag'] === 0x30) $certDers[] = sdseal_der_raw($cmsDer, $certNode);
                }
            } elseif ($kid['tag'] === 0x31) {
                $signerInfos = sdseal_der_children($cmsDer, $kid);
            }
        }
        if ($signerInfos === null || $signerInfos === []) throw new RuntimeException('CMS has no SignerInfo');
        if (count($signerInfos) !== 1) throw new RuntimeException('CMS has multiple SignerInfos; refusing to guess');
        if ($certDers === []) throw new RuntimeException('CMS embeds no certificate');
        if (count($certDers) > 32) throw new RuntimeException('CMS embeds implausibly many certificates');
        $si = sdseal_der_children($cmsDer, $signerInfos[0]);
        if (count($si) < 5) throw new RuntimeException('CMS SignerInfo too short');
        // version, sid, digestAlgorithm, [0] signedAttrs?, signatureAlgorithm, signature, [1] unsignedAttrs?
        $idx = 1;
        $sidNode = $si[$idx++];
        $digestAlgNode = $si[$idx++];
        $signedAttrsNode = null;
        if (($si[$idx]['tag'] ?? 0) === 0xa0) $signedAttrsNode = $si[$idx++];
        $sigAlgNode = $si[$idx++] ?? null; // signatureAlgorithm
        if (!isset($si[$idx]) || $si[$idx]['tag'] !== 0x04) throw new RuntimeException('CMS SignerInfo has no signature value');
        $signature = sdseal_der_content($cmsDer, $si[$idx++]);
        $unsignedAttrsNode = ($si[$idx]['tag'] ?? 0) === 0xa1 ? $si[$idx] : null;

        // Pick the signer cert by issuer+serial when sid is issuerAndSerialNumber.
        // No match = the embedded certs are not the claimed signer; never
        // silently fall back to the first certificate.
        $signerCertDer = null;
        if ($sidNode['tag'] === 0x30) {
            $sidKids = sdseal_der_children($cmsDer, $sidNode);
            if (count($sidKids) !== 2) throw new RuntimeException('CMS sid malformed');
            $sidIssuer = sdseal_der_raw($cmsDer, $sidKids[0]);
            $sidSerial = sdseal_der_content($cmsDer, $sidKids[1]);
            foreach ($certDers as $der) {
                $p = sdseal_cert_parts($der);
                if ($p['issuer_raw'] === $sidIssuer
                    && ltrim($p['serial_bytes'], "\x00") === ltrim($sidSerial, "\x00")) {
                    $signerCertDer = $der;
                    break;
                }
            }
            if ($signerCertDer === null) throw new RuntimeException('CMS signer certificate (sid) not embedded');
        } elseif ($sidNode['tag'] === 0x80) {
            // subjectKeyIdentifier sid: match the SKI extension value.
            $ski = sdseal_der_content($cmsDer, $sidNode);
            foreach ($certDers as $der) {
                $pp = openssl_x509_parse(sdseal_der_to_pem($der));
                $ext = (string)($pp['extensions']['subjectKeyIdentifier'] ?? '');
                $extBytes = hex2bin(str_replace([':', ' '], '', $ext));
                if ($extBytes !== false && hash_equals($ski, $extBytes)) { $signerCertDer = $der; break; }
            }
            if ($signerCertDer === null) throw new RuntimeException('CMS signer certificate (SKI) not embedded');
        } else {
            throw new RuntimeException('CMS sid form unsupported');
        }
        $certPem = sdseal_der_to_pem($signerCertDer);
        $parsed = openssl_x509_parse($certPem);
        $r['signer_subject'] = $parsed['subject'] ?? null;
        $r['signer_issuer'] = $parsed['issuer'] ?? null;
        $r['serial_hex'] = $parsed['serialNumberHex'] ?? null;
        $r['cert_valid_from'] = isset($parsed['validFrom_time_t']) ? gmdate('Y-m-d\TH:i:s\Z', $parsed['validFrom_time_t']) : null;
        $r['cert_valid_to'] = isset($parsed['validTo_time_t']) ? gmdate('Y-m-d\TH:i:s\Z', $parsed['validTo_time_t']) : null;
        $r['embedded_certs'] = count($certDers);
        $r['self_signed'] = ($parsed['subject'] ?? null) === ($parsed['issuer'] ?? false)
            && openssl_x509_verify($certPem, $certPem) === 1;

        // Optional chain check against a caller-supplied CA bundle (PEM file).
        // This checks "signed by a CA in this bundle", NOT Adobe/AATL trust.
        if (!empty($opts['ca_bundle']) && is_file($opts['ca_bundle'])) {
            $bundle = sdseal_pem_blocks((string)file_get_contents($opts['ca_bundle']));
            $pool = array_merge($bundle, array_map(fn($d) => sdseal_der_to_pem($d), $certDers));
            $current = $certPem;
            for ($hop = 0; $hop < 10; $hop++) {
                $found = false;
                foreach ($pool as $candidate) {
                    if (!in_array($candidate, $bundle, true)) {
                        $candParsed = openssl_x509_parse($candidate);
                        $bc = (string)($candParsed['extensions']['basicConstraints'] ?? '');
                        if (!str_contains($bc, 'CA:TRUE')) continue; // non-CA cannot issue
                    }
                    if (openssl_x509_verify($current, $candidate) === 1) {
                        if (in_array($candidate, $bundle, true)) { $r['chain_trusted'] = true; $found = true; break 2; }
                        if ($candidate === $current) break; // self-signed, not in bundle
                        $current = $candidate; $found = true; break;
                    }
                }
                if (!$found) break;
            }
        }

        $digestAlgKids = sdseal_der_children($cmsDer, $digestAlgNode);
        if ($digestAlgKids === []) throw new RuntimeException('CMS digest algorithm malformed');
        $digestAlgOid = sdseal_oid_decode(sdseal_der_content($cmsDer, $digestAlgKids[0]));
        [$hashName, $opensslAlgo] = SDSEAL_DIGEST_OIDS[$digestAlgOid] ?? [null, null];
        if ($hashName === null) throw new RuntimeException("Unsupported digest algorithm OID $digestAlgOid");
        $r['digest_algorithm'] = $hashName;
        if ($hashName === 'sha1') $r['errors'][] = 'SHA-1 digest is too weak for PAdES; signature not accepted as valid';
        $declaredAlgs = [];
        foreach (sdseal_der_children($cmsDer, $sdKids[1]) as $algNode) {
            $ak2 = sdseal_der_children($cmsDer, $algNode);
            if ($ak2 !== []) $declaredAlgs[] = sdseal_oid_decode(sdseal_der_content($cmsDer, $ak2[0]));
        }
        if (!in_array($digestAlgOid, $declaredAlgs, true)) {
            $r['errors'][] = 'Signer digest algorithm not declared in SignedData digestAlgorithms';
        }
        $siVersion = $si[0]['tag'] === 0x02 ? sdseal_der_content($cmsDer, $si[0]) : '';
        $expectedVersion = $sidNode['tag'] === 0x80 ? "\x03" : "\x01";
        if ($siVersion !== $expectedVersion) $r['errors'][] = 'CMS SignerInfo version does not match sid form';
        $sigAlgKids = $sigAlgNode !== null ? sdseal_der_children($cmsDer, $sigAlgNode) : [];
        $sigAlgOid = $sigAlgKids !== [] ? sdseal_oid_decode(sdseal_der_content($cmsDer, $sigAlgKids[0])) : '';
        $r['signature_algorithm_oid'] = $sigAlgOid;
        if (!in_array($sigAlgOid, ['1.2.840.113549.1.1.1', '1.2.840.113549.1.1.11',
                '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13',
                '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4', '1.2.840.10045.2.1'], true)) {
            $r['errors'][] = "Unsupported CMS signature algorithm $sigAlgOid";
        }
        $pubDetails = openssl_pkey_get_details(openssl_pkey_get_public($certPem) ?: throw new RuntimeException('Signer public key unusable'));
        $r['key_bits'] = $pubDetails['bits'] ?? null;
        if ((($pubDetails['type'] ?? -1) === OPENSSL_KEYTYPE_RSA && ($pubDetails['bits'] ?? 0) < 2048)
            || (($pubDetails['type'] ?? -1) === OPENSSL_KEYTYPE_EC && ($pubDetails['bits'] ?? 0) < 256)) {
            $r['errors'][] = 'Signer key is too weak (RSA <2048 or EC <256)';
        }

        if ($signedAttrsNode === null) {
            // No signed attributes: signature is directly over the data (rare).
            $pub = openssl_pkey_get_public($certPem);
            $r['signature_valid'] = $pub !== false
                && openssl_verify($signedData, $signature, $pub, $opensslAlgo) === 1;
            $r['digest_match'] = $r['signature_valid'];
        } else {
            $attrs = []; $rawAttrs = [];
            foreach (sdseal_der_children($cmsDer, $signedAttrsNode) as $attrNode) {
                $ak = sdseal_der_children($cmsDer, $attrNode);
                if (count($ak) !== 2) throw new RuntimeException('CMS signed attribute malformed');
                $aOid = sdseal_oid_decode(sdseal_der_content($cmsDer, $ak[0]));
                if (isset($attrs[$aOid])) $r['errors'][] = "Duplicate signed attribute $aOid";
                $values = sdseal_der_children($cmsDer, $ak[1]);
                if (count($values) !== 1) $r['errors'][] = "Signed attribute $aOid must have exactly one value";
                $attrs[$aOid] = $values[0] ?? null;
                $rawAttrs[] = sdseal_der_raw($cmsDer, $attrNode);
            }
            $sortedAttrs = $rawAttrs; sort($sortedAttrs, SORT_STRING);
            if ($sortedAttrs !== $rawAttrs) $r['errors'][] = 'Signed attributes are not DER SET-sorted';
            $ctOid = isset($attrs['1.2.840.113549.1.9.3']) && $attrs['1.2.840.113549.1.9.3'] !== null
                ? sdseal_oid_decode(sdseal_der_content($cmsDer, $attrs['1.2.840.113549.1.9.3'])) : '';
            if ($ctOid !== '1.2.840.113549.1.7.1') {
                $r['errors'][] = 'contentType signed attribute is not id-data';
            }
            if (isset($attrs['1.2.840.113549.1.9.4']) && $attrs['1.2.840.113549.1.9.4'] !== null) { // messageDigest
                $claimed = sdseal_der_content($cmsDer, $attrs['1.2.840.113549.1.9.4']);
                $r['digest_match'] = hash_equals($claimed, hash($hashName, $signedData, true));
                if (!$r['digest_match']) $r['errors'][] = 'messageDigest mismatch: signed bytes were altered (tamper) or ByteRange is wrong';
            } else {
                $r['errors'][] = 'No messageDigest signed attribute';
            }
            $signingEpoch = null;
            if (isset($attrs['1.2.840.113549.1.9.5']) && $attrs['1.2.840.113549.1.9.5'] !== null) { // signingTime
                $raw = sdseal_der_content($cmsDer, $attrs['1.2.840.113549.1.9.5']);
                $tm = null; $year = null;
                if (preg_match('/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/', $raw, $tm)) {
                    $year = (int)$tm[1] < 50 ? 2000 + (int)$tm[1] : 1900 + (int)$tm[1]; // UTCTime
                    $tm = [$tm[0], (string)$year, $tm[2], $tm[3], $tm[4], $tm[5], $tm[6]];
                } elseif (!preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/', $raw, $tm)) {
                    $tm = null;
                }
                if ($tm !== null && checkdate((int)$tm[2], (int)$tm[3], (int)$tm[1])
                    && (int)$tm[4] < 24 && (int)$tm[5] < 60 && (int)$tm[6] < 61) {
                    $r['signing_time'] = sprintf('%04d-%s-%sT%s:%s:%sZ', (int)$tm[1], $tm[2], $tm[3], $tm[4], $tm[5], $tm[6]);
                    $signingEpoch = gmmktime((int)$tm[4], (int)$tm[5], (int)$tm[6], (int)$tm[2], (int)$tm[3], (int)$tm[1]);
                } else {
                    $r['errors'][] = 'signingTime signed attribute is unparseable';
                }
            }
            if ($signingEpoch !== null && isset($parsed['validFrom_time_t'], $parsed['validTo_time_t'])
                && ($signingEpoch < $parsed['validFrom_time_t'] || $signingEpoch > $parsed['validTo_time_t'])) {
                $r['errors'][] = 'Signing time is outside the signer certificate validity period';
            }
            $r['has_signing_certificate_v2'] = isset($attrs['1.2.840.113549.1.9.16.2.47']);
            if ($r['has_signing_certificate_v2'] && $attrs['1.2.840.113549.1.9.16.2.47'] !== null) {
                // The ESSCertIDv2 hash binds the exact signer certificate:
                // without checking it, a same-key certificate with a
                // different identity could be substituted into the CMS.
                try {
                    $scv2 = sdseal_der_children($cmsDer, $attrs['1.2.840.113549.1.9.16.2.47']);
                    $essList = $scv2 !== [] ? sdseal_der_children($cmsDer, $scv2[0]) : [];
                    if ($essList === []) throw new RuntimeException('empty');
                    $ess = sdseal_der_children($cmsDer, $essList[0]);
                    $ei = 0; $essHash = 'sha256';
                    if (isset($ess[0]) && $ess[0]['tag'] === 0x30) { // hashAlgorithm present
                        $algKids = sdseal_der_children($cmsDer, $ess[0]);
                        $essOid = $algKids !== [] ? sdseal_oid_decode(sdseal_der_content($cmsDer, $algKids[0])) : '';
                        $essHash = (SDSEAL_DIGEST_OIDS[$essOid] ?? [null])[0];
                        $ei = 1;
                    }
                    if ($essHash === null || $essHash === 'sha1' || !isset($ess[$ei])) {
                        throw new RuntimeException('bad ESSCertIDv2 hash algorithm');
                    }
                    $essClaimed = sdseal_der_content($cmsDer, $ess[$ei]);
                    if (!hash_equals($essClaimed, hash($essHash, $signerCertDer, true))) {
                        $r['errors'][] = 'signingCertificateV2 hash does not match signer certificate';
                    }
                    if (isset($ess[$ei + 1])) { // issuerSerial
                        $isKids = sdseal_der_children($cmsDer, $ess[$ei + 1]);
                        if (count($isKids) === 2) {
                            $gnKids = sdseal_der_children($cmsDer, $isKids[0]);
                            $parts = sdseal_cert_parts($signerCertDer);
                            $issuerOk = $gnKids !== [] && $gnKids[0]['tag'] === 0xa4
                                && sdseal_der_content($cmsDer, $gnKids[0]) === $parts['issuer_raw'];
                            $serialOk = ltrim(sdseal_der_content($cmsDer, $isKids[1]), "\x00")
                                === ltrim($parts['serial_bytes'], "\x00");
                            if (!$issuerOk || !$serialOk) {
                                $r['errors'][] = 'signingCertificateV2 issuer/serial does not match signer certificate';
                            }
                        }
                    }
                } catch (Throwable) {
                    $r['errors'][] = 'signingCertificateV2 attribute is malformed';
                }
            }
            // Signature covers DER SET OF signed attributes.
            $attrsContent = sdseal_der_content($cmsDer, $signedAttrsNode);
            $setEncoding = "\x31" . sdseal_der_len(strlen($attrsContent)) . $attrsContent;
            $pub = openssl_pkey_get_public($certPem);
            $r['signature_valid'] = $pub !== false
                && openssl_verify($setEncoding, $signature, $pub, $opensslAlgo) === 1;
            if (!$r['signature_valid']) $r['errors'][] = 'CMS signature does not verify against signer certificate';
        }

        if ($unsignedAttrsNode !== null) {
            foreach (sdseal_der_children($cmsDer, $unsignedAttrsNode) as $attrNode) {
                $ak = sdseal_der_children($cmsDer, $attrNode);
                if (count($ak) !== 2) { $r['errors'][] = 'Unsigned attribute malformed'; continue; }
                $aOid = sdseal_oid_decode(sdseal_der_content($cmsDer, $ak[0]));
                if ($aOid === '1.2.840.113549.1.9.16.2.14') { // signatureTimeStampToken
                    if (!empty($r['timestamp']['present'])) {
                        $r['errors'][] = 'Multiple signatureTimeStampToken attributes';
                        continue;
                    }
                    $values = sdseal_der_children($cmsDer, $ak[1]);
                    if (count($values) !== 1) {
                        $r['timestamp'] = ['present' => true, 'valid' => false];
                        $r['errors'][] = 'signatureTimeStampToken must have exactly one value';
                        continue;
                    }
                    $tokenDer = sdseal_der_raw($cmsDer, $values[0]);
                    try {
                        // Full check: TSA CMS signature, messageDigest,
                        // contentType, EKU, validity at genTime, imprint.
                        // Chain trust to a root is still NOT evaluated.
                        $r['timestamp'] = sdseal_verify_timestamp_token($tokenDer, $signature);
                        foreach ($r['timestamp']['errors'] as $te) $r['errors'][] = $te;
                    } catch (Throwable $ex) {
                        $r['timestamp'] = ['present' => true, 'valid' => false, 'parse_error' => $ex->getMessage()];
                        $r['errors'][] = 'Timestamp token unparseable: ' . $ex->getMessage();
                    }
                }
            }
        }
        $r['cms_parsed'] = true;
    } catch (Throwable $ex) {
        $r['errors'][] = $ex->getMessage();
    }
    $r['valid'] = $r['cms_parsed'] && $r['digest_match'] && $r['signature_valid']
        && $r['errors'] === []
        && (($r['timestamp']['present'] ?? false) === false || !empty($r['timestamp']['valid']));
    return $r;
}

/**
 * Find the signature dictionary enclosing a /ByteRange match, or null.
 * A bare "/ByteRange [..]" in page content text is not a signature; a real
 * one sits in a dict carrying /Contents and /SubFilter (or /Type /Sig)
 * whose /ByteRange entry is exactly this match.
 */
function sdseal_pdf_sig_dict_for(string $pdf, int $brPos, array $br): ?array
{
    $searchFrom = max(0, $brPos - 4718592); // /Contents may precede /ByteRange
    $candidates = [];
    $pos = $searchFrom;
    while (($pos = strpos($pdf, '<<', $pos)) !== false && $pos < $brPos) {
        $candidates[] = $pos;
        $pos += 2;
        if (count($candidates) > 200) array_shift($candidates);
    }
    // Nearest enclosing dict first; the sig dict may be nested in nothing
    // larger than an object, but /Reference can nest dicts inside it.
    foreach (array_slice(array_reverse($candidates), 0, 40) as $start) {
        $dict = sdseal_pdf_dict_at($pdf, $start);
        if ($dict === null) continue;
        $dictEnd = $start + strlen($dict);
        if ($dictEnd <= $brPos) continue; // does not span the ByteRange
        try { $e = sdseal_pdf_dict_entries($dict); } catch (Throwable) { continue; }
        if (!isset($e['/ByteRange'], $e['/Contents'])) continue;
        if (!preg_match('/\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/', $e['/ByteRange'], $mm)) continue;
        if ([(int)$mm[1], (int)$mm[2], (int)$mm[3], (int)$mm[4]] !== $br) continue;
        if (($e['/Type'] ?? '') !== '/Sig' && !isset($e['/SubFilter'])) continue;
        return $e;
    }
    return null;
}

/**
 * Verify every signature in a PDF.
 * $opts: ca_bundle (PEM path, optional chain check — not Adobe trust),
 *        max_pdf_bytes (default 64 MiB).
 * @return array{valid:bool, signature_count:int, signatures:array[], errors:string[]}
 * valid = at least one signature, every signature cryptographically valid,
 * AND no unsigned non-whitespace bytes after the last signature's
 * ByteRange (appended incremental updates are tampering, not decoration).
 * Earlier signatures in a stack need not reach EOF — later ones cover them.
 * Trust (who the signer is) is reported separately per signature and is
 * never implied by valid=true.
 */
function hankosign_seal_verify_bytes(string $pdf, array $opts = []): array
{
    $result = ['valid' => false, 'signature_count' => 0, 'signatures' => [], 'errors' => []];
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
    if (!preg_match_all('/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/', $pdf, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        $result['errors'][] = 'No /ByteRange found: document carries no digital signature';
        return $result;
    }
    if (count($m) > 64) {
        $result['errors'][] = 'Implausibly many /ByteRange occurrences; refusing to verify';
        return $result;
    }
    $seen = [];
    $maxCoveredEnd = 0;
    foreach ($m as $match) {
        $digits = [$match[1][0], $match[2][0], $match[3][0], $match[4][0]];
        if (max(array_map('strlen', $digits)) > 10) continue; // overflow bait, not a real range
        $br = array_map('intval', $digits);
        $dictEntries = sdseal_pdf_sig_dict_for($pdf, $match[0][1], $br);
        if ($dictEntries === null) continue; // e.g. ByteRange text in page content
        $key = implode(',', $br);
        if (isset($seen[$key])) continue; // same signature dict seen twice
        $seen[$key] = true;
        $sig = ['byte_range' => $br, 'valid' => false, 'errors' => []];
        $sig['sub_filter'] = isset($dictEntries['/SubFilter'])
            ? ltrim($dictEntries['/SubFilter'], '/') : null;
        if (isset($dictEntries['/M']) && preg_match('/\(D:([^)]+)\)/', $dictEntries['/M'], $mm)) {
            $sig['sig_dict_date'] = $mm[1];
        }
        if (!in_array($sig['sub_filter'], ['adbe.pkcs7.detached', 'ETSI.CAdES.detached'], true)) {
            $sig['errors'][] = 'Unsupported /SubFilter: ' . ($sig['sub_filter'] ?? '(missing)');
        }
        if (isset($dictEntries['/Filter']) && $dictEntries['/Filter'] !== '/Adobe.PPKLite') {
            $sig['errors'][] = 'Unsupported /Filter: ' . $dictEntries['/Filter'];
        }
        // Contents value sits exactly between the two ranges: <hex>
        $contentsOpen = $br[0] + $br[1];
        $contentsClose = $br[2] - 1;
        $coveredEnd = $br[2] + $br[3];
        $sig['covers_to_eof'] = ($coveredEnd === $fileLen);
        $sig['bytes_after_signature'] = $fileLen - $coveredEnd;
        $maxCoveredEnd = max($maxCoveredEnd, min($coveredEnd, $fileLen));
        if ($br[0] !== 0) $sig['errors'][] = 'ByteRange does not start at 0: prefix bytes are unsigned';
        if ($br[1] <= 0 || $br[3] <= 0 || $contentsClose <= $contentsOpen
            || $coveredEnd > $fileLen || $contentsOpen >= $fileLen) {
            $sig['errors'][] = 'ByteRange ranges are out of bounds or overlapping';
            $result['signatures'][] = $sig;
            continue;
        }
        if ($contentsClose - $contentsOpen > 4194304) { // >2 MiB CMS: refuse the copy
            $sig['errors'][] = '/Contents is implausibly large';
            $result['signatures'][] = $sig;
            continue;
        }
        if (($pdf[$contentsOpen] ?? '') !== '<' || ($pdf[$contentsClose] ?? '') !== '>') {
            $sig['errors'][] = 'ByteRange does not bracket a /Contents hex string';
            $result['signatures'][] = $sig;
            continue;
        }
        $hex = substr($pdf, $contentsOpen + 1, $contentsClose - $contentsOpen - 1);
        $hex = preg_replace('/\s+/', '', $hex);
        if ($hex === '' || strlen($hex) % 2 !== 0 || !ctype_xdigit($hex)) {
            $sig['errors'][] = '/Contents is not valid hex';
            $result['signatures'][] = $sig;
            continue;
        }
        // The dict's own /Contents must be the bracketed value.
        $dictHex = preg_replace('/\s+/', '', trim($dictEntries['/Contents'], '<>'));
        if (!hash_equals(strtolower($dictHex), strtolower($hex))) {
            $sig['errors'][] = 'ByteRange gap does not match the signature dict /Contents';
            $result['signatures'][] = $sig;
            continue;
        }
        $cmsDer = hex2bin($hex);
        try {
            $top = sdseal_der_parse($cmsDer, 0);
            $padding = substr($cmsDer, $top['total']);
            if ($padding !== '' && trim($padding, "\x00") !== '') {
                // Non-zero bytes hiding in the unsigned Contents gap.
                $sig['errors'][] = 'Non-zero data after CMS structure inside /Contents';
            }
            $cmsDer = substr($cmsDer, 0, $top['total']);
        } catch (Throwable $ex) {
            $sig['errors'][] = 'Contents DER unparseable: ' . $ex->getMessage();
            $result['signatures'][] = $sig;
            continue;
        }
        $signedData = substr($pdf, $br[0], $br[1]) . substr($pdf, $br[2], $br[3]);
        $cms = sdseal_verify_cms($cmsDer, $signedData, $opts);
        $sigErrors = $sig['errors'];
        $sig = array_merge($sig, $cms);
        $sig['errors'] = array_merge($sigErrors, $cms['errors'] ?? []);
        foreach (['signer_subject','signer_issuer','self_signed','chain_trusted','signing_time','timestamp'] as $k) if (array_key_exists($k,$cms)) $sig[$k]=$cms[$k];
        $sig['valid'] = !empty($cms['valid']) && $sigErrors === [];
        $result['signatures'][] = $sig;
        if (count($result['signatures']) > 32) {
            $result['errors'][] = 'Implausibly many signatures; refusing to verify';
            $result['signatures'] = [];
            return $result;
        }
    }
    $result['signature_count'] = count($result['signatures']);
    if ($result['signature_count'] === 0) {
        $result['errors'][] = 'No signature dictionary found: document carries no digital signature';
        return $result;
    }
    // Unsigned appended content after the newest signature invalidates the
    // document as presented, however valid the signature itself is.
    $tail = $maxCoveredEnd < $fileLen ? substr($pdf, $maxCoveredEnd) : '';
    $result['unsigned_bytes_after_last_signature'] = strlen($tail);
    if (trim($tail) !== '') {
        $result['errors'][] = 'Unsigned content appended after the last signature ('
            . strlen($tail) . ' bytes): document was modified after signing';
    }
    $result['valid'] = $result['errors'] === []
        && array_reduce($result['signatures'], fn($carry, $s) => $carry && !empty($s['valid']), true);
    return $result;
}

function hankosign_seal_verify_file(string $path, array $opts = []): array
{
    if (!is_file($path)) throw new RuntimeException('PDF not readable: ' . basename($path));
    $maxBytes = max(1048576, (int)($opts['max_pdf_bytes'] ?? 67108864));
    if (filesize($path) > $maxBytes) {
        return ['valid' => false, 'signature_count' => 0, 'signatures' => [],
                'errors' => ['PDF exceeds size limit for verification']];
    }
    $pdf = @file_get_contents($path);
    if ($pdf === false) throw new RuntimeException('PDF not readable: ' . basename($path));
    return hankosign_seal_verify_bytes($pdf, $opts);
}
