<?php
declare(strict_types=1);

/**
 * HankoSign v6: sending domains + DKIM signing (PHP 8.1+, openssl only).
 *
 * Standalone module: uses cfg()/e()/csrf_field() from lib.php when loaded,
 * but every function also works without lib.php (config then comes from
 * environment variables), which is how swarm-v6/test_dkim.php exercises it.
 * See swarm-v6/dkim.md for the integration hooks (schema, config, admin
 * route, mailer). Nothing here sends mail or touches existing tables.
 *
 * Security posture:
 *  - RSA-2048 private keys are encrypted at rest with AES-256-GCM, same
 *    envelope format as v5 TOTP secrets (enc:v1:base64url(iv|tag|ct)),
 *    but a distinct AAD so a TOTP ciphertext can never be replayed here.
 *  - With no encryption key configured, adding a domain REFUSES unless
 *    dkim_allow_plaintext_key is explicitly enabled, in which case the
 *    stored value is clearly flagged 'plain:v1:' (still recoverable --
 *    that flag is a warning label, not protection).
 *  - Signing is fail-open for mail delivery (v6_dkim_sign_outgoing()
 *    returns null and logs on any problem) so a DKIM misconfiguration
 *    can never block signing-link email; key storage is fail-closed.
 */

const V6_DKIM_ENC_PREFIX = 'enc:v1:';
const V6_DKIM_PLAIN_PREFIX = 'plain:v1:';
const V6_DKIM_ENC_AAD = 'hankosign:dkim_private_key:v1';
const V6_DKIM_SIGNED_HEADERS = ['From', 'To', 'Subject', 'Date', 'MIME-Version', 'Content-Type', 'Reply-To'];

/* ------------------------------------------------------------------ */
/* Small local helpers (no lib.php dependency)                         */
/* ------------------------------------------------------------------ */

function v6_dkim_e($v): string
{
    return function_exists('e')
        ? e($v)
        : htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function v6_dkim_now(): string
{
    return gmdate('Y-m-d H:i:s');
}

/**
 * Config lookup: environment override > cfg() (lib.php) > default.
 * Env names: HANKOSIGN_DKIM_ENCRYPTION_KEY, HANKOSIGN_DKIM_ENCRYPTION_KEY_PREVIOUS,
 * HANKOSIGN_DKIM_ALLOW_PLAINTEXT_KEY, HANKOSIGN_DKIM_ENABLED,
 * HANKOSIGN_DKIM_SPF_INCLUDE, HANKOSIGN_DKIM_DMARC_RUA.
 * Read on every call (never cached) so key rotation needs no restart
 * beyond the usual config reload.
 */
function v6_dkim_config(string $key, $default = null)
{
    $envName = 'HANKOSIGN_' . strtoupper($key);
    $env = getenv($envName);
    if (is_string($env) && trim($env) !== '') {
        return trim($env);
    }
    if (function_exists('cfg')) {
        try {
            $cfg = cfg();
            if (array_key_exists($key, $cfg) && $cfg[$key] !== '' && $cfg[$key] !== null) {
                return $cfg[$key];
            }
        } catch (Throwable $ex) {
            // Unreadable config = no value = fail closed downstream.
        }
    }
    return $default;
}

function v6_dkim_config_bool(string $key, bool $default): bool
{
    $v = v6_dkim_config($key, null);
    if ($v === null) {
        return $default;
    }
    if (is_bool($v)) {
        return $v;
    }
    return in_array(strtolower(trim((string)$v)), ['1', 'true', 'yes', 'on'], true);
}

/**
 * True when mail is sent through the Brevo HTTP API (brevo_api_key set).
 * Brevo mail never passes through the in-app DKIM signer: authentication
 * is handled by the domain authenticated in Brevo, so an in-app sending
 * domain is optional in that setup, not a missing requirement.
 */
function v6_dkim_brevo_configured(): bool
{
    $v = v6_dkim_config('brevo_api_key', '');
    return is_string($v) && trim($v) !== '';
}

/** Admin notice explaining provider authentication, or '' without Brevo. */
function v6_dkim_provider_notice_html(): string
{
    if (!v6_dkim_brevo_configured()) {
        return '';
    }
    return '<div class="flash">Mail is sent through Brevo, so authentication is handled '
        . 'by your Brevo-authenticated domain: DKIM, SPF and DMARC are set up in Brevo, '
        . 'not here. Adding a sending domain on this page is optional and is not used '
        . 'for Brevo mail. It only signs mail sent through SMTP or PHP mail() if you '
        . 'stop using Brevo.</div>';
}

/* ------------------------------------------------------------------ */
/* Schema                                                              */
/* ------------------------------------------------------------------ */

/**
 * Create sending_domains if missing. MySQL/SQLite DDL follows the lib.php
 * init_schema() conventions ($id / $eng, VARCHAR(32) UTC timestamps,
 * existence check first so steady-state requests issue no DDL).
 * One selector per domain (domain is UNIQUE); see dkim.md for rotation.
 */
function v6_dkim_ensure_schema(PDO $pdo): void
{
    $mysql = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
    try {
        if ($mysql) {
            $st = $pdo->query("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sending_domains'");
            if ($st && $st->fetch()) {
                return;
            }
        } else {
            $st = $pdo->query("SELECT name FROM sqlite_master WHERE type='table' AND name='sending_domains'");
            if ($st && $st->fetch()) {
                return;
            }
        }
    } catch (Throwable $ex) {
        // Introspection failed: fall through to CREATE TABLE IF NOT EXISTS.
    }
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    $collate = $mysql ? ' COLLATE utf8mb4_unicode_ci' : ' COLLATE NOCASE';
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS sending_domains ("
        . "id $id, "
        . "domain VARCHAR(255)$collate UNIQUE NOT NULL, "
        . "selector VARCHAR(63) NOT NULL DEFAULT 'hankosign', "
        . "public_key_pem TEXT NOT NULL, "
        . "private_key_encrypted TEXT NOT NULL, "
        . "status VARCHAR(32) NOT NULL DEFAULT 'pending', "
        . "spf_ok INT NOT NULL DEFAULT 0, "
        . "dmarc_ok INT NOT NULL DEFAULT 0, "
        . "dkim_ok INT NOT NULL DEFAULT 0, "
        . "created_at VARCHAR(32) NOT NULL, "
        . "verified_at VARCHAR(32) NULL, "
        . "last_checked_at VARCHAR(32) NULL"
        . ")$eng"
    );
}

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

/**
 * Normalise + validate a sending domain. Returns lowercase domain or
 * throws InvalidArgumentException. Rejects IPs, localhost and other
 * non-public suffixes, single labels, underscores, wildcards, ports,
 * URLs, and non-ASCII (use the punycode xn-- form).
 */
function v6_dkim_validate_domain(string $domain): string
{
    $d = strtolower(trim($domain));
    $d = rtrim($d, '.');
    if ($d === '' || strlen($d) > 253) {
        throw new InvalidArgumentException('Enter a domain such as example.com.');
    }
    if (filter_var($d, FILTER_VALIDATE_IP) !== false) {
        throw new InvalidArgumentException('An IP address cannot be a DKIM sending domain; enter a domain name.');
    }
    if (preg_match('/[^a-z0-9.\-]/', $d)) {
        throw new InvalidArgumentException('Domain may only contain letters, digits, hyphens and dots (use punycode xn-- for international domains).');
    }
    $labels = explode('.', $d);
    if (count($labels) < 2) {
        throw new InvalidArgumentException('Enter a full domain such as example.com, not a single label.');
    }
    foreach ($labels as $label) {
        if ($label === '' || strlen($label) > 63
            || !preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/', $label)) {
            throw new InvalidArgumentException('Invalid domain label: ' . $label);
        }
    }
    $tld = $labels[count($labels) - 1];
    if (!preg_match('/^([a-z]{2,}|xn--[a-z0-9-]+)$/', $tld)) {
        throw new InvalidArgumentException('Domain must end in a valid top-level domain.');
    }
    if (in_array($tld, ['localhost', 'local', 'internal', 'intranet', 'home', 'corp', 'lan', 'invalid', 'example', 'test'], true)
        || $d === 'localhost') {
        throw new InvalidArgumentException('That is not a public sending domain.');
    }
    return $d;
}

function v6_dkim_validate_selector(string $selector): string
{
    $s = strtolower(trim($selector));
    if (!preg_match('/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $s)) {
        throw new InvalidArgumentException('Selector may only contain letters, digits and hyphens, and must not start or end with a hyphen.');
    }
    return $s;
}

/* ------------------------------------------------------------------ */
/* Private-key encryption at rest (AES-256-GCM, v5 TOTP pattern)       */
/* ------------------------------------------------------------------ */

/** Parse a configured key: base64/base64url, hex, or raw 32 bytes. */
function v6_dkim_parse_key(?string $key): ?string
{
    if ($key === null) {
        return null;
    }
    $key = trim($key);
    if ($key === '' || stripos($key, 'CHANGE_ME') !== false) {
        return null;
    }
    if (strlen($key) === 32) {
        return $key;
    }
    if (preg_match('/^[0-9a-fA-F]{64}$/', $key)) {
        $raw = hex2bin($key);
        return $raw !== false && strlen($raw) === 32 ? $raw : null;
    }
    $decoded = base64_decode(strtr($key, '-_', '+/'), true);
    return $decoded !== false && strlen($decoded) === 32 ? $decoded : null;
}

/**
 * Resolve raw key bytes. Dedicated dkim_encryption_key first, falling
 * back to totp_encryption_key so an install that already configured the
 * v5 key is protected without a second secret (a dedicated key is still
 * recommended: rotating the TOTP key then does not strand DKIM keys).
 * $previous=true resolves the rotation keys the same way.
 */
function v6_dkim_resolve_key(bool $previous = false): ?string
{
    $names = $previous
        ? ['dkim_encryption_key_previous', 'totp_encryption_key_previous']
        : ['dkim_encryption_key', 'totp_encryption_key'];
    foreach ($names as $name) {
        // Env override for the TOTP names mirrors v5_guards_totp.php.
        $envName = $name === 'totp_encryption_key' ? 'HANKOSIGN_TOTP_ENCRYPTION_KEY'
            : ($name === 'totp_encryption_key_previous' ? 'HANKOSIGN_TOTP_ENCRYPTION_KEY_PREVIOUS'
            : 'HANKOSIGN_' . strtoupper($name));
        $env = getenv($envName);
        if (is_string($env) && trim($env) !== '') {
            return v6_dkim_parse_key($env);
        }
        if (function_exists('cfg')) {
            try {
                $cfg = cfg();
                $v = $cfg[$name] ?? null;
                if (is_string($v) && trim($v) !== '') {
                    return v6_dkim_parse_key($v);
                }
            } catch (Throwable $ex) {
                return null;
            }
        }
    }
    return null;
}

function v6_dkim_encrypt_private_key(string $privateKeyPem): string
{
    $rawKey = v6_dkim_resolve_key();
    if ($rawKey === null) {
        if (v6_dkim_config_bool('dkim_allow_plaintext_key', false)) {
            // Explicit operator opt-in only. Flagged, base64-wrapped so it
            // is never mistaken for a PEM, but NOT protected: anyone with
            // database read access can sign as this domain.
            return V6_DKIM_PLAIN_PREFIX . base64_encode($privateKeyPem);
        }
        throw new RuntimeException(
            'No valid dkim_encryption_key (or totp_encryption_key) configured '
            . '(need base64/hex of 32 random bytes); refusing to store a plaintext DKIM private key. '
            . 'Set the key in config.php, or explicitly set dkim_allow_plaintext_key to accept the risk.'
        );
    }
    if (!function_exists('openssl_encrypt')) {
        throw new RuntimeException('OpenSSL extension is unavailable; cannot encrypt the DKIM private key.');
    }
    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($privateKeyPem, 'aes-256-gcm', $rawKey, OPENSSL_RAW_DATA, $iv, $tag, V6_DKIM_ENC_AAD, 16);
    if ($ciphertext === false || strlen($tag) !== 16) {
        throw new RuntimeException('AES-256-GCM encryption of the DKIM private key failed.');
    }
    return V6_DKIM_ENC_PREFIX . rtrim(strtr(base64_encode($iv . $tag . $ciphertext), '+/', '-_'), '=');
}

/**
 * Decrypt a stored private key. 'plain:v1:' values (explicit opt-in at
 * store time) are returned as-is; encrypted values try the current key
 * then the previous (rotation) key, and fail closed otherwise.
 */
function v6_dkim_decrypt_private_key(string $stored): string
{
    if (str_starts_with($stored, V6_DKIM_PLAIN_PREFIX)) {
        $pem = base64_decode(substr($stored, strlen(V6_DKIM_PLAIN_PREFIX)), true);
        if ($pem === false || !str_contains($pem, 'PRIVATE KEY')) {
            throw new RuntimeException('Stored DKIM private key is malformed; delete and re-add the sending domain.');
        }
        return $pem;
    }
    if (!str_starts_with($stored, V6_DKIM_ENC_PREFIX)) {
        throw new RuntimeException('Stored DKIM private key has an unknown format; delete and re-add the sending domain.');
    }
    if (!function_exists('openssl_decrypt')) {
        throw new RuntimeException('OpenSSL extension is unavailable; cannot decrypt the DKIM private key.');
    }
    $raw = base64_decode(strtr(substr($stored, strlen(V6_DKIM_ENC_PREFIX)), '-_', '+/'), true);
    if ($raw === false || strlen($raw) < 12 + 16 + 1) {
        throw new RuntimeException('Stored DKIM private key is malformed; delete and re-add the sending domain.');
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    $candidates = [];
    foreach ([false, true] as $previous) {
        $k = v6_dkim_resolve_key($previous);
        if ($k !== null && !in_array($k, $candidates, true)) {
            $candidates[] = $k;
        }
    }
    if ($candidates === []) {
        throw new RuntimeException('DKIM private key is encrypted but no valid dkim_encryption_key is configured; restore the key or delete and re-add the domain.');
    }
    foreach ($candidates as $rawKey) {
        $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $rawKey, OPENSSL_RAW_DATA, $iv, $tag, V6_DKIM_ENC_AAD);
        if ($plain !== false && str_contains($plain, 'PRIVATE KEY')) {
            return $plain;
        }
    }
    throw new RuntimeException('DKIM private key could not be decrypted (wrong key or tampered data); restore the key or delete and re-add the domain.');
}

function v6_dkim_private_key_pem(array $row): string
{
    return v6_dkim_decrypt_private_key((string)($row['private_key_encrypted'] ?? ''));
}

function v6_dkim_key_is_plaintext(array $row): bool
{
    return str_starts_with((string)($row['private_key_encrypted'] ?? ''), V6_DKIM_PLAIN_PREFIX);
}

/* ------------------------------------------------------------------ */
/* Domain CRUD                                                         */
/* ------------------------------------------------------------------ */

function v6_dkim_get_domain(PDO $pdo, int $id): ?array
{
    v6_dkim_ensure_schema($pdo);
    $st = $pdo->prepare('SELECT * FROM sending_domains WHERE id=?');
    $st->execute([$id]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return $row === false ? null : $row;
}

/** @return array<int,array> all rows, domain order. Never render private_key_encrypted. */
function v6_dkim_list_domains(PDO $pdo): array
{
    v6_dkim_ensure_schema($pdo);
    return $pdo->query('SELECT * FROM sending_domains ORDER BY domain ASC')->fetchAll(PDO::FETCH_ASSOC);
}

/**
 * Generate an RSA-2048 keypair and store the domain as 'pending'.
 * Returns the stored row (including private_key_encrypted -- internal
 * use only, never output it). Throws on invalid input, duplicate
 * domain, missing encryption key (see header), or keygen failure;
 * no row is inserted in any of those cases.
 */
function v6_dkim_add_domain(PDO $pdo, string $domain, string $selector = 'hankosign'): array
{
    $domain = v6_dkim_validate_domain($domain);
    $selector = v6_dkim_validate_selector($selector === '' ? 'hankosign' : $selector);
    v6_dkim_ensure_schema($pdo);

    $st = $pdo->prepare('SELECT id FROM sending_domains WHERE domain=?');
    $st->execute([$domain]);
    if ($st->fetch()) {
        throw new DomainException('Sending domain already exists: ' . $domain . ' (delete it first to regenerate keys or change selector).');
    }
    if (!function_exists('openssl_pkey_new')) {
        throw new RuntimeException('OpenSSL extension is unavailable; cannot generate a DKIM keypair.');
    }
    $key = openssl_pkey_new([
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
        'private_key_bits' => 2048,
    ]);
    if ($key === false || !openssl_pkey_export($key, $privatePem)) {
        throw new RuntimeException('DKIM key generation failed: ' . (openssl_error_string() ?: 'unknown OpenSSL error'));
    }
    $details = openssl_pkey_get_details($key);
    $publicPem = is_array($details) ? (string)($details['key'] ?? '') : '';
    if ($publicPem === '' || !str_contains($publicPem, 'PUBLIC KEY')) {
        throw new RuntimeException('DKIM key generation failed: no public key returned.');
    }
    // Encrypt BEFORE insert: a missing-key refusal must leave no row.
    $storedKey = v6_dkim_encrypt_private_key($privatePem);

    $pdo->prepare(
        'INSERT INTO sending_domains (domain, selector, public_key_pem, private_key_encrypted, status, spf_ok, dmarc_ok, dkim_ok, created_at) '
        . 'VALUES (?,?,?,?,?,0,0,0,?)'
    )->execute([$domain, $selector, $publicPem, $storedKey, 'pending', v6_dkim_now()]);
    $row = v6_dkim_get_domain($pdo, (int)$pdo->lastInsertId());
    if ($row === null) {
        throw new RuntimeException('Sending domain was inserted but could not be read back.');
    }
    return $row;
}

/** disabled is sticky: verification updates flags but never resurrects it. */
function v6_dkim_disable_domain(PDO $pdo, int $id): bool
{
    v6_dkim_ensure_schema($pdo);
    $st = $pdo->prepare("UPDATE sending_domains SET status='disabled' WHERE id=?");
    $st->execute([$id]);
    return $st->rowCount() > 0;
}

/** Re-enable as 'pending' (must pass verification again before signing). */
function v6_dkim_enable_domain(PDO $pdo, int $id): bool
{
    v6_dkim_ensure_schema($pdo);
    $st = $pdo->prepare("UPDATE sending_domains SET status='pending', verified_at=NULL WHERE id=? AND status='disabled'");
    $st->execute([$id]);
    return $st->rowCount() > 0;
}

function v6_dkim_delete_domain(PDO $pdo, int $id): bool
{
    v6_dkim_ensure_schema($pdo);
    $st = $pdo->prepare('DELETE FROM sending_domains WHERE id=?');
    $st->execute([$id]);
    return $st->rowCount() > 0;
}

/* ------------------------------------------------------------------ */
/* DNS records to publish                                              */
/* ------------------------------------------------------------------ */

/** Base64 DER body of a PEM public key (the DKIM p= value). */
function v6_dkim_public_key_b64(string $publicKeyPem): string
{
    $body = preg_replace('/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/', '', $publicKeyPem);
    return (string)$body;
}

/**
 * Structured DNS records for a domain row. Each entry:
 * type, name (FQDN), host (relative, as most DNS panels want), value,
 * value_chunks (255-char splits for providers that need them), ttl,
 * required, purpose, note. SPF/DMARC values are starter suggestions:
 * SPF must be merged into any existing record (never publish two),
 * DMARC starts at p=none for monitoring and should be tightened.
 */
function v6_dkim_dns_records(array $row): array
{
    $domain = v6_dkim_validate_domain((string)($row['domain'] ?? ''));
    $selector = v6_dkim_validate_selector((string)($row['selector'] ?? 'hankosign'));
    $p = v6_dkim_public_key_b64((string)($row['public_key_pem'] ?? ''));
    if ($p === '' || base64_decode($p, true) === false) {
        throw new RuntimeException('Stored DKIM public key is malformed; delete and re-add the sending domain.');
    }
    $dkimValue = 'v=DKIM1; k=rsa; p=' . $p;

    $spfInclude = trim((string)v6_dkim_config('dkim_spf_include', ''));
    $spfValue = $spfInclude !== ''
        ? 'v=spf1 include:' . $spfInclude . ' ~all'
        : 'v=spf1 mx ~all';
    $rua = trim((string)v6_dkim_config('dkim_dmarc_rua', ''));
    if ($rua === '') {
        $rua = 'dmarc@' . $domain;
    }
    $dmarcValue = 'v=DMARC1; p=none; rua=mailto:' . $rua;

    $mk = function (string $name, string $host, string $value, bool $required, string $purpose, string $note): array {
        return [
            'type' => 'TXT',
            'name' => $name,
            'host' => $host,
            'value' => $value,
            'value_chunks' => str_split($value, 255),
            'ttl' => 3600,
            'required' => $required,
            'purpose' => $purpose,
            'note' => $note,
        ];
    };
    return [
        $mk(
            $selector . '._domainkey.' . $domain,
            $selector . '._domainkey',
            $dkimValue,
            true,
            'DKIM public key (required for signing)',
            'The value is longer than 255 characters: most DNS providers split it automatically; '
            . 'if yours does not, enter it as consecutive quoted 255-character strings (value_chunks). '
            . 'Do not add spaces or line breaks inside p=.'
        ),
        $mk(
            $domain,
            '@',
            $spfValue,
            true,
            'SPF (authorises sending servers)',
            $spfInclude !== ''
                ? 'Suggestion only: merge include:' . $spfInclude . ' into your existing SPF record if you already have one -- a domain must have exactly one SPF record. Tighten ~all to -all once every sender is listed.'
                : 'Suggestion only: mx authorises your MX hosts. If mail is sent through an SMTP provider or this web host, replace mx with that provider\'s include: mechanism. '
                . 'Merge into your existing SPF record if you already have one -- a domain must have exactly one SPF record. Tighten ~all to -all once every sender is listed.'
        ),
        $mk(
            '_dmarc.' . $domain,
            '_dmarc',
            $dmarcValue,
            true,
            'DMARC (policy + aggregate reports)',
            'Starts at p=none (monitor only). Make sure ' . $rua . ' can receive mail, review reports for 1-2 weeks, '
            . 'then tighten to p=quarantine and finally p=reject.'
        ),
    ];
}

/* ------------------------------------------------------------------ */
/* DNS verification                                                    */
/* ------------------------------------------------------------------ */

/** Parse a DKIM/DMARC-style tag list ("v=DKIM1; k=rsa; p=..."). */
function v6_dkim_parse_tags(string $value): array
{
    $tags = [];
    foreach (explode(';', $value) as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }
        $eq = strpos($part, '=');
        if ($eq === false) {
            continue;
        }
        $tags[strtolower(trim(substr($part, 0, $eq)))] = trim(substr($part, $eq + 1));
    }
    return $tags;
}

/** Default resolver: system resolver via dns_get_record, TXT strings only. */
function v6_dkim_default_resolver(string $name, string $type): array
{
    if (!function_exists('dns_get_record')) {
        return [];
    }
    $records = @dns_get_record($name, DNS_TXT);
    if (!is_array($records)) {
        return [];
    }
    $out = [];
    foreach ($records as $r) {
        if (!empty($r['entries']) && is_array($r['entries'])) {
            $out[] = implode('', $r['entries']);
        } elseif (isset($r['txt'])) {
            $out[] = (string)$r['txt'];
        }
    }
    return $out;
}

/**
 * Check DKIM/SPF/DMARC in DNS and update flags + status.
 *
 * $resolver: callable(string $name, string $type): string[] of TXT
 * values (tests inject a mock; default uses dns_get_record). Resolver
 * errors are treated as "no records", with a message, never thrown.
 *
 * Status transitions (disabled is sticky and only flags update):
 *   dkim+spf+dmarc ok  -> verified (verified_at set on entry)
 *   dkim ok, spf/dmarc missing -> pending (partial; keep publishing)
 *   dkim missing/wrong -> failed (not terminal: fix DNS, re-verify;
 *                         fresh records may simply not have propagated)
 * SPF check is basic: exactly one v=spf1 record containing at least one
 * authorising mechanism (include/mx/a/ip4/ip6/exists/redirect), plus
 * include:<dkim_spf_include> when that is configured. It does not
 * evaluate whether the actual sending IP passes.
 *
 * Returns [id, domain, status, dkim_ok, spf_ok, dmarc_ok, verified_at,
 * last_checked_at, messages[]].
 */
function v6_dkim_verify_dns(PDO $pdo, int $id, ?callable $resolver = null): array
{
    $row = v6_dkim_get_domain($pdo, $id);
    if ($row === null) {
        throw new DomainException('Sending domain not found: ' . $id);
    }
    $resolver = $resolver ?? 'v6_dkim_default_resolver';
    $domain = (string)$row['domain'];
    $selector = (string)$row['selector'];
    $messages = [];
    $lookup = function (string $name) use ($resolver, &$messages): array {
        try {
            $r = $resolver($name, 'TXT');
            return is_array($r) ? array_values(array_map('strval', $r)) : [];
        } catch (Throwable $ex) {
            $messages[] = 'DNS lookup failed for ' . $name . ': ' . $ex->getMessage();
            return [];
        }
    };

    // DKIM: a TXT at selector._domainkey.domain whose p= matches ours.
    $expectedP = v6_dkim_public_key_b64((string)$row['public_key_pem']);
    $dkimOk = false;
    $dkimName = $selector . '._domainkey.' . $domain;
    $dkimRecords = $lookup($dkimName);
    if ($dkimRecords === []) {
        $messages[] = 'No DKIM TXT record found at ' . $dkimName . ' (not published yet, or still propagating).';
    }
    foreach ($dkimRecords as $txt) {
        $tags = v6_dkim_parse_tags($txt);
        if (!isset($tags['p'])) {
            continue;
        }
        if (isset($tags['v']) && strtoupper($tags['v']) !== 'DKIM1') {
            continue;
        }
        if (isset($tags['k']) && strtolower($tags['k']) !== 'rsa') {
            $messages[] = 'DKIM record at ' . $dkimName . ' declares k=' . $tags['k'] . ', expected rsa.';
            continue;
        }
        $publishedP = preg_replace('/\s+/', '', $tags['p']);
        if ($publishedP === '') {
            $messages[] = 'DKIM record at ' . $dkimName . ' has an empty p= (revoked key).';
            continue;
        }
        if (!hash_equals($expectedP, (string)$publishedP)) {
            $messages[] = 'DKIM record at ' . $dkimName . ' does not match the stored public key (old key published?).';
            continue;
        }
        if (isset($tags['t']) && preg_match('/(^|:)y(:|$)/', strtolower($tags['t']))) {
            $messages[] = 'DKIM record at ' . $dkimName . ' is in testing mode (t=y); verifiers may ignore it. Remove t=y.';
            continue;
        }
        $dkimOk = true;
    }

    // SPF: exactly one v=spf1 record with an authorising mechanism.
    $spfOk = false;
    $spfRecords = array_values(array_filter($lookup($domain), function (string $txt): bool {
        return (bool)preg_match('/^v=spf1(\s|$)/i', trim($txt));
    }));
    if (count($spfRecords) === 0) {
        $messages[] = 'No SPF record found at ' . $domain . '.';
    } elseif (count($spfRecords) > 1) {
        $messages[] = 'Multiple SPF records at ' . $domain . ' (permanent error at receivers); merge them into one.';
    } else {
        $spf = trim($spfRecords[0]);
        $hasMechanism = (bool)preg_match('/(^|\s)[+\-~?]?(include:|mx(\s|:|$)|a(\s|:|$)|ip4:|ip6:|exists:|redirect=)/i', $spf);
        $spfInclude = trim((string)v6_dkim_config('dkim_spf_include', ''));
        if (!$hasMechanism) {
            $messages[] = 'SPF record at ' . $domain . ' authorises no sender (no include/mx/a/ip mechanism).';
        } elseif ($spfInclude !== '' && stripos($spf, 'include:' . $spfInclude) === false) {
            $messages[] = 'SPF record at ' . $domain . ' does not include:' . $spfInclude . ' as configured.';
        } else {
            $spfOk = true;
        }
    }

    // DMARC: v=DMARC1 with a policy at _dmarc.domain.
    $dmarcOk = false;
    $dmarcRecords = $lookup('_dmarc.' . $domain);
    if ($dmarcRecords === []) {
        $messages[] = 'No DMARC record found at _dmarc.' . $domain . '.';
    }
    foreach ($dmarcRecords as $txt) {
        $tags = v6_dkim_parse_tags($txt);
        if (strtoupper($tags['v'] ?? '') === 'DMARC1'
            && in_array(strtolower($tags['p'] ?? ''), ['none', 'quarantine', 'reject'], true)) {
            $dmarcOk = true;
            if (strtolower($tags['p']) === 'none') {
                $messages[] = 'DMARC is at p=none (monitor only); tighten to quarantine/reject after reviewing reports.';
            }
        }
    }
    if (!$dmarcOk && $dmarcRecords !== []) {
        $messages[] = 'DMARC record at _dmarc.' . $domain . ' is not a valid v=DMARC1 policy record.';
    }

    $wasVerified = ($row['status'] ?? '') === 'verified';
    if (($row['status'] ?? '') === 'disabled') {
        $status = 'disabled';
        $messages[] = 'Domain is disabled; flags updated but it will not sign until re-enabled and verified.';
    } elseif ($dkimOk && $spfOk && $dmarcOk) {
        $status = 'verified';
    } elseif ($dkimOk) {
        $status = 'pending';
        $messages[] = 'DKIM is published correctly; SPF and/or DMARC still need attention before this domain can sign.';
    } else {
        $status = 'failed';
    }
    $now = v6_dkim_now();
    $verifiedAt = $row['verified_at'] ?? null;
    if ($status === 'verified' && !$wasVerified) {
        $verifiedAt = $now;
    }
    $pdo->prepare(
        'UPDATE sending_domains SET status=?, spf_ok=?, dmarc_ok=?, dkim_ok=?, verified_at=?, last_checked_at=? WHERE id=?'
    )->execute([$status, $spfOk ? 1 : 0, $dmarcOk ? 1 : 0, $dkimOk ? 1 : 0, $verifiedAt, $now, $id]);

    return [
        'id' => $id,
        'domain' => $domain,
        'status' => $status,
        'dkim_ok' => $dkimOk,
        'spf_ok' => $spfOk,
        'dmarc_ok' => $dmarcOk,
        'verified_at' => $verifiedAt,
        'last_checked_at' => $now,
        'messages' => $messages,
    ];
}

/* ------------------------------------------------------------------ */
/* DKIM signing / local verification (relaxed/relaxed, rsa-sha256)     */
/* ------------------------------------------------------------------ */

/** Relaxed header canonicalisation of one header (no trailing CRLF). */
function v6_dkim_canonicalise_header(string $name, string $value): string
{
    $value = preg_replace("/\r\n(?=[ \t])/", '', $value); // unfold
    $value = preg_replace('/[ \t]+/', ' ', (string)$value);
    return strtolower(trim($name)) . ':' . trim((string)$value);
}

/**
 * Relaxed body canonicalisation (RFC 6376 3.4.4): CRLF line endings,
 * trailing WSP per line ignored, WSP runs compressed to one space,
 * trailing empty lines ignored, single trailing CRLF on a non-empty
 * body, empty body stays empty. The body signed MUST be byte-identical
 * (after this canonicalisation) to the body transmitted.
 */
function v6_dkim_canonicalise_body(string $body): string
{
    $body = str_replace("\r", "\n", str_replace("\r\n", "\n", $body));
    $lines = explode("\n", $body);
    foreach ($lines as $i => $line) {
        $lines[$i] = rtrim((string)preg_replace('/[ \t]+/', ' ', $line), " \t");
    }
    while ($lines !== [] && end($lines) === '') {
        array_pop($lines);
    }
    if ($lines === []) {
        return '';
    }
    return implode("\r\n", $lines) . "\r\n";
}

/** Case-insensitive header lookup in an assoc name=>value array. */
function v6_dkim_header_value(array $headers, string $name): ?string
{
    foreach ($headers as $k => $v) {
        if (strcasecmp((string)$k, $name) === 0) {
            return (string)$v;
        }
    }
    return null;
}

/**
 * Produce a DKIM-Signature header VALUE (single line, no folding; the
 * full header stays well under 998 chars) for the given headers/body.
 * Signs From/To/Subject/Date/MIME-Version/Content-Type -- only those
 * present, in that order; From is mandatory. Header values must be
 * exactly as transmitted (e.g. Subject already MIME-encoded, body
 * already CRLF-normalised by the caller is fine either way).
 */
function v6_dkim_sign_message(array $headers, string $body, array $domainRow, string $privateKeyPem): string
{
    $domain = v6_dkim_validate_domain((string)($domainRow['domain'] ?? ''));
    $selector = v6_dkim_validate_selector((string)($domainRow['selector'] ?? 'hankosign'));
    if (v6_dkim_header_value($headers, 'From') === null) {
        throw new InvalidArgumentException('Cannot DKIM-sign a message with no From header.');
    }
    $signedNames = [];
    $canonical = '';
    foreach (V6_DKIM_SIGNED_HEADERS as $name) {
        $value = v6_dkim_header_value($headers, $name);
        if ($value === null) {
            continue;
        }
        $signedNames[] = strtolower($name);
        $canonical .= v6_dkim_canonicalise_header($name, $value) . "\r\n";
    }
    $bh = base64_encode(hash('sha256', v6_dkim_canonicalise_body($body), true));
    $dkimValue = 'v=1; a=rsa-sha256; c=relaxed/relaxed; d=' . $domain
        . '; s=' . $selector . '; t=' . time()
        . '; h=' . implode(':', $signedNames)
        . '; bh=' . $bh . '; b=';
    $toSign = $canonical . v6_dkim_canonicalise_header('DKIM-Signature', $dkimValue);
    $signature = '';
    if (!openssl_sign($toSign, $signature, $privateKeyPem, OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('DKIM signing failed: ' . (openssl_error_string() ?: 'unknown OpenSSL error'));
    }
    return $dkimValue . base64_encode($signature);
}

/**
 * Local verification of a signed message against a known public key
 * (no DNS). Supports only what v6_dkim_sign_message produces:
 * a=rsa-sha256, c=relaxed/relaxed. Returns false on any malformation,
 * body-hash mismatch, missing/tampered signed header, or bad signature.
 * It does NOT check that d= aligns with the From domain -- the caller
 * (mailer hook) owns alignment.
 */
function v6_dkim_verify_message(array $headersWithDkim, string $body, string $publicKeyPem): bool
{
    try {
        $dkimValue = v6_dkim_header_value($headersWithDkim, 'DKIM-Signature');
        if ($dkimValue === null) {
            return false;
        }
        $tags = v6_dkim_parse_tags($dkimValue);
        if (($tags['v'] ?? '') !== '1'
            || strtolower($tags['a'] ?? '') !== 'rsa-sha256'
            || strtolower(str_replace(' ', '', $tags['c'] ?? '')) !== 'relaxed/relaxed'
            || empty($tags['d']) || empty($tags['s'])
            || empty($tags['h']) || empty($tags['bh']) || empty($tags['b'])) {
            return false;
        }
        $bh = base64_encode(hash('sha256', v6_dkim_canonicalise_body($body), true));
        if (!hash_equals($bh, preg_replace('/\s+/', '', $tags['bh']))) {
            return false;
        }
        $canonical = '';
        foreach (explode(':', $tags['h']) as $name) {
            $name = trim($name);
            if ($name === '') {
                return false;
            }
            $value = v6_dkim_header_value($headersWithDkim, $name);
            // A signed-but-absent header canonicalises as empty, which
            // will not match a signature made over a present header.
            $canonical .= v6_dkim_canonicalise_header($name, $value ?? '') . "\r\n";
        }
        $unsigned = preg_replace('/(^|;)\s*b=[^;]*/', '$1 b=', $dkimValue, 1);
        $canonical .= v6_dkim_canonicalise_header('DKIM-Signature', (string)$unsigned);
        $signature = base64_decode(preg_replace('/\s+/', '', $tags['b']), true);
        if ($signature === false) {
            return false;
        }
        return openssl_verify($canonical, $signature, $publicKeyPem, OPENSSL_ALGO_SHA256) === 1;
    } catch (Throwable $ex) {
        return false;
    }
}

/* ------------------------------------------------------------------ */
/* Mailer hook                                                         */
/* ------------------------------------------------------------------ */

function v6_dkim_domain_from_email(string $email): ?string
{
    $at = strrpos(trim($email), '@');
    if ($at === false) {
        return null;
    }
    try {
        return v6_dkim_validate_domain(substr(trim($email), $at + 1));
    } catch (Throwable $ex) {
        return null;
    }
}

/**
 * Verified row for a From domain: exact match first, then parent
 * domains (From sub.example.com may sign with d=example.com under
 * DMARC relaxed alignment).
 */
function v6_dkim_find_verified(PDO $pdo, string $fromDomain): ?array
{
    v6_dkim_ensure_schema($pdo);
    $labels = explode('.', strtolower(trim($fromDomain, " \t.")));
    while (count($labels) >= 2) {
        $candidate = implode('.', $labels);
        $st = $pdo->prepare("SELECT * FROM sending_domains WHERE domain=? AND status='verified'");
        $st->execute([$candidate]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if ($row !== false) {
            return $row;
        }
        array_shift($labels);
    }
    return null;
}

/**
 * The one call the mailer makes: returns a DKIM-Signature header value
 * to prepend, or null to send without an in-app signature (signing
 * disabled via dkim_enabled=false, no verified domain aligned with the
 * From header, or any error -- logged, never thrown, so mail is never
 * blocked). Brevo API mail does not call this at all: the provider
 * authenticates the domain, so no in-app domain is needed for it.
 * $headers is assoc name=>value exactly as transmitted; $body is the
 * exact body transmitted (CRLF or LF, canonicalisation handles both).
 */
function v6_dkim_sign_outgoing(PDO $pdo, array $headers, string $body): ?string
{
    try {
        if (!v6_dkim_config_bool('dkim_enabled', true)) {
            return null;
        }
        $from = v6_dkim_header_value($headers, 'From');
        if ($from === null) {
            return null;
        }
        // Extract the addr-spec from "Name <a@b>" or a bare address.
        $addr = $from;
        if (preg_match('/<([^>]+)>/', $from, $m)) {
            $addr = $m[1];
        }
        $fromDomain = v6_dkim_domain_from_email($addr);
        if ($fromDomain === null) {
            return null;
        }
        $row = v6_dkim_find_verified($pdo, $fromDomain);
        if ($row === null) {
            return null;
        }
        return v6_dkim_sign_message($headers, $body, $row, v6_dkim_private_key_pem($row));
    } catch (Throwable $ex) {
        error_log('HankoSign DKIM: sending unsigned, ' . $ex->getMessage());
        return null;
    }
}

/* ------------------------------------------------------------------ */
/* Admin UI fragment + POST handler                                    */
/* ------------------------------------------------------------------ */

/**
 * Handle an admin POST (action=add|verify|disable|enable|delete).
 * The route MUST have already done require_admin() + csrf_check();
 * this function only performs the domain operation. Returns a flash
 * message; throws InvalidArgumentException/DomainException/RuntimeException
 * with an operator-readable message on failure.
 */
function v6_dkim_handle_admin_post(PDO $pdo, ?array $post = null): string
{
    $post = $post ?? $_POST;
    $action = (string)($post['action'] ?? '');
    $id = (int)($post['id'] ?? 0);
    switch ($action) {
        case 'add':
            $row = v6_dkim_add_domain(
                $pdo,
                (string)($post['domain'] ?? ''),
                (string)($post['selector'] ?? 'hankosign')
            );
            return 'Sending domain added: ' . $row['domain']
                . '. Publish the DNS records below, wait for propagation, then Verify.';
        case 'verify':
            $r = v6_dkim_verify_dns($pdo, $id);
            $msg = 'Verification for ' . $r['domain'] . ': status ' . $r['status']
                . ' (DKIM ' . ($r['dkim_ok'] ? 'ok' : 'not ok')
                . ', SPF ' . ($r['spf_ok'] ? 'ok' : 'not ok')
                . ', DMARC ' . ($r['dmarc_ok'] ? 'ok' : 'not ok') . ').';
            if ($r['messages'] !== []) {
                $msg .= ' ' . implode(' ', $r['messages']);
            }
            return $msg;
        case 'disable':
            if (!v6_dkim_disable_domain($pdo, $id)) {
                throw new DomainException('Sending domain not found: ' . $id);
            }
            return 'Sending domain disabled; outgoing mail will no longer be signed with it.';
        case 'enable':
            if (!v6_dkim_enable_domain($pdo, $id)) {
                throw new DomainException('Sending domain not found or not disabled: ' . $id);
            }
            return 'Sending domain re-enabled as pending; run Verify before it signs again.';
        case 'delete':
            if (($post['confirm_delete'] ?? '') !== '1') {
                throw new InvalidArgumentException('Tick the confirm box to delete a sending domain (its private key is destroyed).');
            }
            if (!v6_dkim_delete_domain($pdo, $id)) {
                throw new DomainException('Sending domain not found: ' . $id);
            }
            return 'Sending domain deleted. Remove its DKIM TXT record from DNS, or leave it until mail signed with it has aged out (about a week).';
        default:
            throw new InvalidArgumentException('Unknown sending-domain action.');
    }
}

/**
 * Admin page fragment: add-domain form, per-domain status + DNS records
 * with copy buttons, verify/disable/enable/delete actions. All output
 * escaped; private keys are never rendered. Copy uses
 * navigator.clipboard with a textarea fallback; no browser dialogues.
 * Forms POST to index.php?page=sending_domains with csrf_field().
 */
function v6_dkim_admin_html(PDO $pdo): string
{
    $rows = v6_dkim_list_domains($pdo);
    $csrf = function_exists('csrf_field') ? csrf_field() : '';
    $brevo = v6_dkim_brevo_configured();
    $h = '<h1>Sending domains</h1>'
        . '<p>DKIM-sign outgoing mail from your own domain, with SPF and DMARC, so signing '
        . 'invitations are less likely to land in spam. Add the domain used in the mail_from '
        . 'address, publish the DNS records shown, then Verify. '
        . ($brevo
            ? 'Because mail goes through Brevo, this page is optional: Brevo authenticates '
              . 'your domain, and a domain added here would not sign Brevo mail.</p>'
            : 'Mail is signed only while a domain is <strong>verified</strong>; '
              . 'anything else sends without an in-app DKIM signature.</p>')
        . v6_dkim_provider_notice_html();

    if (v6_dkim_resolve_key() === null) {
        if (v6_dkim_config_bool('dkim_allow_plaintext_key', false)) {
            $h .= '<div class="flash">Warning: no dkim_encryption_key is configured and '
                . 'dkim_allow_plaintext_key is on, so DKIM private keys are stored recoverable '
                . 'in the database. Anyone with database read access can sign mail as your domain. '
                . 'Set a key in config.php and re-add domains to fix this.</div>';
        } else {
            $h .= '<div class="flash">No dkim_encryption_key (or totp_encryption_key) is configured, '
                . 'so adding a domain will be refused rather than store a plaintext private key. '
                . ($brevo
                    ? 'You only need this if you want in-app DKIM for SMTP or PHP mail(); '
                      . 'Brevo mail does not need it. '
                    : '')
                . 'Generate one with: php -r "echo base64_encode(random_bytes(32)),PHP_EOL;" '
                . 'and set dkim_encryption_key in config.php.</div>';
        }
    }
    if (!v6_dkim_config_bool('dkim_enabled', true)) {
        $h .= '<div class="flash">In-app DKIM signing is currently disabled (dkim_enabled=false); '
            . 'verified domains will not sign until it is re-enabled.'
            . ($brevo ? ' Brevo mail is unaffected, because Brevo authenticates your domain.' : '')
            . '</div>';
    }

    $h .= '<h2>Add sending domain</h2>'
        . '<form method="post" action="index.php?page=sending_domains">' . $csrf
        . '<input type="hidden" name="action" value="add">'
        . '<label>Domain <input name="domain" required placeholder="example.com" autocomplete="off"></label> '
        . '<label>Selector <input name="selector" value="hankosign" required autocomplete="off"></label> '
        . '<button type="submit">Add domain and generate keys</button></form>'
        . '<p class="muted">Use the domain of your mail_from address. The selector names the DNS '
        . 'record (hankosign._domainkey); pick a different one if that record already exists for '
        . 'another service.</p>';

    if ($rows === []) {
        $h .= $brevo
            ? '<p>No in-app sending domains. That is fine while Brevo sends your mail, '
              . 'because Brevo authenticates your domain.</p>'
            : '<p>No sending domains yet.</p>';
    }
    foreach ($rows as $row) {
        $id = (int)$row['id'];
        $yn = fn($v): string => !empty($v) ? 'ok' : 'not ok';
        $h .= '<h2>' . v6_dkim_e($row['domain']) . '</h2>'
            . '<p>Status: <strong>' . v6_dkim_e($row['status']) . '</strong>'
            . ' &middot; Selector: ' . v6_dkim_e($row['selector'])
            . ' &middot; DKIM ' . $yn($row['dkim_ok'])
            . ' &middot; SPF ' . $yn($row['spf_ok'])
            . ' &middot; DMARC ' . $yn($row['dmarc_ok'])
            . '<br><span class="muted">Added ' . v6_dkim_e($row['created_at']) . ' UTC'
            . ($row['verified_at'] ? ' &middot; Verified ' . v6_dkim_e($row['verified_at']) . ' UTC' : '')
            . ($row['last_checked_at'] ? ' &middot; Last checked ' . v6_dkim_e($row['last_checked_at']) . ' UTC' : '')
            . '</span></p>';
        if (v6_dkim_key_is_plaintext($row)) {
            $h .= '<div class="flash">This domain\'s private key is stored without encryption '
                . '(dkim_allow_plaintext_key). Set dkim_encryption_key, then delete and re-add '
                . 'the domain to store it encrypted.</div>';
        }

        $actionForm = function (string $action, string $label, string $extra = '') use ($csrf, $id): string {
            return '<form method="post" action="index.php?page=sending_domains" style="display:inline">'
                . $csrf . '<input type="hidden" name="action" value="' . v6_dkim_e($action) . '">'
                . '<input type="hidden" name="id" value="' . $id . '">' . $extra
                . '<button type="submit">' . v6_dkim_e($label) . '</button></form> ';
        };
        $h .= '<p>' . $actionForm('verify', 'Verify DNS now');
        if (($row['status'] ?? '') === 'disabled') {
            $h .= $actionForm('enable', 'Re-enable');
        } else {
            $h .= $actionForm('disable', 'Disable signing');
        }
        $h .= $actionForm(
            'delete',
            'Delete domain',
            '<label><input type="checkbox" name="confirm_delete" value="1" required> confirm delete</label> '
        ) . '</p>';

        try {
            $records = v6_dkim_dns_records($row);
        } catch (Throwable $ex) {
            $h .= '<div class="flash">' . v6_dkim_e($ex->getMessage()) . '</div>';
            continue;
        }
        $h .= '<div class="sd-table-wrap"><table><thead><tr><th scope="col">Type</th><th scope="col">Host</th><th scope="col">Value</th><th scope="col"><span class="sd-sr-only">Action</span></th></tr></thead><tbody>';
        foreach ($records as $i => $rec) {
            $fieldId = 'dkim-rec-' . $id . '-' . $i;
            $h .= '<tr><td>' . v6_dkim_e($rec['type']) . '</td>'
                . '<td><code>' . v6_dkim_e($rec['host']) . '</code><br><span class="muted">'
                . v6_dkim_e($rec['name']) . '</span></td>'
                . '<td><strong>' . v6_dkim_e($rec['purpose']) . '</strong><br>'
                . '<textarea id="' . $fieldId . '" readonly rows="3" cols="60">'
                . v6_dkim_e($rec['value']) . '</textarea><br>'
                . '<span class="muted">' . v6_dkim_e($rec['note']) . '</span></td>'
                . '<td><button type="button" data-dkim-copy="' . $fieldId . '">Copy value</button></td></tr>';
        }
        $h .= '</tbody></table></div>';
    }

    $h .= '<script>(function(){'
        . 'document.querySelectorAll("[data-dkim-copy]").forEach(function(btn){'
        . 'btn.addEventListener("click",function(){'
        . 'var el=document.getElementById(btn.getAttribute("data-dkim-copy"));'
        . 'if(!el)return;'
        . 'function done(){var old=btn.textContent;btn.textContent="Copied";'
        . 'setTimeout(function(){btn.textContent=old;},1500);}'
        . 'if(navigator.clipboard&&navigator.clipboard.writeText){'
        . 'navigator.clipboard.writeText(el.value).then(done,function(){el.select();'
        . 'try{document.execCommand("copy");done();}catch(e){}});'
        . '}else{el.select();try{document.execCommand("copy");done();}catch(e){}}'
        . '});});})();</script>';
    return $h;
}
