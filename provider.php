<?php
declare(strict_types=1);

/**
 * provider.php — config-gated signing-provider interface for HankoSign (PHP port).
 *
 * Design source (read, not copied wholesale):
 *   research/hankosign/src/lib/provider-signing.ts        (session lifecycle)
 *   research/hankosign/src/lib/services/signing-providers.ts (eID Easy / CSC)
 *   research/hankosign/db/migrations/20261116090000_signer_signatures.sql
 *
 * What this file IS
 *   A self-contained interface the coordinator can wire into app-v3:
 *   start a provider session -> redirect the signer -> handle the return
 *   callback -> verify it -> hand back a signature *reference/evidence* array
 *   that can be embedded in the audit trail and the audit certificate.
 *
 * What this file is NOT
 *   - It does not create qualified signatures. Only a QTSP issuing a
 *     qualified certificate in the signer's own name, held in a QSCD/HSM
 *     after identity proofing, can do that (see README.md). Code cannot
 *     self-create qualified status.
 *   - It does not prepare/fill PDF signature revisions or assemble/validate
 *     a CMS/PAdES signature. The original does that in pdf-revision.ts /
 *     signer-cms.ts (checkSignerSignature, certificateMatchesName,
 *     fillSignature). In PHP that step is an explicit stub boundary:
 *     `cms_b64` / `raw_signature_b64` are returned for the coordinator's
 *     PDF layer, and `qualified` is only ever copied from provider evidence
 *     after that validation — never asserted here. Mock mode always
 *     reports qualified=false.
 *   - Live eID Easy / CSC calls are UNTESTED without a provider account.
 *     Endpoint shapes below mirror the original source; they have not been
 *     exercised against a real QTSP from this code.
 *
 * Lifecycle (mirrors provider-signing.ts)
 *   1. start(): caller has validated the signer's submission and prepared
 *      the exact bytes to be signed; only their SHA-256 `content_digest`
 *      (hex) is given to the provider. A session row is created
 *      (state=pending, 30-minute expiry, random 24-byte state id), any
 *      earlier pending session for the same signer is failed, and the
 *      caller redirects the browser to `redirect_url`.
 *   2. handle_return(): provider sends the signer back to
 *      {app_url}/index.php?page=provider_return&state=<id>[&code=..|&error=..]
 *      (original path: /api/signing/provider/return). The session is
 *      claimed pending->signing before the provider is asked anything, so
 *      a one-time code is used once and a racing/replayed return changes
 *      nothing. Result is either another redirect (CSC step 2), a
 *      completed signature reference, or a ProviderSigningException with
 *      problem in {cancelled, expired, failed, name}.
 *   3. Replaying a completed return is idempotent: it returns the stored
 *      completed reference and changes nothing (secrets already cleared).
 *
 * Config (all optional; feature is OFF unless enabled + provider set)
 *   [
 *     'enabled'        => false,              // master gate
 *     'provider'       => 'mock'|'eideasy'|'csc'|null,
 *     'app_url'        => 'https://example.com/sign', // public base, no slash
 *     'return_path'    => '/index.php?page=provider_return',
 *     'session_secret' => 'long random',      // HMAC key for mock codes;
 *                                             // coordinator should also use
 *                                             // it to encrypt secret_data
 *     'session_seconds'=> 1800,               // original SESSION_SECONDS
 *     'eideasy' => ['api_url'=>'https://id.eideasy.com',
 *                   'client_id'=>'', 'secret'=>''],
 *     'csc'     => ['api_url'=>'', 'oauth_url'=>null, // default {api}/oauth2
 *                   'client_id'=>'', 'client_secret'=>'',
 *                   'name'=>'your trust service provider'],
 *   ]
 * Env equivalents (original names): SIGNING_PROVIDER, EIDEASY_CLIENT_ID,
 * EIDEASY_SECRET, EIDEASY_API_URL, CSC_API_URL, CSC_CLIENT_ID,
 * CSC_CLIENT_SECRET, CSC_PROVIDER_NAME, CSC_OAUTH_URL, APP_URL.
 * Mock is selected only explicitly ('provider'=>'mock' or
 * HANKOSIGN_PROVIDER_MOCK=1) and must never be enabled in production.
 *
 * Storage: ProviderSessionStore is injected. In-memory (tests) and a
 * JSON-file store (demo/shared hosting) are provided; production wiring
 * should use the provider_signing_sessions table (DDL in
 * provider_sessions_ddl()) with secret_data encrypted at rest, exactly as
 * the original encrypts {providerData, submission, token}.
 */

final class ProviderSigningException extends RuntimeException
{
    /** @var string cancelled|expired|failed|name|disabled|already_claimed */
    public string $problem;
    public function __construct(string $message, string $problem = 'failed')
    {
        parent::__construct($message);
        $this->problem = $problem;
    }
}

interface ProviderSessionStore
{
    public function put(array $session): void;
    public function get(string $id): ?array;
    /** Atomically move $id from $from to $to (merging $patch); true if won. */
    public function transition(string $id, string $from, string $to, array $patch = []): bool;
    /** Fail every pending session for a signer except $exceptId. Returns count. */
    public function failPendingForSigner(string $signerId, string $exceptId): int;
}

final class InMemoryProviderSessionStore implements ProviderSessionStore
{
    private array $rows = [];
    public function put(array $s): void { $this->rows[$s['id']] = $s; }
    public function get(string $id): ?array { return $this->rows[$id] ?? null; }
    public function transition(string $id, string $from, string $to, array $patch = []): bool
    {
        if (!isset($this->rows[$id]) || $this->rows[$id]['state'] !== $from) return false;
        $this->rows[$id] = array_merge($this->rows[$id], $patch, ['state' => $to]);
        return true;
    }
    public function failPendingForSigner(string $signerId, string $exceptId): int
    {
        $n = 0;
        foreach ($this->rows as $id => $r) {
            if ($id !== $exceptId && $r['signer_id'] === $signerId && $r['state'] === 'pending') {
                $this->rows[$id]['state'] = 'failed';
                $this->rows[$id]['secret_data'] = [];
                $n++;
            }
        }
        return $n;
    }
}

/** Demo store: one JSON file. Every read-modify-write holds one lock
 *  across load+save (transition must be atomic or a replayed return can
 *  claim the session twice); file is 0600 because secret_data lives in it.
 *  Not for multi-server installs. */
final class FileProviderSessionStore implements ProviderSessionStore
{
    public function __construct(private string $path) {}
    private function locked(callable $fn): mixed
    {
        $lock = fopen($this->path . '.lock', 'c');
        if ($lock === false) throw new RuntimeException('provider session store not writable');
        try {
            flock($lock, LOCK_EX);
            $rows = [];
            if (is_file($this->path)) {
                $d = json_decode((string)file_get_contents($this->path), true);
                $rows = is_array($d) ? $d : [];
            }
            [$result, $dirty] = $fn($rows);
            if ($dirty) {
                $tmp = $this->path . '.' . bin2hex(random_bytes(6)) . '.tmp';
                $fp = fopen($tmp, 'x');
                if ($fp === false) throw new RuntimeException('provider session store not writable');
                fwrite($fp, (string)json_encode($rows, JSON_PRETTY_PRINT));
                fclose($fp);
                @chmod($tmp, 0600);
                rename($tmp, $this->path);
                @chmod($this->path, 0600);
            }
            return $result;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
    public function put(array $s): void
    {
        $this->locked(static function (array &$r) use ($s) { $r[$s['id']] = $s; return [null, true]; });
    }
    public function get(string $id): ?array
    {
        return $this->locked(static fn(array &$r) => [$r[$id] ?? null, false]);
    }
    public function transition(string $id, string $from, string $to, array $patch = []): bool
    {
        return $this->locked(static function (array &$r) use ($id, $from, $to, $patch) {
            if (!isset($r[$id]) || $r[$id]['state'] !== $from) return [false, false];
            $r[$id] = array_merge($r[$id], $patch, ['state' => $to]);
            return [true, true];
        });
    }
    public function failPendingForSigner(string $signerId, string $exceptId): int
    {
        return $this->locked(static function (array &$r) use ($signerId, $exceptId) {
            $n = 0;
            foreach ($r as $id => $row) {
                if ($id !== $exceptId && $row['signer_id'] === $signerId && $row['state'] === 'pending') {
                    $r[$id]['state'] = 'failed'; $r[$id]['secret_data'] = []; $n++;
                }
            }
            return [$n, $n > 0];
        });
    }
}

/** DDL the coordinator adds to app-v3 init_schema (SQLite/MySQL variants). */
function provider_sessions_ddl(bool $mysql): string
{
    $id = $mysql ? 'VARCHAR(64) PRIMARY KEY' : 'TEXT PRIMARY KEY';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    // Mirrors 20261116090000_signer_signatures.sql; envelope/signer ids are
    // INT in app-v3 (TEXT in the original). secret_data MUST be encrypted
    // by the coordinator before insert and cleared on completion/failure.
    return "CREATE TABLE IF NOT EXISTS provider_signing_sessions ("
        . "id $id, envelope_id INT NOT NULL, signer_id INT NOT NULL,"
        . " provider VARCHAR(32) NOT NULL, level VARCHAR(16) NOT NULL,"
        . " state VARCHAR(16) NOT NULL DEFAULT 'pending',"
        . " base_sha256 VARCHAR(64) NULL, revision_key VARCHAR(512) NULL,"
        . " content_digest VARCHAR(64) NOT NULL, secret_data TEXT NOT NULL,"
        . " evidence_json TEXT NULL, submitted_at INT NOT NULL,"
        . " created_at INT NOT NULL, expires_at INT NOT NULL,"
        . " completed_at INT NULL)$eng";
    // Plus on envelopes: signature_level VARCHAR(16) DEFAULT 'simple',
    // signature_provider VARCHAR(32) NULL, revision_key, revision_sha256,
    // with CHECK (signature_level='simple') = (signature_provider IS NULL).
}

function provider_config_from_env(array $env): array
{
    $get = static fn(string $k) => isset($env[$k]) && $env[$k] !== '' ? $env[$k] : null;
    $provider = $get('SIGNING_PROVIDER');
    $explicit = $provider !== null;
    if ($explicit && in_array(strtolower((string)$provider), ['none', 'off', 'disabled', 'false', '0'], true)) {
        $provider = null; // explicitly off: leftover credentials must not re-enable
    }
    if (!$explicit && $get('EIDEASY_CLIENT_ID') && $get('EIDEASY_SECRET')) $provider = 'eideasy';
    if (!$explicit && $provider === null && $get('CSC_API_URL') && $get('CSC_CLIENT_ID') && $get('CSC_CLIENT_SECRET')) $provider = 'csc';
    if (!$explicit && ($env['HANKOSIGN_PROVIDER_MOCK'] ?? '') === '1') $provider = 'mock';
    return [
        'enabled' => $provider !== null,
        'provider' => $provider !== null ? strtolower((string)$provider) : null,
        'app_url' => $get('APP_URL'),
        'session_secret' => $get('HANKOSIGN_PROVIDER_SESSION_SECRET'),
        'eideasy' => ['api_url' => $get('EIDEASY_API_URL') ?? 'https://id.eideasy.com',
                      'client_id' => $get('EIDEASY_CLIENT_ID'), 'secret' => $get('EIDEASY_SECRET')],
        'csc' => ['api_url' => $get('CSC_API_URL'), 'oauth_url' => $get('CSC_OAUTH_URL'),
                  'client_id' => $get('CSC_CLIENT_ID'), 'client_secret' => $get('CSC_CLIENT_SECRET'),
                  'name' => $get('CSC_PROVIDER_NAME') ?? 'your trust service provider'],
    ];
}

final class SigningProvider
{
    private array $cfg;
    private ProviderSessionStore $store;
    /** @var callable(string,string,array,array):array HTTP JSON transport (injectable for tests) */
    private $transport;
    /** @var callable():int */
    private $clock;

    public function __construct(array $config, ProviderSessionStore $store, ?callable $transport = null, ?callable $clock = null)
    {
        $this->cfg = array_merge([
            'enabled' => false, 'provider' => null, 'app_url' => null,
            'return_path' => '/index.php?page=provider_return',
            'session_secret' => null, 'session_seconds' => 1800,
            'eideasy' => [], 'csc' => [],
        ], $config);
        $this->store = $store;
        $this->transport = $transport ?? [$this, 'curlJson'];
        $this->clock = $clock ?? static fn() => time();
    }

    public function isEnabled(): bool
    {
        return !empty($this->cfg['enabled'])
            && in_array($this->cfg['provider'], ['mock', 'eideasy', 'csc'], true);
    }
    public function providerId(): ?string { return $this->cfg['provider']; }
    public function providerName(): string
    {
        return match ($this->cfg['provider']) {
            'eideasy' => 'eID Easy',
            'csc' => (string)($this->cfg['csc']['name'] ?? 'your trust service provider'),
            'mock' => 'Mock provider (test only — not a trust service)',
            default => 'none',
        };
    }
    private function returnUrl(): string
    {
        if (empty($this->cfg['app_url'])) {
            throw new ProviderSigningException(
                "Signing with a provider needs the install's public address (app_url).", 'failed');
        }
        self::assertProviderUrl((string)$this->cfg['app_url'], 'app_url');
        $path = (string)$this->cfg['return_path'];
        // Local path only: '//evil.example/...' or a backslash/control
        // variant must not turn the return URL into an open redirect
        // carrying state/code.
        if (!str_starts_with($path, '/') || str_starts_with($path, '//')
            || preg_match('/[\\\s\x00-\x1f\x7f#]/', $path)) {
            throw new ProviderSigningException('return_path must be a local path.', 'failed');
        }
        return rtrim((string)$this->cfg['app_url'], '/') . $path;
    }

    /** https, or http only to loopback (local tests). No credentials/fragment.
     *  Admin-configured URLs, but a typo'd http/file/internal URL must not
     *  receive client secrets or bearer tokens (SSRF/credential leak). */
    private static function assertProviderUrl(string $url, string $what): void
    {
        if (preg_match('/[\s\x00-\x1f\x7f]/', $url)) {
            throw new ProviderSigningException("$what contains invalid characters.", 'disabled');
        }
        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        if ($host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new ProviderSigningException("$what is malformed or carries credentials/fragment.", 'disabled');
        }
        $loopback = in_array($host, ['localhost', '127.0.0.1', '::1'], true)
            || str_starts_with($host, '127.');
        if ($scheme === 'https' || ($scheme === 'http' && $loopback)) {
            return;
        }
        throw new ProviderSigningException("$what must be https (http only for loopback tests).", 'disabled');
    }
    private function requireEnabled(): void
    {
        if (!$this->isEnabled()) {
            throw new ProviderSigningException('No signing provider is configured.', 'disabled');
        }
        if ($this->cfg['provider'] === 'eideasy'
            && (empty($this->cfg['eideasy']['client_id']) || empty($this->cfg['eideasy']['secret']))) {
            throw new ProviderSigningException('eID Easy client_id/secret not configured.', 'disabled');
        }
        if ($this->cfg['provider'] === 'csc'
            && (empty($this->cfg['csc']['api_url']) || empty($this->cfg['csc']['client_id'])
                || empty($this->cfg['csc']['client_secret']))) {
            throw new ProviderSigningException('CSC api_url/client_id/client_secret not configured.', 'disabled');
        }
        if ($this->cfg['provider'] === 'mock') {
            $secret = (string)($this->cfg['session_secret'] ?? '');
            if (strlen($secret) < 12 || in_array(strtolower($secret),
                    ['change-me', 'changeme', 'secret', 'password', 'test-secret'], true)) {
                throw new ProviderSigningException(
                    'Mock provider needs a session_secret of at least 12 characters (not a placeholder).', 'disabled');
            }
        }
        // Validate every URL that will receive secrets/tokens or the
        // signer's browser, before any of them is used.
        if (!empty($this->cfg['app_url'])) {
            self::assertProviderUrl((string)$this->cfg['app_url'], 'app_url');
        }
        if ($this->cfg['provider'] === 'eideasy') {
            self::assertProviderUrl($this->eidEasyBase(), 'eideasy api_url');
        }
        if ($this->cfg['provider'] === 'csc') {
            self::assertProviderUrl($this->cscApi(), 'csc api_url');
            self::assertProviderUrl($this->cscOauth(), 'csc oauth_url');
        }
    }

    /**
     * Start a session. Required input: envelope_id, signer_id, signer_name,
     * signer_email, level ('advanced'|'qualified'), content_digest (64-hex
     * SHA-256 of the exact bytes the signature will cover), document_name.
     * Optional: language, base_sha256, revision_key, submission (opaque,
     * stored in secret_data for the coordinator to replay on completion).
     * Returns ['session_id','redirect_url','expires_at','provider','level'].
     */
    public function start(array $input): array
    {
        $this->requireEnabled();
        $level = $input['level'] ?? null;
        if (!in_array($level, ['advanced', 'qualified'], true)) {
            throw new ProviderSigningException("level must be 'advanced' or 'qualified'", 'failed');
        }
        $digest = strtolower((string)($input['content_digest'] ?? ''));
        if (!preg_match('/^[0-9a-f]{64}$/', $digest)) {
            throw new ProviderSigningException('content_digest must be SHA-256 hex', 'failed');
        }
        foreach (['envelope_id', 'signer_id', 'signer_name', 'signer_email'] as $k) {
            if (empty($input[$k]) || !is_scalar($input[$k])) throw new ProviderSigningException("missing $k", 'failed');
        }
        if (!filter_var(trim((string)$input['signer_email']), FILTER_VALIDATE_EMAIL)
            || strlen(trim((string)$input['signer_name'])) < 2
            || strlen((string)$input['signer_name']) > 255) {
            throw new ProviderSigningException('signer_name/signer_email is invalid.', 'failed');
        }
        $sessionSeconds = max(60, min(3600, (int)$this->cfg['session_seconds']));
        $returnUrl = $this->returnUrl();
        $sessionId = rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '=');
        $now = ($this->clock)();

        // Provider step first (original deletes the prepared revision if the
        // provider refuses); only then persist the pending session.
        $step = match ($this->cfg['provider']) {
            'mock' => $this->mockStart($sessionId, $digest, $returnUrl),
            'eideasy' => $this->eidEasyStart($input, $digest, $returnUrl, $sessionId),
            'csc' => $this->cscStart($level, $returnUrl, $sessionId),
            default => throw new ProviderSigningException('Unknown provider', 'failed'),
        };

        $this->store->put([
            'id' => $sessionId,
            'envelope_id' => (string)$input['envelope_id'],
            'signer_id' => (string)$input['signer_id'],
            'signer_name' => (string)$input['signer_name'],
            'provider' => $this->cfg['provider'],
            'level' => $level,
            'state' => 'pending',
            'base_sha256' => $input['base_sha256'] ?? null,
            'revision_key' => $input['revision_key'] ?? null,
            'content_digest' => $digest,
            'secret_data' => ['provider' => $step['data'], 'submission' => $input['submission'] ?? null],
            'evidence' => null,
            'submitted_at' => $now, 'created_at' => $now,
            'expires_at' => $now + $sessionSeconds,
            'completed_at' => null,
        ]);
        // Only one trip to the provider at a time (original behaviour).
        $this->store->failPendingForSigner((string)$input['signer_id'], $sessionId);

        return ['session_id' => $sessionId, 'redirect_url' => $step['redirect_url'],
                'expires_at' => $now + $sessionSeconds,
                'provider' => $this->cfg['provider'], 'level' => $level];
    }

    /**
     * Handle the provider return callback. $query is $_GET from the return
     * URL. Returns one of:
     *   ['kind'=>'redirect','redirect_url'=>..., 'session_id'=>...]  (CSC step 2)
     *   ['kind'=>'completed','evidence'=>[...], 'session_id'=>...,
     *    'submission'=>mixed, 'replayed'=>bool]
     * Throws ProviderSigningException (problem cancelled|expired|failed|name)
     * on any invalid/expired/cancelled callback; the session is failed and
     * its secret_data cleared, except for unknown-state / already-claimed /
     * completed-replay, which change nothing.
     */
    public function handleReturn(array $query): array
    {
        // Config-gated means off on the return path too, not just start():
        // a session created before the provider was disabled (or switched,
        // e.g. mock -> real QTSP) must not complete under the new config.
        $this->requireEnabled();
        $state = isset($query['state']) && is_string($query['state']) ? $query['state'] : '';
        if ($state === '' || strlen($state) > 128) {
            throw new ProviderSigningException('This signing session is not known here.', 'expired');
        }
        $session = $this->store->get($state);
        if ($session === null) {
            throw new ProviderSigningException('This signing session is not known here.', 'expired');
        }
        if (($session['provider'] ?? null) !== $this->cfg['provider']) {
            throw new ProviderSigningException(
                'This signing session belongs to a provider that is no longer configured.', 'disabled');
        }
        if ($session['state'] === 'completed') {
            return ['kind' => 'completed', 'session_id' => $state, 'replayed' => true,
                    'evidence' => $session['evidence'], 'submission' => null];
        }
        if ($session['state'] === 'signing') {
            throw new ProviderSigningException('This signing session is already being completed.', 'already_claimed');
        }
        if ($session['state'] !== 'pending' || (int)($session['expires_at'] ?? 0) <= ($this->clock)()) {
            $this->store->transition($state, 'pending', 'failed', ['secret_data' => []]);
            throw new ProviderSigningException('This signing session has ended.', 'expired');
        }
        // Claim before asking the provider anything: one-time code used once.
        if (!$this->store->transition($state, 'pending', 'signing')) {
            $latest = $this->store->get($state);
            if (($latest['state'] ?? null) === 'completed') {
                return ['kind' => 'completed', 'session_id' => $state, 'replayed' => true,
                        'evidence' => $latest['evidence'], 'submission' => null];
            }
            throw new ProviderSigningException('This signing session is already being completed.', 'already_claimed');
        }
        try {
            if (!empty($query['error'])) {
                $rawDesc = $query['error_description'] ?? $query['error'];
                $desc = substr(is_scalar($rawDesc) ? (string)$rawDesc : 'error', 0, 200);
                throw new ProviderSigningException(
                    "Signing at {$this->providerName()} did not finish ($desc).", 'cancelled');
            }
            $data = $session['secret_data']['provider'] ?? [];
            $step = match ($session['provider']) {
                'mock' => $this->mockResume($session, $query),
                'eideasy' => $this->eidEasyResume($data),
                'csc' => $this->cscResume($session, $data, $query),
                default => throw new ProviderSigningException('Unknown provider.', 'failed'),
            };
            if ($step['kind'] === 'redirect') {
                $secret = $session['secret_data'];
                $secret['provider'] = $step['data'];
                $this->store->transition($state, 'signing', 'pending', ['secret_data' => $secret]);
                return ['kind' => 'redirect', 'session_id' => $state,
                        'redirect_url' => $step['redirect_url']];
            }
            $evidence = $this->buildEvidence($session, $step);
            if ($session['provider'] !== 'mock') {
                // Never hand back a completed signature without provider
                // evidence a CMS layer can validate, and never skip the
                // name check just because no subject was extracted: the
                // eID/CSC steps do not parse certificates yet, so until
                // the coordinator supplies certificate_subject from the
                // CMS/chain this fails closed instead of completing an
                // envelope on an unverified name.
                $hasEvidence = ($session['provider'] === 'eideasy'
                        && self::isBase64Evidence($evidence['cms_b64'] ?? null))
                    || ($session['provider'] === 'csc'
                        && self::isBase64Evidence($evidence['raw_signature_b64'] ?? null)
                        && self::isBase64EvidenceList($evidence['certificates_b64'] ?? null));
                if (!$hasEvidence) {
                    throw new ProviderSigningException(
                        'Provider returned no usable signature evidence; refusing to complete.', 'failed');
                }
                if (empty($evidence['certificate_subject'])) {
                    throw new ProviderSigningException(
                        'Provider certificate subject was not extracted; refusing to complete without a name check.', 'name');
                }
            }
            // Certificate must be in the invited signer's name (original:
            // certificateMatchesName).
            if (!empty($evidence['certificate_subject'])
                && !$this->nameMatches((string)$evidence['certificate_subject'], (string)($session['signer_name'] ?? ''))) {
                throw new ProviderSigningException(
                    "The certificate is in the name of {$evidence['certificate_subject']}, not {$session['signer_name']}, who this document was sent to.",
                    'name');
            }
            $submission = $session['secret_data']['submission'] ?? null;
            $this->store->transition($state, 'signing', 'completed', [
                'secret_data' => [], 'evidence' => $evidence,
                'completed_at' => ($this->clock)(),
            ]);
            return ['kind' => 'completed', 'session_id' => $state, 'replayed' => false,
                    'evidence' => $evidence, 'submission' => $submission];
        } catch (ProviderSigningException $e) {
            $this->store->transition($state, 'signing', 'failed', ['secret_data' => []]);
            throw $e;
        } catch (Throwable $e) {
            $this->store->transition($state, 'signing', 'failed', ['secret_data' => []]);
            throw new ProviderSigningException('Signing failed: ' . $e->getMessage(), 'failed');
        }
    }

    private function buildEvidence(array $session, array $step): array
    {
        // Field names mirror provider-signing.ts submitSigningForToken evidence.
        return [
            'provider' => $this->providerName(),
            'provider_id' => $session['provider'],
            'session_id' => $session['id'],
            'level_requested' => $session['level'] ?? null,
            // NEVER asserted here: set true only by CMS validation proving a
            // qualified certificate on a QSCD (signer-cms.ts). Mock = false.
            'qualified' => false,
            'qualified_verified_by_cms' => false,
            'method' => $step['method'] ?? null,
            'reference' => $step['reference'] ?? $session['id'],
            'content_digest' => $session['content_digest'],
            'certificate_subject' => $step['certificate_subject'] ?? null,
            'certificate_issuer' => $step['certificate_issuer'] ?? null,
            'certificate_serial_number' => $step['certificate_serial_number'] ?? null,
            'certificate_valid_to' => $step['certificate_valid_to'] ?? null,
            'timestamped' => (bool)($step['timestamped'] ?? false),
            'cms_b64' => $step['cms_b64'] ?? null,               // eID Easy CAdES
            'raw_signature_b64' => $step['raw_signature_b64'] ?? null, // CSC signHash
            'certificates_b64' => $step['certificates_b64'] ?? null,   // CSC chain
            'signed_at' => ($this->clock)(),
        ];
    }

    private function nameMatches(string $subject, string $signerName): bool
    {
        // Exact match only. Substring matching let signer "Ann Lee" match
        // certificate "Joann Leech" and "Jane Smith" match "Jane Smith Jr";
        // an empty signer name matched everything.
        $norm = static fn(string $s) => trim((string)preg_replace('/\s+/', ' ',
            mb_strtolower(trim($s, " \t\r\n\0\x0B\"'"))));
        $b = $norm($signerName);
        if ($b === '') {
            return false;
        }
        $candidates = [$norm($subject)];
        if (preg_match('/(?:^|,)\s*CN\s*=\s*([^,]+)/i', $subject, $m)) {
            $candidates[] = $norm($m[1]);
        }
        return in_array($b, $candidates, true);
    }

    private static function isBase64Evidence(mixed $value): bool
    {
        return is_string($value) && strlen($value) >= 16
            && base64_decode($value, true) !== false;
    }

    private static function isBase64EvidenceList(mixed $value): bool
    {
        if (!is_array($value) || $value === []) {
            return false;
        }
        foreach ($value as $item) {
            if (!self::isBase64Evidence($item)) {
                return false;
            }
        }
        return true;
    }

    // --- Mock provider (tests only) -------------------------------------
    // Redirects straight back to the return URL with an HMAC code bound to
    // state+digest. Proves the flow/state machine; proves nothing legally.
    private function mockCode(string $state, string $digest): string
    {
        return hash_hmac('sha256', "mock|$state|$digest", (string)$this->cfg['session_secret']);
    }
    private function mockStart(string $state, string $digest, string $returnUrl): array
    {
        $sep = str_contains($returnUrl, '?') ? '&' : '?';
        $url = $returnUrl . $sep . http_build_query([
            'state' => $state, 'mock' => '1', 'code' => $this->mockCode($state, $digest)]);
        return ['data' => ['mock' => true], 'redirect_url' => $url];
    }
    private function mockResume(array $session, array $query): array
    {
        $code = isset($query['code']) && is_string($query['code']) ? $query['code'] : '';
        if ($code === '' || !hash_equals($this->mockCode($session['id'], $session['content_digest']), $code)) {
            throw new ProviderSigningException('Mock provider callback verification failed.', 'failed');
        }
        return ['kind' => 'signed', 'method' => 'mock',
                'reference' => 'mock-' . substr($session['id'], 0, 12),
                'certificate_subject' => $session['signer_name'],
                'certificate_issuer' => 'Mock provider (test only)',
                'cms_b64' => null];
    }

    // --- eID Easy (one redirect) ----------------------------------------
    // POST {api}/api/signatures/prepare-files-for-signing
    //   {client_id, secret, container_type:'cades', noemails:true,
    //    signature_redirect: returnUrl?state=.., files:[{fileContent:
    //    base64(digest bytes), fileName, mimeType:'application/pdf'}]}
    //   -> {doc_id}; signer goes to
    //   {api}/sign_contract_external?client_id=..&doc_id=..[&lang=xx]
    // Return: POST {api}/api/signatures/download-signed-file
    //   {client_id, secret, doc_id, verify_baseline:true}
    //   -> {status:'OK', signed_file_contents: base64 CAdES CMS,
    //       signing_method}. Anything but OK = no usable signature.
    private function eidEasyBase(): string
    {
        return rtrim((string)($this->cfg['eideasy']['api_url'] ?? 'https://id.eideasy.com'), '/');
    }
    private function eidEasyStart(array $input, string $digest, string $returnUrl, string $state): array
    {
        $sep = str_contains($returnUrl, '?') ? '&' : '?';
        $name = preg_replace('/[^\p{L}\p{N} ._-]/u', '', (string)($input['document_name'] ?? 'document'));
        $name = substr(trim((string)$name), 0, 80) ?: 'document';
        $prepared = ($this->transport)('POST', $this->eidEasyBase() . '/api/signatures/prepare-files-for-signing', [
            'client_id' => $this->cfg['eideasy']['client_id'],
            'secret' => $this->cfg['eideasy']['secret'],
            'container_type' => 'cades',
            'noemails' => true,
            'signature_redirect' => $returnUrl . $sep . 'state=' . urlencode($state),
            'files' => [[
                'fileContent' => base64_encode(hex2bin($digest)),
                'fileName' => $name . '.pdf',
                'mimeType' => 'application/pdf',
            ]],
        ], []);
        if (empty($prepared['doc_id']) || !is_scalar($prepared['doc_id'])) {
            throw new ProviderSigningException('eID Easy did not accept the document.', 'failed');
        }
        $params = ['client_id' => $this->cfg['eideasy']['client_id'], 'doc_id' => $prepared['doc_id']];
        if (!empty($input['language'])) $params['lang'] = substr((string)$input['language'], 0, 2);
        return ['data' => ['doc_id' => $prepared['doc_id']],
                'redirect_url' => $this->eidEasyBase() . '/sign_contract_external?' . http_build_query($params)];
    }
    private function eidEasyResume(array $data): array
    {
        if (empty($data['doc_id']) || !is_scalar($data['doc_id'])) {
            throw new ProviderSigningException('The eID Easy document is missing.', 'failed');
        }
        $r = ($this->transport)('POST', $this->eidEasyBase() . '/api/signatures/download-signed-file', [
            'client_id' => $this->cfg['eideasy']['client_id'],
            'secret' => $this->cfg['eideasy']['secret'],
            'doc_id' => $data['doc_id'],
            'verify_baseline' => true,
        ], []);
        if (($r['status'] ?? null) !== 'OK' || empty($r['signed_file_contents'])
            || !is_string($r['signed_file_contents'])) {
            throw new ProviderSigningException(
                'eID Easy has no signature for this document. The signer may have cancelled.', 'failed');
        }
        return ['kind' => 'signed',
                'method' => isset($r['signing_method']) && is_scalar($r['signing_method']) ? (string)$r['signing_method'] : null,
                'reference' => (string)$data['doc_id'], 'cms_b64' => $r['signed_file_contents']];
    }

    // --- CSC API v2 (two sign-ins, PKCE) --------------------------------
    // 1. GET {oauth}/authorize?response_type=code&scope=service&state=..
    //      &redirect_uri=returnUrl&code_challenge=S256(verifier)
    //    Return code -> POST {oauth}/token (authorization_code + verifier)
    //    -> POST {api}/credentials/list {} (Bearer)
    //    -> POST {api}/credentials/info {credentialID, certInfo:true,
    //         certificates:'chain'}; pick first valid/enabled credential
    //         whose cert meets the level (qualified check = CMS layer stub).
    // 2. GET {oauth}/authorize?scope=credential&credentialID=..&hashes=
    //      base64url(sha256(signedAttributes))&hashAlgorithmOID=2.16.840.1.101.3.4.2.1
    //      &numSignatures=1&state=.. (fresh PKCE)
    //    Return code -> token -> POST {api}/signatures/signHash
    //      {credentialID, hashes:[base64(hash)], hashAlgorithmOID,
    //       signAlgo: rsaEncryption|ecdsa-with-SHA256, operationMode:'S'}
    //      -> {signatures:[base64 raw signature]}
    //    Original then assembles CMS from signedAttributes+chain+signature
    //    (signer-cms.ts assembleSignedData). PHP stub returns the raw
    //    signature + chain; signedAttributes construction is also stubbed
    //    (hash of content_digest) and MUST be replaced by real CMS
    //    SignedAttributes before any live use. See README.md.
    private function cscApi(): string { return rtrim((string)$this->cfg['csc']['api_url'], '/'); }
    private function cscOauth(): string
    {
        return rtrim((string)($this->cfg['csc']['oauth_url'] ?? $this->cscApi() . '/oauth2'), '/');
    }
    private static function b64url(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }
    private function pkce(): array
    {
        $verifier = self::b64url(random_bytes(32));
        return ['verifier' => $verifier,
                'challenge' => self::b64url(hash('sha256', $verifier, true))];
    }
    private function cscAuthorizeUrl(array $params, string $state, string $challenge): string
    {
        return $this->cscOauth() . '/authorize?' . http_build_query(array_merge([
            'client_id' => $this->cfg['csc']['client_id'],
            'response_type' => 'code',
            'redirect_uri' => $this->returnUrl(),
            'state' => $state,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ], $params));
    }
    private function cscStart(string $level, string $returnUrl, string $state): array
    {
        $p = $this->pkce();
        return ['data' => ['step' => 'service', 'level' => $level, 'verifier' => $p['verifier']],
                'redirect_url' => $this->cscAuthorizeUrl(['scope' => 'service'], $state, $p['challenge'])];
    }
    private function cscExchange(string $code, string $verifier): string
    {
        $t = ($this->transport)('POST', $this->cscOauth() . '/token', [
            '_form' => true,
            'client_id' => $this->cfg['csc']['client_id'],
            'client_secret' => $this->cfg['csc']['client_secret'],
            'grant_type' => 'authorization_code', 'code' => $code,
            'code_verifier' => $verifier, 'redirect_uri' => $this->returnUrl(),
        ], []);
        if (empty($t['access_token']) || !is_string($t['access_token'])
            || preg_match('/[\s\x00-\x1f\x7f]/', $t['access_token'])) {
            throw new ProviderSigningException("{$this->providerName()} gave no usable access token.", 'failed');
        }
        return $t['access_token'];
    }
    private function cscResume(array $session, array $data, array $query): array
    {
        $code = isset($query['code']) && is_string($query['code']) ? $query['code'] : '';
        $verifier = isset($data['verifier']) && is_string($data['verifier']) ? $data['verifier'] : '';
        if ($code === '' || $verifier === '') {
            throw new ProviderSigningException(
                "{$this->providerName()} sent the signer back without a code.", 'failed');
        }
        if (($data['step'] ?? null) === 'service') {
            $bearer = ['Authorization' => 'Bearer ' . $this->cscExchange($code, $verifier)];
            $list = ($this->transport)('POST', $this->cscApi() . '/credentials/list', [], $bearer);
            $chosen = null;
            $credIds = is_array($list['credentialIDs'] ?? null) ? $list['credentialIDs'] : [];
            foreach (array_slice($credIds, 0, 10) as $credId) {
                if (!is_string($credId) || $credId === '' || strlen($credId) > 512) continue;
                $info = ($this->transport)('POST', $this->cscApi() . '/credentials/info', [
                    'credentialID' => $credId, 'certInfo' => true, 'certificates' => 'chain',
                ], $bearer);
                $certs = $info['cert']['certificates'] ?? [];
                if ($certs && ($info['cert']['status'] ?? 'valid') === 'valid'
                    && ($info['key']['status'] ?? 'enabled') === 'enabled') {
                    // TODO(coordinator): meetsLevel() — for 'qualified', parse
                    // cert 0 and require qualified-cert + QSCD indications
                    // (signer-cms.ts isQualifiedSignatureCertificate).
                    $chosen = ['id' => $credId, 'certificates' => $certs];
                    break;
                }
            }
            if ($chosen === null) {
                throw new ProviderSigningException(
                    ($data['level'] ?? '') === 'qualified'
                        ? "{$this->providerName()} has no qualified signing certificate for this signer."
                        : "{$this->providerName()} has no usable signing certificate for this signer.",
                    'failed');
            }
            // STUB: real SignedAttributes DER must replace this digest pre-image.
            $signedAttributesB64 = base64_encode(hash('sha256', hex2bin($session['content_digest']), true));
            $hash = hash('sha256', base64_decode($signedAttributesB64), true);
            $next = $this->pkce();
            return ['kind' => 'redirect',
                    'data' => ['step' => 'credential', 'verifier' => $next['verifier'],
                               'credential_id' => $chosen['id'],
                               'certificates' => $chosen['certificates'],
                               'signed_attributes_b64' => $signedAttributesB64],
                    'redirect_url' => $this->cscAuthorizeUrl([
                        'scope' => 'credential', 'credentialID' => $chosen['id'],
                        'hashes' => self::b64url($hash),
                        'hashAlgorithmOID' => '2.16.840.1.101.3.4.2.1', // SHA-256
                        'numSignatures' => '1',
                    ], $session['id'], $next['challenge'])];
        }
        if (($data['step'] ?? null) !== 'credential') {
            throw new ProviderSigningException(
                "The {$this->providerName()} session is not one this install made.", 'failed');
        }
        $hash = hash('sha256', base64_decode((string)$data['signed_attributes_b64']), true);
        $token = $this->cscExchange($code, $verifier);
        $signed = ($this->transport)('POST', $this->cscApi() . '/signatures/signHash', [
            'credentialID' => $data['credential_id'],
            'hashes' => [base64_encode($hash)],
            'hashAlgorithmOID' => '2.16.840.1.101.3.4.2.1',
            // TODO(coordinator): choose by cert key type (RSA vs EC), as
            // signer-cms.ts signatureAlgorithmFor() does.
            'signAlgo' => '1.2.840.113549.1.1.1', // rsaEncryption
            'operationMode' => 'S',
        ], ['Authorization' => 'Bearer ' . $token]);
        if (empty($signed['signatures'][0]) || !is_string($signed['signatures'][0])) {
            throw new ProviderSigningException("{$this->providerName()} returned no signature.", 'failed');
        }
        return ['kind' => 'signed', 'method' => 'csc',
                'reference' => (string)$data['credential_id'],
                'raw_signature_b64' => $signed['signatures'][0],
                'certificates_b64' => $data['certificates'] ?? null];
    }

    // --- Transport (live path; untested without a provider account) -----
    private function curlJson(string $method, string $url, array $body, array $headers): array
    {
        if (!function_exists('curl_init')) {
            throw new ProviderSigningException('cURL extension required for live provider calls.', 'failed');
        }
        self::assertProviderUrl($url, 'provider endpoint');
        $isForm = !empty($body['_form']); unset($body['_form']);
        $ch = curl_init($url);
        $hdrs = ['Accept: application/json',
                 'Content-Type: ' . ($isForm ? 'application/x-www-form-urlencoded' : 'application/json')];
        foreach ($headers as $k => $v) {
            if (preg_match('/[^A-Za-z0-9-]/', (string)$k) || preg_match('/[\r\n]/', (string)$v)) {
                throw new ProviderSigningException('Invalid provider request header.', 'failed');
            }
            $hdrs[] = "$k: $v";
        }
        $text = '';
        $tooBig = false;
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $isForm ? http_build_query($body) : json_encode($body),
            CURLOPT_HTTPHEADER => $hdrs, CURLOPT_TIMEOUT => 15, // original: 15s
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$text, &$tooBig): int {
                if (strlen($text) + strlen($chunk) > 8388608) {
                    $tooBig = true;
                    return 0; // signed CMS is the big payload; 8 MiB is ample
                }
                $text .= $chunk;
                return strlen($chunk);
            },
        ]);
        $execOk = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($tooBig) {
            curl_close($ch);
            throw new ProviderSigningException('Provider response exceeds 8 MiB; refusing.', 'failed');
        }
        if ($execOk === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new ProviderSigningException('Provider could not be reached: ' . $err, 'failed');
        }
        curl_close($ch);
        $parsed = json_decode((string)$text, true);
        if ($status < 200 || $status >= 300 || !is_array($parsed)) {
            $rawMsg = $parsed['message'] ?? $parsed['error_description'] ?? "answered $status";
            $msg = is_scalar($rawMsg) ? (string)$rawMsg : "answered $status";
            throw new ProviderSigningException('Provider failed: ' . substr((string)$msg, 0, 200), 'failed');
        }
        return $parsed;
    }
}

// --- Embedding the reference in audit / certificate data -----------------
// Coordinator: audit($envId, 'provider_signed', provider_audit_detail($ev))
// and append provider_certificate_lines($ev) inside audit_lines()/cert PDF.
// Wording never claims "qualified" unless CMS validation set it (it cannot
// in this file); mock evidence is labelled test-only wherever it appears.

function provider_audit_detail(array $evidence): string
{
    $safe = $evidence;
    unset($safe['cms_b64'], $safe['raw_signature_b64'], $safe['certificates_b64']); // too big for audit
    $safe['cms_present'] = !empty($evidence['cms_b64']);
    $safe['raw_signature_present'] = !empty($evidence['raw_signature_b64']);
    return 'provider_signature ' . json_encode($safe, JSON_UNESCAPED_SLASHES);
}

/** @return string[] plain-text lines for the audit certificate PDF */
function provider_certificate_lines(array $evidence): array
{
    $level = !empty($evidence['qualified']) && !empty($evidence['qualified_verified_by_cms'])
        ? 'Qualified electronic signature (QES), as validated from the signer certificate'
        : 'Advanced electronic signature via provider (qualified status NOT verified by this install)';
    if (($evidence['provider_id'] ?? '') === 'mock') {
        $level = 'MOCK provider signature — test only, no legal effect';
    }
    $lines = [
        'Signing provider: ' . ($evidence['provider'] ?? 'unknown'),
        'Signature level: ' . $level,
        'Provider reference: ' . ($evidence['reference'] ?? $evidence['session_id'] ?? ''),
        'Signed content SHA-256: ' . ($evidence['content_digest'] ?? ''),
    ];
    if (!empty($evidence['method'])) $lines[] = 'Signing method: ' . $evidence['method'];
    if (!empty($evidence['certificate_subject'])) $lines[] = 'Certificate subject: ' . $evidence['certificate_subject'];
    if (!empty($evidence['certificate_issuer'])) $lines[] = 'Certificate issuer: ' . $evidence['certificate_issuer'];
    if (!empty($evidence['certificate_serial_number'])) $lines[] = 'Certificate serial: ' . $evidence['certificate_serial_number'];
    if (!empty($evidence['signed_at'])) $lines[] = 'Provider signing time (UTC): ' . gmdate('Y-m-d H:i:s', (int)$evidence['signed_at']);
    $lines[] = 'Signature timestamp (PAdES B-T): ' . (!empty($evidence['timestamped']) ? 'present' : 'not present');
    return $lines;
}
