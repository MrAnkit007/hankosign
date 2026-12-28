<?php
declare(strict_types=1);
/**
 * HankoSign Phase 5 server module: "Fill it yourself" self-fill mode.
 *
 * Additive and isolated, in the style of phase4_collab.php: every function
 * is prefixed p5_, it edits no existing file, and it is wired in by
 * index.php routes (parent integration):
 *
 *   page=fill           -> p5_fill_page()
 *   page=fill_save      -> p5_fill_save()      (POST multipart, JSON out)
 *   page=fill_download  -> p5_fill_download()  (GET ?id=)
 *   page=fill_convert   -> p5_fill_convert()   (POST id, mode=template|envelope)
 *   page=fill_details   -> p5_fill_details()   (GET/POST, JSON out)
 *   page=fill_saved_sig -> p5_fill_saved_sig() (GET)
 *   dashboard           -> echo p5_dashboard_card()
 *   profile             -> echo p5_profile_html($u)
 *
 * Assumes lib.php (db, cfg, e, trunc, now, csrf_token, csrf_field,
 * storage_dir, storage_path, system_audit, audit, create_envelope_record,
 * pdf_text) and index.php (current_user, require_login, layout, is_admin)
 * are loaded first, exactly like the other phase modules.
 *
 * Privacy model (docs/PHASE5-FORM-FILL-PLAN.md decision 1): filling runs
 * on the device; nothing reaches the server unless the user explicitly
 * chooses "Save a copy here". A save uploads the original PDF + items
 * JSON; the server stamps the items onto the original with FPDI, stores
 * both files with SHA-256 hashes, and audits counts only — filled values
 * are never written to any audit detail.
 *
 * Items JSON contract (client assets/fill.js serializeItems()): a bare
 * array of items with 0-based page indexes, or a wrapper
 * {"items":[...], "pages":[{"w":595,"h":842},...], "pageBase":1} with
 * 1-based pages (pageBase:0 also accepted). Coordinates are PDF points,
 * top-left origin. Text y is the baseline when no h is given (client
 * form); with h it is the box top. Comb cells may be {x,w,brk} sharing
 * the item y/h (brk = first cell of a new group, e.g. DD/MM/YYYY) or
 * full {x,y,w,h,group}. Marks carry glyph:"tick"|"cross".
 *   text: {type,page,x,y,size,maxW?,text,ink}
 *   comb: {type,page,y,h,size,text,cells:[...],ink}
 *   mark: {type,page,x,y,w,h,glyph,ink}
 *   img:  {type,page,x,y,w,h,kind:"sign"|"photo",dataUrl}
 * ink is a #rrggbb hex colour ("black"/"blue" also accepted). Items are
 * normalised internally to 1-based pages and box-top geometry.
 *
 * Schema is additive and created lazily by p5_ensure_schema() so the
 * module works whether or not lib.php init_schema() also adds it:
 *   self_fills(...) table; users.details_enc / users.details_sync /
 *   users.details_synced_at columns if missing.
 *
 * Profile details sync (decision 4) is opt-in and encrypted at rest with
 * AES-256-GCM. Key material comes from config (first non-empty wins):
 * details_encryption_key, totp_encryption_key, webhook_encryption_key,
 * cron_key, provider_session_secret — the installer generates the TOTP
 * and webhook keys, so a normal install always has one. The raw config
 * value is never used directly: the AES key is
 * sha256("hankosign:details-key:v1|" . value). If no key is configured
 * at all, sync refuses with an honest error; plaintext is never stored.
 */

const P5_MAX_PDF_BYTES = 26214400;      // 25 MB
const P5_MAX_ITEMS_BYTES = 2097152;     // 2 MB items JSON
const P5_MAX_ITEMS = 500;
const P5_MAX_PAGES = 60;
const P5_MAX_IMG_BYTES = 3145728;       // 3 MB per embedded image
const P5_SAVES_PER_HOUR = 30;
const P5_DETAILS_MAX_FIELDS = 30;

/* ------------------------------------------------------------------ */
/* Schema (additive, idempotent, lazy)                                 */
/* ------------------------------------------------------------------ */

function p5__table_exists(PDO $pdo, bool $mysql, string $table): bool
{
    try {
        if ($mysql) {
            $st = $pdo->prepare('SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?');
            $st->execute([$table]);
            return (bool)$st->fetch();
        }
        $st = $pdo->prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?");
        $st->execute([$table]);
        return (bool)$st->fetch();
    } catch (Throwable $ex) {
        return false;
    }
}

/** @return array<string,bool> lower-cased column name => true */
function p5__columns(PDO $pdo, bool $mysql, string $table): array
{
    $cols = [];
    try {
        if ($mysql) {
            $st = $pdo->prepare('SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?');
            $st->execute([$table]);
            foreach ($st as $r) $cols[strtolower((string)$r['COLUMN_NAME'])] = true;
        } else {
            // $table only ever comes from the fixed list in this module.
            foreach ($pdo->query("PRAGMA table_info($table)") as $r) $cols[strtolower((string)$r['name'])] = true;
        }
    } catch (Throwable $ex) {
        // Introspection failed: callers fall back to try/catch duplicate.
    }
    return $cols;
}

function p5_ensure_schema(PDO $pdo, bool $mysql): void
{
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    $text = $mysql ? 'MEDIUMTEXT' : 'TEXT'; // items JSON can exceed MySQL TEXT's 64 KB
    if (!p5__table_exists($pdo, $mysql, 'self_fills')) {
        $pdo->exec("CREATE TABLE IF NOT EXISTS self_fills (
            id $id, user_id INT NOT NULL, name VARCHAR(255) NOT NULL,
            original_name VARCHAR(255) NOT NULL, stored_name VARCHAR(255) NOT NULL,
            stamped_name VARCHAR(255) NULL, doc_hash VARCHAR(64) NOT NULL,
            stamped_hash VARCHAR(64) NULL, pages INT NOT NULL DEFAULT 0,
            items_count INT NOT NULL DEFAULT 0, items_json $text NULL,
            page_sizes TEXT NULL, stamped INT NOT NULL DEFAULT 0,
            stamp_note VARCHAR(255) NULL, created_at VARCHAR(32) NOT NULL)$eng");
    }
    // Columns a parent-side lib.php migration might not have added (or the
    // reverse): add whatever is missing, ignore duplicates.
    $want = [
        'self_fills' => [
            'page_sizes' => 'TEXT NULL',
            'stamped' => 'INT NOT NULL DEFAULT 0',
            'stamp_note' => 'VARCHAR(255) NULL',
            'stamped_name' => 'VARCHAR(255) NULL',
            'stamped_hash' => 'VARCHAR(64) NULL',
            'items_json' => "$text NULL",
        ],
        'users' => [
            'details_enc' => 'TEXT NULL',
            'details_sync' => 'INT NOT NULL DEFAULT 0',
            'details_synced_at' => 'VARCHAR(32) NULL',
        ],
    ];
    foreach ($want as $table => $defs) {
        if (!p5__table_exists($pdo, $mysql, $table)) continue;
        $have = p5__columns($pdo, $mysql, $table);
        foreach ($defs as $col => $def) {
            if (isset($have[strtolower($col)])) continue;
            try {
                $pdo->exec("ALTER TABLE $table ADD COLUMN $col $def");
            } catch (Throwable $ex) {
                if (!preg_match('/duplicate column|already exists/i', $ex->getMessage())) throw $ex;
            }
        }
    }
    try {
        $pdo->exec('CREATE INDEX idx_self_fills_user ON self_fills (user_id, id)');
    } catch (Throwable $ex) {
        // Duplicate index (or MySQL without IF NOT EXISTS): optimisation only.
    }
}

/** Run p5_ensure_schema once per request. */
function p5__schema(): void
{
    static $done = false;
    if ($done) return;
    $done = true;
    p5_ensure_schema(db(), (cfg()['db_driver'] ?? 'sqlite') === 'mysql');
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

function p5__json(array $payload, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, private');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function p5__json_error(string $error, int $status): void
{
    p5__json(['ok' => false, 'error' => $error], $status);
}

/** Logged-in user or JSON 401 (the JSON endpoints must not redirect). */
function p5__require_user_json(): array
{
    $u = function_exists('current_user') ? current_user() : null;
    if (!$u) p5__json_error('Please log in first.', 401);
    return $u;
}

/** CSRF for JSON endpoints: same token as csrf_check(), JSON failure. */
function p5__csrf_check_json(): void
{
    $known = (string)($_SESSION['csrf'] ?? '');
    $given = (string)($_POST['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
    if ($known === '' || $given === '' || !hash_equals($known, $given)) {
        p5__json_error('Invalid CSRF token. Reload the page and retry.', 419);
    }
}

function p5__is_admin(array $u): bool
{
    return function_exists('is_admin') ? is_admin() : (($u['role'] ?? '') === 'admin');
}

function p5__audit(string $event, string $detail, array $u): void
{
    // Counts only — never filled values, never the form name.
    if (function_exists('system_audit')) system_audit($event, $detail, (string)($u['email'] ?? ''));
}

function p5__own_fill(int $id, array $u, bool $adminOk): ?array
{
    p5__schema();
    $st = db()->prepare('SELECT * FROM self_fills WHERE id=?');
    $st->execute([$id]);
    $row = $st->fetch();
    if (!$row) return null;
    if ((int)$row['user_id'] !== (int)$u['id'] && !($adminOk && p5__is_admin($u))) return null;
    return $row;
}

/* ------------------------------------------------------------------ */
/* Details encryption (AES-256-GCM, config key material)               */
/* ------------------------------------------------------------------ */

/** Candidate config key values, best first. Placeholders never count. */
function p5__key_candidates(bool $previous = false): array
{
    $c = cfg();
    $keys = $previous
        ? ['details_encryption_key_previous', 'totp_encryption_key_previous', 'webhook_encryption_key_previous']
        : ['details_encryption_key', 'totp_encryption_key', 'webhook_encryption_key', 'cron_key', 'provider_session_secret'];
    $out = [];
    foreach ($keys as $k) {
        $v = trim((string)($c[$k] ?? ''));
        if ($v !== '' && stripos($v, 'CHANGE_ME') === false) $out[] = $v;
    }
    return $out;
}

function p5__derive_key(string $material): string
{
    return hash('sha256', 'hankosign:details-key:v1|' . $material, true);
}

/** Encrypt details JSON. Null when no key is configured (never plaintext). */
function p5__details_encrypt(string $plain, int $uid): ?string
{
    $candidates = p5__key_candidates();
    if (!$candidates || !function_exists('openssl_encrypt')) return null;
    $iv = random_bytes(12);
    $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', p5__derive_key($candidates[0]),
        OPENSSL_RAW_DATA, $iv, $tag, 'hankosign:details:v1:' . $uid, 16);
    if ($ct === false) return null;
    return 'p5enc:v1:' . base64_encode($iv . $tag . $ct);
}

/** Decrypt; tries current then previous (rotation) key material. */
function p5__details_decrypt(?string $stored, int $uid): ?string
{
    if ($stored === null || $stored === '' || !function_exists('openssl_decrypt')) return null;
    if (strpos($stored, 'p5enc:v1:') !== 0) return null; // never trust plaintext rows
    $raw = base64_decode(substr($stored, 9), true);
    if ($raw === false || strlen($raw) < 29) return null;
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ct = substr($raw, 28);
    foreach (array_merge(p5__key_candidates(), p5__key_candidates(true)) as $material) {
        $plain = openssl_decrypt($ct, 'aes-256-gcm', p5__derive_key($material),
            OPENSSL_RAW_DATA, $iv, $tag, 'hankosign:details:v1:' . $uid);
        if ($plain !== false) return $plain;
    }
    return null;
}

/** Fresh user row (the passed-in row may predate the details columns). */
function p5__fresh_user(int $uid): ?array
{
    p5__schema();
    $st = db()->prepare('SELECT * FROM users WHERE id=?');
    $st->execute([$uid]);
    $u = $st->fetch();
    return $u ?: null;
}

/** Decrypted synced details for a user, or null. */
function p5__server_details(array $u): ?array
{
    if (empty($u['details_sync']) || empty($u['details_enc'])) return null;
    $plain = p5__details_decrypt((string)$u['details_enc'], (int)$u['id']);
    if ($plain === null) return null;
    $details = json_decode($plain, true);
    return is_array($details) ? $details : null;
}

/* ------------------------------------------------------------------ */
/* Fill page                                                           */
/* ------------------------------------------------------------------ */

function p5_fill_page(): void
{
    require_login();
    p5__schema();
    $u = p5__fresh_user((int)current_user()['id']) ?? current_user();
    $sync = !empty($u['details_sync']);
    $config = [
        'csrf' => csrf_token(),
        'saveUrl' => 'index.php?page=fill_save',
        'detailsUrl' => 'index.php?page=fill_details',
        'savedSigUrl' => !empty($u['saved_sig_file']) ? 'index.php?page=fill_saved_sig' : '',
        // Person's name only: never prefill a signature with the
        // organisation name when the account name is the organisation.
        'userName' => (strcasecmp(trim((string)($u['name'] ?? '')), trim(org_name())) === 0 ? '' : (string)($u['name'] ?? '')),
        'userEmail' => (string)($u['email'] ?? ''),
        'detailsSyncEnabled' => $sync,
        'serverDetails' => $sync ? p5__server_details($u) : null,
    ];
    $body = '<h1>Fill a form</h1>'
        . '<p class="muted">Open a PDF form or a photo of a paper form and fill it in on this '
        . 'device — letter boxes, tick boxes, signature and photo included. Nothing is uploaded '
        . 'while you fill or when you download. Only if you choose <strong>Save a copy here</strong> '
        . 'at the end is the form sent here and stored in your account with an audit record. '
        . 'Handy for application forms, registration forms and other paper-style forms you have to complete yourself.</p>'
        . '<div id="fill-root"></div>'
        . '<script>window.HANKO_FILL = '
        . json_encode($config, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE)
        . ';</script>'
        . '<script defer src="'.asset_url('assets/pdfjs/pdf.min.js').'"></script>'
        . '<script defer src="'.asset_url('assets/sigpad.js').'"></script>'
        . '<script defer src="'.asset_url('assets/formdetect.js').'"></script>'
        . '<script defer src="'.asset_url('assets/pdflib/pdf-lib.min.js').'"></script>'
        . '<script defer src="'.asset_url('assets/fill.js').'"></script>';

    $st = db()->prepare('SELECT * FROM self_fills WHERE user_id=? ORDER BY id DESC LIMIT 50');
    $st->execute([(int)$u['id']]);
    $rows = $st->fetchAll();
    $body .= '<h2>Copies saved here</h2>';
    if (!$rows) {
        $body .= '<p class="muted">No copies saved yet. Forms you only download are never stored here.</p>';
    } else {
        $body .= '<div class="sd-table-wrap"><table><tr><th scope="col">Form</th><th scope="col">Saved</th>'
            . '<th scope="col">Pages</th><th scope="col">Items</th><th scope="col">Verify hash (SHA-256)</th>'
            . '<th scope="col">Actions</th></tr>';
        foreach ($rows as $r) {
            $hash = (string)($r['stamped_hash'] ?: $r['doc_hash']);
            $body .= '<tr><td>' . e($r['name'])
                . (empty($r['stamped']) ? '<br><span class="muted">Saved unstamped: ' . e($r['stamp_note'] ?? 'stamping was not possible') . '</span>' : '')
                . '</td><td>' . e($r['created_at']) . ' UTC</td>'
                . '<td>' . (int)$r['pages'] . '</td><td>' . (int)$r['items_count'] . '</td>'
                . '<td><code>' . e($hash) . '</code></td>'
                . '<td><a class="btn btn-secondary" href="index.php?page=fill_download&amp;id=' . (int)$r['id'] . '">Download</a> '
                . '<details><summary>Advanced: reuse this form</summary>'
                . '<p class="muted">Turn this saved copy into a reusable template for '
                . 'forms you send often, or start a document to send to someone for signing.</p>'
                . '<form method="post" action="index.php?page=fill_convert&amp;id=' . (int)$r['id'] . '" style="display:inline">'
                . csrf_field() . '<input type="hidden" name="mode" value="template">'
                . '<button class="btn-ghost" type="submit">Make a reusable template</button></form> '
                . '<form method="post" action="index.php?page=fill_convert&amp;id=' . (int)$r['id'] . '" style="display:inline">'
                . csrf_field() . '<input type="hidden" name="mode" value="envelope">'
                . '<button class="btn-ghost" type="submit">Start a document to send for signing</button></form>'
                . '</details>'
                . '</td></tr>';
        }
        $body .= '</table></div>'
            . '<p class="muted">Check a downloaded copy on the Verify page: its SHA-256 must match the hash above.</p>';
    }
    layout('Fill a form', $body);
}

/** Dashboard link card (parent inserts where it fits). */
function p5_dashboard_card(): string
{
    return '<div class="card"><h2>Fill a form</h2>'
        . '<p class="muted">Complete a PDF or paper form yourself — letter boxes, ticks, '
        . 'signature, photo — on this device. Download the filled form, or save a copy in your account.</p>'
        . '<p><a class="btn" href="index.php?page=fill">Fill a form</a></p></div>';
}

/** Profile section: details-sync status, source, last sync, clear. */
function p5_profile_html(array $user): string
{
    $u = p5__fresh_user((int)($user['id'] ?? 0)) ?? $user;
    $sync = !empty($u['details_sync']);
    $hasCopy = !empty($u['details_enc']);
    $html = '<h2>My details for form filling</h2>';
    if ($sync) {
        $html .= '<p>Sync is <strong>on</strong>. Your details (name, date of birth, address and '
            . 'the like) are stored on this server <strong>encrypted</strong> so they can fill '
            . 'forms on your other devices. Source: this server copy'
            . ($hasCopy && !empty($u['details_synced_at'])
                ? '; last synced ' . e($u['details_synced_at']) . ' UTC' : '; nothing synced yet')
            . '.</p>'
            . '<form method="post" action="index.php?page=fill_details" style="display:inline">'
            . csrf_field() . '<input type="hidden" name="clear" value="1">'
            . '<input type="hidden" name="return" value="profile">'
            . '<button class="btn-secondary" type="submit">Clear server copy</button></form> '
            . '<form method="post" action="index.php?page=fill_details" style="display:inline">'
            . csrf_field() . '<input type="hidden" name="sync" value="0">'
            . '<input type="hidden" name="return" value="profile">'
            . '<button class="btn-ghost" type="submit">Turn sync off and delete</button></form>';
    } else {
        $html .= '<p>Sync is <strong>off</strong>. Your form-filling details stay in this '
            . 'browser only and are never sent to the server. You can turn sync on from the '
            . '<a href="index.php?page=fill">Fill a form</a> page if you want them on other devices; '
            . 'they are then stored encrypted and can be cleared here at any time.</p>';
    }
    return $html;
}

/* ------------------------------------------------------------------ */
/* Items validation                                                    */
/* ------------------------------------------------------------------ */

function p5__num($v): ?float
{
    if (!is_numeric($v)) return null;
    $f = (float)$v;
    return is_finite($f) ? $f : null;
}

function p5__geometry($v, bool $allowZero = false): ?float
{
    $f = p5__num($v);
    if ($f === null || $f < -50 || $f > 2000) return null;
    if (!$allowZero && $f <= 0) return null;
    return $f;
}

function p5__ink($v): ?string
{
    if ($v === null || $v === '') return '#111111';
    if (!is_string($v)) return null;
    $v = trim($v);
    $named = ['black' => '#111111', 'blue' => '#1a3fae'];
    if (isset($named[strtolower($v)])) return $named[strtolower($v)];
    if (preg_match('/^#?([0-9a-fA-F]{6})$/', $v, $m)) return '#' . strtolower($m[1]);
    return null;
}

/**
 * Validate + normalise the items payload.
 * Returns [items, pageSizes, error]. pageSizes: list of [w,h] in points.
 */
function p5__validate_items(string $raw): array
{
    if (strlen($raw) > P5_MAX_ITEMS_BYTES) return [[], [], 'The filled items are too large (2 MB max).'];
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) return [[], [], 'The filled items could not be read.'];
    $itemsRaw = $decoded;
    $pagesRaw = [];
    // Bare array = the fill.js client form: 0-based page indexes.
    // Wrapper form defaults to 1-based; pageBase:0 overrides.
    $pageBase = 0;
    if (isset($decoded['items']) && is_array($decoded['items'])) {
        $itemsRaw = $decoded['items'];
        $pagesRaw = $decoded['pages'] ?? $decoded['page_sizes'] ?? $decoded['pageSizes'] ?? [];
        $pageBase = (isset($decoded['pageBase']) && (int)$decoded['pageBase'] === 0) ? 0 : 1;
    }
    if (count($itemsRaw) > P5_MAX_ITEMS) return [[], [], 'Too many filled items (500 max).'];

    $pageSizes = [];
    if (is_array($pagesRaw)) {
        foreach (array_slice(array_values($pagesRaw), 0, P5_MAX_PAGES) as $p) {
            $w = is_array($p) ? p5__geometry($p['w'] ?? $p['width'] ?? null) : null;
            $h = is_array($p) ? p5__geometry($p['h'] ?? $p['height'] ?? null) : null;
            $pageSizes[] = ($w !== null && $h !== null) ? [$w, $h] : [595.0, 842.0];
        }
    }

    $items = [];
    foreach (array_values($itemsRaw) as $i => $it) {
        if (!is_array($it)) return [[], [], 'Each filled item must be an object.'];
        $type = (string)($it['type'] ?? '');
        if (!in_array($type, ['text', 'comb', 'mark', 'img'], true)) {
            return [[], [], 'Unknown filled item type: ' . $type];
        }
        $page = $it['page'] ?? null;
        if (!is_numeric($page) || (int)$page != $page) {
            return [[], [], 'Filled item page must be a whole number.'];
        }
        $page = (int)$page + (1 - $pageBase); // normalise to 1-based
        if ($page < 1 || $page > P5_MAX_PAGES) {
            return [[], [], 'Filled item page must be between 1 and ' . P5_MAX_PAGES . '.'];
        }
        // Comb items may omit x (it comes from the cells).
        $x = isset($it['x']) ? p5__geometry($it['x'], true) : ($type === 'comb' ? 0.0 : null);
        $y = p5__geometry($it['y'] ?? null, true);
        if ($x === null || $y === null) return [[], [], 'Filled item position is out of range.'];
        $w = isset($it['w']) ? p5__geometry($it['w']) : null;
        $h = isset($it['h']) ? p5__geometry($it['h']) : null;
        if ((isset($it['w']) && $w === null) || (isset($it['h']) && $h === null)) {
            return [[], [], 'Filled item size is out of range.'];
        }
        $ink = p5__ink($it['ink'] ?? $it['color'] ?? null);
        if ($ink === null) return [[], [], 'Filled item ink colour must be a hex colour.'];
        $label = isset($it['label']) && is_string($it['label'])
            ? trunc(trim(str_replace(["\r", "\n", ';'], ' ', $it['label'])), 255) : '';
        $item = ['type' => $type, 'page' => $page, 'x' => $x, 'y' => $y,
                 'w' => $w, 'h' => $h, 'ink' => $ink,
                 'label' => $label !== '' ? $label
                : (isset($it['field']) && is_string($it['field']) && trim($it['field']) !== ''
                    ? trunc(trim($it['field']), 255) : ucfirst($type) . ' ' . ($i + 1))];

        if ($type === 'text' || $type === 'comb') {
            $text = $it['text'] ?? $it['value'] ?? '';
            if (!is_string($text)) return [[], [], 'Filled text must be text.'];
            if ((function_exists('mb_strlen') ? mb_strlen($text, 'UTF-8') : strlen($text)) > 2000) {
                return [[], [], 'A filled text item is too long (2000 characters max).'];
            }
            $item['text'] = $text;
            $size = p5__num($it['size'] ?? $it['fontSize'] ?? null);
            $item['size'] = $size === null ? null : max(4.0, min(72.0, $size));
            $maxW = isset($it['maxW']) ? p5__geometry($it['maxW']) : null;
            $item['w'] = $w ?? $maxW ?? 200.0;
            if ($type === 'text' && $h === null && $item['size'] !== null) {
                // Client form: y is the text baseline, not the box top.
                $item['h'] = $item['size'] * 1.3;
                $item['y'] = $y - $item['size'] * 0.92;
            } else {
                $item['h'] = $h ?? (($item['size'] ?? 11.0) * 1.3);
            }
        }
        if ($type === 'comb') {
            $cells = [];
            $cellsRaw = $it['cells'] ?? null;
            if (is_array($cellsRaw)) {
                if (count($cellsRaw) > 100) return [[], [], 'A letter-box item has too many boxes (100 max).'];
                $groupNo = 0;
                foreach (array_values($cellsRaw) as $ci => $c) {
                    if (is_array($c) && isset($c[0])) { // [x,y,w,h] tuple form
                        $c = ['x' => $c[0], 'y' => $c[1] ?? null, 'w' => $c[2] ?? null, 'h' => $c[3] ?? null];
                    }
                    if (!is_array($c)) return [[], [], 'A letter box could not be read.'];
                    // Client cells are {x,w,brk} and share the item y/h.
                    $cx = p5__geometry($c['x'] ?? null, true);
                    $cy = isset($c['y']) ? p5__geometry($c['y'], true) : $y;
                    $cw = p5__geometry($c['w'] ?? null);
                    $ch = isset($c['h']) ? p5__geometry($c['h']) : $item['h'];
                    if ($cx === null || $cy === null || $cw === null || $ch === null) {
                        return [[], [], 'A letter box position is out of range.'];
                    }
                    $cell = ['x' => $cx, 'y' => $cy, 'w' => $cw, 'h' => $ch];
                    $group = $c['group'] ?? $c['g'] ?? null;
                    if (is_numeric($group)) {
                        $cell['group'] = (int)$group;
                    } elseif (!empty($c['brk'])) {
                        if ($ci > 0) $groupNo++;
                        $cell['group'] = $groupNo;
                    } elseif ($groupNo > 0 || $ci > 0) {
                        $cell['group'] = $groupNo;
                    }
                    $cells[] = $cell;
                }
            }
            if (!$cells) {
                // Derive equal cells from a count, else one cell = the box.
                $count = (int)($it['cells_count'] ?? $it['cellCount'] ?? $it['count'] ?? 0);
                $count = max(1, min(100, $count ?: max(1, strlen(trim($item['text'])))));
                $cw = $item['w'] / $count;
                for ($k = 0; $k < $count; $k++) {
                    $cells[] = ['x' => $x + $k * $cw, 'y' => $y, 'w' => $cw, 'h' => $item['h']];
                }
            }
            $item['cells'] = $cells;
            // Item box = union of cells, so convert geometry is exact.
            $minX = min(array_column($cells, 'x'));
            $minY = min(array_column($cells, 'y'));
            $maxX = max(array_map(fn($c) => $c['x'] + $c['w'], $cells));
            $maxY = max(array_map(fn($c) => $c['y'] + $c['h'], $cells));
            $item['x'] = $minX; $item['y'] = $minY;
            $item['w'] = $maxX - $minX; $item['h'] = $maxY - $minY;
        }
        if ($type === 'mark') {
            $mark = strtolower((string)($it['mark'] ?? $it['glyph'] ?? $it['kind'] ?? $it['value'] ?? 'tick'));
            if (in_array($mark, ['check', 'checked', '✓'], true)) $mark = 'tick';
            if (in_array($mark, ['x', '✗', '✕'], true)) $mark = 'cross';
            if (!in_array($mark, ['tick', 'cross'], true)) return [[], [], 'A mark must be a tick or a cross.'];
            $item['mark'] = $mark;
            $item['w'] = $w ?? 14.0;
            $item['h'] = $h ?? 14.0;
        }
        if ($type === 'img') {
            $dataUrl = $it['dataUrl'] ?? $it['data_url'] ?? $it['src'] ?? '';
            if (!is_string($dataUrl) || !preg_match('#^data:image/(png|jpeg|jpg);base64,([A-Za-z0-9+/=\s]+)$#', $dataUrl, $m)) {
                return [[], [], 'A filled image must be a PNG or JPEG data URL.'];
            }
            $bytes = base64_decode(preg_replace('/\s+/', '', $m[2]), true);
            if ($bytes === false || $bytes === '') return [[], [], 'A filled image could not be read.'];
            if (strlen($bytes) > P5_MAX_IMG_BYTES) return [[], [], 'A filled image is too large (3 MB max).'];
            $isPng = strncmp($bytes, "\x89PNG\r\n\x1a\n", 8) === 0;
            $isJpeg = strncmp($bytes, "\xFF\xD8\xFF", 3) === 0;
            if (!$isPng && !$isJpeg) return [[], [], 'A filled image is not really a PNG or JPEG.'];
            $kind = strtolower((string)($it['imgKind'] ?? $it['kind'] ?? $it['subtype'] ?? 'sign'));
            if (in_array($kind, ['signature', 'sig'], true)) $kind = 'sign';
            if (!in_array($kind, ['sign', 'photo'], true)) $kind = 'sign';
            $item['imgKind'] = $kind;
            $item['dataUrl'] = 'data:image/' . ($isPng ? 'png' : 'jpeg') . ';base64,' . base64_encode($bytes);
            $item['w'] = $w ?? ($kind === 'photo' ? 100.0 : 140.0);
            $item['h'] = $h ?? ($kind === 'photo' ? 125.0 : 45.0);
        }
        $items[] = $item;
    }
    return [$items, $pageSizes, ''];
}

/* ------------------------------------------------------------------ */
/* Server-side stamping (FPDI/FPDF, points)                            */
/* ------------------------------------------------------------------ */

function p5__rgb(string $hex): array
{
    return [hexdec(substr($hex, 1, 2)), hexdec(substr($hex, 3, 2)), hexdec(substr($hex, 5, 2))];
}

/** Letters for comb cells: spaces leave blanks, / - . jump a group. */
function p5__comb_letters(string $text, array $cells): array
{
    // Mirrors HankoFormDetect.combLetters in assets/formdetect.js.
    $upper = function_exists('mb_strtoupper') ? mb_strtoupper($text, 'UTF-8') : strtoupper($text);
    $hasGroups = false;
    foreach ($cells as $c) if (($c['group'] ?? 0) > 0) { $hasGroups = true; break; }
    $groups = $hasGroups && preg_match('#[/.\-]#', $upper);
    if (!$groups && (function_exists('mb_strlen') ? mb_strlen($upper, 'UTF-8') : strlen($upper)) > count($cells)) {
        $bare = preg_replace('#[/.\-]#', '', $upper);
        if ((function_exists('mb_strlen') ? mb_strlen($bare, 'UTF-8') : strlen($bare)) <= count($cells)) $upper = $bare;
    }
    $chars = function_exists('mb_str_split') ? mb_str_split($upper, 1, 'UTF-8') : str_split($upper);
    $letters = array_fill(0, count($cells), '');
    $idx = 0;
    foreach ($chars as $ch) {
        if ($idx >= count($cells)) break;
        if ($groups && in_array($ch, ['/', '-', '.'], true)) {
            $group = $cells[$idx]['group'] ?? 0;
            while ($idx < count($cells) && ($cells[$idx]['group'] ?? 0) === $group) $idx++;
            continue;
        }
        $letters[$idx] = $ch === ' ' ? '' : $ch;
        $idx++;
    }
    return $letters;
}

/**
 * Stamp items onto the original PDF.
 * Returns [ok, pageCount, pageSizes, note]. On failure the caller keeps
 * the original as the saved copy and records stamped=0 with the note.
 */
function p5__stamp(string $srcPath, string $destPath, array $items): array
{
    $fpdi = __DIR__ . '/vendor/fpdi/autoload.php';
    $fpdf = __DIR__ . '/vendor/fpdf/fpdf.php';
    if (!is_file($fpdi) || !is_file($fpdf)) return [false, 0, [], 'the PDF stamper is not installed'];
    $tmpImages = [];
    try {
        require_once $fpdf;
        require_once $fpdi;
        $pdf = new \setasign\Fpdi\Fpdi('P', 'pt'); // item geometry is in points
        $pageCount = $pdf->setSourceFile($srcPath);
        if ($pageCount < 1) return [false, 0, [], 'the PDF has no pages'];
        if ($pageCount > P5_MAX_PAGES) return [false, $pageCount, [], 'too-many-pages'];
        foreach ($items as $it) {
            if ((int)$it['page'] > $pageCount) return [false, $pageCount, [], 'item-page-out-of-range'];
        }
        $byPage = [];
        foreach ($items as $it) $byPage[(int)$it['page']][] = $it;
        $pageSizes = [];
        for ($p = 1; $p <= $pageCount; $p++) {
            $tpl = $pdf->importPage($p);
            $size = $pdf->getTemplateSize($tpl);
            $pageSizes[] = [(float)$size['width'], (float)$size['height']];
            $pdf->AddPage($size['orientation'], [$size['width'], $size['height']]);
            $pdf->useTemplate($tpl);
            foreach ($byPage[$p] ?? [] as $it) {
                [$r, $g, $b] = p5__rgb($it['ink']);
                $pdf->SetTextColor($r, $g, $b);
                $pdf->SetDrawColor($r, $g, $b);
                if ($it['type'] === 'text') {
                    $lines = explode("\n", (string)$it['text']);
                    $fontSize = $it['size'] ?? max(6.0, min(28.0, $it['h'] * 0.72));
                    $pdf->SetFont('Helvetica', '', $fontSize);
                    // Auto-shrink a single line to fit its box width.
                    while ($fontSize > 5 && count($lines) === 1
                        && $pdf->GetStringWidth(pdf_text($lines[0])) > $it['w']) {
                        $fontSize -= 0.5;
                        $pdf->SetFont('Helvetica', '', $fontSize);
                    }
                    $lineH = max($it['h'] / max(1, count($lines)), $fontSize * 1.2);
                    foreach ($lines as $li => $line) {
                        $pdf->SetXY($it['x'], $it['y'] + $li * $lineH);
                        $pdf->Cell(max($it['w'], 1), $lineH, pdf_text($line), 0, 0, 'L');
                    }
                } elseif ($it['type'] === 'comb') {
                    $letters = p5__comb_letters((string)$it['text'], $it['cells']);
                    foreach ($it['cells'] as $ci => $cell) {
                        if (($letters[$ci] ?? '') === '') continue;
                        $fontSize = $it['size'] ?? max(5.0, min($cell['h'] * 0.68, $cell['w'] * 0.9));
                        $pdf->SetFont('Helvetica', 'B', max(4.0, min(36.0, $fontSize)));
                        $pdf->SetXY($cell['x'], $cell['y']);
                        $pdf->Cell($cell['w'], $cell['h'], pdf_text($letters[$ci]), 0, 0, 'C');
                    }
                } elseif ($it['type'] === 'mark') {
                    $insetX = $it['w'] * 0.15;
                    $insetY = $it['h'] * 0.15;
                    $x0 = $it['x'] + $insetX; $x1 = $it['x'] + $it['w'] - $insetX;
                    $y0 = $it['y'] + $insetY; $y1 = $it['y'] + $it['h'] - $insetY;
                    $pdf->SetLineWidth(max(0.8, min($it['w'], $it['h']) * 0.09));
                    if ($it['mark'] === 'cross') {
                        $pdf->Line($x0, $y0, $x1, $y1);
                        $pdf->Line($x0, $y1, $x1, $y0);
                    } else {
                        $mx = $it['x'] + $it['w'] * 0.38;
                        $my = $y1 - $it['h'] * 0.08;
                        $pdf->Line($x0, $it['y'] + $it['h'] * 0.55, $mx, $my);
                        $pdf->Line($mx, $my, $x1, $y0);
                    }
                } elseif ($it['type'] === 'img') {
                    $bytes = base64_decode(substr($it['dataUrl'], strpos($it['dataUrl'], ',') + 1), true);
                    $isPng = $bytes !== false && strncmp($bytes, "\x89PNG", 4) === 0;
                    $tmp = storage_dir() . '/p5img-' . bin2hex(random_bytes(8)) . ($isPng ? '.png' : '.jpg');
                    if ($bytes === false || file_put_contents($tmp, $bytes) === false) {
                        throw new RuntimeException('image write failed');
                    }
                    $tmpImages[] = $tmp;
                    $pdf->Image($tmp, $it['x'], $it['y'], $it['w'], $it['h'], $isPng ? 'PNG' : 'JPG');
                }
            }
        }
        $pdf->Output('F', $destPath);
        foreach ($tmpImages as $tmp) @unlink($tmp);
        return [true, $pageCount, $pageSizes, ''];
    } catch (Throwable $ex) {
        foreach ($tmpImages as $tmp) @unlink($tmp);
        error_log('HankoSign Phase 5 stamp failed: ' . $ex->getMessage());
        // Exception text can leak filesystem paths; keep the note plain.
        return [false, 0, [], 'the PDF could not be stamped (it may be encrypted or damaged)'];
    }
}

/* ------------------------------------------------------------------ */
/* Save / download                                                     */
/* ------------------------------------------------------------------ */

/**
 * Shared core for p5_fill_save() (web) and the API fill_save action.
 * $file is an uploaded-file entry, $items is the items JSON string
 * (the fill.js contract in the file header), $name may be '' to
 * derive from the file name. Returns ['ok','status','error', ...];
 * on success also id/name/hash/stamped/pages/items_count.
 * Validation, rate limit, stamping and audit are exactly the web
 * behaviour; callers only map the result to their response shape.
 */
function p5_fill_save_core(int $userId, $file, string $items, string $name): array
{
    $fail = static fn(string $error, int $status): array =>
        ['ok' => false, 'status' => $status, 'error' => $error];
    p5__schema();
    $u = p5__fresh_user($userId);
    if (!$u) return $fail('Please log in first.', 401);

    // Rate limit: saved forms per user per hour (no separate limiter
    // exists for authenticated uploads; api.php's is API-key scoped).
    $st = db()->prepare('SELECT COUNT(*) c FROM self_fills WHERE user_id=? AND created_at>=?');
    $st->execute([(int)$u['id'], gmdate('Y-m-d H:i:s', time() - 3600)]);
    if ((int)$st->fetch()['c'] >= P5_SAVES_PER_HOUR) {
        return $fail('Too many saved forms this hour. Try again later.', 429);
    }

    if (!is_array($file) || empty($file['tmp_name']) || !is_string($file['tmp_name'])
        || !is_uploaded_file($file['tmp_name'])) {
        return $fail('Choose the PDF form to save.', 422);
    }
    if ((int)($file['error'] ?? UPLOAD_ERR_OK) !== UPLOAD_ERR_OK) {
        return $fail('That upload did not arrive complete. Try again.', 422);
    }
    $size = (int)($file['size'] ?? 0);
    if ($size <= 0 || $size > P5_MAX_PDF_BYTES) {
        return $fail('That PDF is too large (25 MB max).', 413);
    }
    $head = (string)file_get_contents($file['tmp_name'], false, null, 0, 5);
    if ($head !== '%PDF-') return $fail('That file is not a PDF.', 422);

    $itemsRaw = $items;
    if ($itemsRaw === '') return $fail('No filled items were sent.', 422);
    [$items, $clientPageSizes, $error] = p5__validate_items($itemsRaw);
    if ($error !== '') return $fail($error, 422);

    $originalName = trunc(basename(str_replace('\\', '/', (string)($file['name'] ?? 'form.pdf'))), 255);
    $name = trim($name);
    if ($name === '') $name = preg_replace('/\.pdf$/i', '', $originalName) ?: 'Filled form';
    $name = trunc($name, 255);

    $storedName = 'fill-' . bin2hex(random_bytes(10)) . '.pdf';
    $storedPath = storage_dir() . '/' . $storedName;
    if (!move_uploaded_file($file['tmp_name'], $storedPath)) {
        return $fail('The form could not be saved. Try again.', 500);
    }
    @chmod($storedPath, 0600);
    $docHash = hash_file('sha256', $storedPath);

    $stampedName = 'fill-stamped-' . bin2hex(random_bytes(10)) . '.pdf';
    $stampedPath = storage_dir() . '/' . $stampedName;
    [$stamped, $pageCount, $stampPageSizes, $note] = p5__stamp($storedPath, $stampedPath, $items);
    if ($note === 'too-many-pages') {
        @unlink($storedPath); @unlink($stampedPath);
        return $fail('That PDF has too many pages (60 max).', 422);
    }
    if ($note === 'item-page-out-of-range') {
        @unlink($storedPath); @unlink($stampedPath);
        return $fail('A filled item is on a page this PDF does not have.', 422);
    }
    if (!$stamped || !is_file($stampedPath)) {
        // Fallback: keep the original as the saved copy, say so plainly.
        $stamped = false;
        @unlink($stampedPath);
        $stampedName = $storedName;
        $stampedHash = $docHash;
        if ($note === '') $note = 'the PDF could not be stamped';
    } else {
        @chmod($stampedPath, 0600);
        $stampedHash = hash_file('sha256', $stampedPath);
    }
    $pageSizes = $clientPageSizes ?: $stampPageSizes;
    $pages = $pageCount > 0 ? $pageCount
        : max(count($pageSizes), $items ? max(array_column($items, 'page')) : 0);

    db()->prepare('INSERT INTO self_fills
        (user_id,name,original_name,stored_name,stamped_name,doc_hash,stamped_hash,
         pages,items_count,items_json,page_sizes,stamped,stamp_note,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([(int)$u['id'], $name, $originalName, $storedName, $stampedName,
            $docHash, $stampedHash, $pages, count($items),
            json_encode(['items' => $items, 'pages' => array_map(
                fn($s) => ['w' => $s[0], 'h' => $s[1]], $pageSizes)],
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            json_encode($pageSizes), $stamped ? 1 : 0,
            $stamped ? null : trunc($note, 255), now()]);
    $id = (int)db()->lastInsertId();
    p5__audit('form_filled', 'self_fill #' . $id . ' pages=' . $pages
        . ' items=' . count($items) . ' stamped=' . ($stamped ? 1 : 0), $u);

    return ['ok' => true, 'status' => 201, 'error' => null, 'id' => $id,
            'name' => $name, 'url' => 'index.php?page=fill',
            'hash' => $stampedHash, 'stamped' => $stamped,
            'pages' => $pages, 'items_count' => count($items),
            'downloadUrl' => 'index.php?page=fill_download&id=' . $id];
}

function p5_fill_save(): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') p5__json_error('Use POST.', 405);
    $u = p5__require_user_json();
    p5__csrf_check_json();
    $itemsRaw = $_POST['items'] ?? $_POST['items_json'] ?? '';
    $res = p5_fill_save_core((int)$u['id'], $_FILES['file'] ?? $_FILES['pdf'] ?? null,
        is_string($itemsRaw) ? $itemsRaw : '', input_string($_POST['name'] ?? ''));
    if (empty($res['ok'])) p5__json_error((string)$res['error'], (int)$res['status']);
    p5__json(['ok' => true, 'id' => $res['id'], 'url' => $res['url'],
              'hash' => $res['hash'], 'stamped' => $res['stamped'],
              'downloadUrl' => $res['downloadUrl']]);
}

function p5_fill_download(): void
{
    require_login();
    $u = current_user();
    $row = p5__own_fill((int)($_GET['id'] ?? 0), $u, true);
    if (!$row) { http_response_code(404); exit('Not found'); }
    $name = $row['stamped_name'] ?: $row['stored_name'];
    $path = storage_path((string)$name); // basename inside storage, no traversal
    if (!is_file($path)) { http_response_code(404); exit('Not found'); }
    $download = preg_replace('/[^A-Za-z0-9._-]+/', '-', (string)$row['name']);
    $download = trim((string)$download, '-.') ?: 'filled-form';
    if (!preg_match('/\.pdf$/i', $download)) $download .= '.pdf';
    header('Content-Type: application/pdf');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'none'; sandbox");
    header('Content-Disposition: attachment; filename="' . $download . '"');
    header('Cache-Control: no-store, private');
    header('Content-Length: ' . filesize($path));
    readfile($path);
    exit;
}

function p5_fill_saved_sig(): void
{
    require_login();
    $u = current_user();
    if (empty($u['saved_sig_file'])) { http_response_code(404); exit('Not found'); }
    $path = storage_path((string)$u['saved_sig_file']);
    if (!is_file($path)) { http_response_code(404); exit('Not found'); }
    $head = (string)file_get_contents($path, false, null, 0, 12);
    $mime = null;
    if (strncmp($head, "\x89PNG\r\n\x1a\n", 8) === 0) $mime = 'image/png';
    elseif (strncmp($head, "\xFF\xD8\xFF", 3) === 0) $mime = 'image/jpeg';
    elseif (strncmp($head, 'GIF8', 4) === 0) $mime = 'image/gif';
    elseif (strncmp($head, 'RIFF', 4) === 0 && substr($head, 8, 4) === 'WEBP') $mime = 'image/webp';
    if ($mime === null) { http_response_code(404); exit('Not found'); }
    header('Content-Type: ' . $mime);
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'none'; sandbox");
    header('Cache-Control: no-store, private');
    header('Content-Length: ' . filesize($path));
    readfile($path);
    exit;
}

/* ------------------------------------------------------------------ */
/* Convert to template / envelope draft                                */
/* ------------------------------------------------------------------ */

/** Items -> editor fields (percent geometry, signer 1 = "Filler"). */
function p5__items_to_fields(array $items, array $pageSizes): array
{
    $fields = [];
    foreach ($items as $it) {
        [$pw, $ph] = $pageSizes[(int)$it['page'] - 1] ?? [595.0, 842.0];
        $pw = max(1.0, (float)$pw);
        $ph = max(1.0, (float)$ph);
        $type = 'text';
        $options = null;
        if ($it['type'] === 'comb') {
            $type = 'comb';
            // Cells relative to the field box, in percent (0-100).
            $cells = [];
            foreach ($it['cells'] ?? [] as $c) {
                $cell = [
                    'x' => round(($c['x'] - $it['x']) / max(1.0, $it['w']) * 100, 2),
                    'y' => round(($c['y'] - $it['y']) / max(1.0, $it['h']) * 100, 2),
                    'w' => round($c['w'] / max(1.0, $it['w']) * 100, 2),
                    'h' => round($c['h'] / max(1.0, $it['h']) * 100, 2),
                ];
                if (isset($c['group'])) $cell['group'] = (int)$c['group'];
                $cells[] = $cell;
            }
            $options = json_encode(['cells' => $cells]);
        } elseif ($it['type'] === 'mark') {
            $type = 'checkbox';
        } elseif ($it['type'] === 'img') {
            $type = (($it['imgKind'] ?? 'sign') === 'photo') ? 'photo' : 'signature';
        }
        $fields[] = [
            'signer' => 1, 'type' => $type,
            'label' => trunc((string)($it['label'] ?? ucfirst($type)), 255),
            'page' => (int)$it['page'],
            'x' => round(max(0.0, min(98.0, $it['x'] / $pw * 100)), 2),
            'y' => round(max(0.0, min(98.0, $it['y'] / $ph * 100)), 2),
            'w' => round(max(0.5, min(100.0, $it['w'] / $pw * 100)), 2),
            'h' => round(max(0.5, min(60.0, $it['h'] / $ph * 100)), 2),
            'required' => false, 'options' => $options, 'doc_index' => 0,
            'default' => null, 'formula' => null, 'conditional' => null,
        ];
    }
    return $fields;
}

/**
 * Shared core for p5_fill_convert() (web) and the API fill_convert
 * action. Owner-only, exactly like the web page. $title '' keeps
 * the saved form name. Returns ['ok','status','error','mode',
 * 'template_id'|'envelope_id','name'].
 */
function p5_fill_convert_core(int $userId, int $fillId, string $mode, string $title = ''): array
{
    $fail = static fn(string $error, int $status): array =>
        ['ok' => false, 'status' => $status, 'error' => $error, 'mode' => $mode];
    $u = p5__fresh_user($userId);
    if (!$u) return $fail('Please log in first.', 401);
    $row = p5__own_fill($fillId, $u, false);
    // self_fills are immutable 'saved' records; convert only from saved.
    $guard = sm_fill_convert_guard($row, $mode, (string)($u['email'] ?? ''));
    if (!$guard['ok']) return $fail($guard['message'], $guard['http']);
    $title = trim($title) !== '' ? trunc(trim($title), 255) : trunc((string)$row['name'], 255);
    $decoded = json_decode((string)($row['items_json'] ?? ''), true);
    $items = is_array($decoded['items'] ?? null) ? $decoded['items'] : [];
    $pageSizes = json_decode((string)($row['page_sizes'] ?? ''), true);
    if (!is_array($pageSizes)) $pageSizes = [];
    $fields = p5__items_to_fields($items, $pageSizes);

    $srcPath = storage_path((string)$row['stored_name']);
    if (!is_file($srcPath)) {
        return $fail('The saved form file is missing, so it cannot be converted.', 404);
    }

    if ($mode === 'template') {
        $stored = 'tpl-' . bin2hex(random_bytes(10)) . '.pdf';
        if (!copy($srcPath, storage_dir() . '/' . $stored)) {
            return $fail('The template could not be created. Try again.', 500);
        }
        $roles = [['name' => 'Filler', 'group' => 1, 'kind' => 'signer']];
        $docs = [['doc_index' => 0, 'original_name' => $row['original_name'],
                  'stored_name' => $stored, 'sha256' => $row['doc_hash'],
                  'page_count' => (int)$row['pages'], 'source_kind' => 'pdf']];
        try {
            db()->prepare('INSERT INTO templates
                (name,created_by,original_name,stored_name,sha256,roles_json,fields_json,documents_json,created_at)
                VALUES (?,?,?,?,?,?,?,?,?)')
                ->execute([$title, (int)$u['id'], $row['original_name'],
                    $stored, $row['doc_hash'], json_encode($roles), json_encode($fields),
                    json_encode($docs), now()]);
        } catch (Throwable $ex) {
            // Older schema without documents_json.
            db()->prepare('INSERT INTO templates
                (name,created_by,original_name,stored_name,sha256,roles_json,fields_json,created_at)
                VALUES (?,?,?,?,?,?,?,?)')
                ->execute([$title, (int)$u['id'], $row['original_name'],
                    $stored, $row['doc_hash'], json_encode($roles), json_encode($fields), now()]);
        }
        $tplId = (int)db()->lastInsertId();
        p5__audit('form_saved', 'self_fill #' . (int)$row['id'] . ' converted=template #' . $tplId
            . ' fields=' . count($fields), $u);
        return ['ok' => true, 'status' => 201, 'error' => null, 'mode' => 'template',
                'template_id' => $tplId, 'name' => $title];
    }

    // Envelope draft: copy the original (the self-fill keeps its own file),
    // one signer placeholder = the current user, fields from the items.
    $stored = 'env-' . bin2hex(random_bytes(10)) . '.pdf';
    if (!copy($srcPath, storage_dir() . '/' . $stored)) {
        return $fail('The envelope draft could not be created. Try again.', 500);
    }
    $signerName = trim((string)($u['name'] ?? '')) !== '' ? (string)$u['name'] : (string)$u['email'];
    try {
        $envId = create_envelope_record((int)$u['id'], $title,
            $stored, (string)$row['original_name'],
            [['name' => $signerName, 'email' => (string)$u['email'], 'group' => 1, 'role' => 'Filler']],
            $fields, ['draft' => true, 'source' => 'self_fill']);
    } catch (Throwable $ex) {
        @unlink(storage_dir() . '/' . $stored);
        error_log('HankoSign Phase 5 convert failed: ' . $ex->getMessage());
        return $fail('The envelope draft could not be created. Try again.', 500);
    }
    // create_envelope_record coerces field types it does not know to text
    // and truncates options; restore the exact mapped type/options so
    // comb/photo survive even before FIELD_TYPES gains them.
    $st = db()->prepare('SELECT id FROM fields WHERE envelope_id=? ORDER BY id');
    $st->execute([$envId]);
    $fieldIds = array_column($st->fetchAll(), 'id');
    foreach ($fields as $i => $f) {
        if (!isset($fieldIds[$i])) break;
        try {
            db()->prepare('UPDATE fields SET type=?, options=? WHERE id=?')
                ->execute([$f['type'], $f['options'], (int)$fieldIds[$i]]);
        } catch (Throwable $ex) {
            // Field rows already exist; a failed cosmetic fix must not
            // lose the draft.
        }
    }
    if (function_exists('audit')) {
        audit($envId, 'form_saved', 'converted from self_fill #' . (int)$row['id']
            . ' fields=' . count($fields));
    }
    p5__audit('form_saved', 'self_fill #' . (int)$row['id'] . ' converted=envelope #' . $envId
        . ' fields=' . count($fields), $u);
    return ['ok' => true, 'status' => 201, 'error' => null, 'mode' => 'envelope',
            'envelope_id' => $envId, 'name' => $title];
}

function p5_fill_convert(): void
{
    require_login();
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        http_response_code(405);
        layout('Fill a form', '<h1>Fill a form</h1><p>Use the buttons on the saved form.</p>');
        exit;
    }
    csrf_check();
    $u = current_user();
    $res = p5_fill_convert_core((int)$u['id'], (int)($_GET['id'] ?? $_POST['id'] ?? 0),
        (string)($_POST['mode'] ?? ''));
    if (empty($res['ok'])) {
        if ((int)$res['status'] === 404 && $res['error'] === 'Saved form not found') {
            http_response_code(404); layout('Not found', '<h1>Saved form not found</h1>'); exit;
        }
        flash((string)$res['error']);
        header('Location: index.php?page=fill');
        exit;
    }
    if ($res['mode'] === 'template') {
        flash('Template created from your filled form. Assign the Filler role when you send it.');
        header('Location: index.php?page=templates');
        exit;
    }
    flash('Envelope draft created from your filled form. Check the fields, then send it.');
    header('Location: index.php?page=envelope&id=' . (int)$res['envelope_id']);
    exit;
}

/* ------------------------------------------------------------------ */
/* Details sync endpoint                                               */
/* ------------------------------------------------------------------ */

/**
 * Validate details. Accepts the client shape {fields:{...},custom:[...]}
 * and a flat {name:value} map; stores the client shape so it round-trips
 * through window.HANKO_FILL.serverDetails unchanged.
 * Returns [details, error].
 */
function p5__validate_details($raw): array
{
    if (!is_array($raw)) return [[], 'Details must be a set of named values.'];
    $fieldsRaw = (isset($raw['fields']) && is_array($raw['fields'])) ? $raw['fields'] : $raw;
    $customRaw = (isset($raw['custom']) && is_array($raw['custom'])) ? $raw['custom'] : [];
    if (count($fieldsRaw) + count($customRaw) > P5_DETAILS_MAX_FIELDS) {
        return [[], 'Too many detail fields (30 max).'];
    }
    $fields = [];
    foreach ($fieldsRaw as $k => $v) {
        if (!is_string($k) || !preg_match('/^[a-z0-9_]{1,40}$/', $k)) {
            return [[], 'A detail field name is not allowed.'];
        }
        if (!is_scalar($v)) return [[], 'Detail values must be text.'];
        $v = (string)$v;
        if ((function_exists('mb_strlen') ? mb_strlen($v, 'UTF-8') : strlen($v)) > 500) {
            return [[], 'A detail value is too long (500 characters max).'];
        }
        $fields[$k] = $v;
    }
    $custom = [];
    foreach ($customRaw as $c) {
        if (!is_array($c) || !is_scalar($c['label'] ?? null) || !is_scalar($c['value'] ?? null)) {
            return [[], 'A custom detail could not be read.'];
        }
        $label = trim((string)$c['label']);
        $value = (string)$c['value'];
        if ($label === '' || (function_exists('mb_strlen') ? mb_strlen($label, 'UTF-8') : strlen($label)) > 100
            || (function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value)) > 500) {
            return [[], 'A custom detail is too long.'];
        }
        $custom[] = ['label' => $label, 'value' => $value];
    }
    return [['fields' => $fields, 'custom' => $custom], ''];
}

function p5_fill_details(): void
{
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if ($method === 'GET') {
        $u = p5__require_user_json();
        $fresh = p5__fresh_user((int)$u['id']) ?? $u;
        $sync = !empty($fresh['details_sync']);
        p5__json(['ok' => true, 'sync' => $sync,
                  'details' => $sync ? p5__server_details($fresh) : null,
                  'syncedAt' => $fresh['details_synced_at'] ?? null]);
    }
    if ($method !== 'POST') p5__json_error('Use GET or POST.', 405);
    $u = p5__require_user_json();
    p5__csrf_check_json();
    p5__schema();

    // Accept a JSON body or plain form fields (details as a JSON string;
    // index.php rejects array POST fields before routing).
    $body = [];
    $rawBody = (string)file_get_contents('php://input');
    if ($rawBody !== '' && ($rawBody[0] === '{' || stripos((string)($_SERVER['CONTENT_TYPE'] ?? ''), 'json') !== false)) {
        $decoded = json_decode($rawBody, true);
        if (is_array($decoded)) $body = $decoded;
    }
    $get = function (string $k) use ($body) {
        return $body[$k] ?? $_POST[$k] ?? null;
    };
    $truthy = fn($v) => $v === true || $v === 1 || $v === '1' || $v === 'true';
    $falsy = fn($v) => $v === false || $v === 0 || $v === '0' || $v === 'false';
    $returnProfile = ($get('return') === 'profile');
    $done = function (array $payload, string $flashMsg) use ($returnProfile): void {
        if ($returnProfile) {
            flash($flashMsg);
            header('Location: index.php?page=profile');
            exit;
        }
        p5__json($payload);
    };

    $fresh = p5__fresh_user((int)$u['id']) ?? $u;
    $syncNow = !empty($fresh['details_sync']);

    $syncReq = $get('sync');
    if ($truthy($get('clear')) && !$falsy($syncReq)) {
        db()->prepare('UPDATE users SET details_enc=NULL, details_synced_at=NULL WHERE id=?')
            ->execute([(int)$u['id']]);
        p5__audit('details_cleared', 'server copy cleared', $u);
        $done(['ok' => true, 'sync' => $syncNow, 'details' => null],
            'Your synced details were cleared from the server.');
    }

    if ($falsy($syncReq)) {
        db()->prepare('UPDATE users SET details_sync=0, details_enc=NULL, details_synced_at=NULL WHERE id=?')
            ->execute([(int)$u['id']]);
        p5__audit('details_cleared', 'sync turned off, server copy deleted', $u);
        $done(['ok' => true, 'sync' => false, 'details' => null],
            'Details sync is off and the server copy was deleted.');
    }

    $detailsRaw = $get('details');
    if (is_string($detailsRaw) && $detailsRaw !== '') {
        $detailsRaw = json_decode($detailsRaw, true);
    }
    $enabling = $truthy($syncReq);
    if (!$enabling && $detailsRaw === null) {
        p5__json_error('Nothing to update.', 422);
    }
    $syncGuard = sm_details_sync_guard($syncNow, 'save', $enabling);
    if (!$syncGuard['ok']) {
        p5__json_error($syncGuard['message'], $syncGuard['http']);
    }

    $details = null;
    if ($detailsRaw !== null) {
        [$details, $error] = p5__validate_details($detailsRaw);
        if ($error !== '') p5__json_error($error, 422);
    }

    if ($details !== null) {
        $enc = p5__details_encrypt(
            json_encode($details, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), (int)$u['id']);
        if ($enc === null) {
            p5__json_error('sync unavailable: server encryption key not configured', 503);
        }
        db()->prepare('UPDATE users SET details_sync=1, details_enc=?, details_synced_at=? WHERE id=?')
            ->execute([$enc, now(), (int)$u['id']]);
        p5__audit('details_synced', 'fields=' . (count($details['fields'] ?? []) + count($details['custom'] ?? [])), $u);
        $done(['ok' => true, 'sync' => true, 'details' => $details, 'syncedAt' => now()],
            'Your details are synced (encrypted) on the server.');
    }

    // Enabling sync without details yet: remember the preference only.
    if (!p5__key_candidates() || !function_exists('openssl_encrypt')) {
        p5__json_error('sync unavailable: server encryption key not configured', 503);
    }
    db()->prepare('UPDATE users SET details_sync=1 WHERE id=?')->execute([(int)$u['id']]);
    p5__audit('details_synced', 'sync turned on', $u);
    $done(['ok' => true, 'sync' => true,
           'details' => p5__server_details(p5__fresh_user((int)$u['id']) ?? $fresh)],
        'Details sync is on.');
}
