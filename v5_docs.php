<?php
declare(strict_types=1);
/* HankoSign v5 document helpers (pure PHP, shared-hosting friendly).
 *
 * Three features, deliberately NOT wired into lib.php/index.php here — the
 * coordinator wires them (see swarm-v5/docs.md for exact wiring points):
 *   1. Server thumbnails for PDF first pages (Imagick -> Ghostscript -> GD
 *      placeholder -> pure-PHP PNG placeholder), cached under storage/thumbs
 *      with hashed names, plus a traversal-safe, auth-gated serving helper.
 *      IMPORTANT: the serving helper validates the filename only. Ownership /
 *      signer-token authorisation is the caller's job and must happen BEFORE
 *      v5doc_thumbnail_serve() is called. A hashed cache name is not an
 *      access control (anyone who knows the document SHA-256 can derive it).
 *   2. Multi-document envelopes: an envelope_documents table (justified in
 *      docs.md vs a JSON column), doc_index on fields (0 = legacy single
 *      document in envelopes.stored_name), validation, an FPDI merged signed
 *      output stamping per-document fields, and a per-document SHA-256
 *      manifest for the audit trail / certificate.
 *   3. Word .docx -> PDF: LibreOffice headless when a binary exists
 *      (preferred, far better fidelity), otherwise a pure-PHP converter
 *      (ZipArchive + SimpleXML -> FPDF). Legacy binary .doc is rejected with
 *      a clear message. XXE / zip-bomb guards throughout. Fidelity limits of
 *      the pure-PHP path are documented in swarm-v5/docs.md — it is a
 *      readable rendering, not a Word clone.
 *
 * No function here reads $_GET/$_POST/$_FILES or starts a session. Upload
 * handling, CSRF, login and ownership checks stay with the coordinator,
 * mirroring how lib.php/index.php already split those duties.
 * Requires PHP 8.1+. Optional: Imagick, Ghostscript binary, GD, LibreOffice
 * binary, ZipArchive + SimpleXML (required only for the .docx path).
 * Bundled vendor/fpdf + vendor/fpdi are used when present (same paths as
 * generate_signed_pdf() in lib.php).
 */

/* ------------------------------------------------------------------ utils */

function v5doc_storage_dir(array $opts = []): string
{
    if (!empty($opts['storage_dir'])) $d = rtrim((string)$opts['storage_dir'], '/');
    elseif (function_exists('storage_dir')) $d = rtrim(storage_dir(), '/');
    else $d = __DIR__ . '/storage';
    if (!is_dir($d)) @mkdir($d, 0770, true);
    return $d;
}

function v5doc_text(string $s): string
{
    // FPDF core fonts are single-byte (WinAnsi). Mirror lib.php pdf_text().
    if (function_exists('pdf_text')) return pdf_text($s);
    return function_exists('mb_convert_encoding')
        ? mb_convert_encoding($s, 'Windows-1252', 'UTF-8') : $s;
}

/**
 * Stamp one field inside its editor box (Phase 2 w/h geometry, mm here).
 * Signature/initials images scale to fit the box keeping aspect ratio;
 * typed signatures shrink to fit; text wraps inside the box and clips
 * with an ellipsis rather than spilling over neighbouring clauses.
 * Shared by the single-document path (lib.php) and the merge below.
 */
function v5doc_stamp_field($pdf, array $f, ?array $s, float $x, float $y, float $bw, float $bh, float $pageH, string $dir): void
{
    $bw = max(4.0, $bw); $bh = max(2.5, $bh);
    $type = (string)($f['type'] ?? 'text');
    $fontSize = function_exists('field_font_size') ? field_font_size($f['font_size'] ?? null) : null;
    $fitImage = function (string $path) use ($pdf, $x, $y, $bw, $bh): bool {
        $info = @getimagesize($path);
        if (!$info || empty($info[0]) || empty($info[1])) return false;
        $scale = min($bw / $info[0], $bh / $info[1]);
        $w = $info[0] * $scale; $h = $info[1] * $scale;
        $pdf->Image($path, $x, $y + max(0.0, ($bh - $h) / 2), $w, $h, 'PNG');
        return true;
    };
    if ($type === 'signature' && $s && ($s['sig_type'] ?? '') !== 'none') {
        $sigPath = !empty($s['sig_file']) ? $dir . '/' . basename(str_replace('\\', '/', (string)$s['sig_file'])) : '';
        if ($sigPath === '' || !is_file($sigPath) || !$fitImage($sigPath)) {
            $text = v5doc_text((string)(($s['sig_text'] ?? '') ?: ($s['name'] ?? '')));
            $size = $fontSize ?? max(8.0, min(20.0, $bh * 1.9));
            $pdf->SetFont('Times', 'I', $size);
            while ($size > 7.0 && $pdf->GetStringWidth($text) > $bw) {
                $size -= 1.0; $pdf->SetFont('Times', 'I', $size);
            }
            $pdf->SetXY($x, $y);
            $pdf->Cell($bw, $bh, $text);
        }
        $pdf->SetFont('Helvetica', '', 7);
        $capY = $y + $bh + 0.8;
        if ($capY + 4 > $pageH) $capY = max(0.0, $y - 4.8);
        $pdf->SetXY($x, $capY);
        $signedTs = !empty($s['signed_at']) ? strtotime((string)$s['signed_at'] . ' UTC') : false;
        $pdf->Cell(max($bw, 70.0), 4, v5doc_text('Signed by ' . ($s['name'] ?? '') . ' '
            . ($signedTs !== false ? gmdate('d/m/Y H:i', $signedTs) : (string)($s['signed_at'] ?? '')) . ' UTC'));
        return;
    }
    if ($type === 'initials' && $s && !empty($s['initials_file'])) {
        $ipath = $dir . '/' . basename(str_replace('\\', '/', (string)$s['initials_file']));
        if (is_file($ipath) && $fitImage($ipath)) return;
    }
    // Phase 5: photo field stamps the uploaded image filling the box.
    if ($type === 'photo') {
        $pv = basename(str_replace('\\', '/', (string)($f['value'] ?? '')));
        if ($pv !== '' && is_file($dir . '/' . $pv)) {
            $info = @getimagesize($dir . '/' . $pv);
            if ($info) { $pdf->Image($dir . '/' . $pv, $x, $y, $bw, $bh, str_ends_with(strtolower($pv), '.png') ? 'PNG' : 'JPG'); }
        }
        return;
    }
    // Phase 5: comb field stamps one capital centred in each box.
    if ($type === 'comb') {
        $val = strtoupper((string)($f['value'] ?? ''));
        if ($val === '') return;
        $cells = null;
        $cj = json_decode((string)($f['options'] ?? ''), true);
        if (is_array($cj) && !empty($cj['cells']) && is_array($cj['cells'])) $cells = $cj['cells'];
        if (!$cells) { $cells = []; for ($i = 0; $i < 10; $i++) $cells[] = ['x' => $i / 10, 'w' => 1 / 10, 'brk' => false]; }
        foreach ($cells as &$c) { if ((float)($c['x'] ?? 0) > 1.5 || (float)($c['w'] ?? 0) > 1.5) { $c['x'] = (float)$c['x'] / 100; $c['w'] = (float)$c['w'] / 100; } if (!empty($c['group'])) $c['brk'] = true; }
        unset($c);
        // Group-aware letter mapping (15/08/1998 into DD/MM/YYYY groups).
        $letters = array_fill(0, count($cells), '');
        $groups = false; foreach ($cells as $c) if (!empty($c['brk'])) $groups = true;
        $t = $val;
        if ($groups && preg_match('/[\/.-]/', $t)) {
            $i = 0;
            foreach (mb_str_split($t) as $ch) {
                if (preg_match('/[\/.-]/', $ch)) { $j = $i; while ($j < count($cells) && empty($cells[$j]['brk'])) $j++; $i = $j; continue; }
                if ($i >= count($cells)) break;
                $letters[$i++] = $ch === ' ' ? '' : $ch;
            }
        } else {
            $bare = preg_replace('/[\/.-]/', '', $t);
            if (mb_strlen($bare) <= count($cells) && mb_strlen($t) > count($cells)) $t = $bare;
            foreach (mb_str_split($t) as $i => $ch) { if ($i >= count($cells)) break; $letters[$i] = $ch === ' ' ? '' : $ch; }
        }
        $size = $fontSize ?? max(7.0, min(16.0, $bh * 1.7));
        $pdf->SetFont('Helvetica', '', $size);
        foreach ($letters as $i => $ch) {
            if ($ch === '') continue;
            $cx = $x + (float)$cells[$i]['x'] * $bw; $cw = (float)$cells[$i]['w'] * $bw;
            $tw = $pdf->GetStringWidth(v5doc_text($ch));
            $pdf->SetXY($cx + max(0.0, ($cw - $tw) / 2), $y + max(0.0, ($bh - $size * 0.36) / 2));
            $pdf->Cell($tw + 1, $size * 0.36, v5doc_text($ch));
        }
        return;
    }
    $val = (string)($f['value'] ?? '');
    if ($type === 'date' && preg_match('/^(\d{4})-(\d{2})-(\d{2})/', $val, $dm)) {
        $val = $dm[3] . '/' . $dm[2] . '/' . $dm[1]; // legacy ISO -> DD/MM/YYYY
    }
    // Phase 4: a conditional field hidden at signing has empty value and
    // must not stamp (checkbox would otherwise stamp an empty box).
    if ($val === '' && !empty($f['conditional'])) return;
    if ($type === 'checkbox') {
        $val = ($val === '1' || strtolower($val) === 'yes')
            ? '[x] ' . ($f['label'] ?? '') : '[ ] ' . ($f['label'] ?? '');
    }
    if ($val === '') return;
    $size = $fontSize ?? ($type === 'initials'
        ? max(8.0, min(16.0, $bh * 1.6))
        : max(7.0, min(12.0, $bh * 1.55)));
    $pdf->SetFont($type === 'initials' ? 'Times' : 'Helvetica', $type === 'initials' ? 'I' : '', $size);
    $lineH = $size * 0.45; // mm per line at this size (approx 1.28x leading)
    $maxLines = max(1, (int)floor($bh / $lineH));
    // Word-wrap to the box width using real string widths.
    $words = preg_split('/\s+/', v5doc_text($val)) ?: [];
    $lines = []; $cur = '';
    foreach ($words as $word) {
        $try = $cur === '' ? $word : $cur . ' ' . $word;
        if ($pdf->GetStringWidth($try) <= $bw || $cur === '') { $cur = $try; continue; }
        $lines[] = $cur; $cur = $word;
    }
    if ($cur !== '') $lines[] = $cur;
    if (count($lines) > $maxLines) {
        $lines = array_slice($lines, 0, $maxLines);
        $last = $lines[$maxLines - 1];
        while ($last !== '' && $pdf->GetStringWidth($last . '...') > $bw) $last = substr($last, 0, -1);
        $lines[$maxLines - 1] = $last . '...';
    }
    foreach ($lines as $i => $ln) {
        // Single over-long word: hard-clip to the box.
        while ($ln !== '' && $pdf->GetStringWidth($ln) > $bw) $ln = substr($ln, 0, -1);
        $pdf->SetXY($x, $y + $i * $lineH);
        $pdf->Cell($bw, $lineH, $ln);
    }
}

function v5doc_trunc(string $s, int $max): string
{
    if (function_exists('trunc')) return trunc($s, $max);
    return function_exists('mb_substr') ? mb_substr($s, 0, $max, 'UTF-8') : substr($s, 0, $max);
}

/** Load bundled FPDF (+FPDI). Returns true when FPDF is available. */
function v5doc_load_fpdf(bool $needFpdi = false): bool
{
    $fpdf = __DIR__ . '/vendor/fpdf/fpdf.php';
    $fpdi = __DIR__ . '/vendor/fpdi/autoload.php';
    if (!class_exists('FPDF', false)) {
        if (!is_file($fpdf)) return false;
        require_once $fpdf;
    }
    if ($needFpdi && !class_exists('setasign\\Fpdi\\Fpdi')) {
        if (!is_file($fpdi)) return false;
        require_once $fpdi; // registers the PSR-4 autoloader; class loads lazily
    }
    return class_exists('FPDF', false)
        && (!$needFpdi || class_exists('setasign\\Fpdi\\Fpdi'));
}

/** Best-effort page count without FPDI: largest /Count in the page tree.
 *  Returns 0 when unknown. FPDI's setSourceFile() is authoritative and is
 *  what the merge path uses for the manifest. */
function v5doc_pdf_page_count(string $path): int
{
    if (!is_file($path)) return 0;
    $fh = @fopen($path, 'rb');
    if (!$fh) return 0;
    $count = 0; $carry = '';
    while (!feof($fh)) {
        $chunk = $carry . (string)fread($fh, 262144);
        if (preg_match_all('#/Count\s+(\d+)#', $chunk, $m)) {
            $count = max($count, max(array_map('intval', $m[1])));
        }
        $carry = substr($chunk, -64);
    }
    fclose($fh);
    return $count;
}

function v5doc_temp_dir(string $base, string $prefix): string
{
    if (!is_dir($base)) @mkdir($base, 0770, true);
    for ($i = 0; $i < 10; $i++) {
        $dir = rtrim($base, '/') . '/' . $prefix . bin2hex(random_bytes(8));
        if (@mkdir($dir, 0700)) return $dir;
    }
    throw new RuntimeException('Could not create a temporary directory.');
}

/** Recursively delete a directory WE created under $base (prefix-checked so a
 *  bug can never turn this into rm -rf of something else). */
function v5doc_rm_temp_dir(string $dir, string $base, string $prefix): void
{
    $dir = rtrim($dir, '/'); $base = rtrim($base, '/');
    if (strpos($dir, $base . '/' . $prefix) !== 0 || !is_dir($dir)) return;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) {
        if ($f->isDir()) @rmdir($f->getPathname()); else @unlink($f->getPathname());
    }
    @rmdir($dir);
}

function v5doc_exec_allowed(): bool
{
    if (!function_exists('exec') && !function_exists('proc_open')) return false;
    $disabled = array_map('trim', explode(',', (string)ini_get('disable_functions')));
    return !in_array('exec', $disabled, true) || !in_array('proc_open', $disabled, true);
}

function v5doc_find_binary(array $candidates): ?string
{
    foreach ($candidates as $c) {
        if ($c !== '' && is_file($c) && is_executable($c)) return $c;
    }
    return null;
}

/* ------------------------------------------------------- 1. thumbnails */

function v5doc_thumbnail_dir(array $opts = []): string
{
    $d = v5doc_storage_dir($opts) . '/thumbs';
    if (!is_dir($d)) @mkdir($d, 0770, true);
    // Same belt-and-braces as storage_dir() in lib.php: thumbnails are page
    // images of private documents, never web-readable directly.
    if (is_dir($d) && is_writable($d)) {
        if (!is_file($d . '/.htaccess')) @file_put_contents($d . '/.htaccess', "Require all denied\nDeny from all\nOptions -Indexes\n");
        if (!is_file($d . '/index.html')) @file_put_contents($d . '/index.html', '');
    }
    return $d;
}

/** Cache filename for a document. Derived from the document's SHA-256 (or the
 *  file bytes when no hash is supplied) + width + renderer version, so a
 *  replaced document never serves a stale thumbnail. */
function v5doc_thumbnail_name(string $pdfPath, int $width = 320, ?string $docSha256 = null): string
{
    $seed = ($docSha256 !== null && preg_match('/^[a-f0-9]{64}$/', $docSha256))
        ? $docSha256
        : (is_file($pdfPath) ? (string)hash_file('sha256', $pdfPath) : hash('sha256', $pdfPath));
    return 'thumb-' . hash('sha256', $seed . '|' . $width . '|v5doc-thumb-1') . '.png';
}

function v5doc_thumbnail_name_valid(string $name): bool
{
    // The ONLY names the server will ever emit. Anything else — slashes,
    // backslashes, "..", NUL, other extensions, uppercase tricks — is refused
    // outright rather than sanitised into a different file.
    return (bool)preg_match('/^thumb-[a-f0-9]{64}\.png$/', $name);
}

/**
 * Resolve a thumbnail name to a servable file, or null. Validates the name,
 * then confirms the real path stays inside the thumbs directory (symlink
 * escape included). Content-Type is fixed by us, never derived from input.
 * @return array{path:string,content_type:string,bytes:int}|null
 */
function v5doc_thumbnail_resolve(string $name, array $opts = []): ?array
{
    if (!v5doc_thumbnail_name_valid($name)) return null;
    $dir = v5doc_thumbnail_dir($opts);
    $realDir = realpath($dir);
    $real = realpath($dir . '/' . $name);
    if ($realDir === false || $real === false || !is_file($real)) return null;
    if (strpos($real, rtrim($realDir, '/') . '/') !== 0) return null;
    // Paranoia: a cache file that is not really a PNG is not served as one.
    $head = (string)@file_get_contents($real, false, null, 0, 8);
    if ($head !== "\x89PNG\r\n\x1a\n") return null;
    return ['path' => $real, 'content_type' => 'image/png', 'bytes' => (int)filesize($real)];
}

/**
 * Stream a thumbnail. CALLER MUST authorise first (owner / team / signer
 * token for the envelope this thumbnail belongs to). Returns the HTTP status
 * sent; under CLI it writes nothing and just returns the status, so tests can
 * exercise the validation path.
 */
function v5doc_thumbnail_serve(string $name, array $opts = []): int
{
    $hit = v5doc_thumbnail_resolve($name, $opts);
    if ($hit === null) {
        if (PHP_SAPI !== 'cli' && !headers_sent()) {
            http_response_code(404);
            header('Content-Type: text/plain; charset=UTF-8');
            header('X-Content-Type-Options: nosniff');
        }
        if (PHP_SAPI !== 'cli') echo 'Not found';
        return 404;
    }
    if (PHP_SAPI !== 'cli' && !headers_sent()) {
        header('Content-Type: ' . $hit['content_type']);
        header('Content-Length: ' . $hit['bytes']);
        header('X-Content-Type-Options: nosniff');
        header('Cache-Control: private, max-age=86400');
        header('Content-Disposition: inline; filename="thumbnail.png"');
    }
    if (PHP_SAPI !== 'cli') readfile($hit['path']);
    return 200;
}

function v5doc_png_dimensions(string $path): array
{
    $head = (string)@file_get_contents($path, false, null, 0, 24);
    if (strlen($head) < 24 || substr($head, 0, 8) !== "\x89PNG\r\n\x1a\n") return [0, 0];
    $w = unpack('N', substr($head, 16, 4))[1];
    $h = unpack('N', substr($head, 20, 4))[1];
    return [(int)$w, (int)$h];
}

/** Minimal truecolour PNG writer (no GD needed). $pixel(x,y) -> [r,g,b]. */
function v5doc_png_write_rgb(string $path, int $w, int $h, callable $pixel): bool
{
    if (!function_exists('gzcompress')) return false;
    $raw = '';
    for ($y = 0; $y < $h; $y++) {
        $raw .= "\x00"; // filter: none
        for ($x = 0; $x < $w; $x++) {
            [$r, $g, $b] = $pixel($x, $y);
            $raw .= chr($r & 0xFF) . chr($g & 0xFF) . chr($b & 0xFF);
        }
    }
    $chunk = static function (string $type, string $data): string {
        return pack('N', strlen($data)) . $type . $data
            . pack('N', crc32($type . $data) & 0xFFFFFFFF);
    };
    $png = "\x89PNG\r\n\x1a\n"
        . $chunk('IHDR', pack('NNCCCCC', $w, $h, 8, 2, 0, 0, 0))
        . $chunk('IDAT', (string)gzcompress($raw, 6))
        . $chunk('IEND', '');
    return file_put_contents($path, $png) !== false;
}

/** Styled placeholder (title + page count) when no PDF renderer exists.
 *  GD gives real text; without GD a pure-PHP PNG with the same layout blocks
 *  is produced (no text — noted in docs.md). */
function v5doc_thumbnail_placeholder(string $dest, string $title, int $pageCount, int $width): bool
{
    $w = max(120, min(800, $width));
    $h = (int)round($w * 1.32); // ~A4 ratio
    if (extension_loaded('gd') && function_exists('imagecreatetruecolor')) {
        $img = imagecreatetruecolor($w, $h);
        if ($img !== false) {
            $white = imagecolorallocate($img, 255, 255, 255);
            $ink   = imagecolorallocate($img, 31, 41, 55);
            $muted = imagecolorallocate($img, 107, 114, 128);
            $line  = imagecolorallocate($img, 209, 213, 219);
            $red   = imagecolorallocate($img, 185, 28, 28);
            $fold  = imagecolorallocate($img, 243, 244, 246);
            imagefill($img, 0, 0, $white);
            imagerectangle($img, 0, 0, $w - 1, $h - 1, $line);
            // folded top-right corner
            $f = (int)($w * 0.16);
            imagefilledpolygon($img, [$w - $f, 0, $w - 1, $f, $w - $f, $f], $fold);
            imageline($img, $w - $f, 0, $w - 1, $f, $line);
            // PDF badge
            imagefilledrectangle($img, 14, 14, 14 + 52, 14 + 22, $red);
            imagestring($img, 4, 22, 18, 'PDF', $white);
            // title, wrapped, built-in GD font (latin-1)
            $clean = trim(preg_replace('/\s+/', ' ', v5doc_text($title)) ?? '');
            if ($clean === '') $clean = 'Document';
            $chars = max(10, (int)(($w - 28) / 7));
            $lines = array_slice(explode("\n", wordwrap($clean, $chars, "\n", true)), 0, 5);
            $y = 58;
            foreach ($lines as $ln) { imagestring($img, 4, 14, $y, $ln, $ink); $y += 18; }
            // fake text lines
            $y += 8;
            for ($i = 0; $i < 6 && $y < $h - 44; $i++) {
                $len = ($i % 3 === 2) ? (int)(($w - 28) * 0.55) : ($w - 28);
                imagefilledrectangle($img, 14, $y, 14 + $len, $y + 4, $line);
                $y += 14;
            }
            $meta = $pageCount > 0 ? ($pageCount . ($pageCount === 1 ? ' page' : ' pages')) : 'PDF document';
            imagestring($img, 3, 14, $h - 24, $meta, $muted);
            $ok = imagepng($img, $dest);
            imagedestroy($img);
            if ($ok) return true;
        }
    }
    // Pure-PHP fallback: same visual language, no glyphs.
    return v5doc_png_write_rgb($dest, $w, $h,
        static function (int $x, int $y) use ($w, $h): array {
            if ($x === 0 || $y === 0 || $x === $w - 1 || $y === $h - 1) return [209, 213, 219];
            if ($x >= 14 && $x < 66 && $y >= 14 && $y < 36) return [185, 28, 28]; // badge
            $fold = (int)($w * 0.16);
            if ($x > $w - $fold && $y < $fold && ($x - ($w - $fold)) > $y) return [243, 244, 246];
            if ($y >= 58 && $x >= 14 && $x < $w - 14) {
                $row = intdiv($y - 58, 18);
                if ($row < 9 && ($y - 58) % 18 < 5) {
                    $len = ($row % 3 === 2) ? (int)(($w - 28) * 0.55) : ($w - 28);
                    if ($x < 14 + $len) return [209, 213, 219];
                }
            }
            return [255, 255, 255];
        });
}

function v5doc_thumbnail_via_imagick(string $pdf, string $dest, int $width): bool
{
    if (!extension_loaded('imagick') || !class_exists('Imagick')) return false;
    try {
        $im = new Imagick();
        $im->setResolution(110, 110);
        // [0] = first page only. Imagick needs a Ghostscript delegate for PDF
        // on most builds; failure here simply falls through to the next path.
        $im->readImage($pdf . '[0]');
        $im->setImageBackgroundColor('white');
        if (method_exists($im, 'flattenImages')) $im = $im->flattenImages();
        $im->thumbnailImage($width, 0);
        $im->setImageFormat('png');
        $ok = $im->writeImage($dest);
        $im->clear(); $im->destroy();
        return $ok && is_file($dest) && filesize($dest) > 100;
    } catch (Throwable $ex) {
        return false;
    }
}

function v5doc_thumbnail_via_ghostscript(string $pdf, string $dest, int $width, array $opts): bool
{
    if (!v5doc_exec_allowed()) return false;
    $gs = !empty($opts['gs_binary']) ? (string)$opts['gs_binary']
        : v5doc_find_binary(['/usr/bin/gs', '/usr/local/bin/gs', '/opt/homebrew/bin/gs']);
    if ($gs === null || !is_executable($gs)) return false;
    $tmp = $dest . '.gs.png';
    // -dSAFER: no file access beyond the input/output named here.
    $cmd = escapeshellarg($gs)
        . ' -dSAFER -dBATCH -dNOPAUSE -dQUIET -sDEVICE=png16m -r90'
        . ' -dFirstPage=1 -dLastPage=1'
        . ' -sOutputFile=' . escapeshellarg($tmp)
        . ' ' . escapeshellarg($pdf) . ' 2>/dev/null';
    $out = []; $code = 1;
    @exec($cmd, $out, $code);
    if ($code !== 0 || !is_file($tmp) || filesize($tmp) < 100) { @unlink($tmp); return false; }
    // Resize to the requested width when GD exists; otherwise keep the GS
    // raster (CSS scales it; the cache name still keys on requested width).
    if (extension_loaded('gd') && function_exists('imagecreatefrompng')) {
        [$ow, $oh] = v5doc_png_dimensions($tmp);
        if ($ow > $width && $ow > 0) {
            $src = @imagecreatefrompng($tmp);
            if ($src !== false) {
                $nh = max(1, (int)round($oh * $width / $ow));
                $dst = imagecreatetruecolor($width, $nh);
                $white = imagecolorallocate($dst, 255, 255, 255);
                imagefill($dst, 0, 0, $white);
                imagecopyresampled($dst, $src, 0, 0, 0, 0, $width, $nh, $ow, $oh);
                $ok = imagepng($dst, $dest);
                imagedestroy($src); imagedestroy($dst);
                @unlink($tmp);
                return $ok;
            }
        }
    }
    return rename($tmp, $dest);
}

/**
 * Get (creating if needed) the cached first-page thumbnail for a PDF.
 * opts: width (320), title, page_count, sha256, storage_dir, force,
 *       force_placeholder (tests / hosts where rendering is disabled),
 *       gs_binary.
 * @return array{name:string,path:string,source:string,width:int,height:int,cached:bool}
 *         source: imagick|ghostscript|placeholder
 */
function v5doc_thumbnail_for_pdf(string $pdfPath, array $opts = []): array
{
    $width = max(80, min(800, (int)($opts['width'] ?? 320)));
    $dir = v5doc_thumbnail_dir($opts);
    $name = v5doc_thumbnail_name($pdfPath, $width, $opts['sha256'] ?? null);
    $dest = $dir . '/' . $name;
    if (empty($opts['force']) && v5doc_thumbnail_resolve($name, $opts) !== null) {
        [$w, $h] = v5doc_png_dimensions($dest);
        return ['name' => $name, 'path' => $dest, 'source' => 'cache',
                'width' => $w, 'height' => $h, 'cached' => true];
    }
    $title = (string)($opts['title'] ?? basename($pdfPath));
    $pages = isset($opts['page_count']) ? (int)$opts['page_count']
        : v5doc_pdf_page_count($pdfPath);
    $tmp = $dest . '.tmp-' . bin2hex(random_bytes(4)) . '.png';
    $source = 'placeholder';
    $done = false;
    if (empty($opts['force_placeholder']) && is_file($pdfPath)) {
        if (v5doc_thumbnail_via_imagick($pdfPath, $tmp, $width)) { $source = 'imagick'; $done = true; }
        elseif (v5doc_thumbnail_via_ghostscript($pdfPath, $tmp, $width, $opts)) { $source = 'ghostscript'; $done = true; }
    }
    if (!$done) {
        if (!v5doc_thumbnail_placeholder($tmp, $title, $pages, $width)) {
            @unlink($tmp);
            throw new RuntimeException('Could not create a thumbnail (no GD and no zlib).');
        }
        $source = 'placeholder';
    }
    // Atomic publish: concurrent requests never see a half-written PNG.
    if (!@rename($tmp, $dest)) { @copy($tmp, $dest); @unlink($tmp); }
    @chmod($dest, 0660);
    [$w, $h] = v5doc_png_dimensions($dest);
    return ['name' => $name, 'path' => $dest, 'source' => $source,
            'width' => $w, 'height' => $h, 'cached' => false];
}

/** Prune cached thumbnails older than $days (cron wiring; cache is derived
 *  data, always safe to delete). Returns files removed. */
function v5doc_thumbnail_prune(int $days = 90, array $opts = []): int
{
    $dir = v5doc_thumbnail_dir($opts);
    $cut = time() - max(1, $days) * 86400;
    $n = 0;
    foreach (scandir($dir) ?: [] as $fn) {
        if (!v5doc_thumbnail_name_valid($fn)) continue;
        $p = $dir . '/' . $fn;
        if (is_file($p) && filemtime($p) < $cut && @unlink($p)) $n++;
    }
    return $n;
}

/* ------------------------------------------- 2. multi-document envelopes */
/*
 * Model: a real envelope_documents table, NOT a JSON column on envelopes.
 * Reasons (full note in docs.md): per-document SHA-256/page-count must be
 * queryable for the manifest and audit; (envelope_id, doc_index) uniqueness
 * and ordering are database-enforceable; fields.doc_index can be indexed and
 * validated against a row; JSON would need read-modify-write on every change
 * and gives MySQL/SQLite divergent query behaviour. Back-compat: doc_index 0
 * is the legacy document already named by envelopes.stored_name/sha256, so
 * single-document envelopes keep working untouched and can be backfilled
 * into envelope_documents lazily (v5doc_backfill_legacy_documents()).
 */

function v5doc_documents_ddl(bool $mysql): array
{
    $id = $mysql ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $eng = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : '';
    return [
        "CREATE TABLE IF NOT EXISTS envelope_documents (id $id, envelope_id INT NOT NULL, doc_index INT NOT NULL DEFAULT 0, original_name VARCHAR(255) NOT NULL, stored_name VARCHAR(255) NOT NULL, sha256 VARCHAR(64) NOT NULL, page_count INT NULL, source_kind VARCHAR(16) NOT NULL DEFAULT 'pdf', created_at VARCHAR(32) NOT NULL, UNIQUE (envelope_id, doc_index), UNIQUE (envelope_id, stored_name))$eng",
    ];
}

/** Idempotent schema ensure, following init_schema()'s introspect-first style
 *  in lib.php (no CREATE/ALTER spam on every request, real errors surface). */
function v5doc_ensure_schema(PDO $pdo, ?bool $mysql = null): void
{
    if ($mysql === null) {
        $mysql = function_exists('cfg')
            ? ((cfg()['db_driver'] ?? 'sqlite') === 'mysql')
            : ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql');
    }
    $haveTables = []; $haveCols = []; $haveIdx = [];
    if ($mysql) {
        foreach ($pdo->query('SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()') as $r) $haveTables[strtolower($r['TABLE_NAME'])] = true;
        foreach ($pdo->query('SELECT TABLE_NAME,COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()') as $r) $haveCols[strtolower($r['TABLE_NAME'])][strtolower($r['COLUMN_NAME'])] = true;
        foreach ($pdo->query('SELECT DISTINCT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()') as $r) $haveIdx[strtolower($r['INDEX_NAME'])] = true;
    } else {
        foreach ($pdo->query("SELECT name FROM sqlite_master WHERE type='table'") as $r) $haveTables[strtolower($r['name'])] = true;
        foreach ($pdo->query("SELECT name FROM sqlite_master WHERE type='index'") as $r) $haveIdx[strtolower($r['name'])] = true;
        if (isset($haveTables['fields'])) {
            foreach ($pdo->query('PRAGMA table_info(fields)') as $r) $haveCols['fields'][strtolower($r['name'])] = true;
        }
    }
    if (!isset($haveTables['envelope_documents'])) {
        foreach (v5doc_documents_ddl($mysql) as $ddl) $pdo->exec($ddl);
    }
    // fields.doc_index: 0 = first/legacy document. Existing rows default to 0,
    // which is exactly right for every pre-v5 envelope.
    if (isset($haveTables['fields']) && !isset($haveCols['fields']['doc_index'])) {
        $pdo->exec('ALTER TABLE fields ADD COLUMN doc_index INT NOT NULL DEFAULT 0');
    }
    foreach (['idx_env_docs_envelope' => 'envelope_documents (envelope_id, doc_index)',
              'idx_fields_env_doc' => 'fields (envelope_id, doc_index, page)'] as $name => $on) {
        if (!isset($haveIdx[$name])) {
            try { $pdo->exec("CREATE INDEX $name ON $on"); }
            catch (Throwable $ex) { error_log('HankoSign v5 index ' . $name . ': ' . $ex->getMessage()); }
        }
    }
}

/** Insert a doc_index=0 row for every legacy envelope that has none, copying
 *  envelopes.stored_name/original_name/sha256. Safe to run repeatedly.
 *  Returns rows inserted. */
function v5doc_backfill_legacy_documents(PDO $pdo): int
{
    $sql = "INSERT INTO envelope_documents (envelope_id, doc_index, original_name, stored_name, sha256, page_count, source_kind, created_at)
            SELECT e.id, 0, e.original_name, e.stored_name, e.sha256, NULL, 'pdf', e.created_at
            FROM envelopes e
            WHERE NOT EXISTS (SELECT 1 FROM envelope_documents d WHERE d.envelope_id = e.id)";
    return (int)$pdo->exec($sql);
}

function v5doc_add_document(PDO $pdo, int $envelopeId, array $doc): int
{
    $stored = basename(str_replace('\\', '/', (string)($doc['stored_name'] ?? '')));
    if ($stored === '') throw new InvalidArgumentException('Document stored_name is required.');
    $sha = strtolower((string)($doc['sha256'] ?? ''));
    if (!preg_match('/^[a-f0-9]{64}$/', $sha)) throw new InvalidArgumentException('Document sha256 must be 64 hex characters.');
    $kind = in_array($doc['source_kind'] ?? 'pdf', ['pdf', 'docx'], true) ? ($doc['source_kind'] ?? 'pdf') : 'pdf';
    $created = function_exists('now') ? now() : gmdate('Y-m-d H:i:s');
    $pdo->prepare('INSERT INTO envelope_documents (envelope_id,doc_index,original_name,stored_name,sha256,page_count,source_kind,created_at) VALUES (?,?,?,?,?,?,?,?)')
        ->execute([$envelopeId, max(0, (int)($doc['doc_index'] ?? 0)),
            v5doc_trunc(basename(str_replace('\\', '/', (string)($doc['original_name'] ?? $stored))), 255),
            $stored, $sha,
            isset($doc['page_count']) && (int)$doc['page_count'] > 0 ? (int)$doc['page_count'] : null,
            $kind, $created]);
    return (int)$pdo->lastInsertId();
}

function v5doc_list_documents(PDO $pdo, int $envelopeId): array
{
    $st = $pdo->prepare('SELECT * FROM envelope_documents WHERE envelope_id=? ORDER BY doc_index, id');
    $st->execute([$envelopeId]);
    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/** Normalise creation input: assign doc_index by position when omitted,
 *  basename stored/original names, lowercase hashes. Does not validate. */
function v5doc_normalise_documents(array $docs): array
{
    $out = [];
    foreach (array_values($docs) as $i => $d) {
        $out[] = [
            'doc_index' => isset($d['doc_index']) ? (int)$d['doc_index'] : $i,
            'original_name' => basename(str_replace('\\', '/', (string)($d['original_name'] ?? ($d['stored_name'] ?? ('document-' . ($i + 1) . '.pdf'))))),
            'stored_name' => basename(str_replace('\\', '/', (string)($d['stored_name'] ?? ''))),
            'sha256' => strtolower((string)($d['sha256'] ?? '')),
            'page_count' => isset($d['page_count']) && (int)$d['page_count'] > 0 ? (int)$d['page_count'] : null,
            'source_kind' => in_array($d['source_kind'] ?? 'pdf', ['pdf', 'docx'], true) ? ($d['source_kind'] ?? 'pdf') : 'pdf',
            'path' => isset($d['path']) ? (string)$d['path'] : null,
        ];
    }
    usort($out, static fn($a, $b) => $a['doc_index'] <=> $b['doc_index']);
    return $out;
}

function v5doc_document_path(array $doc, array $opts = []): string
{
    if (!empty($doc['path'])) return (string)$doc['path'];
    return v5doc_storage_dir($opts) . '/' . basename(str_replace('\\', '/', (string)($doc['stored_name'] ?? '')));
}

/**
 * Validate a document set. Returns '' when valid, else a user-facing error.
 * opts: max_docs (10), max_total_pages (1000), storage_dir,
 *       check_files (true: file exists, hash matches, PDF structure ok when
 *       lib.php's pdf_structure_error() is available).
 * doc_index values must be exactly 0..n-1: gaps would make field.doc_index
 * ambiguous, duplicates would silently overwrite a document's identity.
 */
function v5doc_validate_documents(array $docs, array $opts = []): string
{
    $maxDocs = max(1, (int)($opts['max_docs'] ?? 10));
    $maxPages = max(1, (int)($opts['max_total_pages'] ?? 1000));
    if (!$docs) return 'Add at least one document.';
    if (count($docs) > $maxDocs) return 'Too many documents (max ' . $maxDocs . ' per envelope).';
    $docs = v5doc_normalise_documents($docs);
    $seenStored = []; $totalPages = 0;
    foreach ($docs as $i => $d) {
        if ($d['doc_index'] !== $i) {
            return 'Documents must be numbered consecutively from 0 (document ' . ($i + 1) . ' has index ' . $d['doc_index'] . ').';
        }
        if ($d['stored_name'] === '' || $d['stored_name'] !== basename($d['stored_name'])) {
            return 'Document ' . ($i + 1) . ' has an invalid stored filename.';
        }
        if (isset($seenStored[$d['stored_name']])) return 'The same stored file is used for two documents.';
        $seenStored[$d['stored_name']] = true;
        if (!preg_match('/^[a-f0-9]{64}$/', $d['sha256'])) {
            return 'Document ' . ($i + 1) . ' (' . $d['original_name'] . ') has no valid SHA-256 hash.';
        }
        if ($d['page_count'] !== null) $totalPages += $d['page_count'];
        if (!empty($opts['check_files']) || !isset($opts['check_files'])) {
            $path = v5doc_document_path($d, $opts);
            if (!is_file($path)) return 'Document ' . ($i + 1) . ' (' . $d['original_name'] . ') is missing from storage.';
            if (!hash_equals($d['sha256'], (string)hash_file('sha256', $path))) {
                return 'Document ' . ($i + 1) . ' (' . $d['original_name'] . ') does not match its recorded SHA-256 hash.';
            }
            if (function_exists('pdf_structure_error')) {
                $err = pdf_structure_error($path);
                if ($err !== '') return 'Document ' . ($i + 1) . ' (' . $d['original_name'] . '): ' . $err;
            }
        }
    }
    if ($totalPages > $maxPages) return 'Documents total too many pages (max ' . $maxPages . ').';
    return '';
}

/**
 * Validate fields against a document set. Each field may carry doc_index
 * (default 0, so pre-v5 field arrays validate unchanged). A field pointing
 * at a non-existent document, or beyond that document's known page count,
 * is a legal-integrity bug and is rejected, never clamped — same rule as
 * create_envelope_record() applies to signer indexes.
 * opts: signer_count (when set, field signer/signer_id range is checked
 *       for the 'signer' 1-based creation form).
 */
function v5doc_validate_fields_for_documents(array $fields, array $docs, array $opts = []): string
{
    $docs = v5doc_normalise_documents($docs);
    $types = defined('FIELD_TYPES') ? FIELD_TYPES
        : ['signature', 'initials', 'date', 'name', 'text', 'number', 'checkbox', 'dropdown', 'radio'];
    foreach ($fields as $f) {
        $label = (string)($f['label'] ?? ($f['type'] ?? 'field'));
        $di = (int)($f['doc_index'] ?? 0);
        if ($di < 0 || $di >= count($docs)) {
            return 'Field "' . $label . '" points at document ' . ($di + 1) . ', but the envelope has ' . count($docs) . ' document(s).';
        }
        if (!in_array($f['type'] ?? '', $types, true)) return 'Unknown field type: ' . (string)($f['type'] ?? '');
        $page = (int)($f['page'] ?? 1);
        if ($page < 1) return 'Field "' . $label . '" has an invalid page number.';
        $known = $docs[$di]['page_count'];
        if ($known !== null && $page > $known) {
            return 'Field "' . $label . '" is on page ' . $page . ' of document ' . ($di + 1)
                . ' (' . $docs[$di]['original_name'] . '), which has only ' . $known . ' page(s).';
        }
        foreach (['x', 'y'] as $axis) {
            if (isset($f[$axis]) && ((float)$f[$axis] < 0 || (float)$f[$axis] > 95)) {
                return 'Field "' . $label . '" has an out-of-range ' . $axis . ' position.';
            }
        }
        if (isset($opts['signer_count'], $f['signer'])) {
            $s = (int)$f['signer'];
            if ($s < 1 || $s > (int)$opts['signer_count']) {
                return 'Field "' . $label . '" references signer ' . $s . ' who does not exist.';
            }
        }
    }
    return '';
}

/** Group fields as [doc_index][page] => field[] for stamping / prepare UI. */
function v5doc_fields_by_doc_page(array $fields): array
{
    $out = [];
    foreach ($fields as $f) {
        $out[(int)($f['doc_index'] ?? 0)][(int)($f['page'] ?? 1)][] = $f;
    }
    return $out;
}

/**
 * Per-document SHA-256 manifest for audit/cert. $docs entries may carry an
 * authoritative page_count (from FPDI during merge); page_range is the
 * 1-based range each document occupies in the merged signed PDF, which is
 * what lets a reader map a merged page back to its source document + hash.
 */
function v5doc_manifest(array $docs, array $opts = []): array
{
    $docs = v5doc_normalise_documents($docs);
    $entries = []; $next = 1; $total = 0;
    foreach ($docs as $d) {
        $pages = $d['page_count'] ?? 0;
        $entries[] = [
            'doc_index' => $d['doc_index'],
            'original_name' => $d['original_name'],
            'stored_name' => $d['stored_name'],
            'sha256' => $d['sha256'],
            'source_kind' => $d['source_kind'],
            'page_count' => $pages > 0 ? $pages : null,
            'merged_page_start' => $pages > 0 ? $next : null,
            'merged_page_end' => $pages > 0 ? $next + $pages - 1 : null,
        ];
        if ($pages > 0) { $next += $pages; $total += $pages; }
    }
    $canonical = json_encode($entries, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    return [
        'version' => 1,
        'envelope_id' => isset($opts['envelope_id']) ? (int)$opts['envelope_id'] : null,
        'title' => isset($opts['title']) ? (string)$opts['title'] : null,
        'generated_at' => (string)($opts['generated_at'] ?? gmdate('Y-m-d H:i:s') . ' UTC'),
        'documents' => $entries,
        'document_count' => count($entries),
        'total_pages' => $total > 0 ? $total : null,
        'merged_sha256' => $opts['merged_sha256'] ?? null,
        // Hash of the canonical document list itself: quoting this one value
        // in the audit chain binds every per-document hash + page range.
        'manifest_sha256' => hash('sha256', (string)$canonical),
    ];
}

function v5doc_manifest_lines(array $manifest): array
{
    $lines = ['Documents in this envelope (' . (int)($manifest['document_count'] ?? 0) . '):'];
    foreach (($manifest['documents'] ?? []) as $d) {
        $range = ($d['merged_page_start'] !== null)
            ? 'merged pages ' . $d['merged_page_start'] . '-' . $d['merged_page_end']
            : 'page range unknown';
        $lines[] = 'Document ' . ((int)$d['doc_index'] + 1) . ': ' . $d['original_name']
            . ' (' . ($d['page_count'] ?? '?') . ' pages, ' . $range . ')';
        $lines[] = '  SHA-256 ' . $d['sha256'];
    }
    $lines[] = 'Manifest SHA-256 ' . ($manifest['manifest_sha256'] ?? '');
    if (!empty($manifest['merged_sha256'])) $lines[] = 'Merged signed PDF SHA-256 ' . $manifest['merged_sha256'];
    return $lines;
}

/**
 * Merge documents (in doc_index order) into one signed PDF with FPDI,
 * stamping each field onto its own document's pages. Field coordinates are
 * percentages of that page, exactly as generate_signed_pdf() interprets them.
 * Signers: DB rows (id/name/email/sig_text/sig_file/signed_at); fields refer
 * by signer_id, or by 1-based 'signer' in creation form.
 * opts: storage_dir, fields, signers, appendix_lines (audit lines),
 *       include_manifest (default true: manifest appendix page),
 *       envelope_id, title.
 * Throws on any failure — unlike the single-doc path there is NO summary
 * fallback here, because a summary that silently drops documents 2..n would
 * misrepresent what was signed. The coordinator decides the fallback.
 * @return array{pages:int,sha256:string,manifest:array,mode:string}
 */
function v5doc_merge_pdfs(array $docs, string $destPath, array $opts = []): array
{
    $docs = v5doc_normalise_documents($docs);
    $err = v5doc_validate_documents($docs, $opts);
    if ($err !== '') throw new InvalidArgumentException($err);
    $fields = $opts['fields'] ?? [];
    $err = v5doc_validate_fields_for_documents($fields, $docs);
    if ($err !== '') throw new InvalidArgumentException($err);
    if (!v5doc_load_fpdf(true)) {
        throw new RuntimeException('Bundled FPDI/FPDF vendor folder is required to merge documents.');
    }
    $signerById = []; $signers = array_values($opts['signers'] ?? []);
    foreach ($signers as $s) if (isset($s['id'])) $signerById[(int)$s['id']] = $s;
    $byDocPage = v5doc_fields_by_doc_page($fields);

    $pdf = new \setasign\Fpdi\Fpdi();
    $pdf->SetCompression(false);
    $totalPages = 0; $orphans = [];
    foreach ($docs as $di => $doc) {
        $src = v5doc_document_path($doc, $opts);
        try {
            $pageCount = $pdf->setSourceFile($src);
        } catch (Throwable $ex) {
            throw new RuntimeException('Could not read document ' . ($di + 1)
                . ' (' . $doc['original_name'] . ') for merging. It may use PDF features FPDI cannot import (e.g. some compressed object streams); re-export it as a standard PDF.');
        }
        // Authoritative page count from FPDI replaces any DB claim.
        $docs[$di]['page_count'] = $pageCount;
        for ($p = 1; $p <= $pageCount; $p++) {
            $tpl = $pdf->importPage($p);
            $size = $pdf->getTemplateSize($tpl);
            $pdf->AddPage($size['orientation'], [$size['width'], $size['height']]);
            $pdf->useTemplate($tpl);
            $totalPages++;
            foreach ($byDocPage[$di][$p] ?? [] as $f) {
                $x = (float)($f['x'] ?? 10) / 100 * $size['width'];
                $y = (float)($f['y'] ?? 80) / 100 * $size['height'];
                $s = null;
                if (isset($f['signer_id'])) $s = $signerById[(int)$f['signer_id']] ?? null;
                elseif (isset($f['signer'])) $s = $signers[(int)$f['signer'] - 1] ?? null;
                if (function_exists('field_size')) { [$fw, $fh] = field_size($f); }
                else { $fw = 22.0; $fh = 5.0; }
                v5doc_stamp_field($pdf, $f, $s, $x, $y, $fw / 100 * $size['width'], $fh / 100 * $size['height'], $size['height'], v5doc_storage_dir($opts));
            }
        }
        // Fields beyond this document's real page count are recorded in the
        // appendix, never silently dropped (same rule as lib.php).
        foreach ($byDocPage[$di] ?? [] as $page => $pageFields) {
            if ($page > $pageCount) {
                foreach ($pageFields as $f) {
                    $orphans[] = 'Field on missing page ' . $page . ' of document ' . ($di + 1)
                        . ' (' . $doc['original_name'] . '): ' . ($f['label'] ?? '')
                        . ' = ' . (string)($f['value'] ?? '');
                }
            }
        }
    }
    $manifest = v5doc_manifest($docs, $opts);
    if (!isset($opts['include_manifest']) || $opts['include_manifest']) {
        $pdf->AddPage(); $totalPages++;
        $pdf->SetFont('Helvetica', 'B', 14);
        $pdf->Cell(0, 10, 'Signature audit appendix', 0, 1);
        $pdf->SetFont('Helvetica', '', 10);
        $lines = array_merge(v5doc_manifest_lines($manifest), $opts['appendix_lines'] ?? [], $orphans);
        foreach ($lines as $ln) {
            if ($pdf->GetY() > 270) { $pdf->AddPage(); $totalPages++; $pdf->SetFont('Helvetica', '', 10); }
            $pdf->MultiCell(0, 6, v5doc_text((string)$ln));
        }
    }
    $parent = dirname($destPath);
    if (!is_dir($parent)) @mkdir($parent, 0770, true);
    $tmp = $destPath . '.tmp-' . bin2hex(random_bytes(4));
    $pdf->Output('F', $tmp);
    if (!@rename($tmp, $destPath)) { @copy($tmp, $destPath); @unlink($tmp); }
    $sha = (string)hash_file('sha256', $destPath);
    $manifest['merged_sha256'] = $sha;
    return ['pages' => $totalPages, 'sha256' => $sha, 'manifest' => $manifest,
            'mode' => 'fpdi-merged-' . count($docs) . '-docs'];
}

/**
 * Convenience wrapper mirroring generate_signed_pdf()'s contract for the
 * maybe_complete() wiring: writes signed-<id>-<rand>.pdf into storage.
 * @return array{0:string,1:string,2:array} [stored name, mode, manifest]
 */
function v5doc_generate_signed_multi(array $env, array $signers, array $fields, array $docs, array $opts = []): array
{
    $name = 'signed-' . (int)($env['id'] ?? 0) . '-' . bin2hex(random_bytes(6)) . '.pdf';
    $opts['fields'] = $fields;
    $opts['signers'] = $signers;
    $opts['envelope_id'] = $opts['envelope_id'] ?? ($env['id'] ?? null);
    $opts['title'] = $opts['title'] ?? ($env['title'] ?? null);
    if (empty($opts['appendix_lines']) && function_exists('audit_lines')) {
        try { $opts['appendix_lines'] = audit_lines($env, $signers); } catch (Throwable $ex) { /* manifest still included */ }
    }
    $res = v5doc_merge_pdfs($docs, v5doc_storage_dir($opts) . '/' . $name, $opts);
    return [$name, $res['mode'], $res['manifest']];
}

/* ------------------------------------------------------ 3. Word .docx */
/*
 * Pure-PHP path fidelity (honest limits, repeated in docs.md): paragraphs,
 * headings, bold/italic/underline, font sizes, alignment, bullet/numbered
 * lists, tables with column widths/borders/shading, embedded PNG/JPEG/GIF
 * images, page breaks and section page size/margins are rendered. NOT
 * reproduced: exact Word pagination/line-breaking, floating text boxes,
 * headers/footers, footnotes/endnotes, comments, tracked changes (only the
 * final text is read), SmartArt/charts, embedded fonts, hyphenation,
 * justified spacing, EMF/WMF images, hyperlink clickability. LibreOffice,
 * when present, is preferred precisely because it handles most of that.
 */

const V5DOC_NS_W  = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
const V5DOC_NS_R  = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
const V5DOC_NS_A  = 'http://schemas.openxmlformats.org/drawingml/2006/main';
const V5DOC_NS_WP = 'http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing';

/** User-facing rejection for Word files we will not convert, or ''.
 *  Detection is by magic bytes first, extension second: a renamed .doc is
 *  still a .doc. */
function v5doc_word_rejection(string $path, string $originalName = ''): string
{
    $ext = strtolower(pathinfo($originalName !== '' ? $originalName : $path, PATHINFO_EXTENSION));
    $head = is_file($path) ? (string)@file_get_contents($path, false, null, 0, 8) : '';
    $isOle = substr($head, 0, 8) === "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"; // legacy Office compound file
    if ($isOle || $ext === 'doc') {
        return 'Legacy Word .doc files are not supported. Open the file in Word and save it as .docx (or export it to PDF), then upload again.';
    }
    if ($ext === 'docm' || $ext === 'dotm') {
        return 'Macro-enabled Word files (.docm) are not accepted. Save the file as .docx (macros removed) or export it to PDF, then upload again.';
    }
    if ($ext !== '' && $ext !== 'docx') {
        return 'Only PDF and Word .docx files can be uploaded here.';
    }
    if ($head !== '' && substr($head, 0, 2) !== 'PK') {
        return 'That file is not a valid .docx document.';
    }
    return '';
}

/**
 * Open + guard a .docx (a ZIP). Zip-bomb / traversal / macro guards run on
 * the central directory BEFORE anything is inflated:
 *   entry count, per-entry and total uncompressed size, compression ratio,
 *   entry names (no absolute paths, no ".."), required parts present,
 *   no VBA project. Nothing is extracted to disk by this function.
 * opts: max_bytes (20MB), max_entries (2000), max_entry_bytes (50MB),
 *       max_total_bytes (100MB), max_ratio (100).
 * @return array{zip:ZipArchive,entries:array<string,array{size:int,comp:int}>}
 */
function v5doc_docx_open(string $path, array $opts = []): array
{
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('The PHP zip extension (ZipArchive) is required to read .docx files. Ask your host to enable it, or upload a PDF instead.');
    }
    if (!class_exists('SimpleXMLElement')) {
        throw new RuntimeException('The PHP xml extension (SimpleXML) is required to read .docx files. Ask your host to enable it, or upload a PDF instead.');
    }
    $maxBytes = (int)($opts['max_bytes'] ?? 20 * 1024 * 1024);
    $size = is_file($path) ? (int)filesize($path) : 0;
    if ($size === 0) throw new InvalidArgumentException('That Word file is empty or missing.');
    if ($size > $maxBytes) throw new InvalidArgumentException('That Word file is too large (max ' . round($maxBytes / 1048576, 1) . ' MB).');
    $zip = new ZipArchive();
    if ($zip->open($path) !== true) throw new InvalidArgumentException('That file is not a valid .docx document (could not open it as a ZIP archive).');
    $maxEntries = (int)($opts['max_entries'] ?? 2000);
    $maxEntry = (int)($opts['max_entry_bytes'] ?? 50 * 1024 * 1024);
    $maxTotal = (int)($opts['max_total_bytes'] ?? 100 * 1024 * 1024);
    $maxRatio = (float)($opts['max_ratio'] ?? 100);
    try {
        if ($zip->numFiles > $maxEntries) {
            throw new InvalidArgumentException('That Word file contains too many parts (' . $zip->numFiles . ', max ' . $maxEntries . ').');
        }
        $entries = []; $total = 0;
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $st = $zip->statIndex($i);
            if ($st === false) continue;
            $name = str_replace('\\', '/', (string)$st['name']);
            if ($name === '' || $name[0] === '/' || preg_match('#(^|/)\.\.(/|$)#', $name)
                || preg_match('#^[A-Za-z]:/#', $name) || strpos($name, "\0") !== false) {
                throw new InvalidArgumentException('That Word file contains an unsafe part name and was rejected.');
            }
            $usize = (int)$st['size']; $csize = max(1, (int)$st['comp_size']);
            if ($usize > $maxEntry) throw new InvalidArgumentException('That Word file contains an oversized part (' . $name . ').');
            $total += $usize;
            if ($total > $maxTotal) throw new InvalidArgumentException('That Word file expands to too much data and was rejected (possible zip bomb).');
            if ($usize > 1048576 && ($usize / $csize) > $maxRatio) {
                throw new InvalidArgumentException('That Word file has a suspicious compression ratio and was rejected (possible zip bomb).');
            }
            $entries[$name] = ['size' => $usize, 'comp' => $csize, 'index' => $i];
        }
        foreach (['[Content_Types].xml', 'word/document.xml'] as $req) {
            if (!isset($entries[$req])) throw new InvalidArgumentException('That file is not a Word .docx document (missing ' . $req . ').');
        }
        if (isset($entries['word/vbaProject.bin'])) {
            throw new InvalidArgumentException('That Word file contains macros and was rejected. Save it as .docx without macros, or export it to PDF.');
        }
        return ['zip' => $zip, 'entries' => $entries];
    } catch (Throwable $ex) {
        $zip->close();
        throw $ex;
    }
}

/** Read one XML part with XXE defences: DOCTYPE/ENTITY declarations are
 *  rejected outright (real .docx parts never need them), external entities
 *  are never loaded (LIBXML_NONET, and LIBXML_NOENT is deliberately absent),
 *  and entity substitution stays off. */
function v5doc_docx_xml(ZipArchive $zip, string $name, bool $required = true): ?SimpleXMLElement
{
    $raw = $zip->getFromName($name);
    if ($raw === false) {
        if ($required) throw new InvalidArgumentException('That Word file is missing ' . $name . '.');
        return null;
    }
    if (preg_match('/<!DOCTYPE|<!ENTITY/i', $raw)) {
        throw new InvalidArgumentException('That Word file contains XML declarations that are not allowed (possible XXE attack) and was rejected.');
    }
    $prev = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($raw, 'SimpleXMLElement',
        LIBXML_NONET | LIBXML_COMPACT | LIBXML_NOERROR | LIBXML_NOWARNING);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    if ($xml === false) throw new InvalidArgumentException('That Word file contains unreadable XML in ' . $name . '.');
    return $xml;
}

function v5doc_w_attr(?SimpleXMLElement $el, string $name): ?string
{
    if ($el === null) return null;
    $a = $el->attributes(V5DOC_NS_W);
    return isset($a[$name]) ? (string)$a[$name] : null;
}

function v5doc_w_child(?SimpleXMLElement $el, string $name): ?SimpleXMLElement
{
    if ($el === null) return null;
    $c = $el->children(V5DOC_NS_W);
    return isset($c->$name) ? $c->$name : null;
}

function v5doc_w_on(?SimpleXMLElement $el): ?bool
{
    // <w:b/> = on, <w:b w:val="false"/> = explicitly off, absent = inherit.
    if ($el === null) return null;
    $v = v5doc_w_attr($el, 'val');
    if ($v === null) return true;
    return !in_array(strtolower($v), ['false', '0', 'off', 'none'], true);
}

/** Parse an rPr/pPr fragment into style keys. */
function v5doc_docx_rpr(?SimpleXMLElement $rPr): array
{
    $out = [];
    if ($rPr === null) return $out;
    $b = v5doc_w_on(v5doc_w_child($rPr, 'b')); if ($b !== null) $out['b'] = $b;
    $i = v5doc_w_on(v5doc_w_child($rPr, 'i')); if ($i !== null) $out['i'] = $i;
    $u = v5doc_w_child($rPr, 'u');
    if ($u !== null) {
        $v = v5doc_w_attr($u, 'val');
        $out['u'] = ($v === null || strtolower($v) !== 'none');
    }
    $sz = v5doc_w_child($rPr, 'sz');
    if ($sz !== null && ($v = v5doc_w_attr($sz, 'val')) !== null && is_numeric($v)) {
        $out['size'] = max(6.0, min(48.0, ((float)$v) / 2)); // half-points
    }
    $color = v5doc_w_child($rPr, 'color');
    if ($color !== null && ($v = v5doc_w_attr($color, 'val')) !== null
        && preg_match('/^[0-9A-Fa-f]{6}$/', $v)) {
        $out['color'] = strtoupper($v);
    }
    return $out;
}

/** styles.xml -> [styleId => merged style incl. basedOn chain]. */
function v5doc_docx_styles(ZipArchive $zip): array
{
    $xml = v5doc_docx_xml($zip, 'word/styles.xml', false);
    $raw = [];
    if ($xml !== null) {
        foreach ($xml->children(V5DOC_NS_W)->style as $st) {
            $id = v5doc_w_attr($st, 'styleId');
            if ($id === null || $id === '') continue;
            $nameEl = v5doc_w_child($st, 'name');
            $basedEl = v5doc_w_child($st, 'basedOn');
            $pPr = v5doc_w_child($st, 'pPr');
            $jc = $pPr !== null ? v5doc_w_child($pPr, 'jc') : null;
            $outline = $pPr !== null ? v5doc_w_child($pPr, 'outlineLvl') : null;
            $raw[$id] = array_merge(v5doc_docx_rpr(v5doc_w_child($st, 'rPr')), [
                'name' => $nameEl !== null ? (string)v5doc_w_attr($nameEl, 'val') : $id,
                'basedOn' => $basedEl !== null ? v5doc_w_attr($basedEl, 'val') : null,
                'align' => $jc !== null ? v5doc_w_attr($jc, 'val') : null,
                'outline' => $outline !== null ? (int)v5doc_w_attr($outline, 'val') : null,
            ]);
        }
    }
    // Resolve inheritance (parent first, child wins), cycle-safe.
    $resolved = [];
    $resolve = function (string $id, array $seen) use (&$resolve, $raw, &$resolved): array {
        if (isset($resolved[$id])) return $resolved[$id];
        if (!isset($raw[$id]) || isset($seen[$id]) || count($seen) > 10) return [];
        $seen[$id] = true;
        $parent = !empty($raw[$id]['basedOn']) ? $resolve((string)$raw[$id]['basedOn'], $seen) : [];
        $merged = array_merge($parent, array_filter($raw[$id], static fn($v) => $v !== null));
        return $resolved[$id] = $merged;
    };
    foreach (array_keys($raw) as $id) $resolve($id, []);
    return $resolved;
}

/** numbering.xml -> [numId => [level => ['fmt'=>, 'text'=>]]] */
function v5doc_docx_numbering(ZipArchive $zip): array
{
    $xml = v5doc_docx_xml($zip, 'word/numbering.xml', false);
    if ($xml === null) return [];
    $w = $xml->children(V5DOC_NS_W);
    $abstract = [];
    foreach ($w->abstractNum as $an) {
        $aid = v5doc_w_attr($an, 'abstractNumId');
        if ($aid === null) continue;
        foreach ($an->children(V5DOC_NS_W)->lvl as $lvl) {
            $ilvl = (int)(v5doc_w_attr($lvl, 'ilvl') ?? 0);
            $fmt = v5doc_w_child($lvl, 'numFmt');
            $txt = v5doc_w_child($lvl, 'lvlText');
            $abstract[$aid][$ilvl] = [
                'fmt' => $fmt !== null ? (string)v5doc_w_attr($fmt, 'val') : 'bullet',
                'text' => $txt !== null ? (string)v5doc_w_attr($txt, 'val') : '',
            ];
        }
    }
    $out = [];
    foreach ($w->num as $num) {
        $numId = v5doc_w_attr($num, 'numId');
        $ref = v5doc_w_child($num, 'abstractNumId');
        $aid = $ref !== null ? v5doc_w_attr($ref, 'val') : null;
        if ($numId !== null && $aid !== null && isset($abstract[$aid])) $out[$numId] = $abstract[$aid];
    }
    return $out;
}

/** word/_rels/document.xml.rels -> [rId => ['target'=>word/...,'external'=>bool]].
 *  External targets are flagged and NEVER fetched. */
function v5doc_docx_rels(ZipArchive $zip): array
{
    $xml = v5doc_docx_xml($zip, 'word/_rels/document.xml.rels', false);
    $out = [];
    if ($xml === null) return $out;
    foreach ($xml->children() as $rel) {
        $a = $rel->attributes();
        $id = isset($a['Id']) ? (string)$a['Id'] : '';
        $target = isset($a['Target']) ? (string)$a['Target'] : '';
        if ($id === '' || $target === '') continue;
        $external = isset($a['TargetMode']) && strtolower((string)$a['TargetMode']) === 'external';
        if (!$external) {
            $target = str_replace('\\', '/', $target);
            if ($target[0] === '/') $target = ltrim($target, '/');
            elseif (strpos($target, 'word/') !== 0) $target = 'word/' . $target;
            // Normalise any ../ segments without ever leaving the package.
            $parts = [];
            foreach (explode('/', $target) as $seg) {
                if ($seg === '..') array_pop($parts);
                elseif ($seg !== '.' && $seg !== '') $parts[] = $seg;
            }
            $target = implode('/', $parts);
        }
        $out[$id] = ['target' => $target, 'external' => $external,
                     'type' => isset($a['Type']) ? (string)$a['Type'] : ''];
    }
    return $out;
}

function v5doc_docx_number_label(string $fmt, string $lvlText, array $counters, int $level): string
{
    $n = $counters[$level] ?? 1;
    $render = static function (string $f, int $v): string {
        switch ($f) {
            case 'lowerLetter': case 'upperLetter':
                $s = '';
                while ($v > 0) { $v--; $s = chr(97 + ($v % 26)) . $s; $v = intdiv($v, 26); }
                return $f === 'upperLetter' ? strtoupper($s) : $s;
            case 'lowerRoman': case 'upperRoman':
                $map = [1000=>'m',900=>'cm',500=>'d',400=>'cd',100=>'c',90=>'xc',50=>'l',40=>'xl',10=>'x',9=>'ix',5=>'v',4=>'iv',1=>'i'];
                $s = '';
                foreach ($map as $k => $r) while ($v >= $k) { $s .= $r; $v -= $k; }
                return $f === 'upperRoman' ? strtoupper($s) : $s;
            case 'none': return '';
            default: return (string)$v; // decimal and friends
        }
    };
    if ($lvlText !== '' && strpos($lvlText, '%') !== false) {
        return (string)preg_replace_callback('/%(\d+)/',
            static fn($m) => $render($fmt, $counters[(int)$m[1] - 1] ?? 1), $lvlText);
    }
    return $render($fmt, $n) . '.';
}

/**
 * Parse a .docx into renderable blocks. Also used for text extraction.
 * opts: max_bytes etc (see v5doc_docx_open), image_dir (where embedded
 * images are materialised with generated names; default: a temp dir under
 * storage — caller owns cleanup when they pass their own).
 * @return array{blocks:array,warnings:string[],title:?string,page:array,image_dir:string}
 */
function v5doc_docx_parse(string $path, array $opts = []): array
{
    $opened = v5doc_docx_open($path, $opts);
    $zip = $opened['zip']; $entries = $opened['entries'];
    $warnings = [];
    try {
        $styles = v5doc_docx_styles($zip);
        $numbering = v5doc_docx_numbering($zip);
        $rels = v5doc_docx_rels($zip);
        $doc = v5doc_docx_xml($zip, 'word/document.xml');
        $title = null;
        $core = v5doc_docx_xml($zip, 'docProps/core.xml', false);
        if ($core !== null) {
            foreach ($core->children('http://purl.org/dc/elements/1.1/') as $k => $v) {
                if ($k === 'title' && trim((string)$v) !== '') $title = trim((string)$v);
            }
        }
        $imageDir = $opts['image_dir'] ?? v5doc_temp_dir(v5doc_storage_dir($opts), 'docx-img-');
        if (!is_dir($imageDir)) @mkdir($imageDir, 0700, true);
        $imageCache = [];
        $counters = []; // numId => [level => count]

        $extractImage = function (string $rId) use ($zip, $rels, $entries, $imageDir, &$imageCache, &$warnings): ?array {
            if (isset($imageCache[$rId])) return $imageCache[$rId];
            $rel = $rels[$rId] ?? null;
            if ($rel === null || $rel['external']) {
                $warnings[] = 'An externally linked image was skipped (external files are never fetched).';
                return $imageCache[$rId] = null;
            }
            $target = $rel['target'];
            $ext = strtolower(pathinfo($target, PATHINFO_EXTENSION));
            if (!in_array($ext, ['png', 'jpg', 'jpeg', 'gif'], true)) {
                $warnings[] = 'An embedded ' . ($ext ?: 'image') . ' image was skipped (only PNG/JPEG/GIF can be rendered).';
                return $imageCache[$rId] = null;
            }
            if (!isset($entries[$target])) return $imageCache[$rId] = null;
            $data = $zip->getFromName($target);
            if ($data === false || $data === '') return $imageCache[$rId] = null;
            // Generated name only: the package's path never reaches the disk.
            $file = $imageDir . '/img-' . hash('sha256', $data) . '.' . ($ext === 'jpeg' ? 'jpg' : $ext);
            if (!is_file($file)) {
                // Re-encode through GD when available: flattens alpha onto
                // white and normalises PNG variants FPDF's parser chokes on.
                $normalised = false;
                if (extension_loaded('gd') && function_exists('imagecreatefromstring')) {
                    $im = @imagecreatefromstring($data);
                    if ($im !== false) {
                        $flat = imagecreatetruecolor(imagesx($im), imagesy($im));
                        $white = imagecolorallocate($flat, 255, 255, 255);
                        imagefill($flat, 0, 0, $white);
                        imagecopy($flat, $im, 0, 0, 0, 0, imagesx($im), imagesy($im));
                        $file = $imageDir . '/img-' . hash('sha256', $data) . '.png';
                        $normalised = imagepng($flat, $file);
                        imagedestroy($im); imagedestroy($flat);
                    }
                }
                if (!$normalised) {
                    // A PNG GD cannot decode will also break FPDF's parser
                    // (with warnings); skip it cleanly instead.
                    if ($ext === 'png' && extension_loaded('gd')) {
                        $warnings[] = 'A corrupt embedded PNG image was skipped.';
                        return $imageCache[$rId] = null;
                    }
                    file_put_contents($file, $data);
                }
            }
            return $imageCache[$rId] = ['path' => $file, 'ext' => $ext];
        };

        // Recursive run collector: handles w:r, w:hyperlink, w:smartTag,
        // w:ins (tracked insertion: final text kept), w:bookmarkStart (skip).
        $collectRuns = function (SimpleXMLElement $parent, array $baseStyle) use (&$collectRuns, $styles, $extractImage, &$warnings): array {
            $runs = [];
            foreach ($parent->children(V5DOC_NS_W) as $tag => $node) {
                if ($tag === 'r') {
                    $rPr = v5doc_w_child($node, 'rPr');
                    $style = $baseStyle;
                    $rStyleEl = $rPr !== null ? v5doc_w_child($rPr, 'rStyle') : null;
                    $rStyleId = $rStyleEl !== null ? v5doc_w_attr($rStyleEl, 'val') : null;
                    if ($rStyleId !== null && isset($styles[$rStyleId])) {
                        $style = array_merge($style, array_intersect_key($styles[$rStyleId],
                            array_flip(['b', 'i', 'u', 'size', 'color'])));
                    }
                    $style = array_merge($style, v5doc_docx_rpr($rPr));
                    foreach ($node->children(V5DOC_NS_W) as $rt => $rn) {
                        if ($rt === 't') {
                            $runs[] = array_merge($style, ['text' => (string)$rn]);
                        } elseif ($rt === 'tab') {
                            $runs[] = array_merge($style, ['text' => '    ']);
                        } elseif ($rt === 'br' || $rt === 'cr') {
                            $type = v5doc_w_attr($rn, 'type');
                            $runs[] = ($type === 'page') ? ['page_break' => true] : ['line_break' => true];
                        } elseif ($rt === 'lastRenderedPageBreak') {
                            // Word's cached pagination hint, not an author break: ignore.
                        } elseif ($rt === 'drawing' || $rt === 'pict') {
                            $blips = $rn->xpath('.//a:blip') ?: [];
                            // xpath needs namespace registration per node.
                            if (!$blips) {
                                $rn->registerXPathNamespace('a', V5DOC_NS_A);
                                $blips = $rn->xpath('.//a:blip') ?: [];
                            }
                            $extent = null;
                            $rn->registerXPathNamespace('wp', V5DOC_NS_WP);
                            $exts = $rn->xpath('.//wp:extent') ?: [];
                            if ($exts) {
                                $a = $exts[0]->attributes();
                                if (isset($a['cx'], $a['cy'])) {
                                    // EMU -> mm (914400 EMU/inch)
                                    $extent = [(float)$a['cx'] / 36000, (float)$a['cy'] / 36000];
                                }
                            }
                            foreach ($blips as $blip) {
                                $ra = $blip->attributes(V5DOC_NS_R);
                                $rId = isset($ra['embed']) ? (string)$ra['embed'] : '';
                                if ($rId === '') continue;
                                $img = $extractImage($rId);
                                if ($img !== null) {
                                    $runs[] = ['image' => $img['path'],
                                               'w_mm' => $extent[0] ?? null, 'h_mm' => $extent[1] ?? null];
                                }
                            }
                            if (!$blips && $rt === 'pict') $warnings[] = 'A legacy VML picture was skipped.';
                        }
                    }
                } elseif (in_array($tag, ['hyperlink', 'smartTag', 'ins', 'sdtContent'], true)) {
                    $runs = array_merge($runs, $collectRuns($node, $baseStyle));
                } elseif ($tag === 'sdt') {
                    $content = v5doc_w_child($node, 'sdtContent');
                    if ($content !== null) $runs = array_merge($runs, $collectRuns($content, $baseStyle));
                }
                // w:del (tracked deletion), bookmarks, proofErr etc: skipped.
            }
            return $runs;
        };

        $parseParagraph = function (SimpleXMLElement $p) use ($styles, $numbering, $collectRuns, &$counters): array {
            $pPr = v5doc_w_child($p, 'pPr');
            $pStyleEl = $pPr !== null ? v5doc_w_child($pPr, 'pStyle') : null;
            $styleId = $pStyleEl !== null ? v5doc_w_attr($pStyleEl, 'val') : null;
            $style = ($styleId !== null && isset($styles[$styleId])) ? $styles[$styleId] : [];
            $name = (string)($style['name'] ?? $styleId ?? '');
            $heading = null;
            if (preg_match('/^heading\s*([1-6])$/i', trim($name), $m)) $heading = (int)$m[1];
            elseif (preg_match('/^heading([1-6])$/i', (string)$styleId, $m)) $heading = (int)$m[1];
            elseif (isset($style['outline']) && $style['outline'] !== null && $style['outline'] < 6
                    && stripos($name, 'heading') !== false) $heading = (int)$style['outline'] + 1;
            $isTitle = (strcasecmp(trim($name), 'Title') === 0);
            $jc = $pPr !== null ? v5doc_w_child($pPr, 'jc') : null;
            $align = ($jc !== null ? v5doc_w_attr($jc, 'val') : null) ?? ($style['align'] ?? null) ?? 'left';
            $align = in_array($align, ['center', 'right', 'both', 'left'], true) ? $align : 'left';
            $base = array_intersect_key($style, array_flip(['b', 'i', 'u', 'size', 'color']));
            if ($isTitle) $base = array_merge(['b' => true, 'size' => 24.0], $base);
            elseif ($heading !== null) {
                $sizes = [1 => 18.0, 2 => 15.0, 3 => 13.0, 4 => 12.0, 5 => 11.0, 6 => 11.0];
                $base = array_merge(['b' => true, 'size' => $sizes[$heading]], $base);
                if (!isset($base['size']) || $base['size'] < $sizes[$heading]) $base['size'] = $sizes[$heading];
            }
            // List membership
            $list = null;
            $numPr = $pPr !== null ? v5doc_w_child($pPr, 'numPr') : null;
            if ($numPr !== null) {
                $numIdEl = v5doc_w_child($numPr, 'numId');
                $ilvlEl = v5doc_w_child($numPr, 'ilvl');
                $numId = $numIdEl !== null ? v5doc_w_attr($numIdEl, 'val') : null;
                $level = $ilvlEl !== null ? max(0, min(8, (int)v5doc_w_attr($ilvlEl, 'val'))) : 0;
                if ($numId !== null && $numId !== '0') {
                    $def = $numbering[$numId][$level] ?? ['fmt' => 'bullet', 'text' => ''];
                    if ($def['fmt'] === 'bullet') {
                        $list = ['label' => "\xE2\x80\xA2", 'level' => $level]; // bullet •
                    } else {
                        $counters[$numId][$level] = ($counters[$numId][$level] ?? 0) + 1;
                        foreach (array_keys($counters[$numId]) as $l) {
                            if ($l > $level) unset($counters[$numId][$l]);
                        }
                        $list = ['label' => v5doc_docx_number_label($def['fmt'], $def['text'], $counters[$numId], $level),
                                 'level' => $level];
                    }
                }
            }
            $pageBreakBefore = $pPr !== null && v5doc_w_child($pPr, 'pageBreakBefore') !== null;
            return ['kind' => 'p', 'runs' => $collectRuns($p, $base), 'align' => $align,
                    'heading' => $heading, 'title' => $isTitle, 'list' => $list,
                    'page_break_before' => $pageBreakBefore,
                    'base_size' => (float)($base['size'] ?? 11.0)];
        };

        $parseTable = function (SimpleXMLElement $tbl) use (&$parseTable, $parseParagraph, &$warnings): array {
            $widths = [];
            $grid = v5doc_w_child($tbl, 'tblGrid');
            if ($grid !== null) {
                foreach ($grid->children(V5DOC_NS_W)->gridCol as $gc) {
                    $w = v5doc_w_attr($gc, 'w');
                    $widths[] = is_numeric($w) ? max(1.0, (float)$w / 56.7) : 30.0; // twips -> mm
                }
            }
            $rows = [];
            foreach ($tbl->children(V5DOC_NS_W)->tr as $tr) {
                $trPr = v5doc_w_child($tr, 'trPr');
                $isHeader = $trPr !== null && v5doc_w_child($trPr, 'tblHeader') !== null;
                $cells = [];
                foreach ($tr->children(V5DOC_NS_W)->tc as $tc) {
                    $tcPr = v5doc_w_child($tc, 'tcPr');
                    $spanEl = $tcPr !== null ? v5doc_w_child($tcPr, 'gridSpan') : null;
                    $span = $spanEl !== null ? max(1, (int)v5doc_w_attr($spanEl, 'val')) : 1;
                    $shd = $tcPr !== null ? v5doc_w_child($tcPr, 'shd') : null;
                    $fill = $shd !== null ? v5doc_w_attr($shd, 'fill') : null;
                    $paras = [];
                    foreach ($tc->children(V5DOC_NS_W) as $tag => $node) {
                        if ($tag === 'p') $paras[] = $parseParagraph($node);
                        elseif ($tag === 'tbl') {
                            $warnings[] = 'A nested table was flattened into its cell text.';
                            $nested = $parseTable($node);
                            foreach ($nested['rows'] as $nr) {
                                foreach ($nr['cells'] as $nc) $paras = array_merge($paras, $nc['paras']);
                            }
                        }
                    }
                    if (!$paras) $paras[] = ['kind' => 'p', 'runs' => [], 'align' => 'left',
                        'heading' => null, 'title' => false, 'list' => null,
                        'page_break_before' => false, 'base_size' => 11.0];
                    $cells[] = ['paras' => $paras, 'span' => $span,
                                'fill' => ($fill !== null && preg_match('/^[0-9A-Fa-f]{6}$/', $fill)
                                    && strtoupper($fill) !== 'AUTO') ? strtoupper($fill) : null];
                }
                if ($cells) $rows[] = ['cells' => $cells, 'header' => $isHeader];
            }
            return ['kind' => 'table', 'widths' => $widths, 'rows' => $rows];
        };

        $body = v5doc_w_child($doc, 'body');
        if ($body === null) throw new InvalidArgumentException('That Word file has no document body.');
        $blocks = [];
        $page = ['w_mm' => 210.0, 'h_mm' => 297.0, 'margin_mm' => 20.0, 'landscape' => false];
        foreach ($body->children(V5DOC_NS_W) as $tag => $node) {
            if ($tag === 'p') {
                $blocks[] = $parseParagraph($node);
                // Section properties can ride inside a paragraph's pPr.
                $pPr = v5doc_w_child($node, 'pPr');
                $sect = $pPr !== null ? v5doc_w_child($pPr, 'sectPr') : null;
                if ($sect !== null) $page = v5doc_docx_section($sect, $page);
            } elseif ($tag === 'tbl') {
                $blocks[] = $parseTable($node);
            } elseif ($tag === 'sectPr') {
                $page = v5doc_docx_section($node, $page);
            }
            // bookmarks, proofing marks, etc: ignored.
        }
        if (isset($entries['word/header1.xml']) || isset($entries['word/footer1.xml'])) {
            $warnings[] = 'Headers/footers are not reproduced by the built-in converter.';
        }
        return ['blocks' => $blocks, 'warnings' => array_values(array_unique($warnings)),
                'title' => $title, 'page' => $page, 'image_dir' => $imageDir];
    } finally {
        $zip->close();
    }
}

function v5doc_docx_section(SimpleXMLElement $sect, array $page): array
{
    $sz = v5doc_w_child($sect, 'pgSz');
    if ($sz !== null) {
        $w = v5doc_w_attr($sz, 'w'); $h = v5doc_w_attr($sz, 'h');
        $orient = v5doc_w_attr($sz, 'orient');
        if (is_numeric($w) && is_numeric($h)) {
            $page['w_mm'] = max(80.0, min(500.0, (float)$w / 56.7));
            $page['h_mm'] = max(80.0, min(500.0, (float)$h / 56.7));
        }
        $page['landscape'] = ($orient === 'landscape') || $page['w_mm'] > $page['h_mm'];
        if ($page['landscape'] && $page['w_mm'] < $page['h_mm']) {
            [$page['w_mm'], $page['h_mm']] = [$page['h_mm'], $page['w_mm']];
        }
    }
    $mar = v5doc_w_child($sect, 'pgMar');
    if ($mar !== null) {
        $left = v5doc_w_attr($mar, 'left');
        if (is_numeric($left)) $page['margin_mm'] = max(8.0, min(40.0, (float)$left / 56.7));
    }
    return $page;
}

/** Plain text of a .docx (search/index/test helper; same guards as parse). */
function v5doc_docx_extract_text(string $path, array $opts = []): string
{
    $parsed = v5doc_docx_parse($path, $opts);
    $lines = [];
    $paraText = static function (array $p): string {
        $s = '';
        if (!empty($p['list'])) $s .= $p['list']['label'] . ' ';
        foreach ($p['runs'] as $r) {
            if (isset($r['text'])) $s .= $r['text'];
            elseif (!empty($r['line_break'])) $s .= "\n";
        }
        return $s;
    };
    foreach ($parsed['blocks'] as $b) {
        if ($b['kind'] === 'p') $lines[] = $paraText($b);
        else foreach ($b['rows'] as $row) {
            $cells = [];
            foreach ($row['cells'] as $c) $cells[] = implode(' ', array_map($paraText, $c['paras']));
            $lines[] = implode(' | ', $cells);
        }
    }
    return trim(implode("\n", $lines));
}

/* --- pure-PHP .docx rendering via FPDF (mixed-style word wrap) --- */

function v5doc_docx_set_font(FPDF $pdf, array $run): float
{
    $size = max(6.0, min(48.0, (float)($run['size'] ?? 11.0)));
    $style = (!empty($run['b']) ? 'B' : '') . (!empty($run['i']) ? 'I' : '')
        . (!empty($run['u']) ? 'U' : '');
    $pdf->SetFont('Helvetica', $style, $size);
    if (!empty($run['color']) && preg_match('/^[0-9A-F]{6}$/', (string)$run['color'])) {
        $pdf->SetTextColor(hexdec(substr($run['color'], 0, 2)),
            hexdec(substr($run['color'], 2, 2)), hexdec(substr($run['color'], 4, 2)));
    } else {
        $pdf->SetTextColor(0, 0, 0);
    }
    return $size;
}

/**
 * Wrap runs into lines of segments at $widthMm.
 * @return array<int,array{segments:array,height:float,width:float}|array{page_break:bool}|array{image:string,w_mm:float,h_mm:float}>
 */
function v5doc_docx_wrap(FPDF $pdf, array $runs, float $widthMm): array
{
    $lines = []; $segments = []; $lineW = 0.0; $maxSize = 11.0;
    // Merge adjacent same-style tokens into one segment: fewer PDF text ops
    // and phrases stay intact in the text layer for search/copy.
    $push = function (array $seg) use (&$segments): void {
        $n = count($segments);
        if ($n > 0) {
            $last = $segments[$n - 1];
            $same = true;
            foreach (['b', 'i', 'u', 'size', 'color'] as $k) {
                if (($last[$k] ?? null) !== ($seg[$k] ?? null)) { $same = false; break; }
            }
            if ($same) { $segments[$n - 1]['text'] .= $seg['text']; return; }
        }
        $segments[] = $seg;
    };
    $flush = function () use ($pdf, &$lines, &$segments, &$lineW, &$maxSize): void {
        // Trim trailing spaces so right/center alignment is honest.
        while ($segments) {
            $last = $segments[count($segments) - 1];
            $trimmed = rtrim((string)$last['text']);
            if ($trimmed === $last['text']) break;
            if ($trimmed === '') { array_pop($segments); continue; }
            $segments[count($segments) - 1]['text'] = $trimmed;
            break;
        }
        $w = 0.0;
        foreach ($segments as $s) { v5doc_docx_set_font($pdf, $s); $w += $pdf->GetStringWidth(v5doc_text($s['text'])); }
        $lines[] = ['segments' => $segments, 'height' => max(4.5, $maxSize * 0.52), 'width' => $w];
        $segments = []; $lineW = 0.0; $maxSize = 11.0;
    };
    foreach ($runs as $run) {
        if (!empty($run['page_break'])) {
            if ($segments) $flush();
            $lines[] = ['page_break' => true];
            continue;
        }
        if (!empty($run['line_break'])) { $flush(); continue; }
        if (!empty($run['image'])) {
            if ($segments) $flush();
            $iw = $run['w_mm'] ?? 80.0; $ih = $run['h_mm'] ?? 60.0;
            if ($iw > $widthMm) { $ih *= $widthMm / $iw; $iw = $widthMm; }
            if ($ih > 160.0) { $iw *= 160.0 / $ih; $ih = 160.0; }
            $lines[] = ['image' => $run['image'], 'w_mm' => max(5.0, $iw), 'h_mm' => max(5.0, $ih)];
            continue;
        }
        $text = (string)($run['text'] ?? '');
        if ($text === '') continue;
        $size = v5doc_docx_set_font($pdf, $run);
        // Tokenise into words + spaces, preserving the run's style per token.
        preg_match_all('/\S+|\s+/u', $text, $m);
        foreach ($m[0] as $token) {
            $isSpace = trim($token) === '';
            if ($isSpace && !$segments) continue; // no leading space on a line
            $tw = $pdf->GetStringWidth(v5doc_text($token));
            if (!$isSpace && $tw > $widthMm) {
                // Single word wider than the column: split by characters.
                $chars = preg_split('//u', $token, -1, PREG_SPLIT_NO_EMPTY) ?: [];
                $piece = '';
                foreach ($chars as $ch) {
                    if ($pdf->GetStringWidth(v5doc_text($piece . $ch)) > $widthMm && $piece !== '') {
                        if ($segments && $lineW > 0) $flush();
                        $push(array_merge($run, ['text' => $piece]));
                        $maxSize = max($maxSize, $size);
                        $flush();
                        $piece = $ch;
                    } else $piece .= $ch;
                }
                if ($piece !== '') {
                    $push(array_merge($run, ['text' => $piece]));
                    $lineW += $pdf->GetStringWidth(v5doc_text($piece));
                    $maxSize = max($maxSize, $size);
                }
                continue;
            }
            if ($lineW + $tw > $widthMm && $segments) {
                $flush();
                if ($isSpace) continue;
            }
            $push(array_merge($run, ['text' => $token]));
            $lineW += $tw;
            $maxSize = max($maxSize, $size);
        }
    }
    if ($segments || !$lines) $flush();
    return $lines;
}

function v5doc_docx_render_pdf(array $parsed, string $destPath, array $opts = []): array
{
    if (!v5doc_load_fpdf(false)) {
        throw new RuntimeException('Bundled FPDF vendor folder is required to convert Word files.');
    }
    $page = $parsed['page'];
    $margin = (float)$page['margin_mm'];
    $pdf = new FPDF($page['landscape'] ? 'L' : 'P', 'mm', [(float)$page['w_mm'], (float)$page['h_mm']]);
    $pdf->SetCompression(false); // plain text layer: searchable, auditable
    $pdf->SetMargins($margin, $margin, $margin);
    $pdf->SetAutoPageBreak(false);
    $pdf->SetTitle(v5doc_text((string)($parsed['title'] ?? $opts['title'] ?? 'Document')));
    $pdf->SetCreator(function_exists('org_name')?org_name():'Document signing');
    $availW = (float)$page['w_mm'] - 2 * $margin;
    $bottom = (float)$page['h_mm'] - $margin;
    $pages = 0;
    $newPage = function () use ($pdf, &$pages): void { $pdf->AddPage(); $pages++; };
    $newPage();
    $warnings = $parsed['warnings'];

    $renderParagraph = function (array $p, float $x, float $width) use ($pdf, $newPage, $bottom, $margin, &$warnings): void {
        if (!empty($p['page_break_before']) && $pdf->GetY() > $margin + 1) $newPage();
        $indent = !empty($p['list']) ? min(36.0, $p['list']['level'] * 6.0) : 0.0;
        $labelW = !empty($p['list']) ? 7.0 : 0.0;
        $lines = v5doc_docx_wrap($pdf, $p['runs'], max(20.0, $width - $indent - $labelW));
        $first = true;
        foreach ($lines as $line) {
            if (!empty($line['page_break'])) { $newPage(); $first = false; continue; }
            if (!empty($line['image'])) {
                if ($pdf->GetY() + $line['h_mm'] > $bottom && $pdf->GetY() > $margin + 1) $newPage();
                try {
                    $pdf->Image($line['image'], $x + $indent, $pdf->GetY(), $line['w_mm'], $line['h_mm']);
                } catch (Throwable $ex) {
                    $warnings[] = 'An embedded image could not be rendered.';
                }
                $pdf->SetY($pdf->GetY() + $line['h_mm'] + 2);
                $first = false;
                continue;
            }
            $h = (float)$line['height'];
            if ($pdf->GetY() + $h > $bottom && $pdf->GetY() > $margin + 1) $newPage();
            $y = $pdf->GetY();
            $lineX = $x + $indent + $labelW;
            if ($p['align'] === 'center') $lineX += max(0.0, ($width - $indent - $labelW - $line['width']) / 2);
            elseif ($p['align'] === 'right') $lineX += max(0.0, $width - $indent - $labelW - $line['width']);
            // 'both' (justified) renders left-aligned: FPDF core has no
            // justification without stretching spaces dishonestly.
            if ($first && !empty($p['list'])) {
                $pdf->SetFont('Helvetica', '', max(9.0, min(12.0, (float)$p['base_size'])));
                $pdf->SetTextColor(0, 0, 0);
                $pdf->SetXY($x + $indent, $y);
                $pdf->Cell($labelW, $h, v5doc_text($p['list']['label']));
            }
            $cx = $lineX;
            foreach ($line['segments'] as $seg) {
                v5doc_docx_set_font($pdf, $seg);
                $t = v5doc_text((string)$seg['text']);
                $w = $pdf->GetStringWidth($t);
                $pdf->SetXY($cx, $y);
                $pdf->Cell($w + 0.1, $h, $t);
                $cx += $w;
            }
            $pdf->SetY($y + $h);
            $first = false;
        }
        $pdf->SetY($pdf->GetY() + (($p['heading'] ?? null) !== null || !empty($p['title']) ? 3.0 : 1.8));
    };

    foreach ($parsed['blocks'] as $block) {
        if ($block['kind'] === 'p') {
            // Skip wholly empty paragraphs that would only add drift, but keep
            // a small gap for intentional blank lines between content.
            $hasContent = false;
            foreach ($block['runs'] as $r) {
                if ((isset($r['text']) && trim($r['text']) !== '') || !empty($r['image']) || !empty($r['page_break'])) $hasContent = true;
            }
            if (!$hasContent) { $pdf->SetY(min($bottom, $pdf->GetY() + 2.0)); continue; }
            $renderParagraph($block, $margin, $availW);
        } elseif ($block['kind'] === 'table') {
            $widths = $block['widths'];
            $colCount = 0;
            foreach ($block['rows'] as $row) {
                $n = 0; foreach ($row['cells'] as $c) $n += $c['span'];
                $colCount = max($colCount, $n);
            }
            if ($colCount === 0) continue;
            while (count($widths) < $colCount) $widths[] = $availW / $colCount;
            $widths = array_slice($widths, 0, $colCount);
            $sum = array_sum($widths) ?: 1.0;
            $widths = array_map(static fn($w) => $w / $sum * $availW, $widths);
            foreach ($block['rows'] as $row) {
                // Measure: wrap every cell first, row height = tallest cell.
                $cellLines = []; $rowH = 6.0; $col = 0;
                foreach ($row['cells'] as $cell) {
                    $cw = 0.0;
                    for ($s = 0; $s < $cell['span'] && ($col + $s) < $colCount; $s++) $cw += $widths[$col + $s];
                    $col += $cell['span'];
                    $lines = [];
                    foreach ($cell['paras'] as $para) {
                        foreach (v5doc_docx_wrap($pdf, $para['runs'], max(12.0, $cw - 3.0)) as $ln) {
                            if (!empty($ln['page_break'])) continue;
                            $lines[] = $ln;
                        }
                    }
                    $h = 2.0;
                    foreach ($lines as $ln) $h += !empty($ln['image']) ? (float)$ln['h_mm'] + 1 : (float)$ln['height'];
                    $cellLines[] = ['lines' => $lines, 'w' => $cw, 'fill' => $cell['fill']];
                    $rowH = max($rowH, $h);
                }
                if ($pdf->GetY() + $rowH > $bottom && $pdf->GetY() > $margin + 1
                    && $rowH <= $bottom - $margin) {
                    $newPage();
                }
                $y = $pdf->GetY(); $x = $margin;
                foreach ($cellLines as $cell) {
                    if ($cell['fill'] !== null || $row['header']) {
                        $hex = $cell['fill'] ?? 'F3F4F6';
                        $pdf->SetFillColor(hexdec(substr($hex, 0, 2)), hexdec(substr($hex, 2, 2)), hexdec(substr($hex, 4, 2)));
                        $pdf->Rect($x, $y, $cell['w'], $rowH, 'F');
                    }
                    $pdf->SetDrawColor(156, 163, 175);
                    $pdf->Rect($x, $y, $cell['w'], $rowH);
                    $cy = $y + 1.0;
                    foreach ($cell['lines'] as $ln) {
                        if (!empty($ln['image'])) {
                            try { $pdf->Image($ln['image'], $x + 1.5, $cy, min($ln['w_mm'], $cell['w'] - 3), $ln['h_mm']); }
                            catch (Throwable $ex) { $warnings[] = 'A table image could not be rendered.'; }
                            $cy += (float)$ln['h_mm'] + 1;
                            continue;
                        }
                        $cx = $x + 1.5;
                        foreach ($ln['segments'] as $seg) {
                            if ($row['header']) $seg['b'] = true;
                            v5doc_docx_set_font($pdf, $seg);
                            $t = v5doc_text((string)$seg['text']);
                            $w = $pdf->GetStringWidth($t);
                            $pdf->SetXY($cx, $cy);
                            $pdf->Cell($w + 0.1, (float)$ln['height'], $t);
                            $cx += $w;
                        }
                        $cy += (float)$ln['height'];
                    }
                    $x += $cell['w'];
                }
                $pdf->SetY($y + $rowH);
            }
            $pdf->SetY($pdf->GetY() + 3.0);
        }
    }
    $parent = dirname($destPath);
    if (!is_dir($parent)) @mkdir($parent, 0770, true);
    $tmp = $destPath . '.tmp-' . bin2hex(random_bytes(4));
    $pdf->Output('F', $tmp);
    if (!@rename($tmp, $destPath)) { @copy($tmp, $destPath); @unlink($tmp); }
    return ['pages' => $pages, 'warnings' => array_values(array_unique($warnings))];
}

function v5doc_libreoffice_binary(array $opts = []): ?string
{
    $candidates = [];
    if (!empty($opts['soffice_binary'])) $candidates[] = (string)$opts['soffice_binary'];
    $env = getenv('HANKOSIGN_SOFFICE');
    if (is_string($env) && $env !== '') $candidates[] = $env;
    if (function_exists('cfg')) {
        $c = cfg();
        if (!empty($c['soffice_binary'])) $candidates[] = (string)$c['soffice_binary'];
    }
    $candidates = array_merge($candidates, [
        '/usr/bin/soffice', '/usr/bin/libreoffice', '/usr/local/bin/soffice',
        '/opt/libreoffice/program/soffice',
        '/Applications/LibreOffice.app/Contents/MacOS/soffice',
    ]);
    return v5doc_find_binary($candidates);
}

/** LibreOffice headless conversion. Isolated profile + HOME in a temp dir,
 *  hard timeout, output validated as a PDF. Returns true on success.
 *  Note: this executes a large native parser on untrusted input — hosts that
 *  cannot sandbox it should set prefer_libreoffice=false (docs.md). */
function v5doc_docx_via_libreoffice(string $src, string $dest, array $opts = []): bool
{
    if (!v5doc_exec_allowed() || !function_exists('proc_open')) return false;
    $bin = v5doc_libreoffice_binary($opts);
    if ($bin === null) return false;
    $base = v5doc_storage_dir($opts);
    $work = v5doc_temp_dir($base, 'docx-lo-');
    try {
        // Copy in under a generated name: the original filename never reaches
        // a shell or LibreOffice's path handling.
        $in = $work . '/input.docx';
        if (!@copy($src, $in)) return false;
        $cmd = [$bin, '--headless', '--norestore', '--nologo',
                '-env:UserInstallation=file://' . $work . '/profile',
                '--convert-to', 'pdf', '--outdir', $work, $in];
        $env = ['HOME' => $work, 'PATH' => (string)(getenv('PATH') ?: '/usr/bin:/bin'),
                'TMPDIR' => $work];
        $proc = @proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes, $work, $env);
        if (!is_resource($proc)) return false;
        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $deadline = time() + max(5, (int)($opts['libreoffice_timeout'] ?? 60));
        $code = null;
        while (time() < $deadline) {
            $status = proc_get_status($proc);
            if (!$status['running']) { $code = $status['exitcode']; break; }
            usleep(200000);
        }
        if ($code === null) { @proc_terminate($proc, 9); }
        @fclose($pipes[1]); @fclose($pipes[2]);
        @proc_close($proc);
        $out = $work . '/input.pdf';
        if ($code !== 0 || !is_file($out) || filesize($out) < 200) return false;
        if (substr((string)file_get_contents($out, false, null, 0, 5), 0, 5) !== '%PDF-') return false;
        $parent = dirname($dest);
        if (!is_dir($parent)) @mkdir($parent, 0770, true);
        $tmp = $dest . '.tmp-' . bin2hex(random_bytes(4));
        if (!@copy($out, $tmp)) return false;
        if (!@rename($tmp, $dest)) { @copy($tmp, $dest); @unlink($tmp); }
        return is_file($dest);
    } finally {
        v5doc_rm_temp_dir($work, $base, 'docx-lo-');
    }
}

/**
 * Convert a .docx upload (already moved to $srcPath by the caller) to PDF.
 * Guards run first regardless of renderer, so a zip bomb / macro file is
 * rejected before LibreOffice ever sees it.
 * opts: original_name, prefer_libreoffice (true), require_libreoffice,
 *       storage_dir, max_bytes, soffice_binary, libreoffice_timeout.
 * @return array{path:string,mode:string,warnings:string[],pages:int,sha256:string}
 *         mode: libreoffice|pure-php
 */
function v5doc_convert_docx_to_pdf(string $srcPath, string $destPath, array $opts = []): array
{
    $reject = v5doc_word_rejection($srcPath, (string)($opts['original_name'] ?? ''));
    if ($reject !== '') throw new InvalidArgumentException($reject);
    // Guard pass (also proves it is a real .docx) before any renderer.
    $opened = v5doc_docx_open($srcPath, $opts);
    $opened['zip']->close();

    $warnings = [];
    $preferLo = !isset($opts['prefer_libreoffice']) || $opts['prefer_libreoffice'];
    if ($preferLo && v5doc_libreoffice_binary($opts) !== null) {
        if (v5doc_docx_via_libreoffice($srcPath, $destPath, $opts)) {
            return ['path' => $destPath, 'mode' => 'libreoffice', 'warnings' => [],
                    'pages' => v5doc_pdf_page_count($destPath),
                    'sha256' => (string)hash_file('sha256', $destPath)];
        }
        if (!empty($opts['require_libreoffice'])) {
            throw new RuntimeException('LibreOffice conversion failed for that Word file. Try exporting it to PDF and uploading the PDF.');
        }
        $warnings[] = 'LibreOffice conversion failed; the built-in converter was used instead, so formatting may differ from Word.';
    } elseif (!empty($opts['require_libreoffice'])) {
        throw new RuntimeException('LibreOffice is not available on this server. Upload a PDF instead.');
    }

    $parsed = v5doc_docx_parse($srcPath, $opts);
    try {
        $opts['title'] = $opts['title'] ?? ($parsed['title'] ?? pathinfo((string)($opts['original_name'] ?? 'Document'), PATHINFO_FILENAME));
        $res = v5doc_docx_render_pdf($parsed, $destPath, $opts);
    } finally {
        // Only clean an image dir we created under storage.
        if (empty($opts['image_dir'])) {
            v5doc_rm_temp_dir($parsed['image_dir'], v5doc_storage_dir($opts), 'docx-img-');
        }
    }
    return ['path' => $destPath, 'mode' => 'pure-php',
            'warnings' => array_values(array_unique(array_merge($warnings, $res['warnings']))),
            'pages' => $res['pages'],
            'sha256' => (string)hash_file('sha256', $destPath)];
}
