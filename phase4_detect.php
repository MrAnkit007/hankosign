<?php
declare(strict_types=1);
/* Phase 4: heuristic field detection for HankoSign.
 *
 * PROPOSES signature/form fields from a PDF's embedded text layer so a human
 * can confirm, move, resize or delete each one before sending (Adobe-style
 * "detect fields", human confirmation mandatory). Nothing here creates,
 * saves or sends a field: callers must show the proposals in the editor and
 * only persist what the sender accepts.
 *
 * Pure PHP, no dependencies, no external calls, no eval. PHP 8.1+.
 * Include once (require_once). All functions are prefixed p4_detect_ except
 * the two public entry points p4_detect_fields_in_pdf() / p4_detect_summary().
 *
 * Geometry: x/y/w/h are percentages of the page, x from the left edge,
 * y from the TOP edge (matching the editor). 'page' is 1-based.
 * Field types match the app: signature, initials, date, name, text, number,
 * checkbox, dropdown, radio, attachment, formula.
 *
 * Method, in brief: parse indirect objects, inflate FlateDecode content
 * streams, extract text-showing operators (Tj, TJ, ', ") with approximate
 * positions from Tm/Td/TD/T*, then apply label / ruled-line / placeholder /
 * checkbox heuristics. Scanned or image-only PDFs have no text layer and
 * yield no proposals. See docs/PHASE4-DETECT-NOTES.md for limits.
 */

/** Default proposal box sizes per field type, as [width %, height %]. */
function p4_detect_default_size(string $type): array {
    $sizes = [
        'signature'  => [22.0, 5.0],
        'initials'   => [12.0, 3.2],
        'date'       => [18.0, 2.4],
        'name'       => [24.0, 2.4],
        'text'       => [24.0, 2.4],
        'number'     => [16.0, 2.4],
        'checkbox'   => [4.0, 2.4],
        'dropdown'   => [24.0, 2.4],
        'radio'      => [4.0, 2.4],
        'attachment' => [24.0, 3.2],
        'formula'    => [18.0, 2.4],
    ];
    return $sizes[$type] ?? [24.0, 2.4];
}

/** Hard limits, so a hostile or corrupt PDF cannot exhaust memory/time. */
function p4_detect_limits(): array {
    return [
        'max_file_bytes'    => 25 * 1024 * 1024, // spec cap: 25 MB
        'max_objects'       => 20000,            // indirect objects scanned
        'max_streams'       => 400,              // streams decoded
        'max_stream_raw'    => 10 * 1024 * 1024, // one stream, still compressed
        'max_stream_inflated' => 16 * 1024 * 1024,
        'max_total_inflated'  => 48 * 1024 * 1024,
        'max_content_streams' => 200,            // streams actually tokenised
        'max_text_items'    => 20000,
        'max_item_chars'    => 2000,
        'max_proposals'     => 60,
    ];
}

/**
 * Detect candidate fields in a PDF.
 *
 * @return array{ok: bool, proposals: array<int, array{
 *     type: string, label: string, page: int,
 *     x: float, y: float, w: float, h: float,
 *     confidence: float, reason: string, doc_index: int}>,
 *     notes: string[]}
 * ok=false only when the file cannot be read as a PDF at all (missing,
 * oversize, not a PDF, encrypted). A readable PDF with nothing detected
 * returns ok=true and an empty proposals list; check 'notes' for why.
 */
function p4_detect_fields_in_pdf(string $path, int $docIndex = 0): array {
    $limits = p4_detect_limits();
    $notes = [];
    $fail = static function (string $why) use ($notes): array {
        $notes[] = $why;
        return ['ok' => false, 'proposals' => [], 'notes' => $notes];
    };

    if (!is_file($path) || !is_readable($path)) {
        return $fail('File not found or not readable.');
    }
    $size = filesize($path);
    if ($size === false || $size === 0) {
        return $fail('File is empty.');
    }
    if ($size > $limits['max_file_bytes']) {
        return $fail('File is larger than the 25 MB detection limit; '
            . 'place fields manually or split the document.');
    }
    $data = file_get_contents($path);
    if ($data === false || $data === '') {
        return $fail('Could not read the file.');
    }
    // The %PDF- header may be preceded by a little junk in some producers.
    if (strpos(substr($data, 0, 1024), '%PDF-') === false) {
        return $fail('This does not look like a PDF file (no %PDF- header).');
    }
    if (preg_match('/\/Encrypt\s+(?:\d+\s+\d+\s+R|<<)/', $data) === 1) {
        return $fail('This PDF is encrypted/password-protected, so its text '
            . 'cannot be read. Remove the password or place fields manually.');
    }

    $parsed = p4_detect_parse_pdf($data, $limits, $notes);
    $pages = $parsed['pages'];       // each: ['w'=>pt,'h'=>pt,'contents'=>int[]]
    $streams = $parsed['streams'];   // each: ['obj'=>int,'content'=>?string,'dict'=>string]

    // ---- Assign content streams to pages ---------------------------------
    // Preferred: each /Type /Page object's /Contents references.
    // Fallback: content-like streams in file order, one per page.
    $byObj = [];
    foreach ($streams as $i => $s) {
        if ($s['content'] !== null) {
            $byObj[$s['obj']] = $i;
        }
    }
    $pageStreams = []; // page number (1-based) => list of stream indexes
    $mapped = 0;
    foreach ($pages as $pi => $page) {
        foreach ($page['contents'] as $objNum) {
            if (isset($byObj[$objNum])) {
                $pageStreams[$pi + 1][] = $byObj[$objNum];
                $mapped++;
            }
        }
    }
    $contentLike = [];
    foreach ($streams as $i => $s) {
        if ($s['content'] !== null && p4_detect_is_content_stream($s['content'])) {
            $contentLike[] = $i;
        }
    }
    if ($mapped > 0) {
        $notes[] = 'Pages matched to their content streams via /Contents references.';
    } else {
        $pageCount = max(1, count($pages));
        foreach ($contentLike as $i => $streamIdx) {
            // Sequential assignment; extra streams (e.g. a page split across
            // several streams) pile onto the last known page rather than
            // inventing pages. Positions then need extra human checking.
            $pageStreams[min($i + 1, $pageCount)][] = $streamIdx;
        }
        if ($contentLike !== []) {
            $notes[] = 'No /Contents mapping could be read (common when page '
                . 'objects live in compressed object streams); content streams '
                . 'were assigned to pages in file order, so check page numbers.';
        }
    }
    if ($pages === []) {
        // No page objects found at all: assume one page per content stream.
        $fallback = $parsed['fallback_size'];
        $n = max(1, count($contentLike));
        for ($i = 0; $i < $n; $i++) {
            $pages[] = ['w' => $fallback[0], 'h' => $fallback[1], 'contents' => []];
        }
        $notes[] = 'No /Type /Page objects were found; page count and size '
            . 'were estimated from the content streams.';
    }

    // ---- Extract positioned text, ruled lines and checkbox squares -------
    $items = [];  // text runs: text,page,x,y(baseline pt),fs,w_pt
    $lines = [];  // ruled lines: page,x1,x2,y,kind,item,char_from,char_to,used
    $rects = [];  // small squares: page,x,y(bottom pt),w,h
    $usedStreams = 0;
    foreach ($pageStreams as $pageNum => $streamIdxs) {
        foreach ($streamIdxs as $streamIdx) {
            if ($usedStreams >= $limits['max_content_streams']) {
                $notes[] = 'Stopped after ' . $limits['max_content_streams']
                    . ' content streams; later pages were not scanned.';
                break 2;
            }
            $usedStreams++;
            $out = p4_detect_extract_content(
                (string)$streams[$streamIdx]['content'], (int)$pageNum, $limits,
                count($items)
            );
            foreach ($out['items'] as $it) { $items[] = $it; }
            foreach ($out['lines'] as $ln) { $lines[] = $ln; }
            foreach ($out['rects'] as $rc) { $rects[] = $rc; }
            if (count($items) >= $limits['max_text_items']) {
                $notes[] = 'Text limit reached; the rest of the document was not scanned.';
                break 2;
            }
        }
    }

    $notes[] = count($pages) . ' page(s), ' . $usedStreams
        . ' content stream(s) scanned, ' . count($items) . ' text run(s) found.';
    if ($items === []) {
        $notes[] = 'No embedded text was found. Scanned/image PDFs, PDFs with '
            . 'text drawn as outlines, and some encrypted or object-stream '
            . 'PDFs yield nothing here; place fields manually.';
        return ['ok' => true, 'proposals' => [], 'notes' => $notes];
    }

    $proposals = p4_detect_heuristics($items, $lines, $rects, $pages, $docIndex, $limits, $notes);
    return ['ok' => true, 'proposals' => $proposals, 'notes' => $notes];
}

/** Plain-language summary of a detection result, including its limits. */
function p4_detect_summary(array $result): string {
    $notes = $result['notes'] ?? [];
    if (empty($result['ok'])) {
        $why = $notes !== [] ? (string)end($notes) : 'The file could not be read.';
        return 'Field detection could not run: ' . $why
            . ' You can still place every field manually in the editor.';
    }
    $proposals = $result['proposals'] ?? [];
    if ($proposals === []) {
        return 'No fields were detected. This usually means the PDF is a scan '
            . 'or image with no embedded text, or it has no recognisable '
            . 'labels, ruled lines or placeholders. Place fields manually; '
            . 'detection never guesses on image-only documents.';
    }
    $byType = [];
    $pages = [];
    $high = 0;
    foreach ($proposals as $p) {
        $byType[$p['type']] = ($byType[$p['type']] ?? 0) + 1;
        $pages[(int)$p['page']] = true;
        if ((float)$p['confidence'] >= 0.8) { $high++; }
    }
    ksort($byType);
    $plurals = [
        'signature' => 'signatures', 'initials' => 'initials', 'date' => 'dates',
        'name' => 'names', 'text' => 'text fields', 'number' => 'numbers',
        'checkbox' => 'checkboxes', 'dropdown' => 'dropdowns', 'radio' => 'radios',
        'attachment' => 'attachments', 'formula' => 'formulas',
    ];
    $parts = [];
    foreach ($byType as $type => $n) {
        $parts[] = $n . ' ' . ($n === 1 ? $type : ($plurals[$type] ?? $type . 's'));
    }
    $total = count($proposals);
    return 'Detected ' . $total . ' possible field' . ($total === 1 ? '' : 's')
        . ' (' . implode(', ', $parts) . ') across ' . count($pages)
        . ' page' . (count($pages) === 1 ? '' : 's') . '; ' . $high
        . ' with high confidence. These are proposals only: positions are '
        . 'approximate, some may be wrong or duplicated, and real fields may '
        . 'have been missed (especially on scanned pages, which yield '
        . 'nothing). Review, move, resize or delete each one before sending.';
}

/** Build one proposal, clamped onto the page, geometry rounded to 2dp. */
function p4_detect_proposal(
    string $type, string $label, int $page,
    float $x, float $y, float $w, float $h,
    float $confidence, string $reason, int $docIndex
): array {
    $w = max(1.0, min(100.0, $w));
    $h = max(0.8, min(100.0, $h));
    $x = max(0.0, min(100.0 - $w, $x));
    $y = max(0.0, min(100.0 - $h, $y));
    $label = trim(preg_replace('/\s+/', ' ', $label) ?? $label);
    if ($label === '') {
        $label = ucfirst($type);
    }
    if (p4_detect_strlen($label) > 80) {
        $label = p4_detect_substr($label, 0, 80);
    }
    return [
        'type' => $type,
        'label' => $label,
        'page' => max(1, $page),
        'x' => round($x, 2),
        'y' => round($y, 2),
        'w' => round($w, 2),
        'h' => round($h, 2),
        'confidence' => round(max(0.0, min(1.0, $confidence)), 2),
        'reason' => $reason,
        'doc_index' => $docIndex,
    ];
}

/** Character length that works with or without mbstring. */
function p4_detect_strlen(string $s): int {
    return function_exists('mb_strlen') ? mb_strlen($s, 'UTF-8') : strlen($s);
}

/** Character substring that works with or without mbstring. */
function p4_detect_substr(string $s, int $start, ?int $length = null): string {
    if (function_exists('mb_substr')) {
        return mb_substr($s, $start, $length, 'UTF-8');
    }
    return $length === null ? substr($s, $start) : substr($s, $start, $length);
}

/**
 * Normalise extracted bytes to UTF-8 text. Valid UTF-8 (synthetic files,
 * some producers) is kept; otherwise bytes are read as Windows-1252/Latin-1,
 * which covers the common WinAnsiEncoding case approximately.
 */
function p4_detect_to_utf8(string $bytes): string {
    if ($bytes === '' || preg_match('//u', $bytes) === 1) {
        return $bytes;
    }
    $out = '';
    $n = strlen($bytes);
    for ($i = 0; $i < $n; $i++) {
        $c = ord($bytes[$i]);
        if ($c < 0x80) {
            $out .= $bytes[$i];
        } elseif ($c >= 0xA0) {
            $out .= chr(0xC0 | ($c >> 6)) . chr(0x80 | ($c & 0x3F));
        } else {
            $out .= ' '; // control / undefined WinAnsi slots
        }
    }
    return $out;
}

/* -------------------------------------------------------------------------
 * PDF structure parsing (objects, pages, MediaBox, streams)
 * ---------------------------------------------------------------------- */

/**
 * Split the file into indirect objects; collect page dictionaries and
 * decoded streams. Deliberately forgiving: xref tables are ignored, so
 * slightly broken files still parse, at the cost of possibly seeing
 * superseded object revisions (dedupe later absorbs most duplicates).
 *
 * @return array{pages: array, streams: array, fallback_size: array{0:float,1:float}}
 */
function p4_detect_parse_pdf(string $data, array $limits, array &$notes): array {
    $defaultSize = [595.0, 842.0]; // A4 in points

    // First MediaBox anywhere is usually the inherited Pages-root box.
    $fallbackSize = $defaultSize;
    if (preg_match('/\/MediaBox\s*\[\s*(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s*\]/', $data, $m) === 1) {
        $fallbackSize = p4_detect_mediabox_size($m, $defaultSize);
    }

    $pages = [];
    $streams = [];
    $totalInflated = 0;
    $skippedFilter = 0;
    $skippedOversize = 0;

    if (preg_match_all('/(\d+)\s+(\d+)\s+obj\b/', $data, $objs, PREG_OFFSET_CAPTURE) === false) {
        return ['pages' => [], 'streams' => [], 'fallback_size' => $fallbackSize];
    }
    $count = min(count($objs[0]), $limits['max_objects']);
    if (count($objs[0]) > $count) {
        $notes[] = 'Object limit reached; only the first ' . $count . ' objects were scanned.';
    }
    $fileLen = strlen($data);

    for ($i = 0; $i < $count; $i++) {
        $objNum = (int)$objs[1][$i][0];
        $start = $objs[0][$i][1] + strlen($objs[0][$i][0]);
        $end = ($i + 1 < count($objs[0])) ? $objs[0][$i + 1][1] : $fileLen;
        // Cap the slice we inspect; stream data is handled by offsets below.
        $slice = substr($data, $start, min($end - $start, $limits['max_stream_raw'] + 65536));

        $streamPos = p4_detect_find_stream_keyword($slice);
        $dict = $streamPos === null ? substr($slice, 0, 8192) : substr($slice, 0, $streamPos);

        // --- Page dictionary? (/Type /Page, but not /Pages) ---
        if (preg_match('/\/Type\s*\/Page(?![A-Za-z])/', $dict) === 1) {
            $size = $fallbackSize;
            if (preg_match('/\/MediaBox\s*\[\s*(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s*\]/', $dict, $mm) === 1) {
                $size = p4_detect_mediabox_size($mm, $fallbackSize);
            }
            $contents = [];
            if (preg_match('/\/Contents\s*\[([^\]]*)\]/', $dict, $cm) === 1) {
                if (preg_match_all('/(\d+)\s+\d+\s+R/', $cm[1], $refs) !== false) {
                    foreach ($refs[1] as $r) { $contents[] = (int)$r; }
                }
            } elseif (preg_match('/\/Contents\s+(\d+)\s+\d+\s+R/', $dict, $cm) === 1) {
                $contents[] = (int)$cm[1];
            }
            $pages[] = ['w' => $size[0], 'h' => $size[1], 'contents' => $contents];
        }

        // --- Stream data? ---
        if ($streamPos === null) {
            continue;
        }
        if (count($streams) >= $limits['max_streams']) {
            $notes[] = 'Stream limit reached; remaining streams were not decoded.';
            break;
        }
        $dataStart = $streamPos + 6; // strlen('stream')
        // Stream data starts after a single CRLF or LF (PDF spec).
        if (substr($slice, $dataStart, 2) === "\r\n") {
            $dataStart += 2;
        } elseif (isset($slice[$dataStart]) && ($slice[$dataStart] === "\n" || $slice[$dataStart] === "\r")) {
            $dataStart += 1;
        }
        $endPos = strpos($slice, 'endstream', $dataStart);
        if ($endPos === false) {
            continue; // truncated/hostile stream: ignore it
        }
        $rawLen = $endPos - $dataStart;
        // A direct /Length is more precise than hunting for 'endstream'
        // (binary data may itself contain that byte sequence).
        if (preg_match('/\/Length\s+(\d+)(?!\s+\d+\s+R)/', $dict, $lm) === 1) {
            $declared = (int)$lm[1];
            if ($declared > 0 && $declared <= $rawLen) {
                $rawLen = $declared;
            }
        } else {
            // Without /Length, the EOL before 'endstream' is not data.
            if ($rawLen >= 2 && substr($slice, $dataStart + $rawLen - 2, 2) === "\r\n") {
                $rawLen -= 2;
            } elseif ($rawLen >= 1 && ($slice[$dataStart + $rawLen - 1] === "\n" || $slice[$dataStart + $rawLen - 1] === "\r")) {
                $rawLen -= 1;
            }
        }
        if ($rawLen > $limits['max_stream_raw']) {
            $skippedOversize++;
            $streams[] = ['obj' => $objNum, 'content' => null, 'dict' => $dict];
            continue;
        }
        $raw = substr($slice, $dataStart, $rawLen);
        $content = p4_detect_decode_stream($raw, $dict, $limits, $skippedFilter);
        if ($content !== null) {
            $totalInflated += strlen($content);
            if ($totalInflated > $limits['max_total_inflated']) {
                $notes[] = 'Total decoded-content limit reached; later streams were skipped.';
                $content = null;
            }
        }
        $streams[] = ['obj' => $objNum, 'content' => $content, 'dict' => $dict];
    }

    if ($skippedFilter > 0) {
        $notes[] = $skippedFilter . ' stream(s) used a filter other than '
            . 'FlateDecode (images, fonts, object streams) and were skipped.';
    }
    if ($skippedOversize > 0) {
        $notes[] = $skippedOversize . ' oversize stream(s) were skipped.';
    }
    return ['pages' => $pages, 'streams' => $streams, 'fallback_size' => $fallbackSize];
}

/** Validate a MediaBox match into [widthPt, heightPt], or the fallback. */
function p4_detect_mediabox_size(array $m, array $fallback): array {
    $w = abs((float)$m[3] - (float)$m[1]);
    $h = abs((float)$m[4] - (float)$m[2]);
    if ($w >= 72.0 && $w <= 5000.0 && $h >= 72.0 && $h <= 5000.0) {
        return [$w, $h];
    }
    return $fallback;
}

/** Offset of the 'stream' keyword in an object slice, or null. */
function p4_detect_find_stream_keyword(string $slice): ?int {
    $offset = 0;
    while (($pos = strpos($slice, 'stream', $offset)) !== false) {
        $before = $pos >= 3 ? substr($slice, $pos - 3, 3) : '';
        $after = substr($slice, $pos + 6, 2);
        $afterOk = $after !== '' && ($after[0] === "\n" || $after[0] === "\r");
        // 'endstream' contains 'stream'; a real keyword follows the dict.
        if ($before !== 'end' && $afterOk) {
            return $pos;
        }
        $offset = $pos + 6;
    }
    return null;
}

/**
 * Decode one stream: uncompressed as-is, FlateDecode via zlib/raw inflate
 * with a hard output cap (zip-bomb guard). Other filters return null.
 */
function p4_detect_decode_stream(string $raw, string $dict, array $limits, int &$skippedFilter): ?string {
    $cap = $limits['max_stream_inflated'];
    if (preg_match('/\/Filter\b/', $dict) !== 1) {
        return strlen($raw) <= $cap ? $raw : null;
    }
    if (strpos($dict, 'FlateDecode') === false && preg_match('/\/Filter\s*\/Fl\b/', $dict) !== 1) {
        $skippedFilter++;
        return null;
    }
    // Predictor-encoded streams (xref/object streams) are not page content.
    if (preg_match('/\/Predictor\s+([2-9]|\d{2,})/', $dict) === 1
        && preg_match('/\/Type\s*\/(?:XRef|ObjStm)/', $dict) === 1) {
        $skippedFilter++;
        return null;
    }
    // max_length = cap+1 lets us detect "would have produced more".
    $out = @gzuncompress($raw, $cap + 1);
    if ($out === false) {
        $out = @gzinflate($raw, $cap + 1); // raw DEFLATE, no zlib header
    }
    if ($out === false) {
        $out = @gzdecode($raw, $cap + 1); // gzip wrapper, rare
    }
    if ($out === false || strlen($out) > $cap) {
        return null;
    }
    return $out;
}

/** Heuristic: does this decoded stream look like page content (text ops)? */
function p4_detect_is_content_stream(string $content): bool {
    if (strpos($content, 'BT') === false) {
        return false;
    }
    return preg_match('/\b(?:Tj|TJ|Tm|Td|TD)\b/', $content) === 1
        || preg_match("/(?:^|[\s\)\]])[\"'](?:\s|$)/", $content) === 1;
}

/* -------------------------------------------------------------------------
 * Content-stream extraction: positioned text runs, ruled lines, squares
 * ---------------------------------------------------------------------- */

/**
 * Tokenise one content stream and extract:
 *  items: text runs with baseline position (points, PDF bottom-left origin)
 *  lines: underscore runs in text + horizontal stroked vector lines
 *  rects: small square rectangles (likely drawn checkboxes)
 * Positions are approximate: glyph widths are estimated at 0.5em and
 * rotations/shears are only roughly honoured via Tm/cm.
 */
function p4_detect_extract_content(string $content, int $page, array $limits, int $itemBase): array {
    $items = [];
    $lines = [];
    $rects = [];
    $st = [
        'x' => 0.0, 'y' => 0.0, 'line_x' => 0.0, 'line_y' => 0.0,
        'fs' => 11.0, 'leading' => 0.0, 'tm_scale' => 1.0,
        'ctm' => [1.0, 0.0, 0.0, 1.0, 0.0, 0.0], 'ctm_stack' => [],
        'cur' => null, 'segments' => [],
    ];
    $operands = [];
    $len = strlen($content);
    $pos = 0;
    $guard = 0;
    $maxItemsHere = max(0, $limits['max_text_items'] - $itemBase);

    while ($pos < $len && ++$guard <= 2000000) {
        $ch = $content[$pos];
        if ($ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\n" || $ch === "\f" || $ch === "\0") {
            $pos++;
            continue;
        }
        if ($ch === '%') { // comment to end of line
            $nl = strpos($content, "\n", $pos);
            $pos = $nl === false ? $len : $nl + 1;
            continue;
        }
        if ($ch === '(') {
            [$bytes, $pos] = p4_detect_parse_literal($content, $pos);
            $operands[] = ['t' => 'str', 'v' => $bytes];
            continue;
        }
        if ($ch === '<') {
            if (substr($content, $pos, 2) === '<<') {
                $pos = p4_detect_skip_dict($content, $pos);
                $operands[] = ['t' => 'dict', 'v' => null];
            } else {
                [$bytes, $pos] = p4_detect_parse_hex($content, $pos);
                $operands[] = ['t' => 'str', 'v' => $bytes];
            }
            continue;
        }
        if ($ch === '[') {
            [$arr, $pos] = p4_detect_parse_array($content, $pos);
            $operands[] = ['t' => 'arr', 'v' => $arr];
            continue;
        }
        if ($ch === '/' && preg_match('/\G\/([^\s\/<>\[\](){}%]+)/', $content, $m, 0, $pos) === 1) {
            $operands[] = ['t' => 'name', 'v' => $m[1]];
            $pos += strlen($m[0]);
            continue;
        }
        if (($ch >= '0' && $ch <= '9') || $ch === '+' || $ch === '-' || $ch === '.') {
            if (preg_match('/\G[+-]?(?:\d+\.?\d*|\.\d+)/', $content, $m, 0, $pos) === 1) {
                $operands[] = ['t' => 'num', 'v' => (float)$m[0]];
                $pos += strlen($m[0]);
                continue;
            }
            $pos++;
            continue;
        }
        // Operator word (Tj, TJ, Td, Tm, T*, ', ", re, S, ...)
        if (preg_match("/\G(?:[A-Za-z][A-Za-z0-9]*\\*?|'|\")/", $content, $m, 0, $pos) === 1) {
            $op = $m[0];
            $pos += strlen($op);
            p4_detect_apply_operator($op, $operands, $st, $page, $itemBase, $limits, $items, $lines, $rects);
            $operands = [];
            if (count($items) >= $maxItemsHere) {
                break;
            }
            continue;
        }
        $pos++; // stray byte: skip, never loop forever
    }
    return ['items' => $items, 'lines' => $lines, 'rects' => $rects];
}

/** Parse a literal string starting at '('; returns [bytes, newPos]. */
function p4_detect_parse_literal(string $s, int $pos): array {
    $len = strlen($s);
    $pos++; // consume '('
    $depth = 1;
    $out = '';
    while ($pos < $len && $depth > 0) {
        $ch = $s[$pos];
        if ($ch === '\\') {
            $next = $pos + 1 < $len ? $s[$pos + 1] : '';
            if ($next >= '0' && $next <= '7') { // octal escape, up to 3 digits
                $oct = $next;
                for ($k = 2; $k <= 3 && $pos + $k < $len; $k++) {
                    $d = $s[$pos + $k];
                    if ($d < '0' || $d > '7') { break; }
                    $oct .= $d;
                }
                $out .= chr(octdec($oct) & 0xFF);
                $pos += 1 + strlen($oct);
                continue;
            }
            $map = ['n' => "\n", 'r' => "\r", 't' => "\t", 'b' => "\b", 'f' => "\f",
                    '(' => '(', ')' => ')', '\\' => '\\'];
            if (isset($map[$next])) {
                $out .= $map[$next];
                $pos += 2;
            } elseif ($next === "\r" || $next === "\n") { // line continuation
                $pos += ($next === "\r" && substr($s, $pos + 1, 2) === "\r\n") ? 3 : 2;
            } elseif ($next === '') {
                $pos++;
            } else {
                $out .= $next; // unknown escape: the character itself
                $pos += 2;
            }
            continue;
        }
        if ($ch === '(') {
            $depth++;
            $out .= $ch;
            $pos++;
            continue;
        }
        if ($ch === ')') {
            $depth--;
            if ($depth > 0) { $out .= $ch; }
            $pos++;
            continue;
        }
        $out .= $ch;
        $pos++;
        if (strlen($out) > 65536) { // hostile string guard
            break;
        }
    }
    return [$out, $pos];
}

/** Parse a hex string <...>; returns [bytes, newPos]. Decodes UTF-16BE. */
function p4_detect_parse_hex(string $s, int $pos): array {
    $end = strpos($s, '>', $pos);
    if ($end === false) {
        return ['', strlen($s)];
    }
    $hex = preg_replace('/[^0-9A-Fa-f]/', '', substr($s, $pos + 1, $end - $pos - 1)) ?? '';
    if (strlen($hex) % 2 === 1) {
        $hex .= '0';
    }
    $bytes = $hex === '' ? '' : (hex2bin(substr($hex, 0, 131072)) ?: '');
    // UTF-16BE with BOM, or the tell-tale 00 xx 00 xx pattern of 2-byte codes.
    $isUtf16 = strncmp($bytes, "\xFE\xFF", 2) === 0
        || (strlen($bytes) >= 4 && $bytes[0] === "\0" && $bytes[2] === "\0" && $bytes[1] !== "\0");
    if ($isUtf16) {
        $out = '';
        for ($i = (strncmp($bytes, "\xFE\xFF", 2) === 0 ? 2 : 0); $i + 1 < strlen($bytes); $i += 2) {
            $code = (ord($bytes[$i]) << 8) | ord($bytes[$i + 1]);
            $out .= $code < 0x80 ? chr($code)
                : ($code < 0x800
                    ? chr(0xC0 | ($code >> 6)) . chr(0x80 | ($code & 0x3F))
                    : chr(0xE0 | ($code >> 12)) . chr(0x80 | (($code >> 6) & 0x3F)) . chr(0x80 | ($code & 0x3F)));
        }
        $bytes = $out;
    }
    return [$bytes, $end + 1];
}

/** Skip a << ... >> dictionary (marked-content properties etc.). */
function p4_detect_skip_dict(string $s, int $pos): int {
    $len = strlen($s);
    $depth = 0;
    while ($pos < $len) {
        $two = substr($s, $pos, 2);
        if ($two === '<<') { $depth++; $pos += 2; continue; }
        if ($two === '>>') {
            $depth--;
            $pos += 2;
            if ($depth <= 0) { return $pos; }
            continue;
        }
        if ($s[$pos] === '(') {
            [, $pos] = p4_detect_parse_literal($s, $pos);
            continue;
        }
        $pos++;
    }
    return $pos;
}

/** Parse an array [...] of strings/numbers/names (TJ operand). */
function p4_detect_parse_array(string $s, int $pos): array {
    $len = strlen($s);
    $pos++; // consume '['
    $out = [];
    $guard = 0;
    while ($pos < $len && ++$guard <= 100000) {
        $ch = $s[$pos];
        if ($ch === ']') { $pos++; break; }
        if ($ch === '(') {
            [$bytes, $pos] = p4_detect_parse_literal($s, $pos);
            $out[] = ['t' => 'str', 'v' => $bytes];
            continue;
        }
        if ($ch === '<' && substr($s, $pos, 2) !== '<<') {
            [$bytes, $pos] = p4_detect_parse_hex($s, $pos);
            $out[] = ['t' => 'str', 'v' => $bytes];
            continue;
        }
        if ($ch === '[') {
            [$nested, $pos] = p4_detect_parse_array($s, $pos);
            $out[] = ['t' => 'arr', 'v' => $nested];
            continue;
        }
        if (preg_match('/\G[+-]?(?:\d+\.?\d*|\.\d+)/', $s, $m, 0, $pos) === 1
            && ($ch === '+' || $ch === '-' || $ch === '.' || ($ch >= '0' && $ch <= '9'))) {
            $out[] = ['t' => 'num', 'v' => (float)$m[0]];
            $pos += strlen($m[0]);
            continue;
        }
        $pos++;
    }
    return [$out, $pos];
}

/** Numeric operands only, in order. */
function p4_detect_nums(array $operands): array {
    $nums = [];
    foreach ($operands as $o) {
        if ($o['t'] === 'num') { $nums[] = $o['v']; }
    }
    return $nums;
}

/** Transform a point by the current transformation matrix. */
function p4_detect_transform(array $ctm, float $x, float $y): array {
    return [$ctm[0] * $x + $ctm[2] * $y + $ctm[4],
            $ctm[1] * $x + $ctm[3] * $y + $ctm[5]];
}

/** Record one shown text run and any underscore ruled lines inside it. */
function p4_detect_show_text(
    string $bytes, array &$st, int $page, int $itemBase, array $limits,
    array &$items, array &$lines
): void {
    $text = p4_detect_to_utf8($bytes);
    if (p4_detect_strlen($text) > $limits['max_item_chars']) {
        $text = p4_detect_substr($text, 0, $limits['max_item_chars']);
    }
    $ctm = $st['ctm'];
    $scaleX = hypot($ctm[0], $ctm[1]);
    $scaleY = hypot($ctm[2], $ctm[3]);
    if ($scaleX <= 0.01) { $scaleX = 1.0; }
    if ($scaleY <= 0.01) { $scaleY = 1.0; }
    $effFs = max(4.0, min(72.0, $st['fs'] * $st['tm_scale'] * $scaleY));
    $charW = $st['fs'] * $st['tm_scale'] * 0.5 * $scaleX; // avg glyph ~0.5em
    [$px, $py] = p4_detect_transform($ctm, $st['x'], $st['y']);

    if (trim($text) !== '') {
        $itemIdx = $itemBase + count($items);
        $items[] = [
            'text' => $text, 'page' => $page,
            'x' => $px, 'y' => $py, 'fs' => $effFs, 'cw' => max(1.0, $charW),
        ];
        if (preg_match_all('/_{4,}/', $text, $runs, PREG_OFFSET_CAPTURE) !== false) {
            foreach ($runs[0] as [$run, $byteOff]) {
                $charFrom = p4_detect_strlen(substr($text, 0, $byteOff));
                $x1 = $px + $charFrom * $charW;
                $x2 = $x1 + strlen($run) * $charW;
                $lines[] = [
                    'page' => $page, 'x1' => min($x1, $x2), 'x2' => max($x1, $x2),
                    'y' => $py, 'kind' => 'underscore', 'item' => $itemIdx,
                    'char_from' => $charFrom, 'char_to' => $charFrom + strlen($run),
                    'used' => false,
                ];
            }
        }
    }
    // Advance the pen approximately so following runs on the line land right.
    $st['x'] += p4_detect_strlen($text) * $st['fs'] * $st['tm_scale'] * 0.5;
}

/** Apply one content-stream operator to the extraction state. */
function p4_detect_apply_operator(
    string $op, array $operands, array &$st, int $page, int $itemBase,
    array $limits, array &$items, array &$lines, array &$rects
): void {
    $nums = p4_detect_nums($operands);
    switch ($op) {
        case 'BT':
            $st['x'] = $st['y'] = $st['line_x'] = $st['line_y'] = 0.0;
            $st['tm_scale'] = 1.0;
            break;
        case 'Tf':
            if (count($nums) >= 1 && $nums[count($nums) - 1] > 0) {
                $st['fs'] = min(200.0, $nums[count($nums) - 1]);
            }
            break;
        case 'TL':
            if (count($nums) >= 1) { $st['leading'] = $nums[0]; }
            break;
        case 'Tm':
            if (count($nums) >= 6) {
                $st['x'] = $st['line_x'] = $nums[4];
                $st['y'] = $st['line_y'] = $nums[5];
                $scale = hypot($nums[2], $nums[3]);
                $st['tm_scale'] = $scale > 0.01 ? $scale : 1.0;
            }
            break;
        case 'Td':
        case 'TD':
            if (count($nums) >= 2) {
                if ($op === 'TD') { $st['leading'] = -$nums[1]; }
                $st['line_x'] += $nums[0];
                $st['line_y'] += $nums[1];
                $st['x'] = $st['line_x'];
                $st['y'] = $st['line_y'];
            }
            break;
        case 'T*':
            $lead = $st['leading'] > 0 ? $st['leading'] : $st['fs'] * 1.2;
            $st['line_y'] -= $lead;
            $st['x'] = $st['line_x'];
            $st['y'] = $st['line_y'];
            break;
        case 'Tj':
        case "'":
        case '"':
            if ($op !== 'Tj') { // ' and " move to the next line first
                $lead = $st['leading'] > 0 ? $st['leading'] : $st['fs'] * 1.2;
                $st['line_y'] -= $lead;
                $st['x'] = $st['line_x'];
                $st['y'] = $st['line_y'];
            }
            foreach (array_reverse($operands) as $o) {
                if ($o['t'] === 'str') {
                    p4_detect_show_text($o['v'], $st, $page, $itemBase, $limits, $items, $lines);
                    break;
                }
            }
            break;
        case 'TJ':
            foreach ($operands as $o) {
                if ($o['t'] !== 'arr') { continue; }
                $text = '';
                foreach ($o['v'] as $el) {
                    if ($el['t'] === 'str') {
                        $text .= $el['v'];
                    } elseif ($el['t'] === 'num' && $el['v'] < -200) {
                        // Large negative kern = visible word gap.
                        if ($text !== '' && substr($text, -1) !== ' ') { $text .= ' '; }
                    }
                }
                p4_detect_show_text($text, $st, $page, $itemBase, $limits, $items, $lines);
            }
            break;
        case 'q':
            $st['ctm_stack'][] = $st['ctm'];
            break;
        case 'Q':
            if ($st['ctm_stack'] !== []) { $st['ctm'] = array_pop($st['ctm_stack']); }
            break;
        case 'cm':
            if (count($nums) >= 6) {
                [$a, $b, $c, $d, $e, $f] = $nums;
                [$A, $B, $C, $D, $E, $F] = $st['ctm'];
                $st['ctm'] = [
                    $a * $A + $b * $C, $a * $B + $b * $D,
                    $c * $A + $d * $C, $c * $B + $d * $D,
                    $e * $A + $f * $C + $E, $e * $B + $f * $D + $F,
                ];
            }
            break;
        case 'm':
            if (count($nums) >= 2) { $st['cur'] = [$nums[0], $nums[1]]; }
            break;
        case 'l':
            if (count($nums) >= 2 && $st['cur'] !== null) {
                $st['segments'][] = [$st['cur'], [$nums[0], $nums[1]]];
                $st['cur'] = [$nums[0], $nums[1]];
            }
            break;
        case 're':
            if (count($nums) >= 4) {
                [$rx, $ry, $rw, $rh] = $nums;
                [$x1, $y1] = p4_detect_transform($st['ctm'], $rx, $ry);
                [$x2, $y2] = p4_detect_transform($st['ctm'], $rx + $rw, $ry + $rh);
                $w = abs($x2 - $x1);
                $h = abs($y2 - $y1);
                if ($w >= 40.0 && $h <= 2.5) { // thin wide rect = ruled line
                    $lines[] = [
                        'page' => $page, 'x1' => min($x1, $x2), 'x2' => max($x1, $x2),
                        'y' => ($y1 + $y2) / 2, 'kind' => 'vector', 'item' => -1,
                        'char_from' => -1, 'char_to' => -1, 'used' => false,
                    ];
                } elseif ($w >= 6.0 && $w <= 22.0 && $h >= 6.0 && $h <= 22.0
                    && $w / max(1.0, $h) >= 0.6 && $w / max(1.0, $h) <= 1.7) {
                    $rects[] = [
                        'page' => $page, 'x' => min($x1, $x2), 'y' => min($y1, $y2),
                        'w' => $w, 'h' => $h,
                    ];
                }
            }
            break;
        case 'S':
        case 's':
        case 'B':
        case 'B*':
        case 'b':
        case 'b*':
            // Commit stroked horizontal segments as candidate ruled lines.
            foreach ($st['segments'] as [$p1, $p2]) {
                [$x1, $y1] = p4_detect_transform($st['ctm'], $p1[0], $p1[1]);
                [$x2, $y2] = p4_detect_transform($st['ctm'], $p2[0], $p2[1]);
                if (abs($y2 - $y1) <= 1.5 && abs($x2 - $x1) >= 40.0) {
                    $lines[] = [
                        'page' => $page, 'x1' => min($x1, $x2), 'x2' => max($x1, $x2),
                        'y' => ($y1 + $y2) / 2, 'kind' => 'vector', 'item' => -1,
                        'char_from' => -1, 'char_to' => -1, 'used' => false,
                    ];
                }
            }
            $st['segments'] = [];
            $st['cur'] = null;
            break;
        case 'f':
        case 'f*':
        case 'n':
            $st['segments'] = [];
            $st['cur'] = null;
            break;
        default:
            // Colour, clipping, marked content, Do, etc.: not needed here.
            break;
    }
}

/* -------------------------------------------------------------------------
 * Heuristics: turn positioned text/lines/squares into field proposals
 * Confidence is deliberately honest and tiered:
 *   0.95 placeholder/anchor token   0.80 label + ruled line (or checkbox
 *   square with text)               0.60 label only / date blank
 *   0.40 ruled line only            0.70 drawn vector square/line variants
 * ---------------------------------------------------------------------- */

function p4_detect_heuristics(
    array $items, array $lines, array $rects, array $pages,
    int $docIndex, array $limits, array &$notes
): array {
    $proposals = [];
    $pageSize = static function (int $page) use ($pages): array {
        $p = $pages[$page - 1] ?? ($pages[count($pages) - 1] ?? ['w' => 595.0, 'h' => 842.0]);
        return [(float)$p['w'], (float)$p['h']];
    };
    // Percent x for a point coordinate; percent y-from-top for a baseline.
    $pctX = static function (int $page, float $pt) use ($pageSize): float {
        [$w] = $pageSize($page);
        return $pt / $w * 100.0;
    };
    $topY = static function (int $page, float $baselinePt) use ($pageSize): float {
        [, $h] = $pageSize($page);
        return ($h - $baselinePt) / $h * 100.0;
    };
    $add = static function (
        string $type, string $label, int $page, float $x, float $y,
        float $w, float $h, float $conf, string $reason
    ) use (&$proposals, $docIndex): void {
        $proposals[] = p4_detect_proposal($type, $label, $page, $x, $y, $w, $h, $conf, $reason, $docIndex);
    };
    // Box sitting on a ruled line: bottom edge on the line, width from line.
    $addOverLine = static function (
        string $type, string $label, array $line, float $conf, string $reason
    ) use ($add, $pctX, $topY): void {
        [, $h] = p4_detect_default_size($type);
        $lineW = $pctX((int)$line['page'], (float)$line['x2'] - (float)$line['x1']);
        $w = max(8.0, min(70.0, $lineW));
        if ($type === 'signature' && $w < 14.0) { $w = 14.0; }
        $add($type, $label, (int)$line['page'],
            $pctX((int)$line['page'], (float)$line['x1']),
            $topY((int)$line['page'], (float)$line['y']) - $h + 0.3,
            $w, $h, $conf, $reason);
    };

    /* ---- 1. Placeholder tokens {{signature}}, {{text:City}}, /s1/ ------ */
    $dateBlankItems = [];
    foreach ($items as $idx => $item) {
        $text = $item['text'];
        if (preg_match_all('/\{\{\s*([A-Za-z][A-Za-z0-9_ \-]*?)\s*(?::\s*([^}]{1,80}?)\s*)?\}\}/',
                $text, $ms, PREG_OFFSET_CAPTURE) !== false) {
            foreach ($ms[0] as $k => [$token, $byteOff]) {
                $word = strtolower(trim(str_replace(['_', '-'], ' ', $ms[1][$k][0])));
                $given = isset($ms[2][$k]) && $ms[2][$k][1] >= 0 ? trim($ms[2][$k][0]) : '';
                [$type, $label] = p4_detect_placeholder_type($word);
                if ($given !== '') { $label = $given; }
                [$dw, $dh] = p4_detect_default_size($type);
                $charOff = p4_detect_strlen(substr($text, 0, $byteOff));
                $tokenW = $pctX($item['page'], p4_detect_strlen($token) * $item['cw']);
                $add($type, $label, $item['page'],
                    $pctX($item['page'], $item['x'] + $charOff * $item['cw']),
                    $topY($item['page'], $item['y']) - $dh * 0.8,
                    max($dw, min(60.0, $tokenW)), $dh, 0.95,
                    'Placeholder ' . $token . ' in document text');
            }
        }
        // DocuSign-style anchor tags: /s1/, /sig1/, /date1/, /initials1/ ...
        if (preg_match_all('/(?<![\w\/])\/(s|sig|signature|initials?|date|name|text|checkbox|check|radio)(\d{1,2})\/(?![\w\/])/i',
                $text, $ms, PREG_OFFSET_CAPTURE) !== false) {
            foreach ($ms[0] as $k => [$token, $byteOff]) {
                [$type, $label] = p4_detect_placeholder_type(strtolower($ms[1][$k][0]));
                $label .= ' ' . $ms[2][$k][0];
                [$dw, $dh] = p4_detect_default_size($type);
                $charOff = p4_detect_strlen(substr($text, 0, $byteOff));
                $add($type, $label, $item['page'],
                    $pctX($item['page'], $item['x'] + $charOff * $item['cw']),
                    $topY($item['page'], $item['y']) - $dh * 0.8,
                    $dw, $dh, 0.95, 'Anchor tag ' . $token . ' in document text');
            }
        }
        /* ---- 1b. Date blanks __/__/____ -------------------------------- */
        if (preg_match_all('/_{2,}\s*\/\s*_{2,}\s*\/\s*_{2,}/', $text, $ms, PREG_OFFSET_CAPTURE) !== false) {
            foreach ($ms[0] as [$token, $byteOff]) {
                $charOff = p4_detect_strlen(substr($text, 0, $byteOff));
                $charEnd = $charOff + p4_detect_strlen($token);
                [$dw, $dh] = p4_detect_default_size('date');
                $spanW = $pctX($item['page'], p4_detect_strlen($token) * $item['cw']);
                $add('date', 'Date', $item['page'],
                    $pctX($item['page'], $item['x'] + $charOff * $item['cw']),
                    $topY($item['page'], $item['y']) - $dh + 0.3,
                    max($dw, min(60.0, $spanW)), $dh, 0.6,
                    'Date blank __/__/____ in document text');
                $dateBlankItems[$idx] = true;
                foreach ($lines as $li => $line) {
                    if ($line['item'] === $idx
                        && $line['char_from'] >= $charOff && $line['char_from'] < $charEnd) {
                        $lines[$li]['used'] = true;
                    }
                }
            }
        }
    }

    /* ---- 2. Checkbox squares in text: ☐ □ ☑ ☒ [ ] ---------------------- */
    foreach ($items as $item) {
        $text = $item['text'];
        if (preg_match_all('/(☐|□|☑|☒|\[\s*\]|\[\s*[xX]\s*\])/u', $text, $ms, PREG_OFFSET_CAPTURE) === false) {
            continue;
        }
        foreach ($ms[0] as [$glyph, $byteOff]) {
            $charOff = p4_detect_strlen(substr($text, 0, $byteOff));
            $after = trim(p4_detect_substr($text, $charOff + p4_detect_strlen($glyph)));
            $after = trim(preg_replace('/^(☐|□|☑|☒|\[.*)$/u', '', $after) ?? $after);
            $after = trim(ltrim($after, "-–—:.) "));
            $label = $after;
            if ($label === '' || preg_match('/^_+$/', $label) === 1) {
                $label = p4_detect_nearest_text_right($items, $item, $item['x'] + ($charOff + 1) * $item['cw']);
            }
            [$dw, $dh] = p4_detect_default_size('checkbox');
            $glyphW = $pctX($item['page'], p4_detect_strlen($glyph) * $item['cw']);
            $hasText = $label !== '';
            $add('checkbox', $hasText ? $label : 'Checkbox', $item['page'],
                $pctX($item['page'], $item['x'] + $charOff * $item['cw']) - ($dw - $glyphW) / 2,
                $topY($item['page'], $item['y']) - $dh * 0.85,
                $dw, $dh, $hasText ? 0.8 : 0.4,
                $hasText ? 'Checkbox square next to text' : 'Checkbox square with no nearby text');
        }
    }

    /* ---- 3. Known labels, with or without a ruled line ----------------- */
    foreach ($items as $idx => $item) {
        foreach (p4_detect_label_matches($item['text']) as $match) {
            if ($match['type'] === 'date' && isset($dateBlankItems[$idx])) {
                continue; // the __/__/____ proposal already covers it
            }
            $labelStartPt = $item['x'] + $match['start'] * $item['cw'];
            $labelEndPt = $item['x'] + $match['end'] * $item['cw'];
            $lineIdx = p4_detect_find_line_for_label(
                $lines, $items, $item, $labelStartPt, $labelEndPt
            );
            if ($lineIdx !== null) {
                $lines[$lineIdx]['used'] = true;
                $addOverLine($match['type'], $match['label'], $lines[$lineIdx], 0.8,
                    "Label '" . $match['label'] . ":' with a ruled line");
            } else {
                [$dw, $dh] = p4_detect_default_size($match['type']);
                $x = $pctX($item['page'], $labelEndPt) + 1.2;
                $y = $topY($item['page'], $item['y']) - $dh * 0.8;
                if ($x + $dw > 99.0) { // no room right: put it under the label
                    $x = $pctX($item['page'], $labelStartPt);
                    $y = $topY($item['page'], $item['y']) + 0.6;
                }
                $add($match['type'], $match['label'], $item['page'], $x, $y, $dw, $dh, 0.6,
                    "Label '" . $match['label'] . ":' with no ruled line found");
            }
        }
    }

    /* ---- 4. Generic "Label: ____" and nearby "Label:" + line ----------- */
    foreach ($lines as $li => $line) {
        if ($line['used']) { continue; }
        $label = null;
        $conf = $line['kind'] === 'underscore' ? 0.8 : 0.7;
        if ($line['kind'] === 'underscore' && isset($items[$line['item']])) {
            $prefix = p4_detect_substr($items[$line['item']]['text'], 0, $line['char_from']);
            if (preg_match("/([A-Za-z][A-Za-z0-9 \\/&'\\-]{1,45}?)\\s*:\\s*$/", $prefix, $m) === 1) {
                $label = trim($m[1]);
            } elseif (preg_match('/^\s*([A-Za-z][A-Za-z \'\-]{1,31})\s+$/', $prefix, $m) === 1
                && str_word_count($m[1]) <= 4) {
                $label = trim($m[1]); // "Address ____" without a colon
                $conf = 0.7;
            }
        }
        if ($label === null) {
            $label = p4_detect_nearby_colon_label($items, $line);
        }
        if ($label === null || $label === '') { continue; }
        if (p4_detect_known_label_type($label) !== null) {
            continue; // known labels were handled (or deliberately skipped) above
        }
        $lines[$li]['used'] = true;
        $addOverLine(p4_detect_generic_type($label), $label, $line, $conf,
            "Label '" . $label . ":' with a ruled line");
    }

    /* ---- 5. Drawn checkbox squares (small vector rectangles) ----------- */
    foreach ($rects as $rect) {
        $centreY = $rect['y'] + $rect['h'] / 2;
        $best = null;
        $bestDist = PHP_FLOAT_MAX;
        foreach ($items as $item) {
            if ($item['page'] !== $rect['page']) { continue; }
            $gap = $item['x'] - ($rect['x'] + $rect['w']);
            if ($gap < -4.0 || $gap > 40.0) { continue; }
            $dist = abs($item['y'] - $centreY) + max(0.0, $gap) * 0.2;
            if (abs($item['y'] - $centreY) <= max(10.0, $item['fs']) && $dist < $bestDist) {
                $bestDist = $dist;
                $best = $item;
            }
        }
        if ($best === null || trim($best['text']) === '') {
            continue; // square with no text nearby: likely an icon or border
        }
        [$dw, $dh] = p4_detect_default_size('checkbox');
        $rectW = $pctX($rect['page'], $rect['w']);
        [, $pageH] = $pageSize($rect['page']);
        $rectH = $rect['h'] / $pageH * 100.0;
        $add('checkbox', trim($best['text']), $rect['page'],
            $pctX($rect['page'], $rect['x']) - ($dw - $rectW) / 2,
            $topY($rect['page'], $rect['y'] + $rect['h']) - ($dh - $rectH) / 2,
            $dw, $dh, 0.7, 'Drawn checkbox square next to text');
    }

    /* ---- 6. Ruled lines with no label (underscore runs only) ----------- */
    foreach ($lines as $line) {
        if ($line['used'] || $line['kind'] !== 'underscore') { continue; }
        [$pageW] = $pageSize($line['page']);
        if (($line['x2'] - $line['x1']) > $pageW * 0.75) {
            continue; // full-width rule: a divider, not a fill-in blank
        }
        $addOverLine('text', 'Text field', $line, 0.4, 'Ruled line with no label');
    }

    /* ---- Dedupe, cap, sort ---------------------------------------------- */
    usort($proposals, static fn(array $a, array $b): int => $b['confidence'] <=> $a['confidence']);
    $kept = [];
    foreach ($proposals as $p) {
        $dup = false;
        foreach ($kept as $k) {
            if ($k['page'] !== $p['page']) { continue; }
            $ix = max(0.0, min($k['x'] + $k['w'], $p['x'] + $p['w']) - max($k['x'], $p['x']));
            $iy = max(0.0, min($k['y'] + $k['h'], $p['y'] + $p['h']) - max($k['y'], $p['y']));
            $inter = $ix * $iy;
            $union = $k['w'] * $k['h'] + $p['w'] * $p['h'] - $inter;
            $centreClose = abs(($k['x'] + $k['w'] / 2) - ($p['x'] + $p['w'] / 2)) < 2.0
                && abs(($k['y'] + $k['h'] / 2) - ($p['y'] + $p['h'] / 2)) < 1.2;
            if (($union > 0 && $inter / $union > 0.45) || $centreClose) {
                $dup = true;
                break;
            }
        }
        if (!$dup) { $kept[] = $p; }
    }
    if (count($kept) > $limits['max_proposals']) {
        $notes[] = 'More than ' . $limits['max_proposals'] . ' candidates were '
            . 'found; only the ' . $limits['max_proposals']
            . ' most confident are shown. Place any others manually.';
        $kept = array_slice($kept, 0, $limits['max_proposals']);
    }
    usort($kept, static function (array $a, array $b): int {
        return [$a['page'], $a['y'], $a['x']] <=> [$b['page'], $b['y'], $b['x']];
    });
    return $kept;
}

/** Map a placeholder/anchor word to [field type, default label]. */
function p4_detect_placeholder_type(string $word): array {
    $exact = [
        'signature' => ['signature', 'Signature'], 'sign' => ['signature', 'Signature'],
        'sig' => ['signature', 'Signature'], 's' => ['signature', 'Signature'],
        'initials' => ['initials', 'Initials'], 'initial' => ['initials', 'Initials'],
        'date' => ['date', 'Date'], 'name' => ['name', 'Name'],
        'text' => ['text', 'Text'], 'number' => ['number', 'Number'],
        'checkbox' => ['checkbox', 'Checkbox'], 'check' => ['checkbox', 'Checkbox'],
        'dropdown' => ['dropdown', 'Dropdown'], 'select' => ['dropdown', 'Dropdown'],
        'radio' => ['radio', 'Radio'], 'attachment' => ['attachment', 'Attachment'],
        'file' => ['attachment', 'Attachment'], 'formula' => ['formula', 'Formula'],
        'email' => ['text', 'Email'],
    ];
    if (isset($exact[$word])) {
        return $exact[$word];
    }
    if (strpos($word, 'sign') !== false) { return ['signature', 'Signature']; }
    if (strpos($word, 'initial') !== false) { return ['initials', 'Initials']; }
    if (strpos($word, 'date') !== false) { return ['date', 'Date']; }
    if (strpos($word, 'name') !== false) { return ['name', 'Name']; }
    if (strpos($word, 'email') !== false) { return ['text', 'Email']; }
    if (strpos($word, 'check') !== false) { return ['checkbox', 'Checkbox']; }
    return ['text', ucwords($word)]; // e.g. {{city}} -> text field "City"
}

/**
 * Known-label matches in one text run.
 * @return array<int, array{type:string,label:string,start:int,end:int}>
 * start/end are character offsets. Matches already filled in on the same
 * run ("Name: John Smith") are skipped, as are sentences ("sign here to
 * accept"), because the text after the label starts with a word/number.
 */
function p4_detect_label_matches(string $text): array {
    $trimmed = trim($text);
    // Whole-run captions, e.g. "Signature" printed under a ruled line.
    if (preg_match('/^(signature|signed|sign here|initials?|date|name|print name|full name|e-?mail(?: address)?)\s*:?$/i',
            $trimmed, $m) === 1) {
        $known = p4_detect_known_label_type($m[1]);
        if ($known !== null) {
            $start = p4_detect_strlen(substr($text, 0, (int)stripos($text, $m[1])));
            return [[
                'type' => $known[0], 'label' => $known[1],
                'start' => $start, 'end' => $start + p4_detect_strlen($trimmed),
            ]];
        }
    }
    $patterns = [
        ['initials', 'Initials', '/\binitials?\s*(?::|here\b)/i'],
        ['signature', 'Signature', '/\bsignature\s*:/i'],
        ['signature', 'Signature', '/\bsign\s+here\b/i'],
        ['signature', 'Signature', '/\bsigned\s*(?:by)?\s*:/i'],
        ['signature', 'Signature', '/\bsignature\s+of\s+[A-Za-z]+/i'],
        ['date', 'Date', '/\bdate\s+of\s+signature\s*:/i'],
        ['date', 'Date', '/\bdate\s*(?:signed)?\s*:/i'],
        ['date', 'Date', '/\bdated\s*:/i'],
        ['name', 'Name', '/\bprint(?:ed)?\s+name\s*:?/i'],
        ['name', 'Name', '/\bfull\s+name\s*:/i'],
        ['name', 'Name', '/\bname\s+of\s+(?:signer|applicant)\s*:?/i'],
        ['name', 'Name', '/\bname\s*:/i'],
        ['text', 'Email', '/\be-?mail(?:\s+address)?\s*:/i'],
    ];
    $found = [];
    foreach ($patterns as [$type, $label, $regex]) {
        if (preg_match_all($regex, $text, $ms, PREG_OFFSET_CAPTURE) === false) {
            continue;
        }
        foreach ($ms[0] as [$matchText, $byteOff]) {
            $start = p4_detect_strlen(substr($text, 0, $byteOff));
            $end = $start + p4_detect_strlen($matchText);
            $rest = p4_detect_substr($text, $end);
            if (preg_match('/^\s*[A-Za-z0-9]/', $rest) === 1) {
                continue; // already filled in, or part of a sentence
            }
            $found[] = ['type' => $type, 'label' => $label, 'start' => $start, 'end' => $end];
        }
    }
    // Earliest first, longest first on ties; drop overlaps ("Print name:"
    // also contains "name:").
    usort($found, static function (array $a, array $b): int {
        return [$a['start'], -($a['end'] - $a['start'])] <=> [$b['start'], -($b['end'] - $b['start'])];
    });
    $out = [];
    foreach ($found as $f) {
        $overlap = false;
        foreach ($out as $o) {
            if ($f['start'] < $o['end'] && $o['start'] < $f['end']) { $overlap = true; break; }
        }
        if (!$overlap) { $out[] = $f; }
    }
    return $out;
}

/** [type, canonical label] if a label phrase is a known one, else null. */
function p4_detect_known_label_type(string $label): ?array {
    $l = strtolower(trim($label));
    if (preg_match('/\binitial/', $l) === 1) { return ['initials', 'Initials']; }
    if (preg_match('/\b(sign|signature|signed)\b/', $l) === 1) { return ['signature', 'Signature']; }
    if (preg_match('/\b(date|dated)\b/', $l) === 1) { return ['date', 'Date']; }
    if (preg_match('/\bname\b/', $l) === 1) { return ['name', 'Name']; }
    if (preg_match('/e-?mail/', $l) === 1) { return ['text', 'Email']; }
    return null;
}

/** Field type for a generic label, by keyword. */
function p4_detect_generic_type(string $label): string {
    $l = strtolower($label);
    if (preg_match('/\b(amount|total|price|cost|quantity|qty|salary|income|age|balance|fee)\b/', $l) === 1) {
        return 'number';
    }
    if (preg_match('/\b(date|expiry|expiration|dob|birth)\b/', $l) === 1) {
        return 'date';
    }
    return 'text';
}

/**
 * Find the ruled line belonging to a label: same line to its right, directly
 * above it (caption under the line) or directly below it. Returns the index
 * into $lines, or null. Lines with another text run between them and the
 * label are not claimed, so a label cannot steal the next field's line.
 */
function p4_detect_find_line_for_label(
    array $lines, array $items, array $item, float $labelStartPt, float $labelEndPt
): ?int {
    $best = null;
    $bestScore = PHP_FLOAT_MAX;
    foreach ($lines as $li => $line) {
        if ($line['used'] || $line['page'] !== $item['page']) { continue; }
        $score = null;
        $dy = $line['y'] - $item['y']; // PDF points, up is positive
        if (abs($dy) <= max(6.0, $item['fs'] * 0.9)
            && $line['x1'] >= $labelEndPt - 12.0
            && $line['x1'] <= $labelEndPt + 120.0) {
            $score = abs($dy) + max(0.0, $line['x1'] - $labelEndPt) * 0.1;
        } elseif ($dy > 2.0 && $dy <= 42.0
            && $line['x1'] <= $labelStartPt + 30.0 && $line['x2'] >= $labelStartPt - 10.0
            && !p4_detect_text_between($items, $item['page'], $item['y'], $line['y'], $line)) {
            $score = $dy + 20.0; // line above, label is its caption
        } elseif ($dy < -2.0 && $dy >= -42.0
            && $line['x1'] <= $labelStartPt + 30.0 && $line['x2'] >= $labelStartPt - 10.0
            && !p4_detect_text_between($items, $item['page'], $line['y'], $item['y'], $line)) {
            $score = -$dy + 25.0; // label above its line
        }
        if ($score === null) { continue; }
        if ($line['kind'] === 'underscore') { $score -= 5.0; }
        if ($score < $bestScore) {
            $bestScore = $score;
            $best = $li;
        }
    }
    return $best;
}

/** Is there a text run vertically between $yLow and $yHigh over the line? */
function p4_detect_text_between(array $items, int $page, float $yLow, float $yHigh, array $line): bool {
    foreach ($items as $it) {
        if ($it['page'] !== $page) { continue; }
        if ($it['y'] > $yLow + 2.0 && $it['y'] < $yHigh - 2.0
            && $it['x'] < $line['x2'] && $it['x'] + 20.0 > $line['x1']
            && trim(str_replace('_', '', $it['text'])) !== '') {
            return true;
        }
    }
    return false;
}

/** Nearest text run to the right on the same line (checkbox label). */
function p4_detect_nearest_text_right(array $items, array $from, float $afterPt): string {
    $best = '';
    $bestGap = PHP_FLOAT_MAX;
    foreach ($items as $it) {
        if ($it['page'] !== $from['page'] || $it === $from) { continue; }
        $gap = $it['x'] - $afterPt;
        if ($gap >= -4.0 && $gap <= 60.0 && abs($it['y'] - $from['y']) <= max(6.0, $from['fs'])
            && $gap < $bestGap && trim($it['text']) !== '') {
            $bestGap = $gap;
            $best = trim($it['text']);
        }
    }
    return $best;
}

/** A nearby standalone "Label:" run for a ruled line, or null. */
function p4_detect_nearby_colon_label(array $items, array $line): ?string {
    $best = null;
    $bestScore = PHP_FLOAT_MAX;
    foreach ($items as $it) {
        if ($it['page'] !== $line['page']) { continue; }
        $trimmed = trim($it['text']);
        if (preg_match("/^([A-Za-z][A-Za-z0-9 \\/&'\\-]{1,45}?):$/", $trimmed, $m) !== 1) {
            continue;
        }
        $itemEndPt = $it['x'] + p4_detect_strlen($it['text']) * $it['cw'];
        $dy = $line['y'] - $it['y'];
        $score = null;
        if (abs($dy) <= max(6.0, $it['fs'] * 0.9)
            && $itemEndPt <= $line['x1'] + 12.0 && $line['x1'] - $itemEndPt <= 120.0) {
            $score = abs($dy) + max(0.0, $line['x1'] - $itemEndPt) * 0.1;
        } elseif (abs($dy) > 2.0 && abs($dy) <= 42.0
            && $line['x1'] <= $it['x'] + 30.0 && $line['x2'] >= $it['x'] - 10.0) {
            $score = abs($dy) + 20.0;
        }
        if ($score !== null && $score < $bestScore) {
            $bestScore = $score;
            $best = trim($m[1]);
        }
    }
    return $best;
}
