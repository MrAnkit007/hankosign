<?php
declare(strict_types=1);
/* Standalone tests for v5_docs.php (thumbnails, multi-document
 * envelopes, .docx conversion). No DB/server needed beyond optional
 * pdo_sqlite. Run: php swarm-v5/test_docs.php
 * Exit 0 = all pass. Optional paths (LibreOffice, SQLite) are reported as
 * SKIP when the host lacks them, never silently counted as passes. */
if (PHP_SAPI !== 'cli') { http_response_code(403); exit("CLI only\n"); }

require_once __DIR__ . '/../../v5_docs.php';

$pass = 0; $fail = 0; $skip = 0;
function ok(bool $cond, string $label): void {
    global $pass, $fail;
    if ($cond) { $pass++; echo "ok   $label\n"; }
    else { $fail++; echo "FAIL $label\n"; }
}
function throws(callable $fn, string $needle, string $label): void {
    try { $fn(); ok(false, $label . ' (no exception)'); }
    catch (Throwable $ex) { ok(strpos($ex->getMessage(), $needle) !== false,
        $label . ' [' . $ex->getMessage() . ']'); }
}

$work = sys_get_temp_dir() . '/v5doc-test-' . bin2hex(random_bytes(6));
mkdir($work . '/storage', 0770, true);
$opts = ['storage_dir' => $work . '/storage'];
register_shutdown_function(static function () use ($work): void {
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
    @rmdir($work);
});

/* ---------- fixture PDFs (bundled FPDF) ---------- */
ok(v5doc_load_fpdf(true), 'bundled FPDF+FPDI load');
function make_pdf(string $path, array $pageTexts): void {
    $pdf = new FPDF();
    $pdf->SetCompression(false);
    foreach ($pageTexts as $t) {
        $pdf->AddPage();
        $pdf->SetFont('Helvetica', 'B', 16);
        $pdf->Cell(0, 10, $t);
    }
    $pdf->Output('F', $path);
}
make_pdf($work . '/a.pdf', ['Alpha document page one', 'Alpha page two']);
make_pdf($work . '/b.pdf', ['Bravo document only page']);

/* ---------- 1. thumbnails ---------- */
$thumb = v5doc_thumbnail_for_pdf($work . '/a.pdf',
    $opts + ['title' => 'Alpha Agreement', 'page_count' => 2, 'force_placeholder' => true]);
ok(v5doc_thumbnail_name_valid($thumb['name']), 'thumbnail name matches hashed pattern');
ok($thumb['source'] === 'placeholder', 'forced placeholder source reported');
ok(is_file($thumb['path']), 'thumbnail file created under storage/thumbs');
ok(substr((string)file_get_contents($thumb['path'], false, null, 0, 8), 0, 8) === "\x89PNG\r\n\x1a\n",
    'placeholder is a real PNG');
ok($thumb['width'] === 320 && $thumb['height'] > 320, 'placeholder dimensions 320x' . $thumb['height']);
$again = v5doc_thumbnail_for_pdf($work . '/a.pdf',
    $opts + ['title' => 'Alpha Agreement', 'page_count' => 2, 'force_placeholder' => true]);
ok($again['cached'] === true && $again['name'] === $thumb['name'], 'second call served from cache');
$resolved = v5doc_thumbnail_resolve($thumb['name'], $opts);
ok($resolved !== null && $resolved['content_type'] === 'image/png', 'resolve returns fixed image/png content type');
ok(v5doc_thumbnail_serve($thumb['name'], $opts) === 200, 'serve valid name -> 200 (CLI: no body)');
foreach (['../a.pdf', '..\\a.pdf', 'thumb-' . str_repeat('a', 64) . '.png/../../etc/passwd',
          '/etc/passwd', 'thumb-' . str_repeat('A', 64) . '.png',
          'thumb-' . str_repeat('a', 63) . '.png', 'thumb-' . str_repeat('a', 64) . '.php',
          "thumb-" . str_repeat('a', 64) . ".png\0.php", ''] as $evil) {
    ok(v5doc_thumbnail_resolve($evil, $opts) === null,
        'traversal/invalid name rejected: ' . json_encode($evil));
}
ok(v5doc_thumbnail_serve('../../etc/passwd', $opts) === 404, 'serve traversal -> 404');
// Pure-PHP PNG encoder (the no-GD placeholder path) exercised directly.
ok(v5doc_png_write_rgb($work . '/pure.png', 40, 30,
    static fn(int $x, int $y): array => $x < 20 ? [185, 28, 28] : [255, 255, 255]),
    'pure-PHP PNG writer succeeds without GD');
ok(v5doc_png_dimensions($work . '/pure.png') === [40, 30], 'pure-PHP PNG dimensions readable');
// Renderer path (Imagick/Ghostscript) only asserted when a renderer exists.
$rendered = v5doc_thumbnail_for_pdf($work . '/a.pdf', $opts + ['title' => 'Alpha', 'force' => true]);
ok(in_array($rendered['source'], ['imagick', 'ghostscript', 'placeholder'], true)
    && is_file($rendered['path']), 'unforced thumbnail produced via ' . $rendered['source']);

/* ---------- 2. multi-document envelopes ---------- */
$docs = [
    ['doc_index' => 0, 'original_name' => 'Alpha.pdf', 'stored_name' => 'a.pdf',
     'path' => $work . '/a.pdf', 'sha256' => hash_file('sha256', $work . '/a.pdf'),
     'page_count' => 2, 'source_kind' => 'pdf'],
    ['doc_index' => 1, 'original_name' => 'Bravo.pdf', 'stored_name' => 'b.pdf',
     'path' => $work . '/b.pdf', 'sha256' => hash_file('sha256', $work . '/b.pdf'),
     'page_count' => 1, 'source_kind' => 'pdf'],
];
ok(v5doc_validate_documents($docs, $opts) === '', 'valid 2-doc set passes validation');
$bad = $docs; $bad[1]['doc_index'] = 5;
ok(strpos(v5doc_validate_documents($bad, $opts), 'consecutively') !== false, 'doc_index gap rejected');
$bad = $docs; $bad[1]['sha256'] = str_repeat('0', 64);
ok(strpos(v5doc_validate_documents($bad, $opts), 'SHA-256') !== false, 'hash mismatch rejected');
ok(strpos(v5doc_validate_documents([], $opts), 'at least one') !== false, 'empty doc set rejected');

$fields = [
    ['signer_id' => 7, 'type' => 'signature', 'label' => 'Signature', 'doc_index' => 0,
     'page' => 2, 'x' => 10, 'y' => 80, 'value' => null],
    ['signer_id' => 7, 'type' => 'text', 'label' => 'Reference', 'doc_index' => 1,
     'page' => 1, 'x' => 10, 'y' => 60, 'value' => 'BRAVO-REF-42'],
    ['signer_id' => 7, 'type' => 'date', 'label' => 'Date', 'page' => 1,
     'x' => 60, 'y' => 80, 'value' => '2026-12-12'], // no doc_index = legacy doc 0
];
ok(v5doc_validate_fields_for_documents($fields, $docs) === '', 'per-doc fields validate (incl. legacy default)');
$badField = [['type' => 'text', 'label' => 'X', 'doc_index' => 2, 'page' => 1, 'x' => 1, 'y' => 1]];
ok(strpos(v5doc_validate_fields_for_documents($badField, $docs), 'document 3') !== false,
    'field for non-existent document rejected, not clamped');
$badField = [['type' => 'text', 'label' => 'X', 'doc_index' => 1, 'page' => 9, 'x' => 1, 'y' => 1]];
ok(strpos(v5doc_validate_fields_for_documents($badField, $docs), 'only 1 page') !== false,
    'field beyond that document\'s page count rejected');

$signers = [['id' => 7, 'name' => 'Jane Smith', 'email' => 'jane@example.com',
             'sig_text' => 'Jane Smith', 'sig_file' => null, 'signed_at' => '2026-12-12 10:00:00']];
$merged = v5doc_merge_pdfs($docs, $work . '/merged.pdf',
    $opts + ['fields' => $fields, 'signers' => $signers, 'envelope_id' => 99,
             'title' => 'Two-doc envelope', 'appendix_lines' => ['Signer: Jane Smith']]);
ok(is_file($work . '/merged.pdf'), 'merged signed PDF produced');
ok($merged['pages'] === 4, 'merged pages = 2 + 1 + manifest appendix (got ' . $merged['pages'] . ')');
ok($merged['sha256'] === hash_file('sha256', $work . '/merged.pdf'), 'merged sha256 matches file');
$man = $merged['manifest'];
ok($man['document_count'] === 2 && $man['total_pages'] === 3, 'manifest counts documents/pages');
ok($man['documents'][0]['sha256'] === $docs[0]['sha256']
    && $man['documents'][1]['sha256'] === $docs[1]['sha256'], 'manifest per-doc hashes match sources');
ok($man['documents'][0]['merged_page_start'] === 1 && $man['documents'][0]['merged_page_end'] === 2
    && $man['documents'][1]['merged_page_start'] === 3 && $man['documents'][1]['merged_page_end'] === 3,
    'manifest merged page ranges correct');
ok(preg_match('/^[a-f0-9]{64}$/', $man['manifest_sha256']) === 1, 'manifest_sha256 present');
$mergedText = (string)file_get_contents($work . '/merged.pdf');
ok(strpos($mergedText, 'BRAVO-REF-42') !== false, 'field value stamped on document 2');
ok(strpos($mergedText, $docs[1]['sha256']) !== false, 'manifest appendix lists document 2 hash');
$lines = v5doc_manifest_lines($man);
ok(strpos(implode("\n", $lines), 'Manifest SHA-256 ' . $man['manifest_sha256']) !== false,
    'manifest lines for cert/audit include manifest hash');

/* schema + backfill (SQLite when available) */
if (extension_loaded('pdo_sqlite')) {
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $pdo->exec("CREATE TABLE envelopes (id INTEGER PRIMARY KEY AUTOINCREMENT, title VARCHAR(255), original_name VARCHAR(255), stored_name VARCHAR(255), sha256 VARCHAR(64), created_at VARCHAR(32))");
    $pdo->exec("CREATE TABLE fields (id INTEGER PRIMARY KEY AUTOINCREMENT, envelope_id INT, signer_id INT, type VARCHAR(32), label VARCHAR(255), page INT, x DOUBLE, y DOUBLE, value TEXT)");
    $pdo->exec("INSERT INTO envelopes (title,original_name,stored_name,sha256,created_at) VALUES ('Legacy','Old.pdf','old.pdf','" . str_repeat('b', 64) . "','2026-01-01 00:00:00')");
    $pdo->exec("INSERT INTO fields (envelope_id,signer_id,type,label,page,x,y) VALUES (1,1,'signature','Signature',1,10,80)");
    v5doc_ensure_schema($pdo, false);
    v5doc_ensure_schema($pdo, false); // idempotent
    ok(v5doc_backfill_legacy_documents($pdo) === 1, 'legacy envelope backfilled as doc_index 0');
    ok(v5doc_backfill_legacy_documents($pdo) === 0, 'backfill is idempotent');
    $listed = v5doc_list_documents($pdo, 1);
    ok(count($listed) === 1 && (int)$listed[0]['doc_index'] === 0
        && $listed[0]['original_name'] === 'Old.pdf', 'list_documents returns legacy doc');
    $f = $pdo->query('SELECT doc_index FROM fields WHERE id=1')->fetch(PDO::FETCH_ASSOC);
    ok((int)$f['doc_index'] === 0, 'existing fields default to doc_index 0');
    v5doc_add_document($pdo, 1, ['doc_index' => 1, 'original_name' => 'Second.pdf',
        'stored_name' => 'second.pdf', 'sha256' => str_repeat('c', 64), 'page_count' => 3]);
    ok(count(v5doc_list_documents($pdo, 1)) === 2, 'add_document appends doc_index 1');
    throws(static fn() => v5doc_add_document($pdo, 1, ['doc_index' => 1,
        'original_name' => 'Dup.pdf', 'stored_name' => 'dup.pdf', 'sha256' => str_repeat('d', 64)]),
        '', 'duplicate (envelope, doc_index) rejected by UNIQUE constraint');
    $ddl = implode("\n", v5doc_documents_ddl(true));
    ok(strpos($ddl, 'ENGINE=InnoDB') !== false && strpos($ddl, 'UNIQUE (envelope_id, doc_index)') !== false,
        'MySQL DDL variant generated');
} else {
    $skip++; echo "SKIP pdo_sqlite unavailable: schema/backfill tests not run\n";
}

/* ---------- 3. Word .docx ---------- */
ok(class_exists('ZipArchive'), 'ZipArchive available for docx tests');
ok(class_exists('SimpleXMLElement'), 'SimpleXML available for docx tests');

// 8x8 red PNG fixture (valid IDAT; generated, not remembered)
$png1 = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAEUlEQVR4nGM4oKCAFTEMLQkAKj9AAXjm1WMAAAAASUVORK5CYII=');

function build_docx(string $path, string $documentXml, array $extraParts = []): void {
    global $png1;
    $zip = new ZipArchive();
    $zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE);
    $zip->addFromString('[Content_Types].xml',
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        . '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        . '<Default Extension="xml" ContentType="application/xml"/>'
        . '<Default Extension="png" ContentType="image/png"/>'
        . '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        . '</Types>');
    $zip->addFromString('_rels/.rels',
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        . '</Relationships>');
    $zip->addFromString('word/document.xml', $documentXml);
    $zip->addFromString('word/styles.xml',
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        . '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        . '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/>'
        . '<w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style>'
        . '<w:style w:type="paragraph" w:styleId="Normal"><w:name w:val="Normal"/>'
        . '<w:rPr><w:sz w:val="22"/></w:rPr></w:style>'
        . '</w:styles>');
    $zip->addFromString('word/numbering.xml',
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        . '<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        . '<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/></w:lvl></w:abstractNum>'
        . '<w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/></w:lvl></w:abstractNum>'
        . '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>'
        . '<w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num>'
        . '</w:numbering>');
    $zip->addFromString('word/_rels/document.xml.rels',
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/>'
        . '<Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="https://example.invalid/x.png" TargetMode="External"/>'
        . '</Relationships>');
    $zip->addFromString('word/media/image1.png', $png1);
    foreach ($extraParts as $name => $data) $zip->addFromString($name, $data);
    $zip->close();
}

$w = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
   . ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
   . ' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
   . ' xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"'
   . ' xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"';
$body = '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Services Agreement</w:t></w:r></w:p>'
    . '<w:p><w:r><w:t xml:space="preserve">Hello </w:t></w:r>'
    . '<w:r><w:rPr><w:b/></w:rPr><w:t>bold</w:t></w:r>'
    . '<w:r><w:t xml:space="preserve"> and </w:t></w:r>'
    . '<w:r><w:rPr><w:i/><w:u w:val="single"/></w:rPr><w:t>italic-underlined</w:t></w:r>'
    . '<w:r><w:t> world.</w:t></w:r></w:p>'
    . '<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>Bullet item one</w:t></w:r></w:p>'
    . '<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="2"/></w:numPr></w:pPr><w:r><w:t>Numbered first</w:t></w:r></w:p>'
    . '<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="2"/></w:numPr></w:pPr><w:r><w:t>Numbered second</w:t></w:r></w:p>'
    . '<w:tbl><w:tblGrid><w:gridCol w:w="4500"/><w:gridCol w:w="4500"/></w:tblGrid>'
    . '<w:tr><w:tc><w:p><w:r><w:t>Item</w:t></w:r></w:p></w:tc>'
    . '<w:tc><w:p><w:r><w:t>Price</w:t></w:r></w:p></w:tc></w:tr>'
    . '<w:tr><w:tc><w:p><w:r><w:t>Widget</w:t></w:r></w:p></w:tc>'
    . '<w:tc><w:p><w:r><w:t>$42</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
    . '<w:p><w:r><w:drawing><wp:inline><wp:extent cx="914400" cy="914400"/>'
    . '<a:graphic><a:graphicData><pic:pic><pic:blipFill><a:blip r:embed="rId5"/></pic:blipFill></pic:pic></a:graphicData></a:graphic>'
    . '</wp:inline></w:drawing></w:r></w:p>'
    . '<w:p><w:r><w:br w:type="page"/></w:r></w:p>'
    . '<w:p><w:r><w:t>Second page clause.</w:t></w:r></w:p>'
    . '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:left="1134" w:right="1134" w:top="1134" w:bottom="1134"/></w:sectPr>';
$documentXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    . '<w:document ' . $w . '><w:body>' . $body . '</w:body></w:document>';
build_docx($work . '/sample.docx', $documentXml);

$text = v5doc_docx_extract_text($work . '/sample.docx', $opts);
ok(strpos($text, 'Services Agreement') !== false, 'docx text extraction: heading');
ok(strpos($text, 'Hello bold and italic-underlined world.') !== false, 'docx text extraction: mixed runs joined');
ok(strpos($text, '1. Numbered first') !== false && strpos($text, '2. Numbered second') !== false,
    'docx numbered list counters increment');
ok(strpos($text, 'Widget | $42') !== false, 'docx table cells extracted');

$conv = v5doc_convert_docx_to_pdf($work . '/sample.docx', $work . '/sample.pdf',
    $opts + ['original_name' => 'sample.docx', 'prefer_libreoffice' => false]);
ok($conv['mode'] === 'pure-php', 'pure-PHP conversion mode reported');
ok(is_file($work . '/sample.pdf')
    && substr((string)file_get_contents($work . '/sample.pdf', false, null, 0, 5), 0, 5) === '%PDF-',
    'docx converted to a PDF');
ok($conv['pages'] >= 2, 'page break produced a second page (pages=' . $conv['pages'] . ')');
$pdfText = (string)file_get_contents($work . '/sample.pdf');
foreach (['Services Agreement', 'Hello', 'bold', 'italic-underlined', 'Bullet item one',
          'Numbered second', 'Widget', 'Second page clause.'] as $needle) {
    ok(strpos($pdfText, $needle) !== false, 'converted PDF contains text: ' . $needle);
}
ok($conv['sha256'] === hash_file('sha256', $work . '/sample.pdf'), 'converted PDF sha256 returned');

/* LibreOffice path when present (preferred renderer) */
if (v5doc_libreoffice_binary() !== null) {
    $lo = v5doc_convert_docx_to_pdf($work . '/sample.docx', $work . '/sample-lo.pdf',
        $opts + ['original_name' => 'sample.docx', 'prefer_libreoffice' => true]);
    ok($lo['mode'] === 'libreoffice', 'LibreOffice preferred when binary exists');
    ok(is_file($work . '/sample-lo.pdf')
        && substr((string)file_get_contents($work . '/sample-lo.pdf', false, null, 0, 5), 0, 5) === '%PDF-',
        'LibreOffice produced a PDF');
} else {
    $skip++; echo "SKIP no LibreOffice binary: LO conversion not run\n";
}

/* guards */
file_put_contents($work . '/legacy.doc', "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" . str_repeat("\0", 512));
ok(strpos(v5doc_word_rejection($work . '/legacy.doc', 'legacy.doc'), 'Legacy Word .doc') !== false,
    'legacy .doc rejected with clear message');
copy($work . '/legacy.doc', $work . '/renamed.docx');
ok(strpos(v5doc_word_rejection($work . '/renamed.docx', 'renamed.docx'), 'Legacy Word .doc') !== false,
    'renamed .doc detected by magic bytes');
throws(static fn() => v5doc_convert_docx_to_pdf($work . '/legacy.doc', $work . '/x.pdf',
        $opts + ['original_name' => 'legacy.doc']),
    'save it as .docx', 'converting .doc throws the clear rejection');

build_docx($work . '/xxe.docx',
    '<?xml version="1.0"?><!DOCTYPE w:document [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    . '<w:document ' . $w . '><w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>');
throws(static fn() => v5doc_convert_docx_to_pdf($work . '/xxe.docx', $work . '/x.pdf',
        $opts + ['original_name' => 'xxe.docx', 'prefer_libreoffice' => false]),
    'XXE', 'DOCTYPE/ENTITY (XXE) rejected');

build_docx($work . '/macro.docx', $documentXml, ['word/vbaProject.bin' => 'MZ-fake']);
throws(static fn() => v5doc_convert_docx_to_pdf($work . '/macro.docx', $work . '/x.pdf',
        $opts + ['original_name' => 'macro.docx', 'prefer_libreoffice' => false]),
    'macros', 'macro-bearing package rejected');

throws(static fn() => v5doc_convert_docx_to_pdf($work . '/sample.docx', $work . '/x.pdf',
        $opts + ['original_name' => 'sample.docx', 'prefer_libreoffice' => false, 'max_entries' => 2]),
    'too many parts', 'zip entry-count guard enforced');
throws(static fn() => v5doc_convert_docx_to_pdf($work . '/sample.docx', $work . '/x.pdf',
        $opts + ['original_name' => 'sample.docx', 'prefer_libreoffice' => false, 'max_total_bytes' => 100]),
    'zip bomb', 'zip total-uncompressed guard enforced');
file_put_contents($work . '/notzip.docx', 'this is not a zip at all');
ok(v5doc_word_rejection($work . '/notzip.docx', 'notzip.docx') !== '', 'non-zip .docx rejected');

echo "\n$pass passed, $fail failed, $skip skipped\n";
exit($fail === 0 ? 0 : 1);
