<?php
declare(strict_types=1);
/* v4 gap closures: API idempotency keys + admin backup export.
   Pure PHP, no extensions beyond PDO (ZipArchive not required). */

/** Idempotency-Key support for API create (original: src/lib/api/idempotency.ts).
 *  Returns [state, storedResponseJson|null]: 'new'|'replay'|'conflict'|'in_progress' */
function idempotency_claim(int $apiKeyId, string $key, string $requestHash): array {
    $mysql = (cfg()['db_driver'] ?? 'sqlite') === 'mysql';
    db()->exec('CREATE TABLE IF NOT EXISTS api_idempotency (api_key_id INT NOT NULL, idem_key VARCHAR(128) NOT NULL, request_hash VARCHAR(64) NOT NULL, response_json TEXT NULL, created_at VARCHAR(32) NOT NULL, PRIMARY KEY(api_key_id,idem_key))'
        . ($mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' : ''));
    if (random_int(1, 50) === 1) { // prune >48h
        db()->prepare('DELETE FROM api_idempotency WHERE created_at<?')
            ->execute([gmdate('Y-m-d H:i:s', time() - 48 * 3600)]);
    }
    $st = db()->prepare('SELECT * FROM api_idempotency WHERE api_key_id=? AND idem_key=?');
    $st->execute([$apiKeyId, $key]);
    $row = $st->fetch();
    if ($row) {
        if (!hash_equals((string)$row['request_hash'], $requestHash)) return ['conflict', null];
        if (!empty($row['response_json'])) return ['replay', (string)$row['response_json']];
        return ['in_progress', null];
    }
    try {
        db()->prepare('INSERT INTO api_idempotency (api_key_id,idem_key,request_hash,response_json,created_at) VALUES (?,?,?,NULL,?)')
            ->execute([$apiKeyId, $key, $requestHash, now()]);
    } catch (Throwable $ex) { // concurrent claim lost the race
        return ['in_progress', null];
    }
    return ['new', null];
}
function idempotency_complete(int $apiKeyId, string $key, string $responseJson): void {
    db()->prepare('UPDATE api_idempotency SET response_json=? WHERE api_key_id=? AND idem_key=?')
        ->execute([$responseJson, $apiKeyId, $key]);
}
function idempotency_release(int $apiKeyId, string $key): void {
    db()->prepare('DELETE FROM api_idempotency WHERE api_key_id=? AND idem_key=? AND response_json IS NULL')
        ->execute([$apiKeyId, $key]);
}

/** Stream a ZIP (store method, no compression) of [arcname => filepath|string].
 *  $files: list of ['name'=>arcname, 'path'=>file] or ['name'=>arcname,'data'=>string] */
function stream_zip_store(array $files, string $downloadName): void {
    header('Content-Type: application/zip');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', $downloadName) . '"');
    $offset = 0; $central = '';
    foreach ($files as $f) {
        $name = str_replace('\\', '/', (string)$f['name']);
        $data = isset($f['data']) ? (string)$f['data'] : (string)file_get_contents((string)$f['path']);
        $crc = crc32($data); $size = strlen($data);
        $local = pack('VvvvvvVVVvv', 0x04034b50, 20, 0x0800, 0, 0, 0x21, $crc, $size, $size, strlen($name), 0) . $name;
        echo $local, $data;
        $central .= pack('VvvvvvvVVVvvvvvVV', 0x02014b50, 20, 20, 0x0800, 0, 0, 0x21, $crc, $size, $size,
            strlen($name), 0, 0, 0, 0, 0, $offset) . $name;
        $offset += strlen($local) + $size;
        if (function_exists('flush')) flush();
    }
    $count = count($files);
    echo $central, pack('VvvvvVVv', 0x06054b50, 0, 0, $count, $count, strlen($central), $offset, 0);
}

/** Admin backup: manifest + SQLite DB (if used) + storage PDFs/images.
 *  config.php is deliberately NOT included (contains secrets); restore notes
 *  are in the manifest. For MySQL, dump the database with your host tools. */
function backup_export(): void {
    $c = cfg(); $files = []; $manifest = [
        'app' => 'HankoSign shared-hosting port', 'version' => 'v4',
        'created_at' => now() . ' UTC', 'db_driver' => $c['db_driver'] ?? 'sqlite',
        'restore' => 'Install app, restore config.php from your own copy, place app.sqlite + storage files, or import your MySQL dump + storage files.',
        'files' => [],
    ];
    if (($c['db_driver'] ?? 'sqlite') !== 'mysql' && is_file((string)$c['db_path'])) {
        // checkpoint WAL so the copied file is complete
        try { db()->exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch (Throwable $ex) {}
        $files[] = ['name' => 'app.sqlite', 'path' => (string)$c['db_path']];
        $manifest['files'][] = ['name' => 'app.sqlite', 'sha256' => hash_file('sha256', (string)$c['db_path'])];
    }
    $dir = storage_dir();
    foreach (scandir($dir) ?: [] as $fn) {
        if ($fn === '.' || $fn === '..' || $fn === '.htaccess' || $fn === '.gitkeep') continue;
        $path = $dir . '/' . $fn;
        if (!is_file($path)) continue;
        if (preg_match('/\.(sqlite|sqlite-journal|sqlite-wal|sqlite-shm|log|key|pem|p12)$/i', $fn)) continue; // DB added once; no keys/logs
        $files[] = ['name' => 'storage/' . $fn, 'path' => $path];
        $manifest['files'][] = ['name' => 'storage/' . $fn, 'sha256' => hash_file('sha256', $path), 'bytes' => filesize($path)];
    }
    array_unshift($files, ['name' => 'manifest.json', 'data' => json_encode($manifest, JSON_PRETTY_PRINT)]);
    system_audit('backup_exported', current_user()['email'] ?? '', count($files) . ' files');
    stream_zip_store($files, 'hankosign-backup-' . gmdate('Ymd-His') . '.zip');
}
