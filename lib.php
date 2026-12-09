<?php
declare(strict_types=1);
require_once __DIR__ . '/core.php';

const CB_CHUNK = 1048576;
const CB_TAG = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;
const CB_HEADER = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES;

function cb_schema(PDO $db): void {
    $db->exec('CREATE TABLE IF NOT EXISTS clients (id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL, expires INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0)');
    $db->exec('CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY, client INTEGER NOT NULL, dir TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, stored TEXT NOT NULL UNIQUE, at INTEGER NOT NULL)');
    $db->exec('CREATE INDEX IF NOT EXISTS files_client ON files (client, dir)');
    $db->exec('CREATE TABLE IF NOT EXISTS downloads (id INTEGER PRIMARY KEY, client INTEGER NOT NULL, file INTEGER NOT NULL, at INTEGER NOT NULL, who TEXT NOT NULL)');
    $db->exec('CREATE INDEX IF NOT EXISTS dl_file ON downloads (file)');
}

function cb_max_file(): int { return max(1, (int) cb_env('CLIENTBOX_MAX_FILE_MB', '50')) * 1048576; }
function cb_quota(): int { return max(1, (int) cb_env('CLIENTBOX_QUOTA_MB', '500')) * 1048576; }

function cb_bytes(int $b): string {
    if ($b < 1024) return $b . ' B';
    if ($b < 1048576) return round($b / 1024) . ' KB';
    if ($b < 1073741824) return round($b / 1048576, 1) . ' MB';
    return round($b / 1073741824, 2) . ' GB';
}


function cb_token_hash(string $token): string { return hash('sha256', $token); }

function cb_new_client(string $name, int $days = 0): array {
    $token = bin2hex(random_bytes(16));
    cb_db()->prepare('INSERT INTO clients (name, token_hash, created, expires) VALUES (?, ?, ?, ?)')
        ->execute([$name, cb_token_hash($token), time(), $days > 0 ? time() + $days * 86400 : 0]);
    return [(int) cb_db()->lastInsertId(), $token];
}

function cb_rotate_link(int $id, int $days = 0): string {
    $token = bin2hex(random_bytes(16));
    cb_db()->prepare('UPDATE clients SET token_hash = ?, expires = ? WHERE id = ?')->execute([cb_token_hash($token), $days > 0 ? time() + $days * 86400 : 0, $id]);
    return $token;
}

function cb_client_by_token(string $token): ?array {
    if (!preg_match('/^[0-9a-f]{32}$/', $token)) return null;
    $q = cb_db()->prepare('SELECT * FROM clients WHERE token_hash = ?');
    $q->execute([cb_token_hash($token)]);
    $c = $q->fetch(PDO::FETCH_ASSOC);
    if (!$c || ($c['expires'] > 0 && $c['expires'] < time())) return null;
    return $c;
}

function cb_get_client(int $id): ?array {
    $q = cb_db()->prepare('SELECT * FROM clients WHERE id = ?');
    $q->execute([$id]);
    return $q->fetch(PDO::FETCH_ASSOC) ?: null;
}

function cb_used(int $client): int {
    $q = cb_db()->prepare('SELECT COALESCE(SUM(size), 0) FROM files WHERE client = ?');
    $q->execute([$client]);
    return (int) $q->fetchColumn();
}

function cb_files(int $client, string $dir): array {
    $q = cb_db()->prepare('SELECT * FROM files WHERE client = ? AND dir = ? ORDER BY at DESC, id DESC');
    $q->execute([$client, $dir]);
    return $q->fetchAll(PDO::FETCH_ASSOC);
}


function cb_clean_name(string $name): string {
    $name = str_replace('\\', '/', $name);
    $name = basename($name);
    $name = preg_replace('/[\x00-\x1F\x7F"<>|:*?]+/u', '', $name) ?? '';
    $name = trim(preg_replace('/\s+/u', ' ', $name) ?? '', " .\t");
    if (mb_strlen($name) > 120) {
        $ext = pathinfo($name, PATHINFO_EXTENSION);
        $name = mb_substr($name, 0, 110) . ($ext !== '' && mb_strlen($ext) <= 8 ? '.' . $ext : '');
    }
    return $name === '' ? 'file' : $name;
}

function cb_unique_name(int $client, string $dir, string $name): string {
    $taken = array_column(cb_files($client, $dir), 'name');
    if (!in_array($name, $taken, true)) return $name;
    $ext = pathinfo($name, PATHINFO_EXTENSION);
    $base = $ext !== '' ? substr($name, 0, -(strlen($ext) + 1)) : $name;
    for ($i = 1; $i < 1000; $i++) {
        $try = $base . " ($i)" . ($ext !== '' ? ".$ext" : '');
        if (!in_array($try, $taken, true)) return $try;
    }
    return bin2hex(random_bytes(4)) . '-' . $name;
}


function cb_path(string $stored): string { return cb_data_dir() . '/files/' . substr($stored, 0, 2) . '/' . $stored; }
function cb_key(string $stored): string { return sodium_crypto_generichash('clientbox-file|' . $stored, hex2bin(cb_secret()), 32); }
function cb_enc_size(int $size): int { return CB_HEADER + $size + (int) ceil($size / CB_CHUNK) * CB_TAG; }

function cb_encrypt(string $src, string $stored): int {
    $dst = cb_path($stored);
    if (!is_dir(dirname($dst))) mkdir(dirname($dst), 0700, true);
    [$state, $header] = sodium_crypto_secretstream_xchacha20poly1305_init_push(cb_key($stored));
    $in = fopen($src, 'rb');
    $out = fopen($dst, 'xb');
    fwrite($out, $header);
    $size = 0;
    $cur = (string) fread($in, CB_CHUNK);
    if ($cur === '') throw new RuntimeException('empty file');
    do {
        $next = (string) fread($in, CB_CHUNK);
        $last = $next === '';
        fwrite($out, sodium_crypto_secretstream_xchacha20poly1305_push($state, $cur, $stored, $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE));
        $size += strlen($cur);
        $cur = $next;
    } while (!$last);
    fclose($in); fclose($out);
    @chmod($dst, 0600);
    return $size;
}

function cb_decrypt(string $stored, int $size): Generator {
    $path = cb_path($stored);
    if (!is_file($path) || filesize($path) !== cb_enc_size($size)) throw new RuntimeException('The stored file is damaged.');
    $in = fopen($path, 'rb');
    $state = sodium_crypto_secretstream_xchacha20poly1305_init_pull((string) fread($in, CB_HEADER), cb_key($stored));
    $left = $size;
    try {
        while ($left > 0) {
            $want = min(CB_CHUNK, $left);
            $res = sodium_crypto_secretstream_xchacha20poly1305_pull($state, (string) fread($in, $want + CB_TAG), $stored);
            if ($res === false) throw new RuntimeException('The stored file is damaged.');
            [$plain, $tag] = $res;
            $left -= strlen($plain);
            if (strlen($plain) !== $want || ($left === 0) !== ($tag === SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL)) throw new RuntimeException('The stored file is damaged.');
            yield $plain;
        }
    } finally { fclose($in); }
}

function cb_ingest(int $client, string $dir, string $tmp, string $name, int $size, bool $uploaded = true): array {
    if ($size <= 0) return [null, "$name is empty."];
    if ($size > cb_max_file()) return [null, "$name is too big (the limit is " . cb_bytes(cb_max_file()) . ').'];
    if (cb_used($client) + $size > cb_quota()) return [null, 'There is no space left (' . cb_bytes(cb_quota()) . ' per client).'];
    if ($uploaded && !is_uploaded_file($tmp)) return [null, "$name could not be received."];
    $stored = bin2hex(random_bytes(16));
    try { $plain = cb_encrypt($tmp, $stored); }
    catch (Throwable $e) { @unlink(cb_path($stored)); error_log('clientbox: ' . $e->getMessage()); return [null, "$name could not be saved."]; }
    $name = cb_unique_name($client, $dir, cb_clean_name($name));
    cb_db()->prepare('INSERT INTO files (client, dir, name, size, stored, at) VALUES (?, ?, ?, ?, ?, ?)')->execute([$client, $dir, $name, $plain, $stored, time()]);
    return [['id' => (int) cb_db()->lastInsertId(), 'name' => $name, 'size' => $plain], ''];
}

function cb_ingest_uploads(int $client, string $dir): array {
    $saved = $errors = [];
    $f = $_FILES['files'] ?? null;
    if (!$f || !is_array($f['name'])) return [[], ['Choose at least one file.']];
    if (count($f['name']) > 20) return [[], ['Please send up to 20 files at a time.']];
    foreach ($f['name'] as $i => $name) {
        $err = (int) $f['error'][$i];
        if ($err === UPLOAD_ERR_NO_FILE) continue;
        if ($err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE) { $errors[] = cb_clean_name((string) $name) . ' is too big.'; continue; }
        if ($err !== UPLOAD_ERR_OK) { $errors[] = cb_clean_name((string) $name) . ' could not be received.'; continue; }
        [$row, $e] = cb_ingest($client, $dir, $f['tmp_name'][$i], (string) $name, (int) $f['size'][$i]);
        $row ? $saved[] = $row : $errors[] = $e;
    }
    if (!$saved && !$errors) $errors[] = 'Choose at least one file.';
    return [$saved, $errors];
}

function cb_file(int $id, int $client): ?array {
    $q = cb_db()->prepare('SELECT * FROM files WHERE id = ? AND client = ?');
    $q->execute([$id, $client]);
    return $q->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Record that the client opened a file you shared. Only the client's own downloads of files you shared count. */
function cb_log_download(array $f): void {
    if ($f['dir'] !== 'out') return;
    cb_db()->prepare('INSERT INTO downloads (client, file, at, who) VALUES (?, ?, ?, ?)')->execute([$f['client'], $f['id'], time(), cb_client()]);
}
/** [count, last time] per file id, for the files shared with a client. */
function cb_download_stats(int $client): array {
    $q = cb_db()->prepare('SELECT file, COUNT(*) AS n, MAX(at) AS last FROM downloads WHERE client = ? GROUP BY file');
    $q->execute([$client]);
    $out = [];
    foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) $out[(int) $r['file']] = [(int) $r['n'], (int) $r['last']];
    return $out;
}

/** Housekeeping, at most once an hour: download notes older than 180 days go, and, only if you turned it on,
 *  files go N days after a client's link ended. */
function cb_purge(bool $force = false): int {
    if (!$force && time() - (int) cb_setting('purged_at', '0') < 3600) return 0;
    cb_set('purged_at', (string) time());
    cb_db()->prepare('DELETE FROM downloads WHERE at < ?')->execute([time() - 180 * 86400]);
    $days = (int) cb_setting('purge_days', '0');
    if ($days <= 0) return 0;
    $q = cb_db()->prepare('SELECT id FROM clients WHERE expires > 0 AND expires < ?');
    $q->execute([time() - $days * 86400]);
    $n = 0;
    foreach ($q->fetchAll(PDO::FETCH_COLUMN) as $cid) foreach (['in', 'out'] as $d) foreach (cb_files((int) $cid, $d) as $f) { cb_delete_file($f); $n++; }
    return $n;
}

function cb_delete_file(array $f): void {
    cb_db()->prepare('DELETE FROM downloads WHERE file = ?')->execute([$f['id']]);
    cb_db()->prepare('DELETE FROM files WHERE id = ?')->execute([$f['id']]);
    @unlink(cb_path($f['stored']));
}

function cb_delete_client(int $id): void {
    foreach (['in', 'out'] as $d) foreach (cb_files($id, $d) as $f) cb_delete_file($f);
    cb_db()->prepare('DELETE FROM downloads WHERE client = ?')->execute([$id]);
    cb_db()->prepare('DELETE FROM clients WHERE id = ?')->execute([$id]);
}

function cb_send(array $f): never {
    try {
        $gen = cb_decrypt($f['stored'], (int) $f['size']);
        $gen->current();
    } catch (Throwable $e) {
        http_response_code(500);
        header('Content-Type: text/plain; charset=utf-8');
        exit('This file is damaged on the server and was not sent.');
    }
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . (int) $f['size']);
    header("Content-Disposition: attachment; filename=\"" . str_replace(['"', '\\'], '', preg_replace('/[^\x20-\x7E]/', '_', $f['name'])) . "\"; filename*=UTF-8''" . rawurlencode($f['name']));
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: sandbox; default-src 'none'");
    header('Cache-Control: no-store');
    foreach ($gen as $piece) { echo $piece; flush(); }
    exit;
}

function cb_notify(array $client, array $saved): void {
    if (!$saved || !cb_limit('notify:' . $client['id'], 6, 3600, 'all')) return;
    $lines = array_map(fn($r) => '- ' . $r['name'] . ' (' . cb_bytes((int) $r['size']) . ')', $saved);
    foreach (cb_emails(cb_setting('alert_emails')) as $to) cb_mail($to, 'New files from ' . $client['name'], $client['name'] . " sent you " . count($saved) . " file(s):\n" . implode("\n", $lines) . "\n\nOpen your Clientbox to download them.");
}
