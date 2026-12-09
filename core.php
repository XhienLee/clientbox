<?php
declare(strict_types=1);
require_once __DIR__ . '/kit.php';


function cb_env(string $k, string $d = ''): string { $v = getenv($k); return $v === false || $v === '' ? $d : $v; }
function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

function cb_data_dir(): string {
    $dir = cb_env('CLIENTBOX_DATA_DIR', dirname(__DIR__) . '/clientbox_data');
    if (str_starts_with(rtrim(realpath($dir) ?: $dir, '/') . '/', rtrim(realpath(__DIR__) ?: __DIR__, '/') . '/')) throw new RuntimeException('CLIENTBOX_DATA_DIR must be outside the web folder.');
    if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) throw new RuntimeException('Cannot create the data folder.');
    return $dir;
}

function cb_db(): PDO {
    static $db;
    if ($db) return $db;
    $dir = cb_data_dir();
    $db = new PDO('sqlite:' . $dir . '/clientbox.db');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec('PRAGMA busy_timeout = 5000');
    $db->exec('CREATE TABLE IF NOT EXISTS hits (bucket TEXT NOT NULL, who TEXT NOT NULL, at INTEGER NOT NULL)');
    $db->exec('CREATE INDEX IF NOT EXISTS hits_idx ON hits (bucket, who, at)');
    $db->exec('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
    cb_schema($db);
    if (!file_exists($dir . '/secret')) file_put_contents($dir . '/secret', bin2hex(random_bytes(32)));
    @chmod($dir . '/secret', 0600);
    return $db;
}

function cb_secret(): string { cb_db(); return trim((string) file_get_contents(cb_data_dir() . '/secret')); }
function cb_setting(string $k, string $d = ''): string { $q = cb_db()->prepare('SELECT v FROM settings WHERE k = ?'); $q->execute([$k]); $v = $q->fetchColumn(); return $v === false ? $d : (string) $v; }
function cb_set(string $k, string $v): void { cb_db()->prepare('INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v')->execute([$k, $v]); }

function cb_client(): string {
    return hash_hmac('sha256', kit_net(kit_client_ip()), cb_secret());
}

function cb_limit(string $bucket, int $max, int $window, ?string $who = null): bool {
    $db = cb_db();
    $who ??= cb_client();
    $db->prepare('DELETE FROM hits WHERE at < ?')->execute([time() - 86400]);
    $q = $db->prepare('SELECT COUNT(*) FROM hits WHERE bucket = ? AND who = ? AND at > ?');
    $q->execute([$bucket, $who, time() - $window]);
    if ((int) $q->fetchColumn() >= $max) return false;
    $db->prepare('INSERT INTO hits (bucket, who, at) VALUES (?, ?, ?)')->execute([$bucket, $who, time()]);
    return true;
}

/** Has this visitor used up their allowance? Reads only. Pair with cb_hit() to count an event. */
function cb_blocked(string $bucket, int $max, int $window, ?string $who = null): bool {
    $q = cb_db()->prepare('SELECT COUNT(*) FROM hits WHERE bucket = ? AND who = ? AND at > ?');
    $q->execute([$bucket, $who ?? cb_client(), time() - $window]);
    return (int) $q->fetchColumn() >= $max;
}
function cb_hit(string $bucket, ?string $who = null): void {
    cb_db()->prepare('INSERT INTO hits (bucket, who, at) VALUES (?, ?, ?)')->execute([$bucket, $who ?? cb_client(), time()]);
}

function cb_headers(): void {
    header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header('Cross-Origin-Opener-Policy: same-origin');
    if (kit_is_https()) header('Strict-Transport-Security: max-age=31536000');
}

function cb_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'secure' => kit_is_https()]);
    session_name('clientbox');
    session_start();
    $_SESSION['csrf'] ??= bin2hex(random_bytes(16));
}
function cb_csrf(): string { cb_session(); return $_SESSION['csrf']; }
function cb_csrf_field(): string { return '<input type="hidden" name="csrf" value="' . h(cb_csrf()) . '">'; }
function cb_csrf_ok(): bool { cb_session(); return hash_equals($_SESSION['csrf'], (string) ($_POST['csrf'] ?? '')); }


function cb_admin_hash(): ?string { $f = cb_data_dir() . '/admin.hash'; return is_file($f) ? trim((string) file_get_contents($f)) : null; }
function cb_is_admin(): bool { cb_session(); return !empty($_SESSION['admin']); }

function cb_admin_login(string $password): string {
    $hash = cb_admin_hash();
    if ($hash === null) return 'No admin password is set yet. On the server run: php admin-password.php';
    if (!cb_limit('login', 5, 900)) return 'Too many tries. Please wait 15 minutes.';
    if (!password_verify($password, $hash)) return 'That password is not right.';
    cb_session();
    session_regenerate_id(true);
    $_SESSION['admin'] = true;
    return '';
}

function cb_admin_logout(): void { cb_session(); $_SESSION = []; session_destroy(); }


function cb_mail(string $to, string $subject, string $body, string $replyTo = ''): bool {
    $to = trim($to);
    if (!filter_var($to, FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n]/', $to)) return false;
    $subject = preg_replace('/[\r\n]+/', ' ', $subject);
    $replyTo = trim($replyTo);
    if ($replyTo !== '' && (!filter_var($replyTo, FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n]/', $replyTo))) $replyTo = '';
    if (isset($GLOBALS['cb_mailer'])) return (bool) ($GLOBALS['cb_mailer'])($to, $subject, $body, $replyTo);
    if (($log = cb_env('CLIENTBOX_MAIL_LOG')) !== '') {
        return file_put_contents($log, json_encode(compact('to', 'subject', 'body', 'replyTo')) . "\n", FILE_APPEND | LOCK_EX) !== false;
    }
    $from = cb_env('CLIENTBOX_MAIL_FROM');
    $headers = "Content-Type: text/plain; charset=UTF-8\r\nMIME-Version: 1.0";
    if (filter_var($from, FILTER_VALIDATE_EMAIL)) $headers .= "\r\nFrom: $from";
    if ($replyTo !== '') $headers .= "\r\nReply-To: $replyTo";
    return @mail($to, '=?UTF-8?B?' . base64_encode($subject) . '?=', str_replace("\r\n", "\n", $body), $headers);
}
function cb_emails(string $list): array {
    return array_values(array_unique(array_filter(array_map('trim', preg_split('/[,\s;]+/', $list) ?: []), fn($e) => filter_var($e, FILTER_VALIDATE_EMAIL) && !preg_match('/[\r\n]/', $e))));
}


function cb_page(string $title, callable $body, array $opt = []): void {
    cb_headers();
    header('Cache-Control: no-store');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark">';
    echo '<meta name="robots" content="' . (($opt['index'] ?? false) ? 'index,follow' : 'noindex,nofollow') . '">';
    if (!empty($opt['refresh'])) echo '<meta http-equiv="refresh" content="' . (int) $opt['refresh'] . '">';
    echo '<title>' . h($title) . '</title><link rel="stylesheet" href="app.css"></head><body>';
    echo '<header class="bar"><a class="brand" href="' . h($opt['home'] ?? './') . '">' . h($opt['brand'] ?? 'Clientbox') . '</a>';
    if (!empty($opt['nav'])) echo '<nav class="nav">' . $opt['nav'] . '</nav>';
    echo '</header><main class="page">';
    $body();
    echo '</main><footer class="footer"><div class="footer-in"><span>' . h($opt['footer'] ?? 'Clientbox is free and open source.') . '</span></div></footer></body></html>';
}

function cb_login_form(string $error = ''): void {
    cb_page('Log in', function () use ($error) { ?>
        <h1>Log in</h1>
        <form method="post" class="card narrow">
            <?= cb_csrf_field() ?>
            <label class="label" for="pw">Admin password</label>
            <input class="input" id="pw" type="password" name="password" autocomplete="current-password" required autofocus>
            <?php if ($error): ?><p class="error" role="alert"><?= h($error) ?></p><?php endif; ?>
            <button class="btn" type="submit" name="do" value="login">Log in</button>
        </form>
    <?php });
}
