<?php
// The page a client opens from their secret link:  portal.php?t=<link>
declare(strict_types=1);
require __DIR__ . '/lib.php';
cb_session();

// Only wrong guesses count against the limit, so a client opening many files is never locked out.
$token = (string) ($_GET['t'] ?? '');
$client = null;
$viaSession = false;
if ($token !== '') {
    if (!cb_blocked('badlink', 30, 600)) { $client = cb_client_by_token($token); if (!$client) cb_hit('badlink'); }
} elseif (isset($_SESSION['portal'])) {
    // the link was opened before; the address bar no longer holds it. A new link switches this off too.
    [$sid, $shash] = $_SESSION['portal'] + [0, ''];
    $c = cb_get_client((int) $sid);
    if ($c && hash_equals($c['token_hash'], (string) $shash) && !($c['expires'] > 0 && $c['expires'] < time())) { $client = $c; $viaSession = true; }
    else unset($_SESSION['portal']);
}
if (!$client) {
    http_response_code(404);
    $cookies = isset($_GET['s']);
    cb_page('Link not valid', function () use ($cookies) { ?>
        <h1>This link does not work</h1>
        <p class="lead">It may have expired or been replaced. Ask the person who sent it for a new one.</p>
        <?php if ($cookies): ?><p class="help">If the link is new, your browser may be blocking cookies for this site. Allow them, then open the link again.</p><?php endif; ?>
    <?php }, ['brand' => 'Clientbox', 'home' => '#']);
    exit;
}
$cid = (int) $client['id'];
cb_purge();

if (!$viaSession) {
    // Remember the visitor and drop the secret from the address bar, so it stays out of history and screenshots.
    // The ?t= link keeps working for downloads and uploads that still use it.
    $_SESSION['portal'] = [$cid, $client['token_hash']];
    if ($_SERVER['REQUEST_METHOD'] === 'GET' && !isset($_GET['get'])) { header('Location: portal.php?s=1', true, 303); exit; }
}
$self = $viaSession ? 'portal.php' : 'portal.php?t=' . $token;
$sep = $viaSession ? '?' : '&amp;';

if (isset($_GET['get'])) {
    if (cb_blocked('download', 300, 600)) { http_response_code(429); exit('Too many downloads. Please try again in a few minutes.'); }
    $f = cb_file((int) $_GET['get'], $cid);
    if (!$f) { http_response_code(404); exit('Not found.'); }
    cb_hit('download');
    cb_log_download($f);
    cb_send($f);
}

$saved = $errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!cb_csrf_ok()) { http_response_code(403); $errors[] = 'The page expired. Please try again.'; }
    elseif (!cb_limit('upload:' . $cid, 30, 3600, 'c')) { http_response_code(429); $errors[] = 'Too many uploads. Please try again later.'; }
    else {
        [$saved, $errors] = cb_ingest_uploads($cid, 'in');
        cb_notify($client, $saved);
    }
}
cb_db()->prepare('UPDATE clients SET last_seen = ? WHERE id = ?')->execute([time(), $cid]);
$out = cb_files($cid, 'out');
$in = cb_files($cid, 'in');
$used = cb_used($cid);

$viaSessionSep = h($self) . $sep;
cb_page('Your files', function () use ($client, $out, $in, $self, $saved, $errors, $used, $viaSessionSep) { ?>
    <h1>Hello, <?= h($client['name']) ?></h1>
    <p class="lead">A private place to swap files. Only you and we can see it.</p>
    <?php if ($saved): ?><p class="notice" role="status"><?= count($saved) === 1 ? 'Your file was sent.' : count($saved) . ' files were sent.' ?> Thank you.</p><?php endif; ?>
    <?php foreach ($errors as $e): ?><p class="error" role="alert"><?= h($e) ?></p><?php endforeach; ?>

    <h2 class="mt">Files for you</h2>
    <?php if (!$out): ?><p class="muted">Nothing here yet. When we share something, it appears here.</p>
    <?php else: ?><div class="scroll"><table><tr><th>File</th><th>Size</th><th>Date</th></tr>
        <?php foreach ($out as $f): ?><tr><td><a href="<?= $viaSessionSep ?>get=<?= (int) $f['id'] ?>"><?= h($f['name']) ?></a></td><td><?= h(cb_bytes((int) $f['size'])) ?></td><td><?= h(gmdate('j M Y', (int) $f['at'])) ?></td></tr><?php endforeach; ?>
    </table></div><?php endif; ?>

    <form method="post" enctype="multipart/form-data" action="<?= h($self) ?>" class="card mt">
        <?= cb_csrf_field() ?>
        <h2>Send us files</h2>
        <label class="field"><span class="label">Choose one or more files</span><input class="input" type="file" name="files[]" multiple required></label>
        <p class="help">Up to <?= h(cb_bytes(cb_max_file())) ?> each, <?= h(cb_bytes(cb_quota())) ?> in total (<?= h(cb_bytes($used)) ?> used).</p>
        <button class="btn mt" type="submit">Send</button>
    </form>

    <?php if ($in): ?>
    <h2 class="mt">What you sent us</h2>
    <div class="scroll"><table><tr><th>File</th><th>Size</th><th>Date</th></tr>
        <?php foreach ($in as $f): ?><tr><td><a href="<?= $viaSessionSep ?>get=<?= (int) $f['id'] ?>"><?= h($f['name']) ?></a></td><td><?= h(cb_bytes((int) $f['size'])) ?></td><td><?= h(gmdate('j M Y', (int) $f['at'])) ?></td></tr><?php endforeach; ?>
    </table></div>
    <?php endif; ?>
<?php }, ['brand' => cb_setting('brand', 'Clientbox'), 'home' => $self, 'footer' => 'Files are stored encrypted. Keep your link private.']);
