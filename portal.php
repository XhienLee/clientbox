<?php
// The page a client opens from their secret link:  portal.php?t=<link>
declare(strict_types=1);
require __DIR__ . '/lib.php';
cb_session();

$token = (string) ($_GET['t'] ?? '');
$client = null;
if (cb_limit('portal', 60, 600)) $client = cb_client_by_token($token);
if (!$client) {
    http_response_code(404);
    cb_page('Link not valid', function () { ?>
        <h1>This link does not work</h1>
        <p class="lead">It may have expired or been replaced. Ask the person who sent it for a new one.</p>
    <?php }, ['brand' => 'Clientbox', 'home' => '#']);
    exit;
}
$cid = (int) $client['id'];
$self = 'portal.php?t=' . $token;

if (isset($_GET['get'])) {
    $f = cb_file((int) $_GET['get'], $cid);
    if (!$f) { http_response_code(404); exit('Not found.'); }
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

cb_page('Your files', function () use ($client, $out, $in, $self, $saved, $errors, $used) { ?>
    <h1>Hello, <?= h($client['name']) ?></h1>
    <p class="lead">A private place to swap files. Only you and we can see it.</p>
    <?php if ($saved): ?><p class="notice" role="status"><?= count($saved) === 1 ? 'Your file was sent.' : count($saved) . ' files were sent.' ?> Thank you.</p><?php endif; ?>
    <?php foreach ($errors as $e): ?><p class="error" role="alert"><?= h($e) ?></p><?php endforeach; ?>

    <h2 class="mt">Files for you</h2>
    <?php if (!$out): ?><p class="muted">Nothing here yet. When we share something, it appears here.</p>
    <?php else: ?><div class="scroll"><table><tr><th>File</th><th>Size</th><th>Date</th></tr>
        <?php foreach ($out as $f): ?><tr><td><a href="<?= h($self) ?>&amp;get=<?= (int) $f['id'] ?>"><?= h($f['name']) ?></a></td><td><?= h(cb_bytes((int) $f['size'])) ?></td><td><?= h(gmdate('j M Y', (int) $f['at'])) ?></td></tr><?php endforeach; ?>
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
        <?php foreach ($in as $f): ?><tr><td><a href="<?= h($self) ?>&amp;get=<?= (int) $f['id'] ?>"><?= h($f['name']) ?></a></td><td><?= h(cb_bytes((int) $f['size'])) ?></td><td><?= h(gmdate('j M Y', (int) $f['at'])) ?></td></tr><?php endforeach; ?>
    </table></div>
    <?php endif; ?>
<?php }, ['brand' => cb_setting('brand', 'Clientbox'), 'home' => $self, 'footer' => 'Files are stored encrypted. Keep your link private.']);
