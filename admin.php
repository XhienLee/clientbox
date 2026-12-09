<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';
cb_session();

$msg = $err = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!cb_csrf_ok()) { http_response_code(403); exit('The form expired. Go back and try again.'); }
    $do = (string) ($_POST['do'] ?? '');
    if ($do === 'login') {
        $err = cb_admin_login((string) ($_POST['password'] ?? ''));
        if ($err === '') { header('Location: admin.php'); exit; }
        http_response_code(401); cb_login_form($err); exit;
    }
    if (!cb_is_admin()) { http_response_code(401); cb_login_form('Please log in.'); exit; }
    if ($do === 'logout') { cb_admin_logout(); header('Location: admin.php'); exit; }
    $cid = (int) ($_POST['c'] ?? 0);
    if ($do === 'new_client') {
        $name = trim((string) ($_POST['name'] ?? ''));
        $days = max(0, min(3650, (int) ($_POST['days'] ?? 0)));
        if ($name === '' || mb_strlen($name) > 80) $err = 'Give the client a name (up to 80 characters).';
        elseif ((int) cb_db()->query('SELECT COUNT(*) FROM clients')->fetchColumn() >= 500) $err = 'You can have up to 500 clients.';
        else { [$id, $token] = cb_new_client($name, $days); $_SESSION['newlink'] = [$id, $token]; header('Location: admin.php?c=' . $id); exit; }
    } elseif (cb_get_client($cid) === null && $do !== 'settings') {
        $err = 'That client does not exist.';
    } elseif ($do === 'new_link') {
        $_SESSION['newlink'] = [$cid, cb_rotate_link($cid, max(0, min(3650, (int) ($_POST['days'] ?? 0))))];
        header('Location: admin.php?c=' . $cid); exit;
    } elseif ($do === 'upload') {
        [$saved, $errors] = cb_ingest_uploads($cid, 'out');
        $msg = $saved ? count($saved) . ' file(s) shared.' : '';
        $err = implode(' ', $errors);
    } elseif ($do === 'delete_file') {
        if ($f = cb_file((int) ($_POST['file'] ?? 0), $cid)) { cb_delete_file($f); $msg = 'File deleted.'; }
    } elseif ($do === 'delete_client') {
        cb_delete_client($cid);
        header('Location: admin.php'); exit;
    } elseif ($do === 'settings') {
        cb_set('alert_emails', implode(', ', cb_emails((string) ($_POST['emails'] ?? ''))));
        $b = trim((string) ($_POST['brand'] ?? ''));
        cb_set('brand', $b === '' ? 'Clientbox' : mb_substr($b, 0, 40));
        cb_set('purge_days', (string) max(0, min(3650, (int) ($_POST['purge_days'] ?? 0))));
        $n = cb_purge(true);
        $msg = $n > 0 ? "Saved. $n file(s) from ended links were deleted." : 'Saved.';
    }
}

if (!cb_is_admin()) { cb_login_form(); exit; }
cb_purge();
$nav = '<a href="admin.php">All clients</a><form method="post">' . cb_csrf_field() . '<button name="do" value="logout">Log out</button></form>';
$base = (kit_is_https() ? 'https' : 'http') . '://' . preg_replace('/[^A-Za-z0-9.:\[\]-]/', '', (string) ($_SERVER['HTTP_HOST'] ?? 'your-server')) . rtrim(dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/')), '/');

$client = isset($_GET['c']) ? cb_get_client((int) $_GET['c']) : null;
if ($client && isset($_GET['get'])) {
    $f = cb_file((int) $_GET['get'], (int) $client['id']);
    if (!$f) { http_response_code(404); exit('Not found.'); }
    cb_send($f);
}

if ($client) {
    $cid = (int) $client['id'];
    $flash = $_SESSION['newlink'] ?? null;
    unset($_SESSION['newlink']);
    $link = $flash && (int) $flash[0] === $cid ? "$base/portal.php?t=" . $flash[1] : '';
    $expired = $client['expires'] > 0 && $client['expires'] < time();
    $dl = cb_download_stats($cid);
    cb_page($client['name'], function () use ($client, $cid, $link, $expired, $msg, $err, $dl) { ?>
        <p class="back"><a href="admin.php">&larr; All clients</a></p>
        <h1><?= h($client['name']) ?></h1>
        <?php if ($msg): ?><p class="notice" role="status"><?= h($msg) ?></p><?php endif; ?>
        <?php if ($err): ?><p class="error" role="alert"><?= h($err) ?></p><?php endif; ?>
        <?php if ($link): ?>
            <p class="notice warnbox">Copy this link now and send it to your client. <strong>It is shown only once.</strong> If you lose it, make a new one.<code class="block"><?= h($link) ?></code></p>
        <?php endif; ?>
        <p class="muted">Link: <?= $expired ? '<span class="badge bad">expired</span>' : ($client['expires'] > 0 ? 'works until ' . h(gmdate('j M Y', (int) $client['expires'])) : 'does not expire') ?>
            &middot; last opened: <?= $client['last_seen'] ? h(gmdate('j M Y, H:i', (int) $client['last_seen'])) . ' UTC' : 'never' ?> &middot; space used: <?= h(cb_bytes(cb_used($cid))) ?> of <?= h(cb_bytes(cb_quota())) ?></p>

        <?php foreach (['in' => 'Sent to you by ' . $client['name'], 'out' => 'Shared with ' . $client['name']] as $dir => $title): $files = cb_files($cid, $dir); ?>
        <h2 class="mt"><?= h($title) ?></h2>
        <?php if (!$files): ?><p class="muted">Nothing yet.</p><?php else: ?><div class="scroll"><table><tr><th>File</th><th>Size</th><th>Date</th><?php if ($dir === 'out'): ?><th>Downloaded by them</th><?php endif; ?><th></th></tr>
            <?php foreach ($files as $f): ?><tr>
                <td><a href="admin.php?c=<?= $cid ?>&amp;get=<?= (int) $f['id'] ?>"><?= h($f['name']) ?></a></td><td><?= h(cb_bytes((int) $f['size'])) ?></td><td><?= h(gmdate('j M Y', (int) $f['at'])) ?></td>
                <?php if ($dir === 'out'): $d = $dl[(int) $f['id']] ?? null; ?><td><?= $d ? $d[0] . '&times; &middot; last ' . h(gmdate('j M Y, H:i', $d[1])) . ' UTC' : 'not yet' ?></td><?php endif; ?>
                <td><details class="del"><summary>Delete</summary><form method="post"><?= cb_csrf_field() ?><input type="hidden" name="c" value="<?= $cid ?>"><input type="hidden" name="file" value="<?= (int) $f['id'] ?>"><button class="btn small danger" name="do" value="delete_file">Yes, delete</button></form></details></td>
            </tr><?php endforeach; ?></table></div><?php endif; ?>
        <?php endforeach; ?>

        <form method="post" enctype="multipart/form-data" class="card mt"><?= cb_csrf_field() ?><input type="hidden" name="c" value="<?= $cid ?>">
            <h2>Share files with <?= h($client['name']) ?></h2>
            <label class="field"><span class="label">Choose one or more files</span><input class="input" type="file" name="files[]" multiple required></label>
            <p class="help">Up to <?= h(cb_bytes(cb_max_file())) ?> each.</p>
            <button class="btn small mt" name="do" value="upload">Share</button>
        </form>

        <form method="post" class="card mt"><?= cb_csrf_field() ?><input type="hidden" name="c" value="<?= $cid ?>">
            <h2>New link</h2>
            <p>Makes a new secret link and switches the old one off. Use it if a link was lost, shared by mistake or expired.</p>
            <label class="field"><span class="label">Works for this many days (empty = no end)</span><input class="input" name="days" inputmode="numeric" placeholder="e.g. 30"></label>
            <button class="btn small mt" name="do" value="new_link">Make a new link</button>
        </form>
        <details class="del mt"><summary>Delete this client and all their files</summary>
            <form method="post"><?= cb_csrf_field() ?><input type="hidden" name="c" value="<?= $cid ?>"><button class="btn small danger" name="do" value="delete_client">Yes, delete everything</button></form></details>
    <?php }, ['nav' => $nav, 'home' => 'admin.php']);
    exit;
}

$clients = cb_db()->query('SELECT c.*, (SELECT COUNT(*) FROM files f WHERE f.client = c.id AND f.dir = "in") AS n_in, (SELECT COUNT(*) FROM files f WHERE f.client = c.id AND f.dir = "out") AS n_out FROM clients c ORDER BY c.created DESC')->fetchAll(PDO::FETCH_ASSOC);
cb_page('Clients', function () use ($clients, $msg, $err) { ?>
    <h1>Your clients</h1>
    <?php if ($msg): ?><p class="notice" role="status"><?= h($msg) ?></p><?php endif; ?>
    <?php if ($err): ?><p class="error" role="alert"><?= h($err) ?></p><?php endif; ?>
    <?php if ($clients): ?><div class="scroll"><table><tr><th>Client</th><th>From them</th><th>For them</th><th>Last opened</th></tr>
        <?php foreach ($clients as $c): ?><tr><td><a href="admin.php?c=<?= (int) $c['id'] ?>"><?= h($c['name']) ?></a></td><td><?= (int) $c['n_in'] ?></td><td><?= (int) $c['n_out'] ?></td><td><?= $c['last_seen'] ? h(gmdate('j M Y', (int) $c['last_seen'])) : 'never' ?></td></tr><?php endforeach; ?>
    </table></div><?php else: ?><p class="muted">No clients yet. Add your first one below.</p><?php endif; ?>
    <form method="post" class="card mt"><?= cb_csrf_field() ?>
        <h2>Add a client</h2>
        <div class="row">
            <label class="field"><span class="label">Client name</span><input class="input" name="name" placeholder="Acme Ltd" maxlength="80" required></label>
            <label class="field"><span class="label">Link works for (days, optional)</span><input class="input" name="days" inputmode="numeric" placeholder="no end"></label>
        </div>
        <button class="btn small mt" name="do" value="new_client">Add and get link</button>
    </form>
    <form method="post" class="card mt"><?= cb_csrf_field() ?>
        <h2>Settings</h2>
        <label class="field"><span class="label">Email me when a client sends files</span><input class="input" name="emails" value="<?= h(cb_setting('alert_emails')) ?>" placeholder="you@example.com"></label>
        <label class="field mt"><span class="label">Name shown to clients</span><input class="input" name="brand" value="<?= h(cb_setting('brand', 'Clientbox')) ?>" maxlength="40"></label>
        <label class="field mt"><span class="label">Delete a client's files this many days after their link ends (0 = never)</span><input class="input" name="purge_days" inputmode="numeric" value="<?= (int) cb_setting('purge_days', '0') ?>"></label>
        <p class="help">Off by default. When on, files are deleted for good once a client's link has been over for that long. Making a new link for a client starts the time again. Who downloaded what is remembered for 180 days.</p>
        <button class="btn small mt" name="do" value="settings">Save</button>
    </form>
<?php }, ['nav' => $nav, 'home' => 'admin.php']);
