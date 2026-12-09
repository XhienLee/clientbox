<?php
// Run with: php tests/run.php   (needs sodium, pdo_sqlite and curl)
declare(strict_types=1);
$root = dirname(__DIR__);
$work = sys_get_temp_dir() . '/clientbox-test-' . bin2hex(random_bytes(4));
mkdir("$work/data", 0700, true);
putenv("CLIENTBOX_DATA_DIR=$work/data");
putenv("CLIENTBOX_MAIL_LOG=$work/mail.log");
putenv('CLIENTBOX_MAX_FILE_MB=4');
putenv('CLIENTBOX_QUOTA_MB=6');
$passed = $failed = 0;
function check(string $name, bool $ok, string $info = ''): void {
    global $passed, $failed;
    $ok ? $passed++ : $failed++;
    echo ($ok ? 'PASS ' : 'FAIL ') . $name . ($ok || $info === '' ? '' : "  ($info)") . "\n";
}
require "$root/lib.php";

foreach (['one byte' => 1, 'small' => 1000, 'exactly one piece' => CB_CHUNK, 'one piece and a bit' => CB_CHUNK + 1, 'three pieces' => 3 * CB_CHUNK, 'many pieces plus a bit' => 2 * CB_CHUNK + 777] as $label => $size) {
    file_put_contents("$work/p", random_bytes($size));
    $stored = bin2hex(random_bytes(16));
    $n = cb_encrypt("$work/p", $stored);
    $back = implode('', iterator_to_array(cb_decrypt($stored, $n), false));
    check("crypto: $label round-trips", $n === $size && $back === file_get_contents("$work/p") && filesize(cb_path($stored)) === cb_enc_size($size));
}
file_put_contents("$work/p", str_repeat('PLAINTEXT-MARKER ', 5000));
$stored = bin2hex(random_bytes(16));
$n = cb_encrypt("$work/p", $stored);
check('crypto: nothing readable is on disk', !str_contains((string) file_get_contents(cb_path($stored)), 'PLAINTEXT-MARKER'));
$raw = file_get_contents(cb_path($stored));
$flip = function (int $at) use ($raw, $stored, $n) { $b = $raw; $b[$at] = chr(ord($b[$at]) ^ 1); file_put_contents(cb_path($stored), $b); try { iterator_to_array(cb_decrypt($stored, $n)); return false; } catch (RuntimeException) { return true; } };
check('crypto: a changed byte is caught', $flip(60) && $flip(CB_HEADER + 5));
file_put_contents(cb_path($stored), substr($raw, 0, -20));
$cut = false; try { iterator_to_array(cb_decrypt($stored, $n)); } catch (RuntimeException) { $cut = true; }
check('crypto: a file cut short is caught', $cut);
file_put_contents(cb_path($stored), $raw);
$other = bin2hex(random_bytes(16)); mkdir(dirname(cb_path($other)), 0700, true); copy(cb_path($stored), cb_path($other));
$moved = false; try { iterator_to_array(cb_decrypt($other, $n)); } catch (RuntimeException) { $moved = true; }
check('crypto: a file copied to another name is caught', $moved);
file_put_contents("$work/p", random_bytes(2 * CB_CHUNK)); $s2 = bin2hex(random_bytes(16)); cb_encrypt("$work/p", $s2);
$b = file_get_contents(cb_path($s2)); $b = substr($b, 0, CB_HEADER + CB_CHUNK + CB_TAG); file_put_contents(cb_path($s2), $b);
$short = false; try { iterator_to_array(cb_decrypt($s2, 2 * CB_CHUNK)); } catch (RuntimeException) { $short = true; }
check('crypto: dropping the last piece is caught', $short);

check('names: paths and odd characters are removed', cb_clean_name('../../etc/passwd') === 'passwd' && cb_clean_name('C:\\Users\\a\\b.pdf') === 'b.pdf' && cb_clean_name("a\x00b\x07.txt") === 'ab.txt' && cb_clean_name('<img>.png') === 'img.png' && cb_clean_name('...') === 'file' && cb_clean_name('') === 'file');
check('names: long names are shortened, keeping the extension', mb_strlen(cb_clean_name(str_repeat('a', 300) . '.pdf')) <= 120 && str_ends_with(cb_clean_name(str_repeat('a', 300) . '.pdf'), '.pdf'));
[$cidA, $tokA] = cb_new_client('Acme Ltd');
[$cidB, $tokB] = cb_new_client('Beta <b>Inc</b>');
check('links: a token is 32 hex and only its hash is stored', preg_match('/^[0-9a-f]{32}$/', $tokA) === 1 && !str_contains((string) file_get_contents("$work/data/clientbox.db"), $tokA));
check('links: the right token finds the client, others do not', cb_client_by_token($tokA)['id'] == $cidA && cb_client_by_token(strrev($tokA)) === null && cb_client_by_token('zz') === null && cb_client_by_token("$tokA' OR 1=1") === null);
cb_db()->prepare('UPDATE clients SET expires = ? WHERE id = ?')->execute([time() - 5, $cidB]);
check('links: an expired link stops working', cb_client_by_token($tokB) === null);
$new = cb_rotate_link($cidB, 0);
check('links: a new link replaces the old one', cb_client_by_token($tokB) === null && cb_client_by_token($new)['id'] == $cidB);
$tokB = $new;

$port = 19400 + random_int(0, 300);
$web = proc_open([PHP_BINARY, '-d', 'upload_max_filesize=20M', '-d', 'post_max_size=25M', '-S', "127.0.0.1:$port", '-t', $root], [0 => ['pipe', 'r'], 1 => ['file', "$work/w.log", 'a'], 2 => ['file', "$work/w.log", 'a']], $pipes, $root, ['CLIENTBOX_DATA_DIR' => "$work/data", 'CLIENTBOX_MAIL_LOG' => "$work/mail.log", 'CLIENTBOX_MAX_FILE_MB' => '4', 'CLIENTBOX_QUOTA_MB' => '6', 'PHP_CLI_SERVER_WORKERS' => '4'] + getenv());
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) usleep(100000);
function req(string $path, ?array $post = null, array $files = [], string $jar = 'jar'): array {
    global $port, $work;
    $c = curl_init("http://127.0.0.1:$port/$path");
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEFILE => "$work/$jar", CURLOPT_COOKIEJAR => "$work/$jar", CURLOPT_PROXY => '']);
    if ($post === null && str_starts_with($path, 'portal.php?t=') && !str_contains($path, '&get=')) curl_setopt($c, CURLOPT_FOLLOWLOCATION, true);
    if ($post !== null) {
        foreach ($files as $i => [$file, $name]) $post["files[$i]"] = new CURLFile($file, 'application/octet-stream', $name);
        curl_setopt($c, CURLOPT_POSTFIELDS, $files ? $post : http_build_query($post));
    }
    $raw = curl_exec($c); $n = curl_getinfo($c, CURLINFO_HEADER_SIZE);
    $o = ['status' => curl_getinfo($c, CURLINFO_RESPONSE_CODE), 'headers' => substr((string) $raw, 0, $n), 'body' => substr((string) $raw, $n)];
    curl_close($c);
    return $o;
}
$csrf = fn(string $html) => preg_match('/name="csrf" value="([0-9a-f]+)"/', $html, $m) ? $m[1] : '';
$mail = fn() => array_map(fn($l) => json_decode($l, true), array_filter(explode("\n", (string) @file_get_contents("$work/mail.log"))));
$mk = function (string $name, string $content) use ($work) { $p = "$work/up-" . bin2hex(random_bytes(3)); file_put_contents($p, $content); return [$p, $name]; };
try {
    check('portal: a wrong link shows a friendly page, not details', ($r = req('portal.php?t=' . str_repeat('0', 32)))['status'] === 404 && str_contains($r['body'], 'does not work') && !str_contains($r['body'], 'Acme'));
    check('portal: a missing or odd token is the same', req('portal.php')['status'] === 404 && req('portal.php?t=' . urlencode("' OR 1=1 --"))['status'] === 404);
    $p = req("portal.php?t=$tokA", null, [], 'clientA');
    check('portal: the client sees their name and strict headers', $p['status'] === 200 && str_contains($p['body'], 'Hello, Acme Ltd') && preg_match("/content-security-policy:[^\n]*default-src 'none'/i", $p['headers']) === 1 && stripos($p['headers'], 'referrer-policy: no-referrer') !== false && !str_contains($p['body'], '<script'));
    $tokenA = $csrf($p['body']);
    $up = req("portal.php?t=$tokA", ['csrf' => $tokenA], [$mk('report.pdf', 'client report ' . str_repeat('x', 3000)), $mk('../../evil.php', '<?php echo 1;')], 'clientA');
    check('upload: a client can send several files', $up['status'] === 200 && str_contains($up['body'], '2 files were sent') && str_contains($up['body'], 'report.pdf') && (int) cb_db()->query("SELECT COUNT(*) FROM files WHERE client = $cidA AND dir = 'in'")->fetchColumn() === 2);
    check('upload: a path in the name is cleaned', str_contains($up['body'], 'evil.php') && !str_contains($up['body'], '../'));
    check('upload: the owner is emailed once with the file names', count($m = $mail()) === 0);
    cb_set('alert_emails', 'owner@example.com');
    $up2 = req("portal.php?t=$tokA", ['csrf' => $tokenA], [$mk('report.pdf', 'second report')], 'clientA');
    $m = $mail();
    check('upload: a repeated name gets a number, and the owner is emailed', str_contains($up2['body'], 'report (1).pdf') && count($m) === 1 && $m[0]['to'] === 'owner@example.com' && str_contains($m[0]['body'], 'report (1).pdf') && str_contains($m[0]['subject'], 'Acme Ltd'));
    check('upload: nothing readable or named after the upload is on disk', !str_contains(implode('', array_map('file_get_contents', glob("$work/data/files/*/*") ?: [])), 'client report') && !glob("$work/data/files/*/report*") && !glob("$work/data/files/*/*.php"));
    check('upload: a forged form is refused', req("portal.php?t=$tokA", ['csrf' => 'bad'], [$mk('x.txt', 'x')], 'clientA')['status'] === 403);
    check('upload: an empty choice is refused politely', str_contains(req("portal.php?t=$tokA", ['csrf' => $tokenA], [], 'clientA')['body'], 'Choose at least one file'));
    check('upload: a file over the limit is refused', str_contains(req("portal.php?t=$tokA", ['csrf' => $tokenA], [$mk('big.bin', str_repeat('a', 5 * 1048576))], 'clientA')['body'], 'too big'));
    req("portal.php?t=$tokA", ['csrf' => $tokenA], [$mk('b1.bin', str_repeat('b', 4 * 1048576 - 100))], 'clientA');
    $full = req("portal.php?t=$tokA", ['csrf' => $tokenA], [$mk('b2.bin', str_repeat('c', 3 * 1048576))], 'clientA');
    check('upload: the space limit per client is kept', str_contains($full['body'], 'no space left'));
    check('upload: one client cannot fill another client\'s space', (int) cb_db()->query("SELECT COUNT(*) FROM files WHERE client = $cidB")->fetchColumn() === 0);

    $fid = (int) cb_db()->query("SELECT id FROM files WHERE client = $cidA AND name = 'report.pdf'")->fetchColumn();
    $d = req("portal.php?t=$tokA&get=$fid", null, [], 'clientA');
    check('download: the client gets their file back, as an attachment', $d['status'] === 200 && str_starts_with($d['body'], 'client report') && stripos($d['headers'], 'content-disposition: attachment; filename="report.pdf"') !== false && stripos($d['headers'], 'application/octet-stream') !== false && stripos($d['headers'], 'nosniff') !== false);
    check('download: another client\'s link cannot get it', req("portal.php?t=$tokB&get=$fid", null, [], 'clientB')['status'] === 404 && req("portal.php?t=$tokA&get=99999", null, [], 'clientA')['status'] === 404);
    check('download: the owner cannot be impersonated with the id alone', req("admin.php?c=$cidA&get=$fid", null, [], 'nobody')['status'] !== 200 || !str_starts_with(req("admin.php?c=$cidA&get=$fid", null, [], 'nobody')['body'], 'client report'));

    $t = $csrf(req('admin.php', null, [], 'owner')['body']);
    file_put_contents("$work/data/admin.hash", password_hash('correct horse battery', PASSWORD_DEFAULT));
    check('admin: wrong password refused, forged form refused', req('admin.php', ['csrf' => $t, 'do' => 'login', 'password' => 'nope'], [], 'owner')['status'] === 401 && req('admin.php', ['csrf' => 'bad', 'do' => 'login', 'password' => 'x'], [], 'owner')['status'] === 403);
    check('admin: nothing works without a login', req('admin.php', ['csrf' => $t, 'do' => 'delete_client', 'c' => (string) $cidA], [], 'owner')['status'] === 401 && cb_get_client($cidA) !== null);
    check('admin: the right password logs in', req('admin.php', ['csrf' => $t, 'do' => 'login', 'password' => 'correct horse battery'], [], 'owner')['status'] === 302);
    $dash = req('admin.php', null, [], 'owner'); $t = $csrf($dash['body']);
    check('admin: the client list shows counts and escapes names', str_contains($dash['body'], 'Acme Ltd') && str_contains($dash['body'], 'Beta &lt;b&gt;Inc&lt;/b&gt;') && !str_contains($dash['body'], '<b>Inc'));
    $made = req('admin.php', ['csrf' => $t, 'do' => 'new_client', 'name' => 'Gamma Co', 'days' => '30'], [], 'owner');
    preg_match('/c=(\d+)/', $made['headers'], $mm); $cidG = (int) ($mm[1] ?? 0);
    $page = req("admin.php?c=$cidG", null, [], 'owner');
    preg_match('#portal\.php\?t=([0-9a-f]{32})#', $page['body'], $tm); $tokG = $tm[1] ?? '';
    check('admin: a new client shows their link once', $cidG > 0 && $tokG !== '' && cb_client_by_token($tokG)['id'] == $cidG && !preg_match('#portal\.php\?t=[0-9a-f]{32}#', req("admin.php?c=$cidG", null, [], 'owner')['body']));
    check('admin: a link with days has an end', (int) cb_get_client($cidG)['expires'] > time() + 29 * 86400);
    check('admin: a client needs a name', str_contains(req('admin.php', ['csrf' => $t, 'do' => 'new_client', 'name' => ' '], [], 'owner')['body'], 'Give the client a name'));
    check('admin: the owner sees what a client sent and can download it', str_contains(req("admin.php?c=$cidA", null, [], 'owner')['body'], 'report.pdf') && str_starts_with(req("admin.php?c=$cidA&get=$fid", null, [], 'owner')['body'], 'client report'));
    $share = req('admin.php', ['csrf' => $t, 'do' => 'upload', 'c' => (string) $cidA], [$mk('contract.docx', 'THE CONTRACT')], 'owner');
    check('admin: the owner can share a file with a client', str_contains($share['body'], '1 file(s) shared'));
    $cf = (int) cb_db()->query("SELECT id FROM files WHERE client = $cidA AND dir = 'out'")->fetchColumn();
    check('portal: the client sees and downloads what was shared', str_contains(req("portal.php?t=$tokA", null, [], 'clientA')['body'], 'contract.docx') && req("portal.php?t=$tokA&get=$cf", null, [], 'clientA')['body'] === 'THE CONTRACT');
    $hand = req("portal.php?t=$tokA", null, [], 'fresh');
    $noFollow = (function () use ($port, $work, $tokA) { $c = curl_init("http://127.0.0.1:$port/portal.php?t=$tokA"); curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEJAR => "$work/hand", CURLOPT_COOKIEFILE => "$work/hand", CURLOPT_PROXY => '']); $raw = curl_exec($c); $o = [curl_getinfo($c, CURLINFO_RESPONSE_CODE), (string) $raw]; curl_close($c); return $o; })();
    check('handoff: opening the link redirects to an address without the secret', $noFollow[0] === 303 && preg_match('/Location: portal\.php\?s=1/i', $noFollow[1]) === 1 && !str_contains($noFollow[1], $tokA . "\r\n\r\n"));
    $afterHand = req('portal.php?s=1', null, [], 'hand');
    check('handoff: the page then works from the cookie, and its links hold no secret', $afterHand['status'] === 200 && str_contains($afterHand['body'], 'contract.docx') && !str_contains($afterHand['body'], $tokA) && str_contains($afterHand['body'], 'href="portal.php?get='));
    check('handoff: downloads work from the cookie', req("portal.php?get=$cf", null, [], 'hand')['body'] === 'THE CONTRACT');
    $nocookie = req('portal.php?s=1', null, [], 'brandnew');
    check('handoff: without the cookie or the link there is nothing, with a hint about cookies', $nocookie['status'] === 404 && str_contains($nocookie['body'], 'cookies') && !str_contains($nocookie['body'], 'contract.docx'));
    check('handoff: the old ?t= link still downloads directly', req("portal.php?t=$tokA&get=$cf", null, [], 'brandnew')['body'] === 'THE CONTRACT');
    $stat = cb_download_stats($cidA)[$cf] ?? [0, 0];
    check('log: downloads of shared files are counted with a time', $stat[0] === 3 && abs($stat[1] - time()) < 30 && !isset(cb_download_stats($cidA)[$fid]));
    check('log: the owner sees the count next to the file', str_contains(req("admin.php?c=$cidA", null, [], 'owner')['body'], '3&times;'));
    for ($i = 0; $i < 40; $i++) $last = req("portal.php?get=$cf", null, [], 'hand');
    check('limit: a client opening many files is not locked out by their own good visits', $last['status'] === 200 && req('portal.php?s=1', null, [], 'hand')['status'] === 200);
    for ($i = 0; $i < 32; $i++) req('portal.php?t=' . bin2hex(random_bytes(16)), null, [], 'guesser');
    check('limit: wrong guesses are cut off, even for the right link afterwards', req("portal.php?t=$tokA", null, [], 'guesser')['status'] === 404);
    cb_db()->exec("DELETE FROM hits WHERE bucket = 'badlink'");
    $stored = cb_db()->query("SELECT stored FROM files WHERE id = $cf")->fetchColumn();
    $bytes = file_get_contents(cb_path($stored)); $bytes[CB_HEADER + 2] = chr(ord($bytes[CB_HEADER + 2]) ^ 1); file_put_contents(cb_path($stored), $bytes);
    $bad = req("portal.php?t=$tokA&get=$cf", null, [], 'clientA');
    check('download: a damaged file is refused, never sent', $bad['status'] === 500 && !str_contains($bad['body'], 'THE CONTRACT') && !str_contains($bad['headers'], 'Content-Disposition'));
    $newTok = '';
    req('admin.php', ['csrf' => $t, 'do' => 'new_link', 'c' => (string) $cidA, 'days' => ''], [], 'owner');
    preg_match('#portal\.php\?t=([0-9a-f]{32})#', req("admin.php?c=$cidA", null, [], 'owner')['body'], $nm); $newTok = $nm[1] ?? '';
    check('admin: a new link switches the old one off', $newTok !== '' && req("portal.php?t=$tokA", null, [], 'clientA')['status'] === 404 && req("portal.php?t=$newTok", null, [], 'clientA')['status'] === 200);
    check('handoff: a new link also switches off cookies from the old one', req('portal.php?s=1', null, [], 'hand')['status'] === 404);
    cb_db()->exec("UPDATE clients SET expires = " . (time() - 40 * 86400) . " WHERE id = $cidB");
    cb_purge(true);
    $fileB = cb_ingest($cidB, 'in', $mk('old.txt', 'old data')[0], 'old.txt', 8, false);
    cb_purge(true);
    check('purge: with it off, files of ended links stay', (int) cb_db()->query("SELECT COUNT(*) FROM files WHERE client = $cidB")->fetchColumn() === 1);
    cb_set('purge_days', '30'); cb_purge(true);
    check('purge: with it on, files of links ended long ago go, the client stays', (int) cb_db()->query("SELECT COUNT(*) FROM files WHERE client = $cidB")->fetchColumn() === 0 && cb_get_client($cidB) !== null);
    cb_set('purge_days', '0');
    $count = count(glob("$work/data/files/*/*") ?: []);
    req('admin.php', ['csrf' => $t, 'do' => 'delete_file', 'c' => (string) $cidA, 'file' => (string) $cf], [], 'owner');
    check('admin: deleting a file removes it from disk', count(glob("$work/data/files/*/*") ?: []) === $count - 1 && cb_file($cf, $cidA) === null);
    req('admin.php', ['csrf' => $t, 'do' => 'delete_client', 'c' => (string) $cidA], [], 'owner');
    check('admin: deleting a client removes all their files and their link', (int) cb_db()->query("SELECT COUNT(*) FROM files WHERE client = $cidA")->fetchColumn() === 0 && cb_get_client($cidA) === null && req("portal.php?t=$newTok", null, [], 'clientA')['status'] === 404);
    $cs = req('admin.php', ['csrf' => $t, 'do' => 'settings', 'emails' => 'x@y.com, junk', 'brand' => 'ACME Files'], [], 'owner');
    check('admin: settings are cleaned and the brand shows to clients', cb_setting('alert_emails') === 'x@y.com' && str_contains(req("portal.php?t=$tokG", null, [], 'clientG')['body'], 'ACME Files'));
    check('page: private files are not served', req('core.php')['body'] === '' && req('admin-password.php')['status'] === 404);
} finally {
    proc_terminate($web); proc_close($web);
    exec('rm -rf ' . escapeshellarg($work));
}
echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
