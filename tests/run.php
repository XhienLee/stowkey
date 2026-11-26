<?php
// Run with: php tests/run.php   (needs the sodium, pdo_sqlite, mbstring and curl extensions)
declare(strict_types=1);

$root = dirname(__DIR__);
$work = sys_get_temp_dir() . '/stowkey-test-' . bin2hex(random_bytes(4));
mkdir("$work/data", 0700, true);
putenv("VAULT_DATA_DIR=$work/data");
$failed = 0;
$passed = 0;

function check(string $name, bool $ok, string $info = ''): void {
    global $failed, $passed;
    $ok ? $passed++ : $failed++;
    echo ($ok ? 'PASS ' : 'FAIL ') . $name . ($ok || $info === '' ? '' : "  ($info)") . "\n";
}

require "$root/lib.php";

$master = key_master(generate_uuid4());
foreach (['empty' => 0, 'small' => 10, 'one chunk' => VAULT_CHUNK_BYTES, 'many chunks' => 2 * VAULT_CHUNK_BYTES + 7] as $label => $size) {
    file_put_contents("$work/plain", $size ? random_bytes($size) : "");
    @unlink("$work/sealed");
    encrypt_file("$work/plain", "$work/sealed", $master, 'stored-name');
    $out = implode('', iterator_to_array(decrypt_chunks("$work/sealed", $master, 'stored-name'), false));
    check("crypto: $label file round-trips", $out === file_get_contents("$work/plain"));
    check("crypto: $label file has the expected stored size", filesize("$work/sealed") === $size + stored_size_for($size));
}
$bad = file_get_contents("$work/sealed");
$bad[40] = chr(ord($bad[40]) ^ 1);
file_put_contents("$work/bad", $bad);
$caught = false;
try { iterator_to_array(decrypt_chunks("$work/bad", $master, 'stored-name')); } catch (RuntimeException $e) { $caught = true; }
check('crypto: a changed byte is caught', $caught);
$caught = false;
try { iterator_to_array(decrypt_chunks("$work/sealed", $master, 'other-name')); } catch (RuntimeException $e) { $caught = true; }
check('crypto: a file moved to another name is caught', $caught);
check('names: encrypted names round-trip', decrypt_name(encrypt_name('café report.pdf', $master), $master) === 'café report.pdf');
check('names: the wrong key cannot read a name', decrypt_name(encrypt_name('secret.txt', $master), key_master(generate_uuid4())) === '[unreadable name]');
check('names: paths and control characters are stripped', clean_name("../../etc/\x07passwd") === 'passwd');
check('names: duplicates get a number', unique_name('a.txt', ['a.txt', 'a (1).txt']) === 'a (2).txt');

$port = 18000 + random_int(0, 999);
$server = proc_open(
    [PHP_BINARY, '-d', 'upload_max_filesize=20M', '-d', 'post_max_size=25M', '-S', "127.0.0.1:$port", '-t', $root],
    [0 => ['pipe', 'r'], 1 => ['file', "$work/server.log", 'a'], 2 => ['file', "$work/server.log", 'a']],
    $pipes, $root, ['VAULT_DATA_DIR' => "$work/data", 'VAULT_REG_PER_IP_HOUR' => '50'] + getenv()
);
$base = "http://127.0.0.1:$port/";
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) usleep(100000);

function http(string $path, array $post = null, bool $xhr = false, array $files = []): array {
    global $base, $work;
    $c = curl_init($base . $path);
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEFILE => "$work/cookies", CURLOPT_COOKIEJAR => "$work/cookies", CURLOPT_PROXY => '']);
    if ($xhr) curl_setopt($c, CURLOPT_HTTPHEADER, ['X-Requested-With: XMLHttpRequest']);
    if ($post !== null) {
        foreach ($files as $i => $file) $post["file_upload[$i]"] = new CURLFile($file, 'application/octet-stream', basename($file));
        curl_setopt($c, CURLOPT_POSTFIELDS, $files ? $post : http_build_query($post));
    }
    $raw = curl_exec($c);
    $size = curl_getinfo($c, CURLINFO_HEADER_SIZE);
    $out = ['status' => curl_getinfo($c, CURLINFO_RESPONSE_CODE), 'headers' => substr((string) $raw, 0, $size), 'body' => substr((string) $raw, $size)];
    curl_close($c);
    return $out;
}

function csrf(string $html): string {
    preg_match('/name="csrf" value="([0-9a-f]+)"/', $html, $m);
    return $m[1] ?? '';
}

function file_id(string $html, string $name): string {
    preg_match('/aria-label="Download ' . preg_quote(h($name), '/') . '"/', $html, $found, PREG_OFFSET_CAPTURE);
    if (!$found) return '';
    preg_match('/\?download=(\d+)/', substr($html, max(0, $found[0][1] - 200), 200), $m);
    return $m[1] ?? '';
}

try {
    $home = http('index.php');
    check('http: landing page loads', $home['status'] === 200 && str_contains($home['body'], 'One key.'));
    check('http: CSP allows scripts only from this site', preg_match("/content-security-policy:[^\n]*script-src 'self';/i", $home['headers']) === 1 && stripos($home['headers'], 'Permissions-Policy') !== false);

    $page = http('login.php?mode=new');
    $made = http('login.php?mode=new', ['csrf' => csrf($page['body']), 'action' => 'register']);
    check('http: registering sends you to save the key', $made['status'] === 302 && str_contains($made['headers'], 'key.php'));
    $keyPage = http('key.php');
    preg_match('/data-key="([0-9a-f-]{36})"/', $keyPage['body'], $m);
    $key = $m[1] ?? '';
    check('http: the new key is shown once', preg_match(VAULT_UUID4, $key) === 1);
    $unconfirmed = http('key.php', ['csrf' => csrf($keyPage['body'])]);
    check('http: the vault waits for the saved-key tick', str_contains($unconfirmed['body'], 'confirm that you saved'));
    http('key.php', ['csrf' => csrf($keyPage['body']), 'saved' => '1']);
    $vault = http('dashboard.php');
    check('http: the vault opens after saving the key', $vault['status'] === 200 && str_contains($vault['body'], 'No files yet'));
    $token = csrf($vault['body']);

    file_put_contents("$work/report.pdf", random_bytes(3 * VAULT_CHUNK_BYTES + 123));
    file_put_contents("$work/notes.txt", 'stowkey plaintext marker');
    $up = http('dashboard.php', ['csrf' => $token, 'action' => 'upload'], true, ["$work/report.pdf", "$work/notes.txt"]);
    $json = json_decode($up['body'], true);
    check('http: two files upload', ($json['saved'] ?? 0) === 2, $up['body']);
    $vault = http('dashboard.php');
    $report = file_id($vault['body'], 'report.pdf');
    $notes = file_id($vault['body'], 'notes.txt');
    $down = http("dashboard.php?download=$report");
    check('http: a multi-chunk file downloads unchanged', $down['body'] === file_get_contents("$work/report.pdf"));
    $onDisk = implode('', array_map('file_get_contents', glob("$work/data/files/*/*")));
    check('http: stored files are not plaintext', !str_contains($onDisk, 'stowkey plaintext marker') && !str_contains($onDisk, 'notes.txt'));

    http('dashboard.php', ['csrf' => $token, 'action' => 'rename', 'file' => $notes, 'name' => 'meeting notes.txt']);
    $vault = http('dashboard.php');
    check('http: rename changes the name', file_id($vault['body'], 'meeting notes.txt') === $notes);
    http('dashboard.php', ['csrf' => $token, 'action' => 'rename', 'file' => $notes, 'name' => 'report.pdf']);
    $vault = http('dashboard.php');
    check('http: renaming onto a taken name adds a number', file_id($vault['body'], 'report (1).pdf') === $notes);
    http('dashboard.php', ['csrf' => $token, 'action' => 'rename', 'file' => $notes, 'name' => '   ']);
    check('http: an empty name is refused', file_id(http('dashboard.php')['body'], 'report (1).pdf') === $notes);
    http('dashboard.php', ['csrf' => 'wrong', 'action' => 'rename', 'file' => $notes, 'name' => 'hacked.txt']);
    check('http: a missing CSRF token changes nothing', file_id(http('dashboard.php')['body'], 'hacked.txt') === '');
    $forged = http('dashboard.php', ['csrf' => 'wrong', 'action' => 'upload'], true, ["$work/notes.txt"]);
    check('http: a forged upload is refused', $forged['status'] === 403);

    http('dashboard.php', ['csrf' => $token, 'action' => 'delete', 'file' => $notes]);
    $trash = http('dashboard.php?view=trash');
    check('http: delete moves a file to Trash', str_contains($trash['body'], 'report (1).pdf') && file_id(http('dashboard.php')['body'], 'report (1).pdf') === '');
    check('http: files in Trash cannot be downloaded', http("dashboard.php?download=$notes")['status'] === 404);
    http('dashboard.php', ['csrf' => $token, 'action' => 'restore', 'file' => $notes]);
    check('http: restore brings it back', file_id(http('dashboard.php')['body'], 'report (1).pdf') === $notes);
    http('dashboard.php', ['csrf' => $token, 'action' => 'delete', 'file' => $notes]);
    http('dashboard.php', ['csrf' => $token, 'action' => 'delete', 'file' => $report]);
    $before = count(glob("$work/data/files/*/*"));
    http('dashboard.php', ['csrf' => $token, 'action' => 'empty_trash']);
    check('http: Empty Trash deletes the files and their data', str_contains(http('dashboard.php?view=trash')['body'], 'Trash is empty') && $before === 2 && count(glob("$work/data/files/*/*")) === 0);

    file_put_contents("$work/keep.txt", 'keep me');
    http('dashboard.php', ['csrf' => $token, 'action' => 'upload'], true, ["$work/keep.txt"]);
    $keep = file_id(http('dashboard.php')['body'], 'keep.txt');
    $stored = glob("$work/data/files/*/*")[0];
    $bytes = file_get_contents($stored);
    $bytes[30] = chr(ord($bytes[30]) ^ 1);
    file_put_contents($stored, $bytes);
    $broken = http("dashboard.php?download=$keep");
    check('http: a changed stored file is refused, not served', $broken['status'] === 500 && str_contains($broken['body'], 'damaged'));

    http('logout.php', ['csrf' => $token]);
    check('http: logging out locks the vault', http('dashboard.php')['status'] === 302);
    $login = http('login.php');
    $wrong = http('login.php', ['csrf' => csrf($login['body']), 'action' => 'login', 'key' => generate_uuid4()]);
    check('http: an unknown key is refused', str_contains($wrong['body'], 'find a vault with that key'));
    $short = http('login.php', ['csrf' => csrf($wrong['body']), 'action' => 'login', 'key' => 'abc']);
    check('http: a malformed key is refused', str_contains($short['body'], 'look like a full key'));
    $back = http('login.php', ['csrf' => csrf($short['body']), 'action' => 'login', 'key' => strtoupper($key)]);
    check('http: the saved key opens the vault again, in any case', $back['status'] === 302 && str_contains(http('dashboard.php')['body'], 'keep.txt'));
} finally {
    proc_terminate($server);
    proc_close($server);
    exec('rm -rf ' . escapeshellarg($work));
}

echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
