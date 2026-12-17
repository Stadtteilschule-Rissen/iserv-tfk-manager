<?php
declare(strict_types=1);

// Core tests: credential vault, shared state, OPNsense parsing helpers.

function core_test_rmdir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    foreach (scandir($dir) ?: [] as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        $path = $dir . '/' . $entry;
        is_dir($path) ? core_test_rmdir($path) : @unlink($path);
    }
    @rmdir($dir);
}

$tmp = sys_get_temp_dir() . '/tfk-core-test-' . bin2hex(random_bytes(4));
mkdir($tmp, 0700, true);
$stateDir = $tmp . '/state';
$credDir = $tmp . '/creds';
mkdir($credDir, 0700, true);
$secretRaw = random_bytes(32);
file_put_contents($credDir . '/secret', base64_encode($secretRaw) . "\n");
putenv('TFK_STATE_DIR=' . $stateDir);
putenv('TFK_CREDENTIALS_DIR=' . $credDir);
register_shutdown_function(static function () use ($tmp): void {
    core_test_rmdir($tmp);
});

// --- OPNsense helpers --------------------------------------------------------
assert(opn_normalize_base('https://fw.example') === 'https://fw.example:81');
assert(opn_normalize_base('https://fw.example:443/') === 'https://fw.example:443');
assert(opn_normalize_base(' https://10.0.0.1:8443 ') === 'https://10.0.0.1:8443');
foreach (['', 'http://fw.example', 'https://fw.example/path', 'https://user:pw@fw.example', 'kein url'] as $bad) {
    $threw = false;
    try {
        opn_normalize_base($bad);
    } catch (OpnError $e) {
        $threw = true;
    }
    assert($threw, 'bad base should throw: ' . $bad);
}

assert(opn_field(['IP' => ' 10.0.0.5 '], ['ip']) === '10.0.0.5');
assert(opn_field(['ip' => 42], ['ip']) === '');
assert(opn_canonical_ipv4('10.0.0.5') === '10.0.0.5');
assert(opn_canonical_ipv4('010.0.0.5') === null);
assert(opn_canonical_ipv4('10.0.0.300') === null);

$vlans = [
    ['label' => 'Grünes Netz', 'iface' => 'lan', 'aliases' => ['lan', 'Gruen']],
    ['label' => 'BYOD', 'iface' => 'opt4', 'aliases' => ['opt4', 'WLANBYOD']],
    ['label' => 'Peripherie', 'iface' => 'opt10', 'aliases' => ['opt10', 'Peripherie']],
];
$payload = [
    'rows' => [
        'Gruen' => ['leases' => [
            ['hostname' => 'pc1', 'ip' => '10.6.1.5', 'mac' => 'aa:bb:cc:dd:ee:01'],
            ['hostname' => '', 'ip' => '10.6.1.6', 'mac' => 'aa:bb:cc:dd:ee:02'],
        ]],
        'WLANBYOD' => [['name' => 'tab1', 'ip' => '10.6.2.5', 'mac' => 'aa:bb:cc:dd:ee:03']],
        'opt10' => ['leases' => []],
        'opt1' => [
            ['hostname' => 'other1', 'ip' => '10.9.0.5', 'mac' => 'aa:bb:cc:dd:ee:04'],
            ['hostname' => 'broken', 'ip' => 'not-an-ip', 'mac' => 'aa:bb:cc:dd:ee:05'],
            ['hostname' => 'withmac', 'ip' => '10.9.0.6', 'mac' => 'aa:bb:cc:dd:ee:06'],
        ],
        'opt2' => [['hostname' => 'withmac', 'ip' => '10.9.0.6', 'mac' => 'AA:BB:CC:DD:EE:06']],
    ],
];
$snap = opn_parse_snapshot($payload, $vlans);
assert(count($snap['managed']) === 3);
assert($snap['managed'][0][0] === ['name' => 'pc1', 'ip' => '10.6.1.5', 'mac' => 'AA:BB:CC:DD:EE:01']);
assert($snap['managed'][0][1]['name'] === '');
assert(count($snap['managed'][1]) === 1 && $snap['managed'][2] === []);
assert(count($snap['other']) === 2, 'broken other row is skipped and duplicate deduped');
assert($snap['other'][0]['name'] === 'other1' && $snap['other'][1]['name'] === 'withmac');

$missingRequired = false;
try {
    opn_parse_snapshot(['rows' => ['lan' => []]], $vlans);
} catch (OpnError $e) {
    $missingRequired = true;
}
assert($missingRequired, 'missing BYOD bucket must fail');

$strictInvalid = false;
try {
    opn_parse_snapshot(['rows' => ['lan' => [['hostname' => 'x', 'ip' => '10.0.0.1', 'mac' => '']], 'opt4' => []]], $vlans);
} catch (OpnError $e) {
    $strictInvalid = true;
}
assert($strictInvalid, 'managed row without MAC must fail');

$dyn = opn_parse_dynamic(['rows' => [
    ['iface' => 'lan', 'ip' => '10.6.1.20', 'mac' => 'aa:bb:cc:dd:ee:10', 'hostname' => 'phone', 'online' => '1', 'status' => 'active'],
    ['iface' => 'lan', 'ip' => '10.6.1.20', 'mac' => 'AA:BB:CC:DD:EE:10', 'hostname' => 'dup'],
    ['iface' => 'opt4', 'ip' => '10.6.2.20', 'mac' => '', 'hostname' => 'nope'],
    ['iface' => 'opt9', 'ip' => '10.9.0.9', 'mac' => 'aa:bb:cc:dd:ee:11', 'online' => 'false'],
]], $vlans);
assert(count($dyn) === 2);
assert($dyn[0]['iface'] === 'Grünes Netz' && $dyn[0]['online'] === true && $dyn[0]['mac'] === 'AA:BB:CC:DD:EE:10');
assert($dyn[1]['iface'] === 'opt9' && $dyn[1]['online'] === false);

$html = '<html><body><input name="range_from" value="10.6.0.10"><input type="text" name="range_to" value="10.6.0.250"></body></html>';
assert(opn_parse_dhcp_range($html) === ['start' => '10.6.0.10', 'end' => '10.6.0.250']);
assert(opn_parse_dhcp_range('<html></html>') === null);
assert(opn_parse_dhcp_range('<input name="range_from" value="bad"><input name="range_to" value="10.0.0.2">') === null);
assert(opn_redirect_is_login('/?url=/services_dhcp.php') === true);
assert(opn_redirect_is_login('/') === true);
assert(opn_redirect_is_login('/index.php?logout') === true);
assert(opn_redirect_is_login('https://10.6.168.1:81/') === true);
assert(opn_redirect_is_login('/ui/core/license') === false);
assert(opn_redirect_is_login('/ui/core/dashboard') === false);
assert(opn_ipv4_in_cidr('10.6.166.100', '10.6.168.0/24') === false);
assert(opn_ipv4_in_cidr('10.6.171.200', '10.6.171.0/24') === true);
assert(opn_ipv4_in_cidr('10.7.118.5', '10.7.118.1/24') === true);
assert(opn_ipv4_in_cidr('10.7.119.5', '10.7.118.0/24') === false);
$networksPayload = ['rows' => [
    ['identifier' => 'lan', 'routes' => ['10.6.168.0/24', '10.6.169.0/24', 'fd00::/64']],
    ['identifier' => 'opt4', 'ipv4' => [['ipaddr' => '10.7.112.1/24']]],
]];
$networks = opn_parse_interface_networks($networksPayload, [
    ['label' => 'Grünes Netz', 'aliases' => ['lan', 'Gruen']],
    ['label' => 'BYOD', 'aliases' => ['opt4']],
    ['label' => 'Peripherie', 'aliases' => ['opt10']],
]);
assert($networks[0] === ['10.6.168.0/24', '10.6.169.0/24']);
assert($networks[1] === ['10.7.112.1/24']);
assert($networks[2] === []);

$loginHtml = '<html><head><script>const x = {"X-CSRFToken", "af3b"};</script></head><body><input type="hidden" name="random_abc" value="login-token"></body></html>';
assert(opn_hidden_fields($loginHtml) === ['random_abc' => 'login-token']);
assert(opn_csrf_token($loginHtml) === 'af3b');
assert(opn_csrf_token('<input type="hidden" name="__csrf" value="tok123">') === 'tok123');
assert(opn_csrf_token('<input type="hidden" name="other" value="tok456">') === 'tok456');

// --- Credential vault --------------------------------------------------------
assert(creds_load(7) === null);
assert(creds_exists(7) === false && creds_username(7) === null);
creds_save(7, 'admin', 'geheim-Passwört-123');
assert(creds_exists(7) === true);
assert(creds_username(7) === 'admin');
$loaded = creds_load(7);
assert($loaded === ['username' => 'admin', 'password' => 'geheim-Passwört-123']);
$rawJson = file_get_contents(creds_path(7));
assert(!str_contains((string)$rawJson, 'geheim'), 'plaintext password must not be stored');
assert(str_contains((string)$rawJson, 'admin'), 'username is kept for prefill');

// Moving the ciphertext to another user id must fail (additional authenticated data).
copy(creds_path(7), creds_path(8));
$decryptFailed = false;
try {
    creds_load(8);
} catch (RuntimeException $e) {
    $decryptFailed = true;
}
assert($decryptFailed, 'AAD binds ciphertext to IServ uid');

// Overwrite works and old plaintext is gone.
creds_save(7, 'admin2', 'neues-passwort');
assert(creds_load(7) === ['username' => 'admin2', 'password' => 'neues-passwort']);
creds_delete(7);
assert(creds_exists(7) === false && creds_load(7) === null);
creds_delete(7); // idempotent

// IServ account ids can be negative; only 0 is invalid.
creds_save(-10085, 'neg', 'pw-neg');
assert(creds_exists(-10085) === true && creds_path(-10085) === creds_dir() . '/-10085.json');
assert(creds_load(-10085) === ['username' => 'neg', 'password' => 'pw-neg']);
creds_delete(-10085);
assert(creds_exists(-10085) === false);
assert(creds_exists(0) === false);

// Tampered ciphertext fails.
creds_save(9, 'u', 'pw');
$data = json_decode((string)file_get_contents(creds_path(9)), true);
$data['data'] = base64_encode('x' . base64_decode($data['data']));
file_put_contents(creds_path(9), json_encode($data));
$tamperFailed = false;
try {
    creds_load(9);
} catch (RuntimeException $e) {
    $tamperFailed = true;
}
assert($tamperFailed);

// --- IServ host validation for reverse inventory sync -----------------------
$h = iserv_host_normalize_lease(['name' => 'iPad-98', 'ip' => '10.6.1.20', 'mac' => 'AA-BB-CC-DD-EE-FF']);
assert($h['ok'] === true && $h['lease'] === ['name' => 'iPad-98', 'ip' => '10.6.1.20', 'mac' => 'aa:bb:cc:dd:ee:ff']);
assert(iserv_host_normalize_lease(['name' => '', 'ip' => '10.6.1.20', 'mac' => 'aa:bb:cc:dd:ee:ff'])['ok'] === false);
assert(iserv_host_normalize_lease(['name' => 'bad_name', 'ip' => '10.6.1.20', 'mac' => 'aa:bb:cc:dd:ee:ff'])['ok'] === false);
assert(iserv_host_normalize_lease(['name' => 'pc-1', 'ip' => '999.1.1.1', 'mac' => 'aa:bb:cc:dd:ee:ff'])['ok'] === false);
assert(iserv_host_normalize_lease(['name' => 'pc-1', 'ip' => '10.6.1.20', 'mac' => 'bad'])['ok'] === false);

// --- Shared state ------------------------------------------------------------
assert(state_read_json('missing.json', ['d' => 1]) === ['d' => 1]);
state_write_json('pools.json', ['since' => '2026-12-17 14:00', 'pools' => [['start' => '10.0.0.1', 'end' => '10.0.0.9', 'peak' => 3, 'peak_at' => '2026-12-17 14:00']]]);
assert(state_read_json('pools.json')['pools'][0]['peak'] === 3);
state_write_json('pools.json', ['since' => 'x', 'pools' => []]);
assert(state_read_json('pools.json')['since'] === 'x');

state_append_file('usage.csv', "H1;H2\n", "a;b\n");
state_append_file('usage.csv', "H1;H2\n", "c;d\n");
assert(state_file_text('usage.csv') === "H1;H2\na;b\nc;d\n");

state_record_history('alice', ['OK · eins']);
state_record_history('bob', ['Probelauf · zwei', 'Probelauf · drei']);
$hist = state_history();
assert(count($hist) === 2);
assert($hist[0]['user'] === 'bob' && $hist[0]['text'] === "Probelauf · zwei\nProbelauf · drei");
assert($hist[1]['user'] === 'alice' && $hist[1]['text'] === 'OK · eins');
assert($hist[0]['timestamp'] !== '');

// --- CSV byte decoding --------------------------------------------------------
$utf8 = "Name;IP\nMüller;10.0.0.1\n";
assert(tfk_decode_csv_bytes($utf8) === $utf8);
if (function_exists('iconv') || function_exists('mb_convert_encoding')) {
    $cp1252 = str_replace('ü', "\xFC", $utf8);
    assert(tfk_decode_csv_bytes($cp1252) === $utf8, 'Windows-1252 fallback');
}
