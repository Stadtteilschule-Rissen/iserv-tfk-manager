<?php
declare(strict_types=1);

// Networks are found by name; the router's certificate is remembered.

$netTmp = sys_get_temp_dir() . '/tfk-net-test-' . bin2hex(random_bytes(4));
putenv('TFK_STATE_DIR=' . $netTmp);
register_shutdown_function(static function () use ($netTmp): void {
    core_test_rmdir($netTmp);
});

$cases = json_decode((string)file_get_contents(__DIR__ . '/fixtures/networks.json'), true, 512, JSON_THROW_ON_ERROR);
foreach ($cases as $case) {
    $interfaces = networks_name_by_leases(
        networks_merge(networks_interfaces(['rows' => $case['rows']]), networks_from_static($case['static'] ?? [])),
        ['rows' => $case['dynamic'] ?? []]
    );
    $res = networks_detect($interfaces);
    assert($res['found'] === $case['expect'], $case['name']);
    assert($res['ambiguous'] === $case['ambiguous'], $case['name']);
}

// Contradicting lease names must not name an interface.
$two = networks_name_by_leases(
    [['iface' => 'opt2', 'name' => '', 'cidrs' => ['10.0.0.0/8']]],
    ['rows' => [['iface' => 'Gruen', 'ip' => '10.1.0.1'], ['iface' => 'WLANBYOD', 'ip' => '10.2.0.1']]]
);
assert($two[0]['name'] === '');

$shipped = ['opnsense_url' => 'https://a.example', 'vlans' => [
    ['label' => 'Grünes Netz', 'iface' => 'lan', 'aliases' => ['lan', 'Gruen']],
    ['label' => 'BYOD', 'iface' => 'opt4', 'aliases' => ['opt4', 'WLANBYOD']],
    ['label' => 'Peripherie', 'iface' => 'opt10', 'aliases' => ['opt10', 'Peripherie']],
]];
assert(networks_auto($shipped) && networks_auto(['vlans' => []]), 'shipped value and empty mean automatic');
$custom = $shipped;
$custom['vlans'][1]['iface'] = 'opt5';
assert(!networks_auto($custom) && tfk_vlans($custom)[1]['source'] === 'configured');

// Never read: today's interfaces, shown but not writable.
$v = tfk_vlans($shipped);
assert(array_column($v, 'iface') === ['lan', 'opt4', 'opt10'] && $v[0]['source'] === 'default');
$blocked = false;
try {
    api_require_writable($v[0]);
} catch (ApiError $e) {
    $blocked = true;
}
assert($blocked, 'unconfirmed networks cannot be changed');

networks_remember($shipped, ['rows' => $cases[0]['rows']]);
$v = tfk_vlans($shipped);
assert(array_column($v, 'iface') === ['opt2', 'opt7', 'opt3'] && $v[1]['source'] === 'detected');
api_require_writable($v[1]);
networks_remember($shipped, ['rows' => []]);
assert(tfk_vlans($shipped) === $v, 'an unreadable list keeps the last result');

// A client that still means another interface is stopped.
assert(api_network_index($v, 1, 'opt7')[0] === 1 && api_network_index($v, 1)[0] === 1);
$stopped = false;
try {
    api_network_index($v, 1, 'opt4');
} catch (ApiError $e) {
    $stopped = true;
}
assert($stopped, 'interface mismatch must stop the request');

networks_choose($shipped, ['opt2', 'opt3', '']);
$v = tfk_vlans($shipped);
assert(array_column($v, 'iface') === ['opt2', 'opt3', ''] && $v[2]['available'] === false);
$snap = opn_parse_snapshot(['rows' => ['opt2' => [], 'opt3' => []]], $v);
assert($snap['managed'] === [[], [], []], 'a missing network does not break the snapshot');
networks_choose($shipped, null);
assert(tfk_vlans($shipped)[1]['iface'] === 'opt7');
assert(tfk_vlans(['opnsense_url' => 'https://b.example'] + $shipped)[0]['source'] === 'default', 'another router starts over');

// Certificate: first one is trusted, a new key is reported until confirmed, a renewal is not.
$make = static function (?OpenSSLAsymmetricKey $key = null): array {
    $key ??= openssl_pkey_new(['private_key_bits' => 2048]);
    $csr = openssl_csr_new(['commonName' => 'router'], $key);
    openssl_x509_export(openssl_csr_sign($csr, null, $key, 1, null, random_int(1, 1 << 30)), $pem);
    return [$pem, $key];
};
[$pemA, $keyA] = $make();
[$pemB] = $make();
[$pemA2] = $make($keyA);
$base = 'https://router.example:81';
cert_observe($base, $pemA);
cert_observe($base, $pemA2);
assert(!isset(cert_state($base)['changed']), 'renewal with the same key is fine');
cert_observe($base, $pemB);
$changed = cert_state($base)['changed'];
assert($changed['fingerprint'] === openssl_x509_fingerprint($pemB, 'sha256'));
cert_accept($base, $changed['fingerprint']);
assert(!isset(cert_state($base)['changed']) && cert_trusted_pin($base) === $changed['pin']);
