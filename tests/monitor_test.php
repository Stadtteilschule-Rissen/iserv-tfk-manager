<?php
declare(strict_types=1);

// ---------------------------------------------------------------- firewall

$event = mon_firewall_from_value([
    '__timestamp__' => '2026-12-17T14:00:00+01:00',
    'action' => 'pass',
    'dir' => 'in',
    'interface' => 'lan',
    'protoname' => 'tcp',
    'src' => '10.6.1.5',
    'srcport' => 54321,
    'dst' => '8.8.8.8',
    'dstport' => '443',
    'label' => 'allow',
    'counter' => 3,
]);
assert($event === [
    'cells' => ['2026-12-17T14:00:00+01:00', 'pass', 'in', 'lan', 'tcp', '10.6.1.5:54321', '8.8.8.8:443', 'allow', '3'],
    'action' => 'pass',
    'endpoints' => ['10.6.1.5', '8.8.8.8'],
], 'firewall event cells and endpoints');

$partial = mon_firewall_from_value(['action' => 'pass', 'srcport' => '80', 'dstport' => 0]);
assert($partial === [
    'cells' => ['', 'pass', '', '', '', ':80', ':0', '', ''],
    'action' => 'pass',
    'endpoints' => ['', ''],
], 'firewall ports are appended even with empty addresses');

$weird = mon_firewall_from_value([
    'action' => null,
    'src' => ['not', 'scalar'],
    'dst' => true,
    'srcport' => '',
    'dstport' => false,
    'counter' => 5,
]);
assert($weird === [
    'cells' => ['', '', '', '', '', '', '', '', '5'],
    'action' => '',
    'endpoints' => ['', ''],
], 'firewall non-scalar values become empty strings');

assert(mon_firewall_from_value(null) === null, 'null is not an event');
assert(mon_firewall_from_value('x') === null, 'string is not an event');
assert(mon_firewall_from_value(['pass']) === null, 'list without action key');
assert(mon_firewall_from_value([]) === null, 'empty array has no action');
assert(mon_firewall_from_value((object)['x' => 1]) === null, 'object without action');
assert(mon_firewall_from_value((object)['action' => 'block']) !== null, 'object with action');

$json = '{"__timestamp__":"2026-12-17T14:00:00+01:00","action":"block","dir":"in","interface":"lan","protoname":"tcp","src":"10.6.1.5","srcport":"54321","dst":"8.8.8.8","dstport":443,"label":"block","counter":1}';
$line = "data: " . $json . "\r\n";
assert(mon_firewall_parse_line($line) === [
    'cells' => ['2026-12-17T14:00:00+01:00', 'block', 'in', 'lan', 'tcp', '10.6.1.5:54321', '8.8.8.8:443', 'block', '1'],
    'action' => 'block',
    'endpoints' => ['10.6.1.5', '8.8.8.8'],
], 'firewall parse_line with data prefix and CRLF');
assert(mon_firewall_parse_line('data:{"action":"pass"}')['action'] === 'pass', 'firewall parse_line without space');
assert(mon_firewall_parse_line('data: {oops') === null, 'invalid JSON line');
assert(mon_firewall_parse_line('{"action":"pass"}') === null, 'missing data prefix');
assert(mon_firewall_parse_line('data: []') === null, 'JSON list is not an event');
assert(mon_firewall_parse_line('data: null') === null, 'JSON null is not an event');
assert(mon_firewall_parse_line('') === null, 'empty line');

$stream = "data: {\"action\":\"pass\",\"src\":\"10.0.0.1\"}\r\n"
    . "nonsense\n"
    . "\n"
    . "data: {\"action\":\"block\",\"dst\":\"10.0.0.2\"}\n";
$streamEvents = mon_firewall_parse_stream($stream);
assert(count($streamEvents) === 2, 'stream skips malformed lines');
assert($streamEvents[0]['action'] === 'pass' && $streamEvents[0]['endpoints'] === ['10.0.0.1', ''], 'first stream event');
assert($streamEvents[1]['action'] === 'block' && $streamEvents[1]['endpoints'] === ['', '10.0.0.2'], 'second stream event');
assert(mon_firewall_parse_stream('') === [], 'empty stream');

// ---------------------------------------------------------------- services

assert(MON_NO_STOP === ['dhcpd', 'dnsmasq', 'unbound', 'openvpn', 'openssh', 'dpinger'], 'NO_STOP services');

assert(mon_flag(true) === true, 'flag bool true');
assert(mon_flag(false) === false, 'flag bool false');
assert(mon_flag(1) === true && mon_flag(-2) === true, 'flag nonzero numbers');
assert(mon_flag(0) === false && mon_flag(0.0) === false, 'flag zero numbers');
assert(mon_flag(1.5) === true, 'flag float nonzero');
assert(mon_flag('1') === true, 'flag string 1');
assert(mon_flag('true') === true && mon_flag('TRUE') === true && mon_flag('TrUe') === true, 'flag string true');
assert(mon_flag('0') === false && mon_flag('false') === false && mon_flag(' true ') === false, 'flag other strings');
assert(mon_flag([]) === false && mon_flag(null) === false, 'flag non-scalar');

$services = mon_services_parse(['rows' => [
    ['id' => 'cron', 'name' => 'cron', 'description' => 'Cron', 'running' => 1, 'locked' => 0],
    ['id' => 'dpinger/FILTERINGVM', 'name' => 'dpinger', 'description' => 'Gateway monitor', 'running' => true, 'locked' => false],
    ['id' => 'configd', 'name' => 'configd', 'description' => 'System Configuration Daemon', 'running' => '1', 'locked' => 1],
    ['name' => 'no id'],
    ['id' => 123, 'name' => 'numeric id'],
    ['id' => 'x'],
    ['id' => 'weird', 'name' => 123, 'description' => null, 'running' => 0, 'locked' => 'TRUE'],
]]);
assert($services === [
    ['id' => 'cron', 'name' => 'cron', 'description' => 'Cron', 'running' => true, 'locked' => false, 'can_stop' => true],
    ['id' => 'dpinger/FILTERINGVM', 'name' => 'dpinger', 'description' => 'Gateway monitor', 'running' => true, 'locked' => false, 'can_stop' => false],
    ['id' => 'configd', 'name' => 'configd', 'description' => 'System Configuration Daemon', 'running' => true, 'locked' => true, 'can_stop' => false],
    ['id' => 'x', 'name' => '', 'description' => '', 'running' => false, 'locked' => false, 'can_stop' => true],
    ['id' => 'weird', 'name' => '', 'description' => '', 'running' => false, 'locked' => true, 'can_stop' => false],
], 'service rows parsed with defaults and can_stop');

$missingRows = false;
try {
    mon_services_parse([]);
} catch (RuntimeException $e) {
    $missingRows = $e->getMessage() === 'Dienstliste fehlt.';
}
assert($missingRows === true, 'services parse requires rows array');

$badRows = false;
try {
    mon_services_parse(['rows' => 'nope']);
} catch (RuntimeException $e) {
    $badRows = $e->getMessage() === 'Dienstliste fehlt.';
}
assert($badRows === true, 'services parse rejects non-array rows');

foreach (['cron', 'dpinger/FILTERINGVM', 'a.b_c-d'] as $id) {
    assert(mon_service_valid_id($id) === true, 'valid service id ' . $id);
}
foreach (['', '..', 'a/../b', 'a//b', '/a', 'a/', './a', 'a b', 'a?b', 'a%2f', 'ä', '.', 'a/./b', "a\n"] as $id) {
    assert(mon_service_valid_id($id) === false, 'invalid service id ' . $id);
}

assert(mon_service_can_stop(['name' => 'cron', 'locked' => false]) === true, 'cron can stop');
assert(mon_service_can_stop(['name' => 'cron', 'locked' => true]) === false, 'locked cannot stop');
assert(mon_service_can_stop(['name' => 'dhcpd', 'locked' => false]) === false, 'core service cannot stop');
assert(mon_service_can_stop(['name' => 'dhcpd', 'locked' => true]) === false, 'locked core cannot stop');
assert(mon_service_can_stop(['name' => 'cron', 'locked' => 0]) === true, 'numeric zero lock');
assert(mon_service_can_stop(['name' => 'cron']) === true, 'missing lock defaults false');

// ---------------------------------------------------------------- syslog

assert(MON_LOGS === [
    'system', 'audit', 'configd', 'gateways', 'resolver', 'dhcpd', 'dnsmasq', 'openvpn',
    'pkg', 'filter', 'firewall', 'lighttpd', 'portalauth', 'ntpd', 'routing', 'ipsec',
    'wireguard', 'suricata', 'haproxy', 'unbound', 'kea', 'dhcpd6', 'radvd', 'ppps',
    'wireless', 'monit', 'squid', 'nginx',
], 'log list order');
assert(count(MON_LOGS) === 28, 'log list count');
assert(MON_COUNTS === [50, 100, 250, 500], 'count options');
assert(MON_SEVERITIES === ['any', 'Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice', 'Informational', 'Debug'], 'severities');

assert(mon_syslog_unescape('a &lt;b&gt; &quot;c&quot; &#39;d&#039; &amp;lt;') === "a <b> \"c\" 'd' &lt;", 'unescape HTML entities once');
assert(mon_syslog_unescape('&#039;') === "'", 'numeric entity 039');
assert(mon_syslog_unescape('&amp;amp;') === '&amp;', 'amp replacement does not repeat');
assert(mon_syslog_unescape('&amp;lt;') === '&lt;', 'amp last preserves escaped lt');

foreach (MON_LOGS as $log) {
    assert(mon_syslog_valid_log($log) === true, 'valid log ' . $log);
}
foreach (['', '../x', 'a/b', 'a b', 'a-b', 'ä', 'a?b', "a\n"] as $name) {
    assert(mon_syslog_valid_log($name) === false, 'invalid log ' . $name);
}
assert(mon_syslog_valid_log('a_b1') === true, 'valid log underscore and digit');

assert(mon_syslog_scans_all('filter') === true && mon_syslog_scans_all('firewall') === true, 'whole-file logs');
assert(mon_syslog_scans_all('system') === false && mon_syslog_scans_all('Filter') === false, 'other logs scan');

assert(mon_syslog_request_body('filter', 1, 100, '', 'blocked') === [
    'current' => 1, 'rowCount' => 100, 'severity' => '', 'searchPhrase' => '',
], 'filter search phrase stays empty');
assert(mon_syslog_request_body('firewall', 2, 50, 'Error', ' x ') === [
    'current' => 2, 'rowCount' => 50, 'severity' => 'Error', 'searchPhrase' => '',
], 'firewall search phrase stays empty');
assert(mon_syslog_request_body('system', 1, 100, '', ' dhcp ') === [
    'current' => 1, 'rowCount' => 100, 'severity' => '', 'searchPhrase' => 'dhcp',
], 'system search phrase trimmed');
assert(mon_syslog_request_body('system', 3, 250, 'Error', '') === [
    'current' => 3, 'rowCount' => 250, 'severity' => 'Error', 'searchPhrase' => '',
], 'request body fields');
assert(mon_syslog_request_body('system', 0, 9999, '', '') === [
    'current' => 1, 'rowCount' => 500, 'severity' => '', 'searchPhrase' => '',
], 'request body clamps page and count');
assert(mon_syslog_request_body('system', -5, 0, '', '') === [
    'current' => 1, 'rowCount' => 1, 'severity' => '', 'searchPhrase' => '',
], 'request body clamps lower bounds');

$parsed = mon_syslog_parse([
    'rows' => [[
        'timestamp' => '2026-12-01T10:00:00',
        'severity' => 'Error',
        'process_name' => 'dhcpd',
        'line' => ' lease for &lt;10.0.0.5&gt; ',
    ]],
    'total' => 1234,
]);
assert($parsed === [
    'rows' => [['cells' => ['2026-12-01T10:00:00', 'Error', 'dhcpd', 'lease for <10.0.0.5>']]],
    'total' => 1234,
], 'syslog rows and numeric total');
assert(mon_syslog_parse(['rows' => [], 'total' => '77'])['total'] === 77, 'numeric string total');
assert(mon_syslog_parse(['rows' => [], 'total' => ' 42 '])['total'] === 42, 'padded numeric string total');
assert(mon_syslog_parse(['rows' => []])['total'] === null, 'missing total');
assert(mon_syslog_parse(['rows' => [], 'total' => 'n/a'])['total'] === null, 'non-numeric total');
assert(mon_syslog_parse(['rows' => [], 'total' => -1])['total'] === null, 'negative total');
assert(mon_syslog_parse(['rows' => [], 'total' => 0])['total'] === 0, 'zero total');
$mixed = mon_syslog_parse(['rows' => [[
    'timestamp' => 123,
    'severity' => true,
    'process_name' => ['x'],
    'line' => 42,
]]]);
assert($mixed['rows'][0]['cells'] === ['123', '', '', '42'], 'row scalar conversion');

$parseThrew = false;
try {
    mon_syslog_parse(['status' => 'failed']);
} catch (RuntimeException $e) {
    $parseThrew = $e->getMessage() === 'Log auf diesem Gerät nicht lesbar.';
}
assert($parseThrew === true, 'syslog parse requires rows');
$parseRowsThrew = false;
try {
    mon_syslog_parse(['rows' => 'nope']);
} catch (RuntimeException $e) {
    $parseRowsThrew = $e->getMessage() === 'Log auf diesem Gerät nicht lesbar.';
}
assert($parseRowsThrew === true, 'syslog parse rejects non-array rows');

assert(mon_syslog_probe_result(['rows' => [['line' => 'x']]]) === [
    'access' => 'readable', 'reason' => '',
], 'probe readable');
assert(mon_syslog_probe_result(['rows' => [], 'total' => 0]) === [
    'access' => 'empty', 'reason' => '',
], 'probe empty');
assert(mon_syslog_probe_result(['status' => 'failed']) === [
    'access' => 'unreadable', 'reason' => 'Antwort enthält keine Logzeilen.',
], 'probe missing rows');

// ---------------------------------------------------------------- updates

$product = mon_updates_product(
    ['versions' => [
        'Schulrouter Plus 4 based on OPNsense 24.7.12_4-amd64',
        'FreeBSD 14.1-RELEASE-p6',
    ]],
    ['uptime' => '29 Tage', 'config' => 'Sat Dec 5 23:03:26 CET 2026']
);
assert($product === [
    ['label' => 'Version', 'value' => 'Schulrouter Plus 4 based on OPNsense 24.7.12_4-amd64'],
    ['label' => 'Version', 'value' => 'FreeBSD 14.1-RELEASE-p6'],
    ['label' => 'Betriebszeit', 'value' => '29 Tage'],
    ['label' => 'Letzte Konfigurationsänderung', 'value' => 'Sat Dec 5 23:03:26 CET 2026'],
], 'product fields');
assert(mon_updates_product([], []) === [], 'product tolerates missing keys');
assert(mon_updates_product(['versions' => ['ok', 5, null, ['x']]], ['uptime' => 1, 'config' => false]) === [
    ['label' => 'Version', 'value' => 'ok'],
], 'product skips non-string entries');
assert(mon_updates_product(['versions' => 'nope'], ['config' => 'c']) === [
    ['label' => 'Letzte Konfigurationsänderung', 'value' => 'c'],
], 'product updates lines optional');

assert(mon_updates_change('t', 'php82 upgraded: 8.2.27 -> 8.2.35_1') === [
    'cells' => ['t', 'php82', 'Aktualisiert', '8.2.27', '8.2.35_1'],
], 'upgraded pkg message');
assert(mon_updates_change('t', 'x downgraded: 2 -> 1') === [
    'cells' => ['t', 'x', 'Herabgestuft', '2', '1'],
], 'downgraded pkg message');
assert(mon_updates_change('t', 'os-foo-1.2 deinstalled') === [
    'cells' => ['t', 'os-foo-1.2', 'Entfernt', '', ''],
], 'deinstalled pkg message');
assert(mon_updates_change('t', 'os-foo-1.2 installed') === [
    'cells' => ['t', 'os-foo-1.2', 'Installiert', '', ''],
], 'installed pkg message');
assert(mon_updates_change('t', "Invoked with name=['os-tfk-base'] state=latest") === null, 'unrelated pkg log line');
assert(mon_updates_change('t', 'x upgraded: 2') === null, 'upgraded without arrow');
assert(mon_updates_change('t', 'x downgraded: 2') === null, 'downgraded without arrow');
assert(mon_updates_change('t', 'foo installed deinstalled') === [
    'cells' => ['t', 'foo installed', 'Entfernt', '', ''],
], 'deinstalled suffix checked before installed');
assert(mon_updates_change('t', ' installed') === [
    'cells' => ['t', '', 'Installiert', '', ''],
], 'empty package installed suffix');
assert(mon_updates_change('t', ' deinstalled') === [
    'cells' => ['t', '', 'Entfernt', '', ''],
], 'empty package deinstalled suffix');
assert(mon_updates_change('t', 'x upgraded: 1 -> 2 -> 3') === [
    'cells' => ['t', 'x', 'Aktualisiert', '1', '2 -> 3'],
], 'arrow split only once');

$replyA = ['rows' => [[
    'timestamp' => '2026-10-26T08:36:58',
    'severity' => 'Notice',
    'process_name' => 'pkg',
    'line' => 'php82 upgraded: 8.2.27 -> 8.2.35_1',
]]];
$replyB = ['rows' => [
    [
        'timestamp' => '2026-10-26T20:03:29',
        'severity' => 'Notice',
        'process_name' => 'pkg',
        'line' => 'os-tfk-dhcp upgraded: 1.0.2 -> 1.0.4',
    ],
    [
        'timestamp' => '2026-10-26T08:36:58',
        'severity' => 'Notice',
        'process_name' => 'pkg',
        'line' => 'php82 upgraded: 8.2.27 -> 8.2.35_1',
    ],
]];
$changes = mon_updates_collect([$replyA, $replyB]);
assert(count($changes) === 2, 'collect dedupes identical changes');
assert($changes[0] === [
    'cells' => ['2026-10-26T20:03:29', 'os-tfk-dhcp', 'Aktualisiert', '1.0.2', '1.0.4'],
], 'collect newest first');
assert($changes[1] === [
    'cells' => ['2026-10-26T08:36:58', 'php82', 'Aktualisiert', '8.2.27', '8.2.35_1'],
], 'collect keeps older unique change');
$collectThrew = false;
try {
    mon_updates_collect([['status' => 'failed']]);
} catch (RuntimeException $e) {
    $collectThrew = true;
}
assert($collectThrew === true, 'collect rejects invalid payload');

$historyReply = ['rows' => [
    [
        'timestamp' => 't1',
        'severity' => 'Notice',
        'process_name' => 'audit',
        'line' => ' user tfkconfapiuser@10.6.168.2 changed configuration to /conf/backup/config-1.xml in /api/firewall/filter/add_rule /api/firewall/filter/add_rule made changes',
    ],
    [
        'timestamp' => 't2',
        'severity' => 'Notice',
        'process_name' => 'audit',
        'line' => 'user (root) changed configuration to /conf/backup/c.xml in /usr/local/x/register_plugin.php Registered plugin "os-tfk-base".',
    ],
    [
        'timestamp' => 't3',
        'severity' => 'Notice',
        'process_name' => 'audit',
        'line' => 'user soeren authenticated successfully for WebGui',
    ],
    [
        'timestamp' => 't4',
        'severity' => 'Notice',
        'process_name' => 'audit',
        'line' => 'user bob changed configuration to /conf/backup/plain.xml',
    ],
]];
assert(mon_updates_history($historyReply) === [
    ['cells' => ['t1', 'tfkconfapiuser@10.6.168.2', '/api/firewall/filter/add_rule made changes']],
    ['cells' => ['t2', '(root)', '/usr/local/x/register_plugin.php Registered plugin "os-tfk-base".']],
    ['cells' => ['t4', 'bob', '']],
], 'audit history removes repeated script path');
$historyThrew = false;
try {
    mon_updates_history(['status' => 'failed']);
} catch (RuntimeException $e) {
    $historyThrew = true;
}
assert($historyThrew === true, 'history rejects invalid payload');

// ---------------------------------------------------------------- analysis

$vlans = [
    ['label' => 'Grünes Netz', 'iface' => 'lan'],
    ['label' => 'BYOD', 'iface' => 'opt4'],
];
$snapshot = ['managed' => [
    [
        ['name' => 'pc-1', 'ip' => '10.6.1.5', 'mac' => 'AA:AA:AA:AA:AA:01'],
        ['name' => 'router', 'ip' => '10.6.1.1', 'mac' => 'AA:AA:AA:AA:AA:02'],
        ['name' => 'idle', 'ip' => '10.6.1.9', 'mac' => 'AA:AA:AA:AA:AA:03'],
    ],
    [
        ['name' => 'tablet', 'ip' => '10.6.2.30', 'mac' => 'DD:DD:DD:DD:DD:30'],
        ['name' => '', 'ip' => '10.6.2.40', 'mac' => ''],
    ],
]];
$dynamic = [
    ['iface' => 'BYOD', 'ip' => '10.6.2.30', 'mac' => 'dd:dd:dd:dd:dd:30', 'name' => 'ignored'],
    ['iface' => 'BYOD', 'ip' => '10.6.2.50', 'mac' => 'EE:EE:EE:EE:EE:50', 'name' => 'guest'],
    ['iface' => 'nope', 'ip' => '10.6.3.77', 'mac' => '', 'name' => 'solo'],
    ['iface' => 'Grünes Netz', 'ip' => 'not-an-ip', 'mac' => 'x', 'name' => 'bad'],
];
$events = [
    ['action' => 'pass', 'endpoints' => ['10.6.1.5', '8.8.8.8'], 'time' => '2026-12-17T14:00:01+01:00'],
    ['action' => 'block', 'endpoints' => ['10.6.1.5', '1.1.1.1'], 'time' => '2026-12-17T14:00:02+01:00'],
    ['action' => 'drop', 'endpoints' => ['10.6.1.5', '9.9.9.9'], 'time' => '2026-12-17T14:00:00+01:00'],
    ['action' => 'block', 'endpoints' => ['10.6.1.5', '1.1.1.1'], 'time' => '2026-12-17T14:00:03+01:00'],
    ['action' => 'pass', 'endpoints' => ['10.6.1.1', '8.8.8.8'], 'time' => '2026-12-17T14:00:04+01:00'],
    ['action' => 'pass', 'endpoints' => ['10.6.2.30', '8.8.4.4'], 'time' => '2026-12-17T14:00:05+01:00'],
    ['action' => 'block', 'endpoints' => ['10.6.2.50', '192.168.50.1'], 'time' => '2026-12-17T14:00:06+01:00'],
    ['action' => 'pass', 'endpoints' => ['10.6.2.50', '8.8.8.8'], 'time' => '2026-12-17T14:00:07+01:00'],
    ['action' => 'pass', 'endpoints' => ['192.168.9.9', '8.8.8.8'], 'time' => '2026-12-17T14:00:08+01:00'],
];
for ($i = 0; $i < 5; $i++) {
    $events[] = ['action' => 'block', 'endpoints' => ['10.99.0.7', '8.8.8.8'], 'time' => '2026-12-17T15:00:00+01:00'];
}
$events[] = ['action' => 'pass', 'endpoints' => ['10.99.0.7', '8.8.8.8'], 'time' => '2026-12-17T14:00:00+01:00'];
$events[] = ['action' => 'block', 'endpoints' => ['10.6.9.1', '8.8.8.8'], 'time' => '2026-12-17T15:00:00+01:00'];
$events[] = ['action' => 'block', 'endpoints' => ['192.168.1.255', '8.8.8.8'], 'time' => '2026-12-17T15:00:00+01:00'];
$events[] = ['action' => 'block', 'endpoints' => ['172.32.0.5', '8.8.8.8'], 'time' => '2026-12-17T15:00:00+01:00'];

$analysis = mon_analysis($snapshot, $dynamic, $events, $vlans);
assert($analysis['inactive_static'] === 2, 'inactive static count');
assert($analysis['unknown_warning'] === 'Unbekannte private Adresse 10.99.0.7 erschien in 5 blockierten Ereignissen.', 'unknown warning');
assert($analysis['segments'] === [
    ['label' => 'Statisch Grünes Netz', 'active' => 2, 'known' => 3, 'blocks' => 3, 'avg_risk' => 9],
    ['label' => 'Statisch BYOD', 'active' => 1, 'known' => 2, 'blocks' => 0, 'avg_risk' => 0],
    ['label' => 'Dynamisch Grünes Netz', 'active' => 0, 'known' => 1, 'blocks' => 0, 'avg_risk' => 0],
    ['label' => 'Dynamisch BYOD', 'active' => 1, 'known' => 1, 'blocks' => 1, 'avg_risk' => 6],
], 'segment summaries');
assert($analysis['devices'] === [
    [
        'ip' => '10.6.1.5', 'name' => 'pc-1', 'segment_label' => 'Statisch Grünes Netz',
        'mac' => 'AA:AA:AA:AA:AA:01', 'confidence' => 'medium', 'risk' => 18,
        'pass' => 1, 'block' => 3, 'last' => '2026-12-17T14:00:03+01:00',
        'destinations' => [
            ['ip' => '1.1.1.1', 'count' => 2],
            ['ip' => '9.9.9.9', 'count' => 1],
        ],
    ],
    [
        'ip' => '10.6.2.50', 'name' => 'guest', 'segment_label' => 'Dynamisch BYOD',
        'mac' => 'EE:EE:EE:EE:EE:50', 'confidence' => 'medium', 'risk' => 6,
        'pass' => 1, 'block' => 1, 'last' => '2026-12-17T14:00:07+01:00',
        'destinations' => [
            ['ip' => '192.168.50.1', 'count' => 1],
        ],
    ],
    [
        'ip' => '10.6.1.1', 'name' => 'TFK-Router', 'segment_label' => 'Statisch Grünes Netz',
        'mac' => 'AA:AA:AA:AA:AA:02', 'confidence' => 'medium', 'risk' => 0,
        'pass' => 1, 'block' => 0, 'last' => '2026-12-17T14:00:04+01:00',
        'destinations' => [],
    ],
    [
        'ip' => '10.6.2.30', 'name' => 'tablet', 'segment_label' => 'Statisch BYOD',
        'mac' => 'DD:DD:DD:DD:DD:30', 'confidence' => 'high', 'risk' => 0,
        'pass' => 1, 'block' => 0, 'last' => '2026-12-17T14:00:05+01:00',
        'destinations' => [],
    ],
], 'active device rows sorted by score');
assert($analysis['unknown'] === [
    ['ip' => '10.99.0.7', 'pass' => 1, 'block' => 5],
    ['ip' => '192.168.9.9', 'pass' => 1, 'block' => 0],
], 'unknown private addresses');

// Dynamic lease fills metadata and corroborates an existing static by name.
$filled = mon_analysis(
    ['managed' => [[
        ['name' => 'Phone', 'ip' => '10.0.0.20', 'mac' => ''],
    ]]],
    [['iface' => 'A', 'ip' => '10.0.0.20', 'mac' => 'aa:bb:cc:dd:ee:ff', 'name' => 'phone']],
    [['action' => 'pass', 'endpoints' => ['10.0.0.20', '8.8.8.8'], 'time' => 't1']],
    [['label' => 'A', 'iface' => 'a']]
);
assert($filled['devices'][0] === [
    'ip' => '10.0.0.20', 'name' => 'Phone', 'segment_label' => 'Statisch A',
    'mac' => 'aa:bb:cc:dd:ee:ff', 'confidence' => 'high', 'risk' => 0,
    'pass' => 1, 'block' => 0, 'last' => 't1', 'destinations' => [],
], 'dynamic corroboration by name and mac fill');
assert($filled['inactive_static'] === 0, 'corroborated device is active');
assert($filled['unknown_warning'] === null, 'no unknown warning without unknowns');

// Low-confidence risk bonus and risk cap.
$riskEvents = [];
for ($i = 1; $i <= 20; $i++) {
    $riskEvents[] = [
        'action' => 'block',
        'endpoints' => ['10.0.0.9', '8.8.8.8'],
        'time' => sprintf('2026-01-01T00:00:%02d+00:00', $i),
    ];
}
$riskEvents[] = ['action' => 'block', 'endpoints' => ['10.0.0.5', '8.8.8.8'], 'time' => '2026-01-01T00:00:30+00:00'];
$risk = mon_analysis(
    ['managed' => [[
        ['name' => '', 'ip' => '10.0.0.5', 'mac' => ''],
        ['name' => 'spam', 'ip' => '10.0.0.9', 'mac' => 'AA:AA:AA:AA:AA:09'],
    ]]],
    [],
    $riskEvents,
    [['label' => 'LAN', 'iface' => 'lan']]
);
assert($risk['inactive_static'] === 0, 'risk scenario all active');
assert($risk['segments'] === [
    ['label' => 'Statisch LAN', 'active' => 2, 'known' => 2, 'blocks' => 21, 'avg_risk' => 54],
    ['label' => 'Dynamisch LAN', 'active' => 0, 'known' => 0, 'blocks' => 0, 'avg_risk' => 0],
], 'risk scenario segment averages');
assert($risk['devices'][0] === [
    'ip' => '10.0.0.9', 'name' => 'spam', 'segment_label' => 'Statisch LAN',
    'mac' => 'AA:AA:AA:AA:AA:09', 'confidence' => 'medium', 'risk' => 100,
    'pass' => 0, 'block' => 20, 'last' => '2026-01-01T00:00:20+00:00',
    'destinations' => [['ip' => '8.8.8.8', 'count' => 20]],
], 'risk capped at 100');
assert($risk['devices'][1] === [
    'ip' => '10.0.0.5', 'name' => '', 'segment_label' => 'Statisch LAN',
    'mac' => '', 'confidence' => 'low', 'risk' => 8,
    'pass' => 0, 'block' => 1, 'last' => '2026-01-01T00:00:30+00:00',
    'destinations' => [['ip' => '8.8.8.8', 'count' => 1]],
], 'low confidence adds two risk points');

$emptyAnalysis = mon_analysis([], [], [], []);
assert($emptyAnalysis === [
    'inactive_static' => 0,
    'unknown_warning' => null,
    'segments' => [],
    'devices' => [],
    'unknown' => [],
], 'empty analysis is safe');
