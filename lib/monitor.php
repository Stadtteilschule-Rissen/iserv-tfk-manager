<?php
declare(strict_types=1);

const MON_NO_STOP = ['dhcpd', 'dnsmasq', 'unbound', 'openvpn', 'openssh', 'dpinger'];
const MON_LOGS = [
    'system', 'audit', 'configd', 'gateways', 'resolver', 'dhcpd', 'dnsmasq',
    'openvpn', 'pkg', 'filter', 'firewall', 'lighttpd', 'portalauth', 'ntpd',
    'routing', 'ipsec', 'wireguard', 'suricata', 'haproxy', 'unbound', 'kea',
    'dhcpd6', 'radvd', 'ppps', 'wireless', 'monit', 'squid', 'nginx',
];
const MON_COUNTS = [50, 100, 250, 500];
const MON_SEVERITIES = [
    'any', 'Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice',
    'Informational', 'Debug',
];

function mon_text($v): string
{
    if (is_string($v)) {
        return $v;
    }
    if (is_int($v) || is_float($v)) {
        return (string)$v;
    }
    return '';
}

// ---------------------------------------------------------------- firewall

function mon_firewall_from_value($v): ?array
{
    if (is_object($v)) {
        $v = get_object_vars($v);
    }
    if (!is_array($v) || !array_key_exists('action', $v)) {
        return null;
    }
    $fields = [
        '__timestamp__', 'action', 'dir', 'interface', 'protoname',
        'src', 'dst', 'label', 'counter',
    ];
    $cells = [];
    foreach ($fields as $key) {
        $cells[] = mon_text($v[$key] ?? null);
    }
    foreach ([[5, 'srcport'], [6, 'dstport']] as [$i, $key]) {
        $port = mon_text($v[$key] ?? null);
        if ($port !== '') {
            $cells[$i] .= ':' . $port;
        }
    }
    return [
        'cells' => $cells,
        'action' => $cells[1],
        'endpoints' => [mon_text($v['src'] ?? null), mon_text($v['dst'] ?? null)],
    ];
}

function mon_firewall_parse_line(string $line): ?array
{
    $line = rtrim($line, "\r\n");
    if (strncmp($line, 'data:', 5) !== 0) {
        return null;
    }
    $decoded = json_decode(substr($line, 5), true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return null;
    }
    return mon_firewall_from_value($decoded);
}

function mon_firewall_parse_stream(string $body): array
{
    $events = [];
    foreach (explode("\n", $body) as $line) {
        $event = mon_firewall_parse_line($line);
        if ($event !== null) {
            $events[] = $event;
        }
    }
    return $events;
}

// ---------------------------------------------------------------- services

function mon_flag($v): bool
{
    if (is_bool($v)) {
        return $v;
    }
    if (is_int($v) || is_float($v)) {
        return $v != 0;
    }
    if (is_string($v)) {
        return $v === '1' || strcasecmp($v, 'true') === 0;
    }
    return false;
}

function mon_services_parse(array $payload): array
{
    $rows = $payload['rows'] ?? null;
    if (!is_array($rows)) {
        throw new RuntimeException("Dienstliste fehlt.");
    }
    $out = [];
    foreach ($rows as $row) {
        if (!is_array($row)) {
            continue;
        }
        $id = $row['id'] ?? null;
        if (!is_string($id)) {
            continue;
        }
        $name = is_string($row['name'] ?? null) ? $row['name'] : '';
        $description = is_string($row['description'] ?? null) ? $row['description'] : '';
        $running = mon_flag($row['running'] ?? null);
        $locked = mon_flag($row['locked'] ?? null);
        $out[] = [
            'id' => $id,
            'name' => $name,
            'description' => $description,
            'running' => $running,
            'locked' => $locked,
            'can_stop' => !$locked && !in_array($name, MON_NO_STOP, true),
        ];
    }
    return $out;
}

function mon_service_valid_id(string $id): bool
{
    if ($id === '') {
        return false;
    }
    foreach (explode('/', $id) as $segment) {
        if ($segment === '' || $segment === '.' || $segment === '..') {
            return false;
        }
        if (preg_match('/\A[A-Za-z0-9_.-]+\z/', $segment) !== 1) {
            return false;
        }
    }
    return true;
}

function mon_service_can_stop(array $service): bool
{
    $name = is_string($service['name'] ?? null) ? $service['name'] : '';
    $locked = mon_flag($service['locked'] ?? null);
    return !$locked && !in_array($name, MON_NO_STOP, true);
}

// ---------------------------------------------------------------- syslog

function mon_syslog_unescape(string $s): string
{
    $s = str_replace('&lt;', '<', $s);
    $s = str_replace('&gt;', '>', $s);
    $s = str_replace('&quot;', '"', $s);
    $s = str_replace('&#39;', "'", $s);
    $s = str_replace('&#039;', "'", $s);
    $s = str_replace('&amp;', '&', $s);
    return $s;
}

function mon_syslog_valid_log(string $name): bool
{
    return $name !== '' && preg_match('/\A[A-Za-z0-9_]+\z/', $name) === 1;
}

function mon_syslog_scans_all(string $log): bool
{
    return $log === 'filter' || $log === 'firewall';
}

function mon_syslog_request_body(
    string $log,
    int $page,
    int $count,
    string $severity,
    string $search
): array {
    return [
        'current' => max(1, $page),
        'rowCount' => max(1, min(500, $count)),
        'severity' => $severity,
        'searchPhrase' => mon_syslog_scans_all($log) ? '' : trim($search),
    ];
}

function mon_syslog_parse(array $payload): array
{
    $rawRows = $payload['rows'] ?? null;
    if (!is_array($rawRows)) {
        throw new RuntimeException("Log auf diesem Gerät nicht lesbar.");
    }
    $rows = [];
    foreach ($rawRows as $row) {
        if (!is_array($row)) {
            $row = [];
        }
        $line = mon_syslog_unescape(mon_text($row['line'] ?? null));
        $rows[] = [
            'cells' => [
                mon_text($row['timestamp'] ?? null),
                mon_text($row['severity'] ?? null),
                mon_text($row['process_name'] ?? null),
                trim($line),
            ],
        ];
    }
    $total = null;
    $rawTotal = $payload['total'] ?? null;
    if (is_int($rawTotal) && $rawTotal >= 0) {
        $total = $rawTotal;
    } elseif (is_string($rawTotal)) {
        $trimmed = trim($rawTotal);
        if (preg_match('/\A\+?\d+\z/', $trimmed) === 1) {
            $total = (int)ltrim($trimmed, '+');
        }
    }
    return ['rows' => $rows, 'total' => $total];
}

function mon_syslog_probe_result(array $payload): array
{
    $rows = $payload['rows'] ?? null;
    if (!is_array($rows)) {
        return ['access' => 'unreadable', 'reason' => 'Antwort enthält keine Logzeilen.'];
    }
    return ['access' => count($rows) === 0 ? 'empty' : 'readable', 'reason' => ''];
}

// ---------------------------------------------------------------- updates

function mon_updates_product(array $info, array $time): array
{
    $out = [];
    $versions = $info['versions'] ?? null;
    if (is_array($versions)) {
        foreach ($versions as $version) {
            if (is_string($version)) {
                $out[] = ['label' => 'Version', 'value' => $version];
            }
        }
    }
    if (is_string($time['uptime'] ?? null)) {
        $out[] = ['label' => 'Betriebszeit', 'value' => $time['uptime']];
    }
    if (is_string($time['config'] ?? null)) {
        $out[] = ['label' => 'Letzte Konfigurationsänderung', 'value' => $time['config']];
    }
    return $out;
}

function mon_updates_change(string $time, string $message): ?array
{
    $row = static function (string $pkg, string $kind, string $from, string $to) use ($time): array {
        return ['cells' => [$time, $pkg, $kind, $from, $to]];
    };
    $parts = explode(' upgraded: ', $message, 2);
    if (count($parts) === 2) {
        $arrow = explode(' -> ', $parts[1], 2);
        if (count($arrow) !== 2) {
            return null;
        }
        return $row($parts[0], 'Aktualisiert', $arrow[0], $arrow[1]);
    }
    $parts = explode(' downgraded: ', $message, 2);
    if (count($parts) === 2) {
        $arrow = explode(' -> ', $parts[1], 2);
        if (count($arrow) !== 2) {
            return null;
        }
        return $row($parts[0], 'Herabgestuft', $arrow[0], $arrow[1]);
    }
    $suffix = ' deinstalled';
    if (str_ends_with($message, $suffix)) {
        $pkg = substr($message, 0, strlen($message) - strlen($suffix));
        return $row($pkg, 'Entfernt', '', '');
    }
    $suffix = ' installed';
    if (str_ends_with($message, $suffix)) {
        $pkg = substr($message, 0, strlen($message) - strlen($suffix));
        return $row($pkg, 'Installiert', '', '');
    }
    return null;
}

function mon_updates_collect(array $replies): array
{
    $out = [];
    foreach ($replies as $reply) {
        $parsed = mon_syslog_parse(is_array($reply) ? $reply : []);
        foreach ($parsed['rows'] as $row) {
            $cells = $row['cells'];
            $change = mon_updates_change($cells[0], $cells[3]);
            if ($change === null) {
                continue;
            }
            if (in_array($change, $out, true)) {
                continue;
            }
            $out[] = $change;
        }
    }
    usort($out, static function (array $a, array $b): int {
        return strcmp($b['cells'][0], $a['cells'][0]);
    });
    return $out;
}

function mon_updates_history(array $reply): array
{
    $parsed = mon_syslog_parse($reply);
    $out = [];
    foreach ($parsed['rows'] as $row) {
        $cells = $row['cells'];
        $line = trim($cells[3]);
        if (!str_starts_with($line, 'user ')) {
            continue;
        }
        $rest = substr($line, strlen('user '));
        $marker = ' changed configuration to ';
        $pos = strpos($rest, $marker);
        if ($pos === false) {
            continue;
        }
        $user = substr($rest, 0, $pos);
        $rest = substr($rest, $pos + strlen($marker));
        $what = '';
        $inPos = strpos($rest, ' in ');
        if ($inPos !== false) {
            $what = substr($rest, $inPos + strlen(' in '));
        }
        $space = strpos($what, ' ');
        if ($space !== false) {
            $script = substr($what, 0, $space);
            $desc = substr($what, $space + 1);
            if (str_starts_with($desc, $script)) {
                $what = $desc;
            }
        }
        $out[] = ['cells' => [$cells[0], $user, trim($what)]];
    }
    return $out;
}

// ---------------------------------------------------------------- analysis

function mon_ipv4_canonical($v): ?string
{
    if (!is_string($v)) {
        return null;
    }
    if (filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
        return null;
    }
    $parts = explode('.', $v);
    if (count($parts) !== 4) {
        return null;
    }
    $canonical = [];
    foreach ($parts as $part) {
        if (preg_match('/\A[0-9]+\z/', $part) !== 1) {
            return null;
        }
        $n = (int)$part;
        if ($n > 255) {
            return null;
        }
        $canonical[] = (string)$n;
    }
    return implode('.', $canonical);
}

function mon_ipv4_last_octet(string $ip): int
{
    $parts = explode('.', $ip);
    if (count($parts) !== 4) {
        return -1;
    }
    return (int)$parts[3];
}

function mon_ipv4_is_private(string $ip): bool
{
    $parts = explode('.', $ip);
    if (count($parts) !== 4) {
        return false;
    }
    foreach ($parts as $part) {
        if (preg_match('/\A[0-9]+\z/', $part) !== 1) {
            return false;
        }
    }
    $a = (int)$parts[0];
    $b = (int)$parts[1];
    return $a === 10
        || ($a === 172 && $b >= 16 && $b <= 31)
        || ($a === 192 && $b === 168);
}

function mon_ipv4_cmp(string $a, string $b): int
{
    if ($a === $b) {
        return 0;
    }
    $pa = explode('.', $a);
    $pb = explode('.', $b);
    if (count($pa) === 4 && count($pb) === 4) {
        for ($i = 0; $i < 4; $i++) {
            $x = (int)$pa[$i];
            $y = (int)$pb[$i];
            if ($x !== $y) {
                return $x <=> $y;
            }
        }
    }
    return strcmp($a, $b);
}

function mon_activity_default(): array
{
    return ['pass' => 0, 'block' => 0, 'last' => '', 'blocked_destinations' => []];
}

function mon_segment_label(int $segment, array $vlanLabels): string
{
    $count = count($vlanLabels);
    if ($count === 0) {
        return '';
    }
    $kind = $segment < $count ? 'Statisch' : 'Dynamisch';
    $label = $vlanLabels[$segment % $count] ?? '';
    return $kind . ' ' . $label;
}

function mon_analysis(array $snapshot, array $dynamic, array $events, array $vlans): array
{
    $vlanLabels = [];
    foreach (array_values($vlans) as $vlan) {
        $vlanLabels[] = is_array($vlan) && is_string($vlan['label'] ?? null) ? $vlan['label'] : '';
    }
    $vlanCount = count($vlanLabels);

    $devices = [];
    $managed = $snapshot['managed'] ?? [];
    if (is_array($managed)) {
        foreach (array_values($managed) as $segment => $leases) {
            if (!is_array($leases)) {
                continue;
            }
            foreach ($leases as $lease) {
                if (!is_array($lease)) {
                    continue;
                }
                $ip = $lease['ip'] ?? null;
                if (!is_string($ip)) {
                    continue;
                }
                $devices[$ip] = [
                    'name' => mon_text($lease['name'] ?? null),
                    'mac' => mon_text($lease['mac'] ?? null),
                    'segment' => $segment,
                    'corroborated' => false,
                    'activity' => mon_activity_default(),
                ];
            }
        }
    }

    foreach ($dynamic as $lease) {
        if (!is_array($lease)) {
            continue;
        }
        $ip = mon_ipv4_canonical($lease['ip'] ?? null);
        if ($ip === null) {
            continue;
        }
        $leaseMac = mon_text($lease['mac'] ?? null);
        $leaseName = mon_text($lease['name'] ?? null);
        if (!array_key_exists($ip, $devices)) {
            $iface = mon_text($lease['iface'] ?? null);
            $vlanIndex = 0;
            foreach ($vlanLabels as $i => $label) {
                if ($label === $iface) {
                    $vlanIndex = $i;
                    break;
                }
            }
            $devices[$ip] = [
                'name' => '',
                'mac' => '',
                'segment' => $vlanCount + $vlanIndex,
                'corroborated' => false,
                'activity' => mon_activity_default(),
            ];
        }
        $segment = $devices[$ip]['segment'];
        $mac = $devices[$ip]['mac'];
        $name = $devices[$ip]['name'];
        if ($segment < $vlanCount
            && (($mac !== '' && strcasecmp($mac, $leaseMac) === 0)
                || ($name !== '' && strcasecmp($name, $leaseName) === 0))
        ) {
            $devices[$ip]['corroborated'] = true;
        }
        if ($devices[$ip]['mac'] === '') {
            $devices[$ip]['mac'] = $leaseMac;
        }
        if ($devices[$ip]['name'] === '') {
            $devices[$ip]['name'] = $leaseName;
        }
    }

    $unknown = [];
    foreach ($events as $event) {
        if (!is_array($event)) {
            continue;
        }
        $action = mon_text($event['action'] ?? null);
        $time = mon_text($event['time'] ?? null);
        $endpoints = $event['endpoints'] ?? [];
        if (!is_array($endpoints)) {
            $endpoints = [];
        }
        $ep0 = mon_text($endpoints[0] ?? null);
        $ep1 = mon_text($endpoints[1] ?? null);
        for ($idx = 0; $idx < 2; $idx++) {
            $endpoint = $idx === 0 ? $ep0 : $ep1;
            if ($idx === 1 && $endpoint === $ep0) {
                continue;
            }
            $ip = mon_ipv4_canonical($endpoint);
            if ($ip === null) {
                continue;
            }
            if (array_key_exists($ip, $devices)) {
                $isDevice = true;
            } else {
                if (!mon_ipv4_is_private($ip) || in_array(mon_ipv4_last_octet($ip), [1, 255], true)) {
                    continue;
                }
                $isDevice = false;
                if (!array_key_exists($ip, $unknown)) {
                    $unknown[$ip] = mon_activity_default();
                }
            }
            if ($isDevice) {
                $activity =& $devices[$ip]['activity'];
            } else {
                $activity =& $unknown[$ip];
            }
            if ($action === 'pass') {
                $activity['pass']++;
            } elseif ($action === 'drop' || $action === 'block') {
                $activity['block']++;
                if ($idx === 0 && $ep1 !== '') {
                    $activity['blocked_destinations'][$ep1] =
                        ($activity['blocked_destinations'][$ep1] ?? 0) + 1;
                }
            } else {
                unset($activity);
                continue;
            }
            if (strcmp($time, $activity['last']) > 0) {
                $activity['last'] = $time;
            }
            unset($activity);
        }
    }

    $inactiveStatic = 0;
    foreach ($devices as $device) {
        $pass = $device['activity']['pass'];
        $block = $device['activity']['block'];
        if ($device['segment'] < $vlanCount && $pass + $block === 0) {
            $inactiveStatic++;
        }
    }

    $entries = [];
    foreach ($devices as $ip => $device) {
        $ip = (string)$ip;
        $pass = $device['activity']['pass'];
        $block = $device['activity']['block'];
        if ($pass + $block <= 0) {
            continue;
        }
        $name = $device['name'];
        $mac = $device['mac'];
        if ($device['corroborated']) {
            $confidence = 'high';
        } elseif ($name === '' && $mac === '') {
            $confidence = 'low';
        } else {
            $confidence = 'medium';
        }
        $risk = min(100, $block * 6 + (($block > 0 && $confidence === 'low') ? 2 : 0));
        $destinations = [];
        foreach ($device['activity']['blocked_destinations'] as $peer => $count) {
            $destinations[] = ['ip' => (string)$peer, 'count' => $count];
        }
        usort($destinations, static function (array $a, array $b): int {
            if ($a['count'] !== $b['count']) {
                return $b['count'] <=> $a['count'];
            }
            return strcmp($a['ip'], $b['ip']);
        });
        $displayName = mon_ipv4_last_octet($ip) === 1 ? 'TFK-Router' : $name;
        $segment = $device['segment'];
        $entries[] = [
            'score' => $risk * 10 + $block * 3 + $pass,
            'ip' => $ip,
            'risk' => $risk,
            'device' => $device,
            'data' => [
                'ip' => $ip,
                'name' => $displayName,
                'segment_label' => mon_segment_label($segment, $vlanLabels),
                'mac' => $mac,
                'confidence' => $confidence,
                'risk' => $risk,
                'pass' => $pass,
                'block' => $block,
                'last' => $device['activity']['last'],
                'destinations' => $destinations,
            ],
        ];
    }
    usort($entries, static function (array $a, array $b): int {
        if ($a['score'] !== $b['score']) {
            return $b['score'] <=> $a['score'];
        }
        return mon_ipv4_cmp($a['ip'], $b['ip']);
    });

    $segments = [];
    $totalSegments = 2 * $vlanCount;
    for ($i = 0; $i < $totalSegments; $i++) {
        $known = 0;
        foreach ($devices as $device) {
            if ($device['segment'] === $i) {
                $known++;
            }
        }
        $activeCount = 0;
        $blocks = 0;
        $riskSum = 0;
        foreach ($entries as $entry) {
            if ($entry['device']['segment'] === $i) {
                $activeCount++;
                $blocks += $entry['device']['activity']['block'];
                $riskSum += $entry['risk'];
            }
        }
        $avgRisk = (int)round($riskSum / max(1, $activeCount));
        $segments[] = [
            'label' => mon_segment_label($i, $vlanLabels),
            'active' => $activeCount,
            'known' => $known,
            'blocks' => $blocks,
            'avg_risk' => $avgRisk,
        ];
    }

    $unknownOut = [];
    foreach ($unknown as $ip => $activity) {
        $unknownOut[] = [
            'ip' => (string)$ip,
            'pass' => $activity['pass'],
            'block' => $activity['block'],
        ];
    }
    usort($unknownOut, static function (array $a, array $b): int {
        $totalA = $a['block'] + $a['pass'];
        $totalB = $b['block'] + $b['pass'];
        if ($totalA !== $totalB) {
            return $totalB <=> $totalA;
        }
        return mon_ipv4_cmp($a['ip'], $b['ip']);
    });

    $warning = null;
    if (count($unknownOut) > 0 && $unknownOut[0]['block'] >= 5) {
        $warning = 'Unbekannte private Adresse ' . $unknownOut[0]['ip']
            . ' erschien in ' . $unknownOut[0]['block'] . ' blockierten Ereignissen.';
    }

    return [
        'inactive_static' => $inactiveStatic,
        'unknown_warning' => $warning,
        'segments' => $segments,
        'devices' => array_map(static fn(array $entry): array => $entry['data'], $entries),
        'unknown' => $unknownOut,
    ];
}
