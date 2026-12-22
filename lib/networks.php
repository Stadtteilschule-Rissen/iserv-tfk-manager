<?php
declare(strict_types=1);

// The three school networks and how they are found on a TFK Router. Every router names them the
// same way, but the interface behind a name (lan, opt4, …) differs from school to school, so the
// interface is looked up by name. Positions are fixed: 0 = Grünes Netz, 1 = BYOD, 2 = Peripherie.

/** Default interface and lease bucket name; only used until the router's own list was read. */
const NETWORKS = [
    ['label' => 'Grünes Netz', 'iface' => 'lan', 'alias' => 'Gruen', 'exact' => ['gruen', 'gruenesnetz'], 'part' => 'gruen'],
    ['label' => 'BYOD', 'iface' => 'opt4', 'alias' => 'WLANBYOD', 'exact' => ['byod', 'wlanbyod'], 'part' => 'byod'],
    ['label' => 'Peripherie', 'iface' => 'opt10', 'alias' => 'Peripherie', 'exact' => ['peripherie'], 'part' => 'peripherie'],
];
const NETWORKS_FILE = 'networks.json';

/** Lower case, umlauts spelled out, letters and digits only. */
function networks_normalize(string $name): string
{
    $name = str_replace(["a\u{308}", "o\u{308}", "u\u{308}", "A\u{308}", "O\u{308}", "U\u{308}"], ['ae', 'oe', 'ue', 'ae', 'oe', 'ue'], $name);
    $name = str_replace(['ä', 'ö', 'ü', 'Ä', 'Ö', 'Ü', 'ß'], ['ae', 'oe', 'ue', 'ae', 'oe', 'ue', 'ss'], $name);
    return (string)preg_replace('/[^a-z0-9]/', '', strtolower($name));
}

/** A name that only repeats the interface id says nothing about the network behind it. */
function networks_name_useful(string $name, string $iface): bool
{
    return $name !== '' && strcasecmp($name, $iface) !== 0;
}

/**
 * Assigned, enabled interfaces of an interfacesInfo reply: list of ['iface', 'name', 'cidrs'].
 * Router firmware differs, so the name is taken from whichever known field carries one.
 */
function networks_interfaces(array $payload): array
{
    $out = [];
    foreach ((is_array($payload['rows'] ?? null) ? $payload['rows'] : []) as $row) {
        if (!is_array($row) || ($row['enabled'] ?? true) === false) {
            continue;
        }
        $config = is_array($row['config'] ?? null) ? $row['config'] : [];
        $iface = $row['identifier'] ?? $config['identifier'] ?? '';
        $iface = is_string($iface) ? trim($iface) : '';
        if (preg_match('/\A[A-Za-z0-9_.-]+\z/', $iface) !== 1) {
            continue;
        }
        $name = '';
        foreach ([$row['description'] ?? null, $row['descr'] ?? null, $config['descr'] ?? null, $row['name'] ?? null] as $value) {
            if (is_string($value) && networks_name_useful(trim($value), $iface)) {
                $name = trim($value);
                break;
            }
        }
        $cidrs = [];
        foreach ((is_array($row['routes'] ?? null) ? $row['routes'] : []) as $route) {
            $cidrs[] = $route;
        }
        foreach ((is_array($row['ipv4'] ?? null) ? $row['ipv4'] : []) as $entry) {
            $cidrs[] = is_array($entry) ? ($entry['ipaddr'] ?? null) : $entry;
        }
        $cidrs = array_values(array_unique(array_filter(
            $cidrs,
            static fn(mixed $c): bool => is_string($c) && opn_ipv4_in_cidr(explode('/', $c, 2)[0], $c)
        )));
        $out[] = ['iface' => $iface, 'name' => $name, 'cidrs' => $cidrs];
    }
    return $out;
}

/**
 * Interfaces of the vendor's lease API: one bucket per interface id, usually with its name, e.g.
 * {"opt4": {"name": "WLANBYOD", "leases": {...}}}. 'cidrs' holds a sample address for the manual choice.
 */
function networks_from_static(array $payload): array
{
    $root = is_array($payload['rows'] ?? null) ? $payload['rows'] : $payload;
    $out = [];
    foreach ($root as $iface => $bucket) {
        if (!is_string($iface) || !is_array($bucket) || preg_match('/\A[A-Za-z0-9_.-]+\z/', $iface) !== 1) {
            continue;
        }
        $name = array_key_exists('leases', $bucket) && is_string($bucket['name'] ?? null) ? trim($bucket['name']) : '';
        $rows = [];
        $seen = [];
        opn_collect_static($bucket['leases'] ?? $bucket, $rows, $seen);
        $out[] = [
            'iface' => $iface,
            'name' => networks_name_useful($name, $iface) ? $name : '',
            'cidrs' => $rows === [] ? [] : ['z. B. ' . $rows[0]['ip']],
        ];
    }
    return $out;
}

/** The interface list, completed and corrected by the names from the lease API. */
function networks_merge(array $interfaces, array $static): array
{
    $out = array_column($interfaces, null, 'iface');
    foreach ($static as $row) {
        if (!isset($out[$row['iface']])) {
            $out[$row['iface']] = $row;
        } elseif ($row['name'] !== '') {
            $out[$row['iface']]['name'] = $row['name'];
        }
    }
    return array_values($out);
}

/**
 * Fill missing names from the dynamic leases: their rows carry the router's network name, and
 * their addresses show which interface that name belongs to. Contradicting rows give no name.
 */
function networks_name_by_leases(array $interfaces, array $dynamicPayload): array
{
    $rows = is_array($dynamicPayload['rows'] ?? null) ? $dynamicPayload['rows'] : [];
    $ids = array_map('strtolower', array_column($interfaces, 'iface'));
    foreach ($interfaces as &$if) {
        if ($if['name'] !== '') {
            continue;
        }
        $names = [];
        foreach ($rows as $row) {
            $name = is_array($row) ? opn_field($row, ['iface']) : '';
            if ($name === '' || in_array(strtolower($name), $ids, true)) {
                continue;
            }
            $ip = opn_field($row, ['ip']);
            foreach ($if['cidrs'] as $cidr) {
                if (opn_ipv4_in_cidr($ip, $cidr)) {
                    $names[$name] = true;
                    break;
                }
            }
        }
        if (count($names) === 1) {
            $if['name'] = (string)array_key_first($names);
        }
    }
    unset($if);
    return $interfaces;
}

/**
 * Match interfaces to the three networks: exact name first, then a name containing it.
 * An unnamed "LAN" counts as Grünes Netz when nothing else does.
 * @return array{found: list<?string>, ambiguous: list<int>}
 */
function networks_detect(array $interfaces): array
{
    $found = [];
    $ambiguous = [];
    foreach (NETWORKS as $i => $net) {
        $exact = [];
        $part = [];
        foreach ($interfaces as $if) {
            $name = networks_normalize($if['name']);
            if (in_array($name, $net['exact'], true)) {
                $exact[] = $if['iface'];
            } elseif (str_contains($name, $net['part'])) {
                $part[] = $if['iface'];
            }
        }
        $hits = $exact ?: $part;
        if ($hits === [] && $i === 0) {
            foreach ($interfaces as $if) {
                if ($if['iface'] === 'lan' && $if['name'] === '') {
                    $hits[] = 'lan';
                }
            }
        }
        $found[$i] = count($hits) === 1 ? $hits[0] : null;
        if (count($hits) > 1) {
            $ambiguous[] = $i;
        }
    }
    return ['found' => $found, 'ambiguous' => $ambiguous];
}

/** Automatic unless the setting holds something other than the value shipped before 1.2. */
function networks_auto(array $cfg): bool
{
    $vlans = is_array($cfg['vlans'] ?? null) ? array_values($cfg['vlans']) : [];
    if ($vlans === []) {
        return true;
    }
    $shipped = array_map(
        static fn(array $n): array => ['label' => $n['label'], 'iface' => $n['iface'], 'aliases' => [$n['iface'], $n['alias']]],
        NETWORKS
    );
    return $vlans == $shipped;
}

/** Saved detection for the configured router; a different router address starts over. */
function networks_state(array $cfg): array
{
    $url = (string)($cfg['opnsense_url'] ?? '');
    $state = state_read_json(NETWORKS_FILE, []);
    if (!is_array($state) || ($state['url'] ?? null) !== $url) {
        $state = [];
    }
    return [
        'url' => $url,
        'interfaces' => is_array($state['interfaces'] ?? null) ? $state['interfaces'] : [],
        'chosen' => is_array($state['chosen'] ?? null) ? $state['chosen'] : null,
    ];
}

/** The three networks as VLAN entries; 'source' tells how the interface was found. */
function networks_vlans(array $cfg): array
{
    $state = networks_state($cfg);
    $byIface = array_column($state['interfaces'], null, 'iface');
    $detected = networks_detect($state['interfaces']);
    $out = [];
    foreach (NETWORKS as $i => $net) {
        if ($state['chosen'] !== null) {
            $iface = (string)($state['chosen'][$i] ?? '');
            $source = 'chosen';
            if ($iface !== '' && $byIface !== [] && !isset($byIface[$iface])) {
                $iface = ''; // interface no longer exists on the router
            }
        } elseif ($byIface === []) {
            $iface = $net['iface'];
            $source = 'default';
        } else {
            $iface = (string)($detected['found'][$i] ?? '');
            $source = in_array($i, $detected['ambiguous'], true) ? 'ambiguous' : 'detected';
        }
        $name = (string)($byIface[$iface]['name'] ?? '');
        $aliases = array_values(array_unique(array_filter(
            $iface === '' ? [$net['alias']] : [$iface, $net['alias'], $name],
            static fn(string $a): bool => $a !== ''
        )));
        $out[] = [
            'label' => $net['label'], 'iface' => $iface, 'aliases' => $aliases,
            'available' => $iface !== '', 'source' => $source,
        ];
    }
    return $out;
}

/** Remember the router's interfaces. A reply without any names keeps the last good result. */
function networks_remember(array $cfg, array $payload, array $dynamicPayload = [], array $staticPayload = []): void
{
    $listed = networks_interfaces($payload);
    $interfaces = networks_name_by_leases(networks_merge($listed, networks_from_static($staticPayload)), $dynamicPayload);
    if ($listed === [] && array_filter(array_column($interfaces, 'name')) === []) {
        return;
    }
    state_with_lock(NETWORKS_FILE, static function () use ($cfg, $interfaces, $listed): void {
        $state = networks_state($cfg);
        // A name learned from leases stays known while no lease shows it.
        $known = array_column($state['interfaces'], 'name', 'iface');
        foreach ($interfaces as &$if) {
            if ($if['name'] === '') {
                $if['name'] = (string)($known[$if['iface']] ?? '');
            }
        }
        unset($if);
        if ($listed === []) {
            // Without the interface list, interfaces that have no reservations are missing here.
            $ids = array_column($interfaces, 'iface');
            $names = array_filter(array_column($interfaces, 'name'));
            foreach ($state['interfaces'] as $old) {
                if (!in_array($old['iface'], $ids, true) && !in_array($old['name'], $names, true)) {
                    $interfaces[] = $old;
                }
            }
        }
        if ($state['interfaces'] != $interfaces) {
            $state['interfaces'] = $interfaces;
            state_write_json(NETWORKS_FILE, $state);
        }
    });
}

/** Store a manual assignment (three interface ids, '' = not present), or null for automatic. */
function networks_choose(array $cfg, ?array $ifaces): void
{
    if ($ifaces !== null) {
        $ifaces = array_values($ifaces);
        $used = [];
        if (count($ifaces) !== count(NETWORKS)) {
            throw new RuntimeException('Bitte für jedes Netz eine Schnittstelle wählen.');
        }
        foreach ($ifaces as $iface) {
            if (!is_string($iface) || ($iface !== '' && preg_match('/\A[A-Za-z0-9_.-]+\z/', $iface) !== 1)) {
                throw new RuntimeException('Ungültige Schnittstelle.');
            }
            if ($iface !== '' && in_array($iface, $used, true)) {
                throw new RuntimeException('Jede Schnittstelle kann nur einem Netz zugeordnet werden.');
            }
            $used[] = $iface;
        }
        if (array_filter($used) === []) {
            throw new RuntimeException('Mindestens ein Netz zuordnen.');
        }
    }
    state_with_lock(NETWORKS_FILE, static function () use ($cfg, $ifaces): void {
        $state = networks_state($cfg);
        $state['chosen'] = $ifaces;
        state_write_json(NETWORKS_FILE, $state);
    });
}
