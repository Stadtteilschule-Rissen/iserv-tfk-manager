<?php
declare(strict_types=1);

// Core lease logic ported from tfk-manager-native (inventory.rs, conversion.rs, bulk.rs, pool.rs).

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

function leases_valid_mac(string $mac): bool
{
    return strlen($mac) === 17
        && preg_match('/^[0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2}){5}\z/', $mac) === 1;
}

function leases_canonical_ipv4(string $ip): ?string
{
    if (preg_match('/^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\z/', $ip, $m) !== 1) {
        return null;
    }
    $parts = [(int)$m[1], (int)$m[2], (int)$m[3], (int)$m[4]];
    foreach ($parts as $part) {
        if ($part > 255) {
            return null;
        }
    }
    return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.' . $parts[3];
}

function leases_ipv4_long(string $canonical): int
{
    $parts = explode('.', $canonical);
    return ((int)$parts[0] << 24) | ((int)$parts[1] << 16) | ((int)$parts[2] << 8) | (int)$parts[3];
}

function leases_ipv4_to_long(string $ip): ?int
{
    $canonical = leases_canonical_ipv4($ip);
    return $canonical === null ? null : leases_ipv4_long($canonical);
}

function leases_lower(string $text): string
{
    return function_exists('mb_strtolower') ? mb_strtolower($text, 'UTF-8') : strtolower($text);
}

function leases_equal(array $a, array $b): bool
{
    return (string)($a['name'] ?? '') === (string)($b['name'] ?? '')
        && (string)($a['ip'] ?? '') === (string)($b['ip'] ?? '')
        && (string)($a['mac'] ?? '') === (string)($b['mac'] ?? '');
}

function leases_same_mac(string $a, string $b): bool
{
    $len = strlen($a);
    if ($len !== strlen($b)) {
        return false;
    }
    for ($i = 0; $i < $len; $i++) {
        $ca = $a[$i];
        $cb = $b[$i];
        if (strtolower($ca) === strtolower($cb)) {
            continue;
        }
        if (($ca === ':' && $cb === '-') || ($ca === '-' && $cb === ':')) {
            continue;
        }
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// CSV / inventory
// ---------------------------------------------------------------------------

function leases_normalize_rows(array $rawRows): array
{
    $rows = [];
    $ignored = [];
    $rowNumber = 0;
    foreach ($rawRows as $raw) {
        $rowNumber++;
        if (!is_array($raw)) {
            $raw = [];
        }
        $line = array_key_exists('line', $raw) && $raw['line'] !== null
            ? (int)$raw['line']
            : $rowNumber;

        $toText = static function ($value): string {
            if ($value === null) {
                return '';
            }
            return is_string($value) ? $value : (string)$value;
        };
        $rawName = $toText($raw['name'] ?? '');
        $rawIp = $toText($raw['ip'] ?? '');
        $rawMac = $toText($raw['mac'] ?? '');

        $name = trim($rawName);
        $ip = trim($rawIp);
        $mac = strtoupper(str_replace('-', ':', trim($rawMac)));

        $missing = [];
        if ($name === '') {
            $missing[] = 'Name';
        }
        if ($ip === '') {
            $missing[] = 'IP';
        }
        if ($mac === '') {
            $missing[] = 'MAC';
        }

        $problem = null;
        if ($missing !== []) {
            $problem = 'Fehlende Felder: ' . implode(', ', $missing);
        } elseif (!leases_valid_mac($mac)) {
            $problem = 'Ungültige MAC ' . $mac;
        } else {
            $canonicalIp = leases_canonical_ipv4($ip);
            if ($canonicalIp === null) {
                $problem = 'Ungültige IP ' . $ip;
            } else {
                $rows[] = ['name' => $name, 'ip' => $canonicalIp, 'mac' => $mac];
            }
        }

        if ($problem !== null) {
            $ignored[] = 'Zeile ' . $line . ': ' . $problem
                . '  (' . $rawName . ';' . $rawIp . ';' . $rawMac . ')';
        }
    }
    return ['rows' => $rows, 'ignored' => $ignored];
}

/**
 * @return list<array{fields: list<string>, line: int}>
 */
function leases_csv_records(string $text): array
{
    $len = strlen($text);
    $i = 0;
    $line = 1;
    $records = [];
    while ($i < $len) {
        $c = $text[$i];
        if ($c === "\r" || $c === "\n") {
            if ($c === "\r" && $i + 1 < $len && $text[$i + 1] === "\n") {
                $i += 2;
            } else {
                $i += 1;
            }
            $line++;
            continue;
        }
        $startLine = $line;
        $fields = [];
        while (true) {
            while ($i < $len && ($text[$i] === ' ' || $text[$i] === "\t")) {
                $i++;
            }
            if ($i < $len && $text[$i] === '"') {
                $i++;
                $field = '';
                $closed = false;
                while ($i < $len) {
                    $ch = $text[$i];
                    if ($ch === '"') {
                        if ($i + 1 < $len && $text[$i + 1] === '"') {
                            $field .= '"';
                            $i += 2;
                            continue;
                        }
                        $i++;
                        $closed = true;
                        break;
                    }
                    if ($ch === "\r") {
                        if ($i + 1 < $len && $text[$i + 1] === "\n") {
                            $field .= "\r\n";
                            $i += 2;
                        } else {
                            $field .= "\r";
                            $i++;
                        }
                        $line++;
                        continue;
                    }
                    if ($ch === "\n") {
                        $field .= "\n";
                        $i++;
                        $line++;
                        continue;
                    }
                    $field .= $ch;
                    $i++;
                }
                if (!$closed) {
                    throw new RuntimeException('CSV enthält ein nicht geschlossenes Anführungszeichen.');
                }
                while ($i < $len && ($text[$i] === ' ' || $text[$i] === "\t")) {
                    $i++;
                }
                if ($i < $len && $text[$i] !== ';' && $text[$i] !== "\r" && $text[$i] !== "\n") {
                    throw new RuntimeException('CSV enthält ungültige Zeichen nach einem Anführungszeichen.');
                }
                $fields[] = trim($field, " \t");
            } else {
                $field = '';
                while ($i < $len) {
                    $ch = $text[$i];
                    if ($ch === ';' || $ch === "\r" || $ch === "\n") {
                        break;
                    }
                    $field .= $ch;
                    $i++;
                }
                $fields[] = trim($field, " \t");
            }
            if ($i >= $len) {
                break;
            }
            $ch = $text[$i];
            if ($ch === ';') {
                $i++;
                continue;
            }
            if ($ch === "\r" && $i + 1 < $len && $text[$i + 1] === "\n") {
                $i += 2;
            } else {
                $i += 1;
            }
            $line++;
            break;
        }
        $records[] = ['fields' => $fields, 'line' => $startLine];
    }
    return $records;
}

function leases_parse_csv(string $text): array
{
    while (str_starts_with($text, "\xEF\xBB\xBF")) {
        $text = substr($text, 3);
    }
    $records = leases_csv_records($text);
    if ($records === []) {
        throw new RuntimeException('Fehlende Spalte: Name');
    }
    $header = $records[0]['fields'];
    $findColumn = static function (array $aliases) use ($header): int {
        foreach ($header as $index => $value) {
            $value = trim((string)$value);
            foreach ($aliases as $alias) {
                if (strcasecmp($value, $alias) === 0) {
                    return (int)$index;
                }
            }
        }
        throw new RuntimeException('Fehlende Spalte: ' . $aliases[0]);
    };

    $nameColumn = $findColumn(['Name', 'Geraet']);
    $ipColumn = $findColumn(['IP', 'IP-Adresse', 'IPAdresse']);
    $macColumn = $findColumn(['MAC', 'MAC-Adresse', 'MACAdresse']);

    $rawRows = [];
    $count = count($records);
    for ($r = 1; $r < $count; $r++) {
        $fields = $records[$r]['fields'];
        $rawRows[] = [
            'name' => $fields[$nameColumn] ?? '',
            'ip' => $fields[$ipColumn] ?? '',
            'mac' => $fields[$macColumn] ?? '',
            'line' => $records[$r]['line'],
        ];
    }
    return leases_normalize_rows($rawRows);
}

function leases_label(array $lease): string
{
    $name = (string)($lease['name'] ?? '');
    return $name === '' ? '(kein Hostname)' : $name;
}

function leases_compare(array $incoming, array $existing): array
{
    $existing = array_values($existing);
    $names = [];
    $macs = [];
    $ips = [];
    foreach ($existing as $index => $row) {
        if (!is_array($row)) {
            continue;
        }
        $name = (string)($row['name'] ?? '');
        $mac = (string)($row['mac'] ?? '');
        $ip = (string)($row['ip'] ?? '');
        if ($name !== '') {
            $names['n:' . $name][] = $index;
        }
        $macs['m:' . $mac][] = $index;
        $ips['i:' . $ip][] = $index;
    }

    $seenNames = [];
    $seenMacs = [];
    $seenIps = [];
    $used = [];
    $entries = [];

    foreach ($incoming as $incomingRow) {
        if (!is_array($incomingRow)) {
            continue;
        }
        $row = [
            'name' => (string)($incomingRow['name'] ?? ''),
            'ip' => (string)($incomingRow['ip'] ?? ''),
            'mac' => (string)($incomingRow['mac'] ?? ''),
        ];
        $ids = [];
        foreach ([$names['n:' . $row['name']] ?? [], $macs['m:' . $row['mac']] ?? [], $ips['i:' . $row['ip']] ?? []] as $hits) {
            foreach ($hits as $id) {
                $ids[$id] = $id;
            }
        }
        ksort($ids, SORT_NUMERIC);
        $ids = array_values($ids);
        foreach ($ids as $id) {
            $used[$id] = true;
        }
        $repeated = ($row['name'] !== '' && isset($seenNames['n:' . $row['name']]))
            || isset($seenMacs['m:' . $row['mac']])
            || isset($seenIps['i:' . $row['ip']]);
        if (!$repeated) {
            $seenNames['n:' . $row['name']] = true;
            $seenMacs['m:' . $row['mac']] = true;
            $seenIps['i:' . $row['ip']] = true;
        }

        if ($repeated) {
            $status = 'duplicate';
            $matchRows = [];
        } elseif ($ids === []) {
            $status = 'added';
            $matchRows = [];
        } elseif (count($ids) === 1 && leases_equal($existing[$ids[0]], $row)) {
            $status = 'same';
            $matchRows = [];
        } else {
            $status = 'conflict';
            $matchRows = [];
            foreach ($ids as $id) {
                $matchRows[] = $existing[$id];
            }
        }
        $entries[] = ['lease' => $row, 'status' => $status, 'matches' => $matchRows];
    }

    foreach ($existing as $index => $row) {
        if (!isset($used[$index]) && is_array($row)) {
            $entries[] = ['lease' => $row, 'status' => 'missing', 'matches' => []];
        }
    }

    $summary = [];
    foreach (['added', 'conflict', 'duplicate', 'missing', 'same'] as $status) {
        $count = 0;
        foreach ($entries as $entry) {
            if ($entry['status'] === $status) {
                $count++;
            }
        }
        if ($count > 0) {
            $summary[] = ['status' => $status, 'count' => $count];
        }
    }
    return ['entries' => $entries, 'summary' => $summary];
}

// ---------------------------------------------------------------------------
// Conversion: move dynamic lease to static
// ---------------------------------------------------------------------------

function leases_search_rows(array $snapshot, int $network): array
{
    $rows = [];
    $managed = $snapshot['managed'] ?? [];
    if (!is_array($managed)) {
        $managed = [];
    }
    if (isset($managed[$network]) && is_array($managed[$network])) {
        foreach ($managed[$network] as $row) {
            if (is_array($row)) {
                $rows[] = $row;
            }
        }
    }
    foreach ($managed as $index => $vlanRows) {
        if ((int)$index === $network || !is_array($vlanRows)) {
            continue;
        }
        foreach ($vlanRows as $row) {
            if (is_array($row)) {
                $rows[] = $row;
            }
        }
    }
    $other = $snapshot['other'] ?? [];
    if (is_array($other)) {
        foreach ($other as $row) {
            if (is_array($row)) {
                $rows[] = $row;
            }
        }
    }
    return $rows;
}

function leases_find_original(array $snapshot, int $network, array $original): ?array
{
    $managed = $snapshot['managed'][$network] ?? [];
    if (!is_array($managed)) {
        return null;
    }
    foreach ($managed as $row) {
        if (is_array($row) && leases_equal($row, $original)) {
            return $row;
        }
    }
    return null;
}

function leases_review_data(array $draft, array $snapshot, ?array $original = null): array
{
    $network = (int)($draft['network'] ?? 0);
    $nameTrim = trim((string)($draft['name'] ?? ''));
    $draftMac = (string)($draft['mac'] ?? '');
    $ip = leases_canonical_ipv4(trim((string)($draft['ip'] ?? '')));
    $rows = leases_search_rows($snapshot, $network);

    $ipConflict = null;
    $nameConflict = null;
    $macConflict = null;
    $exists = null;

    foreach ($rows as $row) {
        if ($original !== null && leases_equal($row, $original)) {
            continue;
        }
        $rowName = (string)($row['name'] ?? '');
        $rowIp = (string)($row['ip'] ?? '');
        $rowMac = (string)($row['mac'] ?? '');
        $addr = $ip !== null && $rowIp === $ip;
        $mac = leases_same_mac($rowMac, $draftMac);
        $name = $rowName !== '' && strtolower($rowName) === strtolower($nameTrim);

        if ($addr && $mac && $exists === null) {
            $exists = $row;
        }
        if ($addr && !$mac && $ipConflict === null) {
            $ipConflict = $row;
        }
        if ($name && !$mac && $nameConflict === null) {
            $nameConflict = $row;
        }
        if ($mac && !$addr && $macConflict === null) {
            $macConflict = $row;
        }
    }

    $freeIp = null;
    if ($ipConflict !== null && $ip !== null) {
        $usedIps = [];
        foreach ($rows as $row) {
            if ($original !== null && leases_equal($row, $original)) {
                continue;
            }
            $usedIps['i:' . (string)($row['ip'] ?? '')] = true;
        }
        $octets = explode('.', $ip);
        $a = (int)$octets[0];
        $b = (int)$octets[1];
        $c = (int)$octets[2];
        for ($d = 2; $d <= 254; $d++) {
            $candidate = $a . '.' . $b . '.' . $c . '.' . $d;
            if (!isset($usedIps['i:' . $candidate])) {
                $freeIp = $candidate;
                break;
            }
        }
    }

    $freeName = null;
    if ($nameConflict !== null) {
        $usedNames = [];
        foreach ($rows as $row) {
            if ($original !== null && leases_equal($row, $original)) {
                continue;
            }
            $usedNames['n:' . leases_lower((string)($row['name'] ?? ''))] = true;
        }
        for ($i = 2; $i <= 999; $i++) {
            $candidate = $nameTrim . '-' . $i;
            if (!isset($usedNames['n:' . leases_lower($candidate)])) {
                $freeName = $candidate;
                break;
            }
        }
    }

    $target = $ipConflict ?? $nameConflict ?? $macConflict ?? $exists;

    return [
        'network' => $network,
        'rows' => $rows,
        'name' => $nameTrim,
        'mac' => $draftMac,
        'ip' => $ip,
        'ip_conflict' => $ipConflict,
        'name_conflict' => $nameConflict,
        'mac_conflict' => $macConflict,
        'exists' => $exists,
        'free_ip' => $freeIp,
        'free_name' => $freeName,
        'target' => $target,
    ];
}

function leases_draft_lease_check(array $draft): array
{
    $name = trim((string)($draft['name'] ?? ''));
    $mac = (string)($draft['mac'] ?? '');
    if ($name === '') {
        return ['lease' => null, 'error' => 'Hostnamen eingeben.'];
    }
    if (!leases_valid_mac($mac)) {
        return ['lease' => null, 'error' => 'Ungültige dynamische MAC-Adresse.'];
    }
    $ip = leases_canonical_ipv4(trim((string)($draft['ip'] ?? '')));
    if ($ip === null) {
        return ['lease' => null, 'error' => 'Gültige IPv4-Adresse eingeben.'];
    }
    return ['lease' => ['name' => $name, 'ip' => $ip, 'mac' => $mac], 'error' => ''];
}

function leases_move_prepare_failure(string $error): array
{
    return ['ok' => false, 'path' => '', 'body' => [], 'description' => '', 'error' => $error];
}

function leases_move_prepare(array $draft, string $action, array $snapshot, array $vlans, ?array $original = null): array
{
    $network = (int)($draft['network'] ?? 0);
    $vlan = is_array($vlans[$network] ?? null) ? $vlans[$network] : [];
    $iface = (string)($vlan['iface'] ?? '');
    $label = (string)($vlan['label'] ?? '');

    if ($action === 'delete') {
        if ($original === null) {
            return leases_move_prepare_failure('Keine Lease-Auswahl.');
        }
        $found = leases_find_original($snapshot, $network, $original);
        if ($found === null || $iface === '' || !leases_valid_mac((string)($found['mac'] ?? ''))) {
            return leases_move_prepare_failure('Das ausgewählte statische Lease hat sich geändert oder gehört zu einer anderen Schnittstelle.');
        }
        $description = 'Gelöscht ' . leases_label($found) . ' · ' . (string)($found['ip'] ?? '') . ' · ' . (string)($found['mac'] ?? '') . ' auf ' . $label;
        return [
            'ok' => true,
            'path' => 'del_static_lease',
            'body' => [
                'if' => $iface,
                'ip' => (string)($found['ip'] ?? ''),
                'mac' => leases_body_mac((string)$found['mac']),
            ],
            'description' => $description,
            'error' => '',
        ];
    }

    $checked = leases_draft_lease_check($draft);
    if ($checked['error'] !== '') {
        return leases_move_prepare_failure($checked['error']);
    }
    $lease = $checked['lease'];
    $data = leases_review_data($draft, $snapshot, $original);
    $network = $data['network'];
    $vlan = is_array($vlans[$network] ?? null) ? $vlans[$network] : [];
    $iface = (string)($vlan['iface'] ?? '');
    $label = (string)($vlan['label'] ?? '');

    if ($action === 'add') {
        if ($data['target'] !== null) {
            return leases_move_prepare_failure('Für dieses Lease existiert bereits ein statisches Lease. Aktuelle Werte prüfen.');
        }
        $path = 'add_static_lease';
        $verb = 'Hinzugefügt';
        $old = null;
    } elseif ($action === 'update') {
        if ($original !== null) {
            $found = leases_find_original($snapshot, $network, $original);
            if ($found === null || !leases_valid_mac((string)($found['mac'] ?? ''))) {
                return leases_move_prepare_failure('Das ausgewählte statische Lease hat sich geändert oder gehört zu einer anderen Schnittstelle.');
            }
            if ($data['ip_conflict'] !== null || $data['name_conflict'] !== null || $data['mac_conflict'] !== null || $data['exists'] !== null) {
                return leases_move_prepare_failure('Ein anderes statisches Lease verwendet einen ausgewählten Wert.');
            }
            $old = $found;
            $path = 'update_static_lease';
            $verb = 'Aktualisiert';
        } else {
            $updateIp = (bool)($draft['update_ip'] ?? false);
            $updateMac = (bool)($draft['update_mac'] ?? false);
            if (!$updateIp && !$updateMac) {
                return leases_move_prepare_failure('IP oder MAC zum Aktualisieren auswählen.');
            }
            $old = $data['target'];
            $inManaged = false;
            $managed = $snapshot['managed'][$network] ?? [];
            if ($old !== null && is_array($managed)) {
                foreach ($managed as $row) {
                    if (is_array($row) && leases_equal($row, $old)) {
                        $inManaged = true;
                        break;
                    }
                }
            }
            if ($old === null || !$inManaged || !leases_valid_mac((string)($old['mac'] ?? ''))) {
                return leases_move_prepare_failure('Das ausgewählte statische Lease hat sich geändert oder gehört zu einer anderen Schnittstelle.');
            }
            $oldIp = (string)($old['ip'] ?? '');
            $oldMac = (string)($old['mac'] ?? '');
            $lease['name'] = (string)($old['name'] ?? '');
            if (!$updateIp) {
                $lease['ip'] = $oldIp;
            }
            if (!$updateMac) {
                $lease['mac'] = $oldMac;
            }
            foreach ($data['rows'] as $row) {
                if (leases_equal($row, $old)) {
                    continue;
                }
                $rowIp = (string)($row['ip'] ?? '');
                $rowMac = (string)($row['mac'] ?? '');
                if (($lease['ip'] !== $oldIp && $rowIp === $lease['ip'])
                    || (!leases_same_mac($lease['mac'], $oldMac) && leases_same_mac($lease['mac'], $rowMac))) {
                    return leases_move_prepare_failure('Ein anderes statisches Lease verwendet einen ausgewählten Wert.');
                }
            }
            $path = 'update_static_lease';
            $verb = 'Aktualisiert';
        }
    } else {
        return leases_move_prepare_failure('Unbekannte Aktion.');
    }

    $body = [
        'if' => $iface,
        'hostname' => $lease['name'],
        'ip' => $lease['ip'],
        'mac' => $lease['mac'],
    ];
    if ($old !== null) {
        $body['oldmac'] = (string)($old['mac'] ?? '');
    }
    $description = $verb . ' ' . $lease['name'] . ' · ' . $lease['ip'] . ' · ' . $lease['mac'] . ' auf ' . $label;
    return [
        'ok' => true,
        'path' => $path,
        'body' => $body,
        'description' => $description,
        'error' => '',
    ];
}

function leases_move_review(array $draft, array $snapshot, array $vlans): array
{
    $original = null;
    if (isset($draft['original']) && is_array($draft['original'])) {
        $original = [
            'name' => (string)($draft['original']['name'] ?? ''),
            'ip' => (string)($draft['original']['ip'] ?? ''),
            'mac' => (string)($draft['original']['mac'] ?? ''),
        ];
    }
    $data = leases_review_data($draft, $snapshot, $original);
    $network = $data['network'];
    $target = $data['target'];

    $targetOnNetwork = false;
    if ($target !== null) {
        $managed = $snapshot['managed'][$network] ?? [];
        if (is_array($managed)) {
            foreach ($managed as $row) {
                if (is_array($row) && leases_equal($row, $target)) {
                    $targetOnNetwork = true;
                    break;
                }
            }
        }
    }

    $checked = leases_draft_lease_check($draft);
    $leaseValid = $checked['error'] === '';
    $leaseError = $checked['error'];

    $compact = static function (array $prepared): array {
        return [
            'ok' => (bool)$prepared['ok'],
            'description' => (string)$prepared['description'],
            'error' => (string)$prepared['error'],
        ];
    };

    $add = $compact(leases_move_prepare($draft, 'add', $snapshot, $vlans));
    if ($original !== null) {
        if (leases_find_original($snapshot, $network, $original) === null) {
            $update = [
                'ok' => false,
                'description' => '',
                'error' => 'Das ausgewählte statische Lease hat sich geändert oder gehört zu einer anderen Schnittstelle.',
            ];
        } else {
            $update = $compact(leases_move_prepare($draft, 'update', $snapshot, $vlans, $original));
        }
    } elseif ($targetOnNetwork) {
        $update = $compact(leases_move_prepare($draft, 'update', $snapshot, $vlans));
    } else {
        $update = [
            'ok' => false,
            'description' => '',
            'error' => 'Das ausgewählte statische Lease hat sich geändert oder gehört zu einer anderen Schnittstelle.',
        ];
    }

    return [
        'ip' => $data['ip_conflict'],
        'name' => $data['name_conflict'],
        'mac' => $data['mac_conflict'],
        'exists' => $data['exists'],
        'free_ip' => $data['free_ip'],
        'free_name' => $data['free_name'],
        'target' => $target,
        'target_on_network' => $targetOnNetwork,
        'lease_valid' => $leaseValid,
        'lease_error' => $leaseError,
        'add' => $add,
        'update' => $update,
    ];
}

// ---------------------------------------------------------------------------
// Batch changes / reservations
// ---------------------------------------------------------------------------

function leases_describe(string $verb, array $lease, ?array $old): string
{
    if (($verb === 'update' || $verb === 'iserv_update') && $old !== null) {
        return ($verb === 'update' ? 'Aktualisieren ' : 'In IServ aktualisieren ') . leases_label($old) . ' · ' . (string)($old['ip'] ?? '') . ' · ' . (string)($old['mac'] ?? '')
            . ' → ' . leases_label($lease) . ' · ' . (string)($lease['ip'] ?? '') . ' · ' . (string)($lease['mac'] ?? '');
    }
    if ($verb === 'delete') {
        $prefix = 'Löschen';
    } elseif ($verb === 'add') {
        $prefix = 'Hinzufügen';
    } elseif ($verb === 'iserv_add') {
        $prefix = 'In IServ anlegen';
    } else {
        $prefix = 'Aktualisieren';
    }
    return $prefix . ' ' . leases_label($lease) . ' · ' . (string)($lease['ip'] ?? '') . ' · ' . (string)($lease['mac'] ?? '');
}

function leases_batch_choices(array $entries): array
{
    $choices = [];
    $nextId = 0;
    foreach ($entries as $entry) {
        if (!is_array($entry)) {
            continue;
        }
        $status = (string)($entry['status'] ?? '');
        $lease = is_array($entry['lease'] ?? null) ? $entry['lease'] : ['name' => '', 'ip' => '', 'mac' => ''];
        $matches = is_array($entry['matches'] ?? null) ? array_values($entry['matches']) : [];

        if ($status === 'missing') {
            $verb = 'delete';
            $old = null;
            $blockers = [];
            $selected = false;
        } elseif ($status === 'added') {
            $verb = 'add';
            $old = null;
            $blockers = [];
            $selected = true;
        } elseif ($status === 'conflict') {
            if ($matches === []) {
                continue;
            }
            $verb = 'update';
            $old = $matches[0];
            $blockers = array_slice($matches, 1);
            $selected = $blockers === [];
        } else {
            continue;
        }
        $blocked = $blockers !== [];
        $choices[] = [
            'id' => $nextId++,
            'verb' => $verb,
            'lease' => $lease,
            'old' => $old,
            'blockers' => $blockers,
            'selected' => $selected,
            'blocked' => $blocked,
            'description' => leases_describe($verb, $lease, $old),
        ];
    }
    return $choices;
}

/**
 * IServ choices: create TFK-only devices (status "missing") that IServ does not know, and update IServ
 * devices that differ from their TFK reservation. A device is matched by MAC, else by the single other
 * device sharing its name or IP (replaced network card). Never preselected.
 */
function leases_iserv_choices(array $entries, array $existing, array $iservRows, int $nextId): array
{
    $byMac = static function (array $rows): array {
        $out = [];
        foreach ($rows as $row) {
            $mac = leases_body_mac((string)($row['mac'] ?? ''));
            if ($mac !== '') {
                $out[$mac][] = $row;
            }
        }
        return $out;
    };
    $iserv = $byMac($iservRows);
    $tfk = $byMac($existing);
    foreach (array_diff_key($tfk, $iserv) as $mac => $rows) {
        $name = (string)($rows[0]['name'] ?? '');
        $ip = (string)($rows[0]['ip'] ?? '');
        $hits = array_values(array_filter($iservRows, static fn (array $r): bool =>
            ($name !== '' && strcasecmp($name, (string)$r['name']) === 0) || $ip === (string)$r['ip']));
        $old = count($hits) === 1 ? leases_body_mac((string)($hits[0]['mac'] ?? '')) : '';
        if ($old !== '' && !isset($tfk[$old])) {
            $iserv[$mac] = [$hits[0]];
        }
    }
    $choices = [];
    $add = static function (string $verb, array $lease, ?array $old) use (&$choices, &$nextId): void {
        $choices[] = [
            'id' => $nextId++,
            'verb' => $verb,
            'lease' => $lease,
            'old' => $old,
            'blockers' => [],
            'selected' => false,
            'blocked' => false,
            'description' => leases_describe($verb, $lease, $old),
        ];
    };
    foreach ($entries as $entry) {
        $lease = $entry['lease'] ?? null;
        if (($entry['status'] ?? '') === 'missing' && is_array($lease)
            && !isset($iserv[leases_body_mac((string)($lease['mac'] ?? ''))])) {
            $add('iserv_add', $lease, null);
        }
    }
    foreach ($tfk as $mac => $rows) {
        if (count($rows) !== 1 || !isset($iserv[$mac])) {
            continue; // several reservations for one MAC: no single truth to copy
        }
        $old = $iserv[$mac][0];
        $lease = $rows[0];
        if ((string)($lease['name'] ?? '') === '') {
            $lease['name'] = (string)$old['name'];
        }
        if (strcasecmp((string)$lease['name'], (string)$old['name']) !== 0
            || (string)($lease['ip'] ?? '') !== (string)$old['ip']
            || leases_body_mac((string)$old['mac']) !== $mac) {
            $add('iserv_update', $lease, $old);
        }
    }
    return $choices;
}

function leases_batch_ops(array $choices, array $selectedIds): array
{
    $chosen = [];
    foreach ($choices as $choice) {
        if (!is_array($choice)) {
            continue;
        }
        $id = (int)($choice['id'] ?? -1);
        if (in_array($id, $selectedIds, true)) {
            $chosen[] = $choice;
        }
    }

    $ops = [];
    foreach ($chosen as $choice) {
        $verb = (string)($choice['verb'] ?? '');
        if (($verb === 'iserv_add' || $verb === 'iserv_update') && is_array($choice['lease'] ?? null)) {
            $ops[] = ['verb' => $verb, 'lease' => $choice['lease'], 'old' => $choice['old'] ?? null];
        }
    }
    $deleted = [];
    foreach ($chosen as $choice) {
        $verb = (string)($choice['verb'] ?? '');
        $rows = [];
        if ($verb === 'delete' && is_array($choice['lease'] ?? null)) {
            $rows[] = $choice['lease'];
        }
        foreach (($choice['blockers'] ?? []) as $blocker) {
            if (is_array($blocker)) {
                $rows[] = $blocker;
            }
        }
        foreach ($rows as $row) {
            $key = leases_row_key($row);
            if (isset($deleted[$key])) {
                continue;
            }
            $deleted[$key] = true;
            $ops[] = ['verb' => 'delete', 'lease' => $row, 'old' => null];
        }
    }

    foreach (['update', 'add'] as $kind) {
        foreach ($chosen as $choice) {
            if ((string)($choice['verb'] ?? '') === $kind) {
                $ops[] = [
                    'verb' => $kind,
                    'lease' => $choice['lease'],
                    'old' => $kind === 'update' ? ($choice['old'] ?? null) : null,
                ];
            }
        }
    }
    return $ops;
}

function leases_op_description(array $op): string
{
    $verb = (string)($op['verb'] ?? '');
    $lease = is_array($op['lease'] ?? null) ? $op['lease'] : ['name' => '', 'ip' => '', 'mac' => ''];
    $old = is_array($op['old'] ?? null) ? $op['old'] : null;
    return leases_describe($verb, $lease, $old);
}

function leases_body_mac(string $mac): string
{
    return strtolower(str_replace('-', ':', $mac));
}

function leases_batch_change(array $op, int $network, array $vlans): array
{
    $verb = (string)($op['verb'] ?? '');
    $lease = is_array($op['lease'] ?? null) ? $op['lease'] : ['name' => '', 'ip' => '', 'mac' => ''];
    $vlan = is_array($vlans[$network] ?? null) ? $vlans[$network] : [];
    $iface = (string)($vlan['iface'] ?? '');
    $ip = (string)($lease['ip'] ?? '');
    $mac = leases_body_mac((string)($lease['mac'] ?? ''));

    if ($verb === 'delete') {
        $path = 'del_static_lease';
        $body = ['if' => $iface, 'ip' => $ip, 'mac' => $mac];
    } elseif ($verb === 'update') {
        $old = is_array($op['old'] ?? null) ? $op['old'] : ['mac' => ''];
        $path = 'update_static_lease';
        $body = [
            'if' => $iface,
            'ip' => $ip,
            'mac' => $mac,
            'hostname' => (string)($lease['name'] ?? ''),
            'oldmac' => leases_body_mac((string)($old['mac'] ?? '')),
        ];
    } else {
        $path = 'add_static_lease';
        $body = [
            'if' => $iface,
            'ip' => $ip,
            'mac' => $mac,
            'hostname' => (string)($lease['name'] ?? ''),
        ];
    }
    return ['path' => $path, 'body' => $body, 'description' => leases_op_description($op)];
}

function leases_row_key(array $lease): string
{
    $name = (string)($lease['name'] ?? '');
    $ip = (string)($lease['ip'] ?? '');
    $mac = (string)($lease['mac'] ?? '');
    return strlen($name) . ':' . $name . ':' . strlen($ip) . ':' . $ip . ':' . strlen($mac) . ':' . $mac;
}

function leases_reservation_keys(array $lease): array
{
    $name = (string)($lease['name'] ?? '');
    $mac = (string)($lease['mac'] ?? '');
    $ip = (string)($lease['ip'] ?? '');
    $nameKey = $name === ''
        ? 'nameless:' . strtoupper($mac)
        : 'name:' . leases_lower($name);
    return [
        $nameKey,
        'mac:' . strtoupper(str_replace('-', ':', $mac)),
        'ip:' . $ip,
    ];
}

function leases_reservations_state(array $rows): array
{
    $state = ['rows' => [], 'keys' => []];
    foreach ($rows as $row) {
        if (is_array($row)) {
            $state = leases_reservations_insert($state, $row);
        }
    }
    return $state;
}

function leases_reservations_insert(array $state, array $lease): array
{
    $key = leases_row_key($lease);
    if (isset($state['rows'][$key])) {
        return $state;
    }
    $state['rows'][$key] = true;
    foreach (leases_reservation_keys($lease) as $reservationKey) {
        $state['keys'][$reservationKey] = (int)($state['keys'][$reservationKey] ?? 0) + 1;
    }
    return $state;
}

function leases_op_old(array $op): ?array
{
    $verb = (string)($op['verb'] ?? '');
    if ($verb === 'delete') {
        $lease = $op['lease'] ?? null;
        return is_array($lease) ? $lease : null;
    }
    if ($verb === 'update') {
        $old = $op['old'] ?? null;
        return is_array($old) ? $old : null;
    }
    return null;
}

function leases_reservations_check(array $state, array $op): ?string
{
    $rows = is_array($state['rows'] ?? null) ? $state['rows'] : [];
    $keys = is_array($state['keys'] ?? null) ? $state['keys'] : [];
    $verb = (string)($op['verb'] ?? '');
    if ($verb === 'iserv_add' || $verb === 'iserv_update') {
        return null;
    }
    $lease = is_array($op['lease'] ?? null) ? $op['lease'] : ['name' => '', 'ip' => '', 'mac' => ''];
    $old = leases_op_old($op);

    if ($old !== null) {
        if (!isset($rows[leases_row_key($old)])) {
            return 'Lease geändert: ' . leases_label($old) . ' · ' . (string)($old['ip'] ?? '')
                . '. Aktualisieren und erneut prüfen.';
        }
        $oldKeys = leases_reservation_keys($old);
        $macKey = $oldKeys[1];
        if (($keys[$macKey] ?? null) !== 1) {
            return 'Mehrere Leases verwenden ' . (string)($old['mac'] ?? '') . '.';
        }
    }
    if ($verb === 'delete') {
        return null;
    }

    $previous = $old !== null ? leases_reservation_keys($old) : null;
    foreach (leases_reservation_keys($lease) as $key) {
        $own = ($previous !== null && in_array($key, $previous, true)) ? 1 : 0;
        $count = (int)($keys[$key] ?? 0);
        if ($count > $own) {
            return leases_label($lease) . ' kollidiert mit vorhandenem ' . $key . '.';
        }
    }
    return null;
}

function leases_reservations_record(array $state, array $op): array
{
    $state = [
        'rows' => is_array($state['rows'] ?? null) ? $state['rows'] : [],
        'keys' => is_array($state['keys'] ?? null) ? $state['keys'] : [],
    ];
    $verb = (string)($op['verb'] ?? '');
    if ($verb === 'iserv_add' || $verb === 'iserv_update') {
        return $state;
    }
    $lease = is_array($op['lease'] ?? null) ? $op['lease'] : ['name' => '', 'ip' => '', 'mac' => ''];
    $old = leases_op_old($op);

    if ($old !== null) {
        $oldKey = leases_row_key($old);
        if (isset($state['rows'][$oldKey])) {
            unset($state['rows'][$oldKey]);
            foreach (leases_reservation_keys($old) as $key) {
                if (isset($state['keys'][$key])) {
                    $state['keys'][$key] = (int)$state['keys'][$key] - 1;
                }
            }
        }
    }
    if ($verb !== 'delete') {
        $state = leases_reservations_insert($state, $lease);
    }
    return $state;
}

function leases_batch_validate(array $ops, array $currentRows): ?string
{
    // Updating IServ from a reservation that the same batch changes or removes would copy stale data.
    $iservMacs = [];
    foreach ($ops as $op) {
        if (($op['verb'] ?? '') === 'iserv_update') {
            $iservMacs[leases_body_mac((string)$op['lease']['mac'])] = true;
        }
    }
    foreach ($ops as $op) {
        $verb = (string)($op['verb'] ?? '');
        $row = $verb === 'update' ? ($op['old'] ?? null) : ($verb === 'delete' ? ($op['lease'] ?? null) : null);
        if (is_array($row) && isset($iservMacs[leases_body_mac((string)($row['mac'] ?? ''))])) {
            return leases_label($row) . ': TFK und IServ nicht im selben Stapel ändern. Nur eine Richtung auswählen.';
        }
    }
    $state = leases_reservations_state($currentRows);
    foreach ($ops as $op) {
        if (!is_array($op)) {
            continue;
        }
        $error = leases_reservations_check($state, $op);
        if ($error !== null) {
            return $error;
        }
        $state = leases_reservations_record($state, $op);
    }
    return null;
}

// ---------------------------------------------------------------------------
// Pools
// ---------------------------------------------------------------------------

function pools_parse_range(string $start, string $end): ?array
{
    $startCanonical = leases_canonical_ipv4(trim($start));
    $endCanonical = leases_canonical_ipv4(trim($end));
    if ($startCanonical === null || $endCanonical === null) {
        return null;
    }
    $first = leases_ipv4_long($startCanonical);
    $last = leases_ipv4_long($endCanonical);
    if ($first > $last) {
        return null;
    }
    return ['start' => $startCanonical, 'end' => $endCanonical, 'first' => $first, 'last' => $last];
}

function pools_usage(array $range, array $statics, array $dynamic): array
{
    $first = (int)($range['first'] ?? 0);
    $last = (int)($range['last'] ?? 0);

    $reserved = [];
    foreach ($statics as $static) {
        if (!is_array($static)) {
            continue;
        }
        $n = leases_ipv4_to_long((string)($static['ip'] ?? ''));
        if ($n === null || $n < $first || $n > $last) {
            continue;
        }
        $reserved[$n] = (string)($static['mac'] ?? '');
    }

    $used = [];
    foreach ($reserved as $n => $_) {
        $used[$n] = true;
    }
    $dynamicCount = 0;
    $clashes = 0;
    foreach ($dynamic as $row) {
        if (!is_array($row)) {
            continue;
        }
        $status = strtolower(trim((string)($row['status'] ?? '')));
        if (in_array($status, ['free', 'expired', 'released', 'reset', 'backup'], true)) {
            continue;
        }
        $n = leases_ipv4_to_long((string)($row['ip'] ?? ''));
        if ($n === null || $n < $first || $n > $last) {
            continue;
        }
        $dynamicCount++;
        if (array_key_exists($n, $reserved) && strcasecmp($reserved[$n], (string)($row['mac'] ?? '')) !== 0) {
            $clashes++;
        }
        $used[$n] = true;
    }

    $capacity = $last - $first + 1;
    if ($capacity < 0) {
        $capacity = 0;
    }
    $usedCount = count($used);
    $percent = $capacity > 0 ? intdiv($usedCount * 100, $capacity) : 0;
    if ($percent >= 95) {
        $level = 'danger';
    } elseif ($percent >= 85) {
        $level = 'warning';
    } else {
        $level = 'success';
    }
    return [
        'used' => $usedCount,
        'capacity' => $capacity,
        'statics' => count($reserved),
        'dynamic' => $dynamicCount,
        'clashes' => $clashes,
        'percent' => $percent,
        'level' => $level,
    ];
}

function pools_normalize_state(array $state, array $vlans): array
{
    $since = (string)($state['since'] ?? '');
    $inputPools = is_array($state['pools'] ?? null) ? $state['pools'] : [];
    $pools = [];
    foreach (array_values($vlans) as $i => $_) {
        $pool = isset($inputPools[$i]) && is_array($inputPools[$i]) ? $inputPools[$i] : [];
        $pools[] = [
            'start' => (string)($pool['start'] ?? ''),
            'end' => (string)($pool['end'] ?? ''),
            'peak' => max(0, (int)($pool['peak'] ?? 0)),
            'peak_at' => (string)($pool['peak_at'] ?? ''),
            'logged' => is_array($pool['logged'] ?? null) ? $pool['logged'] : null,
        ];
    }
    return ['since' => $since, 'pools' => $pools];
}

function pools_load(?array $saved, array $vlans): array
{
    $state = ['since' => '', 'pools' => []];
    if ($saved !== null) {
        $state['since'] = (string)($saved['since'] ?? '');
        $rows = is_array($saved['pools'] ?? null) ? $saved['pools'] : [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                $row = [];
            }
            $state['pools'][] = [
                'start' => (string)($row['start'] ?? ''),
                'end' => (string)($row['end'] ?? ''),
                'peak' => max(0, (int)($row['peak'] ?? 0)),
                'peak_at' => (string)($row['peak_at'] ?? ''),
                'logged' => is_array($row['logged'] ?? null) ? $row['logged'] : null,
            ];
        }
    }
    return pools_normalize_state($state, $vlans);
}

function pools_persist_payload(array $state): array
{
    $rows = [];
    foreach ((is_array($state['pools'] ?? null) ? $state['pools'] : []) as $pool) {
        if (!is_array($pool)) {
            $pool = [];
        }
        $rows[] = [
            'start' => (string)($pool['start'] ?? ''),
            'end' => (string)($pool['end'] ?? ''),
            'peak' => max(0, (int)($pool['peak'] ?? 0)),
            'peak_at' => (string)($pool['peak_at'] ?? ''),
            'logged' => is_array($pool['logged'] ?? null) ? $pool['logged'] : null,
        ];
    }
    return ['since' => (string)($state['since'] ?? ''), 'pools' => $rows];
}

function pools_usage_equal(?array $a, ?array $b): bool
{
    if ($a === null || $b === null) {
        return $a === null && $b === null;
    }
    foreach (['used', 'capacity', 'statics', 'dynamic', 'clashes'] as $field) {
        if (!array_key_exists($field, $a) || !array_key_exists($field, $b)) {
            return false;
        }
        if ((int)$a[$field] !== (int)$b[$field]) {
            return false;
        }
    }
    return true;
}

function pools_update(array $state, array $staticsByVlan, array $dynamic, array $vlans, string $now): array
{
    $vlanList = array_values($vlans);
    $state = pools_normalize_state($state, $vlanList);
    $usage = [];
    $lines = [];
    $changed = false;

    foreach ($vlanList as $i => $vlan) {
        $vlan = is_array($vlan) ? $vlan : [];
        $label = (string)($vlan['label'] ?? '');
        $pool = $state['pools'][$i];
        $statics = $staticsByVlan[$i] ?? [];
        if (!is_array($statics)) {
            $statics = [];
        }
        $rows = [];
        foreach ($dynamic as $d) {
            if (is_array($d) && (string)($d['iface'] ?? '') === $label) {
                $rows[] = $d;
            }
        }
        $parsed = pools_parse_range((string)$pool['start'], (string)$pool['end']);
        $u = $parsed !== null ? pools_usage($parsed, $statics, $rows) : null;
        $usage[$i] = $u;
        if ($u === null) {
            continue;
        }
        $peak = (int)$pool['peak'];
        $peakAt = (string)$pool['peak_at'];
        if ($u['used'] > $peak || ($peakAt === '' && $u['used'] === $peak)) {
            $state['pools'][$i]['peak'] = $u['used'];
            $state['pools'][$i]['peak_at'] = $now;
            $changed = true;
        }
        if (!pools_usage_equal($state['pools'][$i]['logged'], $u)) {
            $state['pools'][$i]['logged'] = $u;
            $lines[] = $now . ';' . $label . ';' . $u['used'] . ';' . $u['capacity'] . ';'
                . $u['statics'] . ';' . $u['dynamic'] . ';' . $u['clashes'];
            $changed = true;
        }
    }

    if ($lines !== [] && $state['since'] === '') {
        $state['since'] = $now;
        $changed = true;
    }
    return ['state' => $state, 'usage' => $usage, 'lines' => $lines, 'changed' => $changed];
}

function pools_save_ranges(array $state, array $ranges, array $vlans): array
{
    $vlanList = array_values($vlans);
    $rangeList = array_values($ranges);
    $trimmed = [];
    foreach ($vlanList as $i => $vlan) {
        $vlan = is_array($vlan) ? $vlan : [];
        $entry = $rangeList[$i] ?? [];
        if (!is_array($entry)) {
            $entry = [];
        }
        $start = trim((string)($entry['start'] ?? ''));
        $end = trim((string)($entry['end'] ?? ''));
        if (!($start === '' && $end === '') && pools_parse_range($start, $end) === null) {
            return [
                'ok' => false,
                'error' => 'IPv4-Bereich für ' . (string)($vlan['label'] ?? '') . ' prüfen.',
                'state' => $state,
            ];
        }
        $trimmed[$i] = [$start, $end];
    }

    $oldPools = is_array($state['pools'] ?? null) ? $state['pools'] : [];
    $pools = [];
    foreach ($vlanList as $i => $_) {
        $old = isset($oldPools[$i]) && is_array($oldPools[$i]) ? $oldPools[$i] : [];
        $oldStart = (string)($old['start'] ?? '');
        $oldEnd = (string)($old['end'] ?? '');
        [$start, $end] = $trimmed[$i];
        if ($oldStart !== $start || $oldEnd !== $end) {
            $pools[] = ['start' => $start, 'end' => $end, 'peak' => 0, 'peak_at' => '', 'logged' => null];
        } else {
            $pools[] = [
                'start' => $start,
                'end' => $end,
                'peak' => max(0, (int)($old['peak'] ?? 0)),
                'peak_at' => (string)($old['peak_at'] ?? ''),
                'logged' => null,
            ];
        }
    }
    $newState = ['since' => (string)($state['since'] ?? ''), 'pools' => $pools];
    return ['ok' => true, 'error' => '', 'state' => $newState];
}

function pools_public(array $state, array $vlans, array $usage): array
{
    $vlanList = array_values($vlans);
    $state = pools_normalize_state($state, $vlanList);
    $items = [];
    foreach ($vlanList as $i => $vlan) {
        $vlan = is_array($vlan) ? $vlan : [];
        $pool = $state['pools'][$i];
        $u = isset($usage[$i]) && is_array($usage[$i]) ? $usage[$i] : null;
        $items[] = [
            'index' => $i,
            'label' => (string)($vlan['label'] ?? ''),
            'iface' => (string)($vlan['iface'] ?? ''),
            'start' => $pool['start'],
            'end' => $pool['end'],
            'peak' => $pool['peak'],
            'peak_at' => $pool['peak_at'],
            'usage' => $u,
        ];
    }
    return ['since' => $state['since'], 'message' => '', 'items' => $items];
}

function pools_usage_header(): string
{
    return "Time;Network;Used;Capacity;Static;Dynamic;StaticHandedOutAsDynamic\n";
}
