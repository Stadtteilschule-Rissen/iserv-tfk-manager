<?php
declare(strict_types=1);

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

function leases_test_lease(string $name, string $ip, string $mac): array
{
    return ['name' => $name, 'ip' => $ip, 'mac' => $mac];
}

function leases_test_vlans(): array
{
    return [
        ['label' => 'Grünes Netz', 'iface' => 'lan', 'aliases' => ['lan', 'Gruen']],
        ['label' => 'BYOD', 'iface' => 'opt4', 'aliases' => ['opt4']],
        ['label' => 'Peripherie', 'iface' => 'opt10', 'aliases' => []],
    ];
}

function leases_test_snapshot(array $managed, array $other = []): array
{
    return ['managed' => $managed, 'other' => $other];
}

function leases_test_draft(
    int $network = 0,
    string $name = 'Tablet',
    string $ip = '10.7.1.7',
    string $mac = '02:11:22:33:44:55',
    bool $updateIp = true,
    bool $updateMac = true
): array {
    return [
        'network' => $network,
        'name' => $name,
        'ip' => $ip,
        'mac' => $mac,
        'update_ip' => $updateIp,
        'update_mac' => $updateMac,
    ];
}

function leases_test_dynamic(string $ip, string $mac, string $status, string $iface = 'BYOD'): array
{
    return [
        'iface' => $iface,
        'ip' => $ip,
        'mac' => $mac,
        'name' => '',
        'start' => '',
        'end' => '',
        'status' => $status,
        'online' => true,
    ];
}

// ---------------------------------------------------------------------------
// CSV / inventory
// ---------------------------------------------------------------------------

function leases_test_csv_parsing(): void
{
    $r = leases_parse_csv("Geraet;IP-Adresse;MAC\n\"Desk;1\";10.0.0.1;00-11-22-33-44-55");
    assert($r === [
        'rows' => [['name' => 'Desk;1', 'ip' => '10.0.0.1', 'mac' => '00:11:22:33:44:55']],
        'ignored' => [],
    ]);

    $csv = "\xEF\xBB\xBF MAC-Adresse ; IPAdresse ; Name ; Kommentar\r\n"
        . "\"aa-bb-cc-dd-ee-ff\";10.0.0.2;\"Mehr;\nZeile\";egal\r\n"
        . "00:11:22:33:44:55; 10.0.0.3 ; \"  Trim Name  \"\r\n";
    $r = leases_parse_csv($csv);
    assert(count($r['rows']) === 2);
    assert($r['rows'][0] === ['name' => "Mehr;\nZeile", 'ip' => '10.0.0.2', 'mac' => 'AA:BB:CC:DD:EE:FF']);
    assert($r['rows'][1] === ['name' => 'Trim Name', 'ip' => '10.0.0.3', 'mac' => '00:11:22:33:44:55']);
    assert($r['ignored'] === []);

    $csvQuotedNewline = "Name;IP;MAC\n\"multi\nline\";10.0.0.1;AA:BB:CC:DD:EE:FF\nbad;;AA:BB:CC:DD:EE:FF\n";
    $r2 = leases_parse_csv($csvQuotedNewline);
    assert($r2['rows'] === [['name' => "multi\nline", 'ip' => '10.0.0.1', 'mac' => 'AA:BB:CC:DD:EE:FF']]);
    assert($r2['ignored'] === ['Zeile 4: Fehlende Felder: IP  (bad;;AA:BB:CC:DD:EE:FF)']);

    foreach ([
        ['Name', 'IP', 'MAC'],
        ['Geraet', 'IP-Adresse', 'MACAdresse'],
        ['Name', 'IPAdresse', 'MAC-Adresse'],
    ] as $hdr) {
        $text = $hdr[0] . ';' . $hdr[1] . ';' . $hdr[2] . "\npc;10.0.0.5;aa-bb-cc-dd-ee-ff";
        $parsed = leases_parse_csv($text);
        assert($parsed['rows'] === [['name' => 'pc', 'ip' => '10.0.0.5', 'mac' => 'AA:BB:CC:DD:EE:FF']]);
    }

    assert(leases_parse_csv("Name;IP;MAC\n") === ['rows' => [], 'ignored' => []]);

    $mixed = "Name;IP;MAC\n"
        . "pc;;AA:BB:CC:DD:EE:FF\n"
        . ";10.0.0.5;AA:BB:CC:DD:EE:FF\n"
        . "pc4;10.0.0.6;aa-bb\n"
        . "pc5;999.1.2.3;AA:BB:CC:DD:EE:FF\n"
        . ";10.0.0.7;\n"
        . "pc7; 10.0.0.8 ; aa-bb-cc-dd-ee-ff ; extra\n";
    $r = leases_parse_csv($mixed);
    assert($r['rows'] === [['name' => 'pc7', 'ip' => '10.0.0.8', 'mac' => 'AA:BB:CC:DD:EE:FF']]);
    assert($r['ignored'] === [
        'Zeile 2: Fehlende Felder: IP  (pc;;AA:BB:CC:DD:EE:FF)',
        'Zeile 3: Fehlende Felder: Name  (;10.0.0.5;AA:BB:CC:DD:EE:FF)',
        'Zeile 4: Ungültige MAC AA:BB  (pc4;10.0.0.6;aa-bb)',
        'Zeile 5: Ungültige IP 999.1.2.3  (pc5;999.1.2.3;AA:BB:CC:DD:EE:FF)',
        'Zeile 6: Fehlende Felder: Name, MAC  (;10.0.0.7;)',
    ]);

    foreach ([
        ["IP;MAC\n1.2.3.4;AA:BB:CC:DD:EE:FF", 'Fehlende Spalte: Name'],
        ["Name;MAC\npc;AA:BB:CC:DD:EE:FF", 'Fehlende Spalte: IP'],
        ["Name;IP\npc;10.0.0.1", 'Fehlende Spalte: MAC'],
        ['', 'Fehlende Spalte: Name'],
    ] as [$csvText, $message]) {
        $thrown = false;
        try {
            leases_parse_csv($csvText);
        } catch (RuntimeException $e) {
            $thrown = true;
            assert($e->getMessage() === $message, 'Meldung: ' . $e->getMessage());
        }
        assert($thrown, 'RuntimeException erwartet: ' . $message);
    }

    foreach ([
        "Name;IP;MAC\n\"pc;10.0.0.1;AA:BB:CC:DD:EE:FF",
        "Name;IP;MAC\n\"pc\"x;10.0.0.1;AA:BB:CC:DD:EE:FF",
    ] as $bad) {
        $thrown = false;
        try {
            leases_parse_csv($bad);
        } catch (RuntimeException $e) {
            $thrown = true;
        }
        assert($thrown, 'Fehlerhaftes CSV muss RuntimeException werfen.');
    }
}

function leases_test_normalize_and_helpers(): void
{
    assert(leases_valid_mac('AA:BB:CC:DD:EE:FF'));
    assert(leases_valid_mac('aa-bb-cc-dd-ee-ff'));
    assert(leases_valid_mac('02:11:22:33:44:55'));
    assert(!leases_valid_mac('AA:BB:CC:DD:EE'));
    assert(!leases_valid_mac('AA:BB:CC:DD:EE:FF:00'));
    assert(!leases_valid_mac('AA:BB:CC:DD:EE:GG'));
    assert(!leases_valid_mac('AA:BB:CC:DD:EE:FF '));
    assert(!leases_valid_mac('A:BB:CC:DD:EE:FF'));
    assert(!leases_valid_mac('AA:BB:CC:DD:EE:FFX'));
    assert(!leases_valid_mac(''));

    assert(leases_label(['name' => '', 'ip' => '10.0.0.1', 'mac' => 'AA']) === '(kein Hostname)');
    assert(leases_label(['name' => 'pc1', 'ip' => '10.0.0.1', 'mac' => 'AA']) === 'pc1');

    $res = leases_normalize_rows([
        ['name' => ' pc1 ', 'ip' => ' 10.0.0.1 ', 'mac' => 'aa-bb-cc-dd-ee-ff', 'line' => 5],
        ['name' => 'pc2', 'ip' => '10.0.0.2', 'mac' => null],
        ['name' => 'pc3', 'ip' => '010.0.0.3', 'mac' => 'AA:BB:CC:DD:EE:FF'],
        ['name' => 'pc4', 'ip' => '', 'mac' => 'AA:BB:CC:DD:EE:FF', 'line' => 9],
        ['name' => '', 'ip' => '', 'mac' => ''],
        ['name' => 'pc6', 'ip' => '1.2.3', 'mac' => 'AA-BB'],
    ]);
    assert($res['rows'] === [['name' => 'pc1', 'ip' => '10.0.0.1', 'mac' => 'AA:BB:CC:DD:EE:FF']]);
    assert($res['ignored'] === [
        'Zeile 2: Fehlende Felder: MAC  (pc2;10.0.0.2;)',
        'Zeile 3: Ungültige IP 010.0.0.3  (pc3;010.0.0.3;AA:BB:CC:DD:EE:FF)',
        'Zeile 9: Fehlende Felder: IP  (pc4;;AA:BB:CC:DD:EE:FF)',
        'Zeile 5: Fehlende Felder: Name, IP, MAC  (;;)',
        'Zeile 6: Ungültige MAC AA:BB  (pc6;1.2.3;AA-BB)',
    ]);
}

function leases_test_compare(): void
{
    $parsed = leases_parse_csv("Geraet;IP-Adresse;MAC\n\"Desk;1\";10.0.0.1;00-11-22-33-44-55");
    $cmp = leases_compare($parsed['rows'], [
        ['name' => 'Old', 'ip' => '10.0.0.1', 'mac' => '00:11:22:33:44:55'],
    ]);
    assert(count($cmp['entries']) === 1);
    assert($cmp['entries'][0]['status'] === 'conflict');
    assert($cmp['entries'][0]['matches'][0]['name'] === 'Old');
    assert($cmp['summary'] === [['status' => 'conflict', 'count' => 1]]);

    $e0 = leases_test_lease('alpha', '10.0.0.1', 'AA:00:00:00:00:01');
    $e1 = leases_test_lease('beta', '10.0.0.2', 'AA:00:00:00:00:02');
    $e2 = leases_test_lease('gamma', '10.0.0.2', 'AA:00:00:00:00:03');
    $e3 = leases_test_lease('gone', '10.0.0.4', 'AA:00:00:00:00:04');
    $e4 = leases_test_lease('missing-row', '10.0.1.4', 'EE:00:00:00:00:04');
    $existing = [$e0, $e1, $e2, $e3, $e4];

    $in1 = leases_test_lease('alpha', '10.0.0.1', 'AA:00:00:00:00:01');
    $in2 = leases_test_lease('new', '10.0.0.9', 'AA:00:00:00:00:09');
    $in3 = leases_test_lease('beta', '10.0.0.2', 'BB:00:00:00:00:99');
    $in4 = leases_test_lease('alpha', '10.0.1.60', 'CC:00:00:00:00:60');
    $in5 = leases_test_lease('otherName', '10.0.0.4', 'DD:00:00:00:00:05');

    $cmp = leases_compare([$in1, $in2, $in3, $in4, $in5], $existing);
    assert($cmp['entries'] === [
        ['lease' => $in1, 'status' => 'same', 'matches' => []],
        ['lease' => $in2, 'status' => 'added', 'matches' => []],
        ['lease' => $in3, 'status' => 'conflict', 'matches' => [$e1, $e2]],
        ['lease' => $in4, 'status' => 'duplicate', 'matches' => []],
        ['lease' => $in5, 'status' => 'conflict', 'matches' => [$e3]],
        ['lease' => $e4, 'status' => 'missing', 'matches' => []],
    ]);
    assert($cmp['summary'] === [
        ['status' => 'added', 'count' => 1],
        ['status' => 'conflict', 'count' => 2],
        ['status' => 'duplicate', 'count' => 1],
        ['status' => 'missing', 'count' => 1],
        ['status' => 'same', 'count' => 1],
    ]);

    $cmpEmpty = leases_compare([], [$e1]);
    assert($cmpEmpty['entries'] === [['lease' => $e1, 'status' => 'missing', 'matches' => []]]);
    assert($cmpEmpty['summary'] === [['status' => 'missing', 'count' => 1]]);
}

// ---------------------------------------------------------------------------
// Conversion
// ---------------------------------------------------------------------------

function leases_test_move_prepare(): void
{
    $vlans = leases_test_vlans();
    $empty = leases_test_snapshot([[], [], []]);

    foreach ($vlans as $n => $vlan) {
        $d = leases_test_draft($n);
        $s = $empty;
        $add = leases_move_prepare($d, 'add', $s, $vlans);
        assert(array_keys($add) === ['ok', 'path', 'body', 'description', 'error']);
        assert($add['ok'] === true && $add['error'] === '');
        assert($add['path'] === 'add_static_lease');
        assert($add['body'] === [
            'if' => $vlan['iface'],
            'hostname' => 'Tablet',
            'ip' => '10.7.1.7',
            'mac' => '02:11:22:33:44:55',
        ]);
        assert($add['description'] === 'Hinzugefügt Tablet · 10.7.1.7 · 02:11:22:33:44:55 auf ' . $vlan['label']);

        $old = ['name' => 'TABLET', 'ip' => '10.7.1.9', 'mac' => '02:09:08:07:06:05'];
        $managed = [[], [], []];
        $managed[$n][] = $old;
        $s = leases_test_snapshot($managed);
        assert(leases_move_prepare($d, 'add', $s, $vlans)['ok'] === false);

        foreach ([[true, false], [false, true], [true, true], [false, false]] as [$ip, $mac]) {
            $d['update_ip'] = $ip;
            $d['update_mac'] = $mac;
            $res = leases_move_prepare($d, 'update', $s, $vlans);
            if (!$ip && !$mac) {
                assert($res['ok'] === false);
                assert($res['error'] === 'IP oder MAC zum Aktualisieren auswählen.');
                assert($res['path'] === '' && $res['body'] === [] && $res['description'] === '');
                continue;
            }
            assert($res['ok'] === true && $res['error'] === '');
            assert($res['path'] === 'update_static_lease');
            assert($res['body']['hostname'] === 'TABLET');
            assert($res['body']['oldmac'] === '02:09:08:07:06:05');
            assert($res['body']['if'] === $vlan['iface']);
            assert($res['body']['mac'] === ($mac ? $d['mac'] : $old['mac']));
            assert($res['body']['ip'] === ($ip ? '10.7.1.7' : '10.7.1.9'));
            assert($res['description'] === 'Aktualisiert TABLET · ' . ($ip ? '10.7.1.7' : '10.7.1.9')
                . ' · ' . ($mac ? $d['mac'] : $old['mac']) . ' auf ' . $vlan['label']);
        }
    }
}

function leases_test_move_review(): void
{
    $vlans = leases_test_vlans();

    // Suggestions check all interfaces; update of target on another VLAN is rejected.
    $d = leases_test_draft(0);
    $old = ['name' => 'Tablet', 'ip' => '10.7.1.7', 'mac' => '00:00:00:00:00:01'];
    $used = ['name' => 'tablet-2', 'ip' => '10.7.1.2', 'mac' => '00:00:00:00:00:01'];
    $s = leases_test_snapshot([[], [$old], []], [$used]);
    $r = leases_move_review($d, $s, $vlans);
    assert(array_keys($r) === [
        'ip', 'name', 'mac', 'exists', 'free_ip', 'free_name',
        'target', 'target_on_network', 'lease_valid', 'lease_error', 'add', 'update',
    ]);
    assert(array_keys($r['add']) === ['ok', 'description', 'error']);
    assert(array_keys($r['update']) === ['ok', 'description', 'error']);
    assert($r['ip'] === $old && $r['name'] === $old && $r['mac'] === null && $r['exists'] === null);
    assert($r['free_ip'] === '10.7.1.3');
    assert($r['free_name'] === 'Tablet-3');
    assert($r['target'] === $old);
    assert($r['target_on_network'] === false);
    assert($r['lease_valid'] === true && $r['lease_error'] === '');
    assert($r['add'] === [
        'ok' => false,
        'description' => '',
        'error' => 'Für dieses Lease existiert bereits ein statisches Lease. Aktuelle Werte prüfen.',
    ]);
    assert($r['update'] === [
        'ok' => false,
        'description' => '',
        'error' => 'Das ausgewählte statische Lease hat sich geändert oder gehört zu einer anderen Schnittstelle.',
    ]);
    $staleError = 'Das ausgewählte statische Lease hat sich geändert oder gehört zu einer anderen Schnittstelle.';
    $p = leases_move_prepare($d, 'update', $s, $vlans);
    assert($p['ok'] === false && $p['error'] === $staleError);

    // Search order: own VLAN first, then other managed VLANs in order, then other.
    $own = ['name' => 'Own', 'ip' => '10.7.1.7', 'mac' => 'AA:00:00:00:00:01'];
    $v1 = ['name' => 'V1', 'ip' => '10.7.1.7', 'mac' => 'AA:00:00:00:00:02'];
    $oth = ['name' => 'Oth', 'ip' => '10.7.1.7', 'mac' => 'AA:00:00:00:00:03'];
    $s = leases_test_snapshot([[$own], [$v1], []], [$oth]);
    $r = leases_move_review($d, $s, $vlans);
    assert($r['ip'] === $own);
    assert($r['target'] === $own);
    assert($r['target_on_network'] === true);

    $d1 = leases_test_draft(1, 'Tablet', '10.8.1.7', '02:11:22:33:44:55');
    $m0 = ['name' => 'Tablet', 'ip' => '10.8.1.100', 'mac' => 'AA:00:00:00:00:10'];
    $m2 = ['name' => 'Tablet', 'ip' => '10.8.1.101', 'mac' => 'AA:00:00:00:00:11'];
    $o = ['name' => 'Tablet', 'ip' => '10.8.1.102', 'mac' => 'AA:00:00:00:00:12'];
    $s1 = leases_test_snapshot([[$m0], [], [$m2]], [$o]);
    $r1 = leases_move_review($d1, $s1, $vlans);
    assert($r1['name'] === $m0);
    assert($r1['target'] === $m0);
    assert($r1['target_on_network'] === false);
    assert($r1['free_ip'] === null);
    assert($r1['free_name'] === 'Tablet-2');
    assert($r1['ip'] === null && $r1['mac'] === null && $r1['exists'] === null);

    // Same-MAC comparison ignores case and colon/dash.
    $dMac = leases_test_draft(0, 'Tablet', '10.7.1.7', 'AA:BB:CC:DD:EE:FF');
    $rowMac = ['name' => 'Other', 'ip' => '10.7.1.8', 'mac' => 'aa-bb-cc-dd-ee-ff'];
    $r = leases_move_review($dMac, leases_test_snapshot([[$rowMac], [], []]), $vlans);
    assert($r['mac'] === $rowMac);
    assert($r['exists'] === null && $r['ip'] === null && $r['name'] === null);

    $rowExists = ['name' => 'Other', 'ip' => '10.7.1.7', 'mac' => 'aa-bb-cc-dd-ee-ff'];
    $r2 = leases_move_review($dMac, leases_test_snapshot([[$rowExists], [], []]), $vlans);
    assert($r2['exists'] === $rowExists);
    assert($r2['ip'] === null && $r2['name'] === null && $r2['mac'] === null);
    assert($r2['free_ip'] === null && $r2['free_name'] === null);
    assert($r2['target'] === $rowExists);
    assert($r2['target_on_network'] === true);
    assert($r2['add']['ok'] === false);
    assert($r2['update'] === [
        'ok' => true,
        'description' => 'Aktualisiert Other · 10.7.1.7 · AA:BB:CC:DD:EE:FF auf Grünes Netz',
        'error' => '',
    ]);

    // Conflict fields and target precedence.
    $rowA = ['name' => 'A', 'ip' => '10.7.1.7', 'mac' => 'AA:00:00:00:00:01'];
    $rowB = ['name' => 'Tablet', 'ip' => '10.7.1.50', 'mac' => 'AA:00:00:00:00:02'];
    $rowC = ['name' => 'C', 'ip' => '10.7.1.60', 'mac' => '02:11:22:33:44:55'];
    $d0 = leases_test_draft(0);
    $r = leases_move_review($d0, leases_test_snapshot([[$rowA], [$rowB], [$rowC]]), $vlans);
    assert($r['ip'] === $rowA && $r['name'] === $rowB && $r['mac'] === $rowC && $r['exists'] === null);
    assert($r['target'] === $rowA);
    assert($r['free_ip'] === '10.7.1.2');
    assert($r['free_name'] === 'Tablet-2');
    assert($r['target_on_network'] === true);

    // Validation order.
    $empty = leases_test_snapshot([[], [], []]);
    $r = leases_move_review(leases_test_draft(0, '   ', '10.7.1.7', '02:11:22:33:44:55'), $empty, $vlans);
    assert($r['lease_valid'] === false && $r['lease_error'] === 'Hostnamen eingeben.');
    $dBad = leases_test_draft(0, 'Tablet', '999.1.0.0', 'aa-b');
    $r = leases_move_review($dBad, $empty, $vlans);
    assert($r['lease_valid'] === false && $r['lease_error'] === 'Ungültige dynamische MAC-Adresse.');
    $p = leases_move_prepare($dBad, 'add', $empty, $vlans);
    assert($p === [
        'ok' => false, 'path' => '', 'body' => [], 'description' => '',
        'error' => 'Ungültige dynamische MAC-Adresse.',
    ]);
    $dBadIp = leases_test_draft(0, 'Tablet', '999.1.0.0', '02:11:22:33:44:55');
    $r = leases_move_review($dBadIp, $empty, $vlans);
    assert($r['lease_error'] === 'Gültige IPv4-Adresse eingeben.');
    $p = leases_move_prepare($dBadIp, 'add', $empty, $vlans);
    assert($p['ok'] === false && $p['error'] === 'Gültige IPv4-Adresse eingeben.');

    $dTrim = leases_test_draft(0, ' Tablet ', ' 10.7.1.7 ', '02:11:22:33:44:55');
    $r = leases_move_review($dTrim, $empty, $vlans);
    assert($r['lease_valid'] === true && $r['lease_error'] === '');
    assert($r['add'] === [
        'ok' => true,
        'description' => 'Hinzugefügt Tablet · 10.7.1.7 · 02:11:22:33:44:55 auf Grünes Netz',
        'error' => '',
    ]);
    $p = leases_move_prepare($dTrim, 'add', $empty, $vlans);
    assert($p['ok'] === true && $p['path'] === 'add_static_lease');
    assert($p['body'] === [
        'if' => 'lan',
        'hostname' => 'Tablet',
        'ip' => '10.7.1.7',
        'mac' => '02:11:22:33:44:55',
    ]);

    $pDash = leases_move_prepare(leases_test_draft(0, 'Tablet', '10.7.1.7', '02-11-22-33-44-55'), 'add', $empty, $vlans);
    assert($pDash['ok'] === true && $pDash['body']['mac'] === '02-11-22-33-44-55');

    // Stale target: invalid old MAC on this network.
    $oldBad = ['name' => 'Tablet', 'ip' => '10.7.1.9', 'mac' => 'kaputt'];
    $sBad = leases_test_snapshot([[$oldBad], [], []]);
    $r = leases_move_review($d0, $sBad, $vlans);
    assert($r['name'] === $oldBad && $r['target'] === $oldBad);
    assert($r['target_on_network'] === true);
    assert($r['update']['ok'] === false && $r['update']['error'] === $staleError);

    // No target at all.
    $r = leases_move_review($d0, $empty, $vlans);
    assert($r['target'] === null && $r['target_on_network'] === false);
    assert($r['add']['ok'] === true);
    assert($r['update']['ok'] === false && $r['update']['error'] === $staleError);

    // Identical existing lease: add blocked, update without selected fields rejected.
    $dNoUpdate = leases_test_draft(0, 'Tablet', '10.7.1.7', '02:11:22:33:44:55', false, false);
    $oldSame = ['name' => 'Tablet', 'ip' => '10.7.1.7', 'mac' => '02:11:22:33:44:55'];
    $sSame = leases_test_snapshot([[$oldSame], [], []]);
    $r = leases_move_review($dNoUpdate, $sSame, $vlans);
    assert($r['exists'] === $oldSame && $r['target'] === $oldSame);
    assert($r['target_on_network'] === true);
    assert($r['add']['ok'] === false);
    assert($r['add']['error'] === 'Für dieses Lease existiert bereits ein statisches Lease. Aktuelle Werte prüfen.');
    assert($r['update']['ok'] === false);
    assert($r['update']['error'] === 'IP oder MAC zum Aktualisieren auswählen.');

    // Another row owns a selected MAC value.
    $oldDup = ['name' => 'Old', 'ip' => '10.7.1.7', 'mac' => '02:09:08:07:06:05'];
    $otherDup = ['name' => 'R', 'ip' => '10.7.1.50', 'mac' => '02:11:22:33:44:55'];
    $sDup = leases_test_snapshot([[$oldDup, $otherDup], [], []]);
    $r = leases_move_review($d0, $sDup, $vlans);
    assert($r['ip'] === $oldDup && $r['mac'] === $otherDup);
    assert($r['target'] === $oldDup && $r['target_on_network'] === true);
    assert($r['update']['ok'] === false);
    assert($r['update']['error'] === 'Ein anderes statisches Lease verwendet einen ausgewählten Wert.');
    $p = leases_move_prepare($d0, 'update', $sDup, $vlans);
    assert($p['ok'] === false && $p['error'] === 'Ein anderes statisches Lease verwendet einen ausgewählten Wert.');
}

// ---------------------------------------------------------------------------
// Batch
// ---------------------------------------------------------------------------

function leases_test_batch_choices_and_ops(): void
{
    $lMissing = leases_test_lease('', '10.0.0.1', 'AA:00:00:00:00:01');
    $lAdd = leases_test_lease('add', '10.0.0.2', 'AA:00:00:00:00:02');
    $lConf = leases_test_lease('conf', '10.0.0.3', 'AA:00:00:00:00:03');
    $old = leases_test_lease('old', '10.0.0.30', 'AA:00:00:00:00:30');
    $lMulti = leases_test_lease('multi', '10.0.0.4', 'AA:00:00:00:00:04');
    $old2 = leases_test_lease('old2', '10.0.0.40', 'AA:00:00:00:00:40');
    $b1 = leases_test_lease('b1', '10.0.0.41', 'AA:00:00:00:00:41');
    $b2 = leases_test_lease('b2', '10.0.0.42', 'AA:00:00:00:00:42');
    $lSame = leases_test_lease('same', '10.0.0.5', 'AA:00:00:00:00:05');
    $lDup = leases_test_lease('dup', '10.0.0.6', 'AA:00:00:00:00:06');

    $choices = leases_batch_choices([
        ['lease' => $lMissing, 'status' => 'missing', 'matches' => []],
        ['lease' => $lAdd, 'status' => 'added', 'matches' => []],
        ['lease' => $lConf, 'status' => 'conflict', 'matches' => [$old]],
        ['lease' => $lSame, 'status' => 'same', 'matches' => []],
        ['lease' => $lMulti, 'status' => 'conflict', 'matches' => [$old2, $b1, $b2]],
        ['lease' => $lDup, 'status' => 'duplicate', 'matches' => []],
    ]);
    assert(count($choices) === 4);
    assert($choices[0] === [
        'id' => 0, 'verb' => 'delete', 'lease' => $lMissing, 'old' => null,
        'blockers' => [], 'selected' => false, 'blocked' => false,
        'description' => 'Löschen (kein Hostname) · 10.0.0.1 · AA:00:00:00:00:01',
    ]);
    assert($choices[1] === [
        'id' => 1, 'verb' => 'add', 'lease' => $lAdd, 'old' => null,
        'blockers' => [], 'selected' => true, 'blocked' => false,
        'description' => 'Hinzufügen add · 10.0.0.2 · AA:00:00:00:00:02',
    ]);
    assert($choices[2] === [
        'id' => 2, 'verb' => 'update', 'lease' => $lConf, 'old' => $old,
        'blockers' => [], 'selected' => true, 'blocked' => false,
        'description' => 'Aktualisieren old · 10.0.0.30 · AA:00:00:00:00:30 → conf · 10.0.0.3 · AA:00:00:00:00:03',
    ]);
    assert($choices[3] === [
        'id' => 3, 'verb' => 'update', 'lease' => $lMulti, 'old' => $old2,
        'blockers' => [$b1, $b2], 'selected' => false, 'blocked' => true,
        'description' => 'Aktualisieren old2 · 10.0.0.40 · AA:00:00:00:00:40 → multi · 10.0.0.4 · AA:00:00:00:00:04',
    ]);
    assert(leases_batch_choices([]) === []);

    // Native fixture: conflict with two existing matches produces blocker delete first.
    $l1 = leases_test_lease('device-1', '10.0.1.1', '02:00:00:00:00:01');
    $l2 = leases_test_lease('device-2', '10.0.1.2', '02:00:00:00:00:02');
    $l3 = leases_test_lease('device-3', '10.0.1.3', '02:00:00:00:00:03');
    $l4 = leases_test_lease('device-4', '10.0.1.4', '02:00:00:00:00:04');
    $updated = $l1;
    $updated['ip'] = $l2['ip'];
    $existing = [$l1, $l2, $l3];
    $cmp = leases_compare([$updated, $l4], $existing);
    assert($cmp['entries'][0]['status'] === 'conflict' && count($cmp['entries'][0]['matches']) === 2);
    $choices = leases_batch_choices($cmp['entries']);
    assert(count($choices) === 3);
    assert($choices[0]['id'] === 0 && $choices[0]['verb'] === 'update');
    assert($choices[0]['old'] === $l1 && $choices[0]['blockers'] === [$l2]);
    assert($choices[0]['selected'] === false && $choices[0]['blocked'] === true);
    assert($choices[1]['id'] === 1 && $choices[1]['verb'] === 'add' && $choices[1]['lease'] === $l4);
    assert($choices[1]['selected'] === true && $choices[1]['blocked'] === false);
    assert($choices[2]['id'] === 2 && $choices[2]['verb'] === 'delete' && $choices[2]['lease'] === $l3);
    assert($choices[2]['selected'] === false && $choices[2]['blocked'] === false);

    $opsDefault = leases_batch_ops($choices, [1]);
    assert($opsDefault === [['verb' => 'add', 'lease' => $l4, 'old' => null]]);

    $opsAll = leases_batch_ops($choices, [0, 1, 2]);
    assert($opsAll === [
        ['verb' => 'delete', 'lease' => $l2, 'old' => null],
        ['verb' => 'delete', 'lease' => $l3, 'old' => null],
        ['verb' => 'update', 'lease' => $updated, 'old' => $l1],
        ['verb' => 'add', 'lease' => $l4, 'old' => null],
    ]);

    // Blocker deletes are deduplicated by exact lease equality; no path filtering by new leases.
    $new1 = leases_test_lease('new1', '10.0.2.1', 'AA:00:00:00:00:A1');
    $new2 = leases_test_lease('new2', '10.0.2.2', 'AA:00:00:00:00:A2');
    $o1 = leases_test_lease('o1', '10.0.2.10', 'AA:00:00:00:00:11');
    $o2 = leases_test_lease('o2', '10.0.2.20', 'AA:00:00:00:00:12');
    $blocker1 = leases_test_lease('blocker1', '10.0.2.30', 'AA:00:00:00:00:13');
    $blocker2 = leases_test_lease('blocker2', '10.0.2.40', 'AA:00:00:00:00:14');
    $dedupChoices = [
        ['id' => 0, 'verb' => 'update', 'lease' => $new1, 'old' => $o1, 'blockers' => [$blocker1, $blocker2], 'selected' => true, 'blocked' => true, 'description' => 'x'],
        ['id' => 1, 'verb' => 'update', 'lease' => $new2, 'old' => $o2, 'blockers' => [$blocker1], 'selected' => true, 'blocked' => true, 'description' => 'y'],
        ['id' => 2, 'verb' => 'delete', 'lease' => $blocker2, 'old' => null, 'blockers' => [], 'selected' => true, 'blocked' => false, 'description' => 'z'],
    ];
    $opsDedup = leases_batch_ops($dedupChoices, [0, 1, 2]);
    assert(count($opsDedup) === 4);
    assert($opsDedup[0] === ['verb' => 'delete', 'lease' => $blocker1, 'old' => null]);
    assert($opsDedup[1] === ['verb' => 'delete', 'lease' => $blocker2, 'old' => null]);
    assert($opsDedup[2] === ['verb' => 'update', 'lease' => $new1, 'old' => $o1]);
    assert($opsDedup[3] === ['verb' => 'update', 'lease' => $new2, 'old' => $o2]);

    $opsNoSkip = leases_batch_ops([
        ['id' => 0, 'verb' => 'delete', 'lease' => $new1, 'old' => null, 'blockers' => [], 'selected' => true, 'blocked' => false, 'description' => 'd'],
        ['id' => 1, 'verb' => 'add', 'lease' => $new1, 'old' => null, 'blockers' => [], 'selected' => true, 'blocked' => false, 'description' => 'a'],
    ], [0, 1]);
    assert(count($opsNoSkip) === 2);
    assert($opsNoSkip[0]['verb'] === 'delete' && $opsNoSkip[1]['verb'] === 'add');
}

function leases_test_batch_change(): void
{
    $vlans = leases_test_vlans();
    $l1 = leases_test_lease('device-1', '10.0.1.1', '02:00:00:00:00:01');
    $l2 = leases_test_lease('device-2', '10.0.1.2', '02:00:00:00:00:02');
    $l3 = leases_test_lease('device-3', '10.0.1.3', '02:00:00:00:00:03');
    $l4 = leases_test_lease('device-4', '10.0.1.4', '02:00:00:00:00:04');
    $updated = $l1;
    $updated['ip'] = $l2['ip'];
    $existing = [$l1, $l2, $l3];
    $cmp = leases_compare([$updated, $l4], $existing);
    $choices = leases_batch_choices($cmp['entries']);
    $ops = leases_batch_ops($choices, [0, 1, 2]);

    foreach ($vlans as $n => $vlan) {
        $del = leases_batch_change($ops[0], $n, $vlans);
        assert(array_keys($del) === ['path', 'body', 'description']);
        assert($del['path'] === 'del_static_lease');
        assert($del['body'] === ['if' => $vlan['iface'], 'ip' => '10.0.1.2', 'mac' => '02:00:00:00:00:02']);
        assert(!array_key_exists('hostname', $del['body']));
        assert(!array_key_exists('oldmac', $del['body']));
        assert($del['description'] === leases_op_description($ops[0]));
        assert($del['description'] === 'Löschen device-2 · 10.0.1.2 · 02:00:00:00:00:02');

        $upd = leases_batch_change($ops[2], $n, $vlans);
        assert($upd['path'] === 'update_static_lease');
        assert($upd['body'] === [
            'if' => $vlan['iface'],
            'ip' => '10.0.1.2',
            'mac' => '02:00:00:00:00:01',
            'hostname' => 'device-1',
            'oldmac' => '02:00:00:00:00:01',
        ]);
        assert($upd['description'] === 'Aktualisieren device-1 · 10.0.1.1 · 02:00:00:00:00:01 → device-1 · 10.0.1.2 · 02:00:00:00:00:01');

        $add = leases_batch_change($ops[3], $n, $vlans);
        assert($add['path'] === 'add_static_lease');
        assert($add['body'] === [
            'if' => $vlan['iface'],
            'ip' => '10.0.1.4',
            'mac' => '02:00:00:00:00:04',
            'hostname' => 'device-4',
        ]);
        assert($add['description'] === 'Hinzufügen device-4 · 10.0.1.4 · 02:00:00:00:00:04');
    }

    $opAddDash = ['verb' => 'add', 'lease' => ['name' => 'dash', 'ip' => '10.0.1.5', 'mac' => 'AA-BB-CC-DD-EE-FF'], 'old' => null];
    $addDash = leases_batch_change($opAddDash, 0, $vlans);
    assert($addDash['body']['mac'] === 'aa:bb:cc:dd:ee:ff');
    assert($addDash['description'] === 'Hinzufügen dash · 10.0.1.5 · AA-BB-CC-DD-EE-FF');

    $opUpdDash = [
        'verb' => 'update',
        'lease' => ['name' => 'dash', 'ip' => '10.0.1.6', 'mac' => 'AA-BB-CC-DD-EE-00'],
        'old' => ['name' => 'dash', 'ip' => '10.0.1.5', 'mac' => '11-22-33-44-55-66'],
    ];
    $updDash = leases_batch_change($opUpdDash, 1, $vlans);
    assert($updDash['path'] === 'update_static_lease');
    assert($updDash['body']['if'] === 'opt4');
    assert($updDash['body']['mac'] === 'aa:bb:cc:dd:ee:00');
    assert($updDash['body']['oldmac'] === '11:22:33:44:55:66');
    assert($updDash['description'] === 'Aktualisieren dash · 10.0.1.5 · 11-22-33-44-55-66 → dash · 10.0.1.6 · AA-BB-CC-DD-EE-00');
}

function leases_test_reservations(): void
{
    $A = leases_test_lease('device-a', '10.0.1.1', 'AA:00:00:00:00:01');
    $B = leases_test_lease('device-b', '10.0.1.2', 'AA:00:00:00:00:02');
    $C = leases_test_lease('device-c', '10.0.1.3', 'AA:00:00:00:00:03');
    $A2 = leases_test_lease('device-a2', '10.0.1.12', 'aa-00-00-00-00-01');

    $state = leases_reservations_state([$A, $A, $B]);
    $encoded = json_encode($state);
    assert(is_string($encoded));
    assert(json_decode($encoded, true) === $state);

    // Conflict check after simulated success and removal.
    $state = leases_reservations_state([$A]);
    $opAddConflict = ['verb' => 'add', 'lease' => leases_test_lease('device-x', '10.0.1.1', 'AA:00:00:00:00:99'), 'old' => null];
    assert(leases_reservations_check($state, $opAddConflict) === 'device-x kollidiert mit vorhandenem ip:10.0.1.1.');
    $opAddC = ['verb' => 'add', 'lease' => $C, 'old' => null];
    assert(leases_reservations_check($state, $opAddC) === null);
    $afterC = leases_reservations_record($state, $opAddC);
    assert(leases_reservations_check($state, $opAddC) === null);
    assert(leases_reservations_check($afterC, $opAddC) === 'device-c kollidiert mit vorhandenem name:device-c.');
    $opDelC = ['verb' => 'delete', 'lease' => $C, 'old' => null];
    assert(leases_reservations_check($afterC, $opDelC) === null);
    $afterDel = leases_reservations_record($afterC, $opDelC);
    assert(leases_reservations_check($afterDel, $opDelC) === 'Lease geändert: device-c · 10.0.1.3. Aktualisieren und erneut prüfen.');
    assert(leases_reservations_check($afterDel, $opAddC) === null);

    // Multiple reservations sharing a MAC.
    $stateMulti = leases_reservations_state([$A, $A2]);
    assert(leases_reservations_check($stateMulti, $opDelC) === 'Lease geändert: device-c · 10.0.1.3. Aktualisieren und erneut prüfen.');
    assert(leases_reservations_check($stateMulti, ['verb' => 'delete', 'lease' => $A, 'old' => null])
        === 'Mehrere Leases verwenden AA:00:00:00:00:01.');

    // Update keeps its own keys allowed, changes rows, removes old.
    $state = leases_reservations_state([$A]);
    $newA = leases_test_lease('device-a', '10.0.1.99', 'AA:00:00:00:00:01');
    $opUpd = ['verb' => 'update', 'lease' => $newA, 'old' => $A];
    assert(leases_reservations_check($state, $opUpd) === null);
    $state2 = leases_reservations_record($state, $opUpd);
    assert(leases_reservations_check($state2, ['verb' => 'delete', 'lease' => $A, 'old' => null])
        === 'Lease geändert: device-a · 10.0.1.1. Aktualisieren und erneut prüfen.');
    assert(leases_reservations_check($state2, $opUpd)
        === 'Lease geändert: device-a · 10.0.1.1. Aktualisieren und erneut prüfen.');
    assert(leases_reservations_check($state2, ['verb' => 'delete', 'lease' => $newA, 'old' => null]) === null);

    // Update collision with another row.
    $state = leases_reservations_state([$A, $B]);
    $newA2 = leases_test_lease('device-a', $B['ip'], $A['mac']);
    assert(leases_reservations_check($state, ['verb' => 'update', 'lease' => $newA2, 'old' => $A])
        === 'device-a kollidiert mit vorhandenem ip:10.0.1.2.');
    $newA3 = leases_test_lease('device-b', '10.0.1.88', $A['mac']);
    assert(leases_reservations_check($state, ['verb' => 'update', 'lease' => $newA3, 'old' => $A])
        === 'device-b kollidiert mit vorhandenem name:device-b.');
}

function leases_test_batch_validate_and_simulation(): void
{
    $vlans = leases_test_vlans();
    $l1 = leases_test_lease('device-1', '10.0.1.1', '02:00:00:00:00:01');
    $l2 = leases_test_lease('device-2', '10.0.1.2', '02:00:00:00:00:02');
    $l3 = leases_test_lease('device-3', '10.0.1.3', '02:00:00:00:00:03');
    $l4 = leases_test_lease('device-4', '10.0.1.4', '02:00:00:00:00:04');
    $updated = $l1;
    $updated['ip'] = $l2['ip'];
    $existing = [$l1, $l2, $l3];
    $cmp = leases_compare([$updated, $l4], $existing);
    $choices = leases_batch_choices($cmp['entries']);
    $ops = leases_batch_ops($choices, [0, 1, 2]);

    assert(leases_batch_validate($ops, $existing) === null);
    assert(leases_batch_validate($ops, [$l1, $l2])
        === 'Lease geändert: device-3 · 10.0.1.3. Aktualisieren und erneut prüfen.');
    $l1Changed = $l1;
    $l1Changed['name'] = 'Changed';
    assert(leases_batch_validate($ops, [$l1Changed, $l2, $l3])
        === 'Lease geändert: device-1 · 10.0.1.1. Aktualisieren und erneut prüfen.');

    $A = leases_test_lease('device-a', '10.0.1.1', 'AA:00:00:00:00:01');
    $A2 = leases_test_lease('device-a2', '10.0.1.12', 'aa-00-00-00-00-01');
    assert(leases_batch_validate(
        [['verb' => 'add', 'lease' => leases_test_lease('device-b', '10.0.1.1', 'AA:00:00:00:00:02'), 'old' => null]],
        [$A]
    ) === 'device-b kollidiert mit vorhandenem ip:10.0.1.1.');
    assert(leases_batch_validate(
        [['verb' => 'delete', 'lease' => $A, 'old' => null]],
        [$A, $A2]
    ) === 'Mehrere Leases verwenden AA:00:00:00:00:01.');

    $reuse = [
        ['verb' => 'delete', 'lease' => $A, 'old' => null],
        ['verb' => 'add', 'lease' => leases_test_lease('device-new', '10.0.1.1', 'AA:00:00:00:00:77'), 'old' => null],
    ];
    assert(leases_batch_validate($reuse, [$A]) === null);
    assert(leases_batch_validate(array_reverse($reuse), [$A]) === 'device-new kollidiert mit vorhandenem ip:10.0.1.1.');

    $sim = leases_test_simulate($ops, $existing, 0, $vlans, static function (array $change): array {
        return ['status' => 'ok'];
    });
    assert($sim['sent'] === ['del_static_lease', 'del_static_lease', 'update_static_lease', 'add_static_lease']);
    assert(count($sim['lines']) === 4);
    foreach ($sim['lines'] as $line) {
        assert(str_starts_with($line, 'OK · '));
    }

    // Rejected prerequisite delete: dependent update is skipped, independent add runs.
    $opsRejected = leases_batch_ops($choices, [0, 1]);
    assert(count($opsRejected) === 3);
    $simRejected = leases_test_simulate($opsRejected, $existing, 0, $vlans, static function (array $change): array {
        if ($change['path'] === 'del_static_lease') {
            return ['status' => 'rejected', 'error' => 'validation_failed'];
        }
        return ['status' => 'ok'];
    });
    assert($simRejected['sent'] === ['del_static_lease', 'add_static_lease']);
    assert(count($simRejected['lines']) === 3);
    assert(str_starts_with($simRejected['lines'][0], 'Abgelehnt · Löschen device-2'));
    assert(str_ends_with($simRejected['lines'][0], ': validation_failed'));
    assert(str_starts_with($simRejected['lines'][1], 'Übersprungen · Aktualisieren device-1'));
    assert(str_contains($simRejected['lines'][1], 'kollidiert mit vorhandenem ip:10.0.1.2.'));
    assert(str_starts_with($simRejected['lines'][2], 'OK · Hinzufügen device-4'));

    // Uncertain write stops dispatch and records nothing for that operation.
    $opsUncertain = [
        ['verb' => 'delete', 'lease' => $l1, 'old' => null],
        ['verb' => 'add', 'lease' => $l4, 'old' => null],
    ];
    $simUncertain = leases_test_simulate($opsUncertain, [$l1], 0, $vlans, static function (array $change): array {
        return ['status' => 'uncertain', 'error' => 'timeout'];
    });
    assert($simUncertain['sent'] === ['del_static_lease']);
    assert(count($simUncertain['lines']) === 1);
    assert(str_starts_with($simUncertain['lines'][0], 'Unbestätigt · Löschen device-1'));
    assert(str_ends_with($simUncertain['lines'][0], ': timeout. 1 verbleibende Vorgänge übersprungen.'));

    // Stale snapshot stops at precheck; nothing is sent.
    $simStale = leases_test_simulate($opsUncertain, [], 0, $vlans, static function (array $change): array {
        return ['status' => 'ok'];
    });
    assert($simStale['sent'] === []);
    assert($simStale['lines'] === [
        'Vorprüfung hat den Stapel gestoppt: Lease geändert: device-1 · 10.0.1.1. Aktualisieren und erneut prüfen.',
    ]);
}

function leases_test_simulate(array $ops, array $current, int $network, array $vlans, callable $send): array
{
    $precheck = leases_batch_validate($ops, $current);
    if ($precheck !== null) {
        return [
            'lines' => ['Vorprüfung hat den Stapel gestoppt: ' . $precheck],
            'sent' => [],
            'state' => leases_reservations_state($current),
        ];
    }
    $state = leases_reservations_state($current);
    $lines = [];
    $sent = [];
    $total = count($ops);
    foreach ($ops as $i => $op) {
        $error = leases_reservations_check($state, $op);
        if ($error !== null) {
            $lines[] = 'Übersprungen · ' . leases_op_description($op) . ': ' . $error;
            continue;
        }
        $change = leases_batch_change($op, $network, $vlans);
        $sent[] = $change['path'];
        $result = $send($change);
        if ($result['status'] === 'ok') {
            $state = leases_reservations_record($state, $op);
            $lines[] = 'OK · ' . $change['description'];
        } elseif ($result['status'] === 'rejected') {
            $lines[] = 'Abgelehnt · ' . $change['description'] . ': ' . (string)($result['error'] ?? '');
        } else {
            $remaining = $total - $i - 1;
            $lines[] = 'Unbestätigt · ' . $change['description'] . ': ' . (string)($result['error'] ?? '')
                . '. ' . $remaining . ' verbleibende Vorgänge übersprungen.';
            break;
        }
    }
    return ['lines' => $lines, 'sent' => $sent, 'state' => $state];
}

// ---------------------------------------------------------------------------
// Pools
// ---------------------------------------------------------------------------

function leases_test_pool_usage(): void
{
    $r = pools_parse_range(' 10.0.0.10 ', ' 10.0.0.19 ');
    assert($r === ['start' => '10.0.0.10', 'end' => '10.0.0.19', 'first' => 167772170, 'last' => 167772179]);
    assert(pools_parse_range('10.0.0.9', '10.0.0.1') === null);
    assert(pools_parse_range('10.0.0.1', '999.0.0.1') === null);
    assert(pools_parse_range('010.0.0.1', '10.0.0.2') === null);
    assert(pools_parse_range('', '') === null);
    assert(pools_parse_range('10.0.0.1', '') === null);
    assert(pools_parse_range('10.0.0.1', '10.0.0') === null);
    $single = pools_parse_range('10.0.0.5', '10.0.0.5');
    assert($single !== null && $single['first'] === $single['last']);

    $statics = [
        ['name' => 'x', 'ip' => '10.0.0.10', 'mac' => 'AA'],
        ['name' => 'x', 'ip' => '10.0.0.11', 'mac' => 'BB'],
        ['name' => 'x', 'ip' => '10.0.0.99', 'mac' => 'CC'],
    ];
    $rows = [
        leases_test_dynamic('10.0.0.10', 'aa', 'active'),
        leases_test_dynamic('10.0.0.11', 'DD', 'active'),
        leases_test_dynamic('10.0.0.12', 'EE', ''),
        leases_test_dynamic('10.0.0.13', 'FF', 'expired'),
        leases_test_dynamic('10.0.0.50', 'GG', 'active'),
    ];
    $u = pools_usage($r, $statics, $rows);
    assert($u === [
        'used' => 3,
        'capacity' => 10,
        'statics' => 2,
        'dynamic' => 3,
        'clashes' => 1,
        'percent' => 30,
        'level' => 'success',
    ]);

    $r10 = pools_parse_range('10.0.0.1', '10.0.0.10');
    assert($r10 !== null);
    $dynStatus = [
        leases_test_dynamic('10.0.0.1', 'AA', 'free'),
        leases_test_dynamic('10.0.0.2', 'AA', ' Expired '),
        leases_test_dynamic('10.0.0.3', 'AA', 'released'),
        leases_test_dynamic('10.0.0.4', 'AA', 'RESET'),
        leases_test_dynamic('10.0.0.5', 'AA', 'backup'),
        leases_test_dynamic('10.0.0.6', 'AA', 'bound'),
        leases_test_dynamic('10.0.0.7', 'AA', ''),
        leases_test_dynamic('bad-ip', 'AA', 'active'),
        leases_test_dynamic('10.0.0.70', 'AA', 'active'),
    ];
    $uStatus = pools_usage($r10, [], $dynStatus);
    assert($uStatus === [
        'used' => 2,
        'capacity' => 10,
        'statics' => 0,
        'dynamic' => 2,
        'clashes' => 0,
        'percent' => 20,
        'level' => 'success',
    ]);

    // Duplicate reserved IPs collapse (last MAC wins); duplicate dynamic IPs count rows but one used IP.
    $dupStatics = [
        leases_test_lease('a', '10.0.0.1', 'AA:00:00:00:00:01'),
        leases_test_lease('a2', '10.0.0.1', 'AA:00:00:00:00:02'),
    ];
    $uDup = pools_usage($r10, $dupStatics, [
        leases_test_dynamic('10.0.0.1', 'aa:00:00:00:00:02', 'active'),
        leases_test_dynamic('10.0.0.5', 'BB', 'active'),
        leases_test_dynamic('10.0.0.5', 'CC', 'active'),
    ]);
    assert($uDup['statics'] === 1 && $uDup['clashes'] === 0);
    assert($uDup['dynamic'] === 3 && $uDup['used'] === 2);

    // Thresholds.
    $r20 = pools_parse_range('10.0.0.1', '10.0.0.20');
    assert($r20 !== null);
    $statics17 = [];
    for ($i = 1; $i <= 17; $i++) {
        $statics17[] = leases_test_lease('s' . $i, '10.0.0.' . $i, sprintf('AA:00:00:00:00:%02X', $i));
    }
    $uWarn = pools_usage($r20, $statics17, []);
    assert($uWarn['used'] === 17 && $uWarn['percent'] === 85 && $uWarn['level'] === 'warning');
    $statics19 = $statics17;
    for ($i = 18; $i <= 19; $i++) {
        $statics19[] = leases_test_lease('s' . $i, '10.0.0.' . $i, sprintf('AA:00:00:00:00:%02X', $i));
    }
    $uDanger = pools_usage($r20, $statics19, []);
    assert($uDanger['used'] === 19 && $uDanger['percent'] === 95 && $uDanger['level'] === 'danger');
    $uSuccess = pools_usage($r20, array_slice($statics17, 0, 10), []);
    assert($uSuccess['percent'] === 50 && $uSuccess['level'] === 'success');

    $r3 = pools_parse_range('10.0.0.1', '10.0.0.3');
    assert($r3 !== null);
    $uRound = pools_usage($r3, [leases_test_lease('s', '10.0.0.1', 'AA')], []);
    assert($uRound['used'] === 1 && $uRound['capacity'] === 3 && $uRound['percent'] === 33);
}

function leases_test_pool_state_and_update(): void
{
    $vlans = leases_test_vlans();
    $empty = pools_load(null, $vlans);
    assert($empty === ['since' => '', 'pools' => [
        ['start' => '', 'end' => '', 'peak' => 0, 'peak_at' => '', 'logged' => null],
        ['start' => '', 'end' => '', 'peak' => 0, 'peak_at' => '', 'logged' => null],
        ['start' => '', 'end' => '', 'peak' => 0, 'peak_at' => '', 'logged' => null],
    ]]);

    $loggedUsage = ['used' => 3, 'capacity' => 20, 'statics' => 0, 'dynamic' => 3, 'clashes' => 0, 'percent' => 15, 'level' => 'success'];
    $saved = ['since' => '2026-12-17 14:00', 'pools' => [
        ['start' => '10.0.0.10', 'end' => '10.0.0.250', 'peak' => 12, 'peak_at' => '2026-12-17 14:00'],
        ['start' => '10.1.0.1', 'end' => '10.1.0.20', 'peak' => 3, 'peak_at' => '2026-12-16 09:00', 'logged' => $loggedUsage],
    ]];
    $loaded = pools_load($saved, $vlans);
    assert($loaded === ['since' => '2026-12-17 14:00', 'pools' => [
        ['start' => '10.0.0.10', 'end' => '10.0.0.250', 'peak' => 12, 'peak_at' => '2026-12-17 14:00', 'logged' => null],
        ['start' => '10.1.0.1', 'end' => '10.1.0.20', 'peak' => 3, 'peak_at' => '2026-12-16 09:00', 'logged' => $loggedUsage],
        ['start' => '', 'end' => '', 'peak' => 0, 'peak_at' => '', 'logged' => null],
    ]]);

    $payload = pools_persist_payload($loaded);
    assert($payload === $loaded);
    assert(json_decode(json_encode($payload), true) === $payload);
    assert(pools_load($payload, $vlans) === $loaded);

    $initialState = pools_load(['since' => '', 'pools' => [
        ['start' => '10.0.0.10', 'end' => '10.0.0.19', 'peak' => 0, 'peak_at' => ''],
        ['start' => '', 'end' => '', 'peak' => 0, 'peak_at' => ''],
        ['start' => '10.2.0.1', 'end' => '10.2.0.10', 'peak' => 0, 'peak_at' => ''],
    ]], $vlans);
    $staticsByVlan = [
        [leases_test_lease('s1', '10.0.0.10', 'AA:00:00:00:00:01')],
        [],
        [],
    ];
    $dynamic = [
        leases_test_dynamic('10.0.0.11', 'BB:00:00:00:00:02', 'active', 'Grünes Netz'),
        leases_test_dynamic('10.0.0.12', 'CC:00:00:00:00:03', 'expired', 'Grünes Netz'),
        leases_test_dynamic('10.9.0.5', 'DD:00:00:00:00:04', 'active', 'BYOD'),
        leases_test_dynamic('10.2.0.5', 'EE:00:00:00:00:05', 'active', 'Peripherie'),
    ];
    $now1 = '2026-12-17 14:00';
    $usage0 = ['used' => 2, 'capacity' => 10, 'statics' => 1, 'dynamic' => 1, 'clashes' => 0, 'percent' => 20, 'level' => 'success'];
    $usage2 = ['used' => 1, 'capacity' => 10, 'statics' => 0, 'dynamic' => 1, 'clashes' => 0, 'percent' => 10, 'level' => 'success'];

    $u1 = pools_update($initialState, $staticsByVlan, $dynamic, $vlans, $now1);
    assert(array_keys($u1) === ['state', 'usage', 'lines', 'changed']);
    assert($u1['usage'] === [$usage0, null, $usage2]);
    assert($u1['lines'] === [
        '2026-12-17 14:00;Grünes Netz;2;10;1;1;0',
        '2026-12-17 14:00;Peripherie;1;10;0;1;0',
    ]);
    assert($u1['changed'] === true);
    assert($u1['state']['since'] === $now1);
    assert($u1['state']['pools'][0] === [
        'start' => '10.0.0.10', 'end' => '10.0.0.19', 'peak' => 2, 'peak_at' => $now1, 'logged' => $usage0,
    ]);
    assert($u1['state']['pools'][1] === [
        'start' => '', 'end' => '', 'peak' => 0, 'peak_at' => '', 'logged' => null,
    ]);
    assert($u1['state']['pools'][2] === [
        'start' => '10.2.0.1', 'end' => '10.2.0.10', 'peak' => 1, 'peak_at' => $now1, 'logged' => $usage2,
    ]);

    // Identical refresh: no duplicate usage.csv line, no change.
    $now2 = '2026-12-17 14:05';
    $u2 = pools_update($u1['state'], $staticsByVlan, $dynamic, $vlans, $now2);
    assert($u2['usage'] === $u1['usage']);
    assert($u2['lines'] === []);
    assert($u2['changed'] === false);
    assert($u2['state'] === $u1['state']);

    // Increased usage: new peak and line; unchanged VLAN untouched.
    $now3 = '2026-12-17 14:10';
    $dynamic3 = $dynamic;
    $dynamic3[] = leases_test_dynamic('10.0.0.13', 'FF:00:00:00:00:06', 'active', 'Grünes Netz');
    $usage0b = ['used' => 3, 'capacity' => 10, 'statics' => 1, 'dynamic' => 2, 'clashes' => 0, 'percent' => 30, 'level' => 'success'];
    $u3 = pools_update($u1['state'], $staticsByVlan, $dynamic3, $vlans, $now3);
    assert($u3['usage'] === [$usage0b, null, $usage2]);
    assert($u3['lines'] === ['2026-12-17 14:10;Grünes Netz;3;10;1;2;0']);
    assert($u3['changed'] === true);
    assert($u3['state']['since'] === $now1);
    assert($u3['state']['pools'][0] === [
        'start' => '10.0.0.10', 'end' => '10.0.0.19', 'peak' => 3, 'peak_at' => $now3, 'logged' => $usage0b,
    ]);
    assert($u3['state']['pools'][2] === $u1['state']['pools'][2]);

    // Decreased usage: peak stays, logged usage changes, line appended, changed true.
    $now4 = '2026-12-17 14:15';
    $u4 = pools_update($u3['state'], $staticsByVlan, $dynamic, $vlans, $now4);
    assert($u4['usage'][0] === $usage0);
    assert($u4['lines'] === ['2026-12-17 14:15;Grünes Netz;2;10;1;1;0']);
    assert($u4['changed'] === true);
    assert($u4['state']['pools'][0]['peak'] === 3 && $u4['state']['pools'][0]['peak_at'] === $now3);
    assert($u4['state']['pools'][0]['logged'] === $usage0);

    // Zero usage on fresh range sets peak_at once (native port).
    $zeroState = pools_load(['since' => '', 'pools' => [
        ['start' => '10.9.0.1', 'end' => '10.9.0.5', 'peak' => 0, 'peak_at' => ''],
    ]], $vlans);
    $uz = pools_update($zeroState, [[], [], []], [], $vlans, $now1);
    assert($uz['state']['pools'][0]['peak'] === 0 && $uz['state']['pools'][0]['peak_at'] === $now1);
    assert($uz['lines'] === ['2026-12-17 14:00;Grünes Netz;0;5;0;0;0']);
    assert($uz['state']['since'] === $now1);

    // Public API shape.
    $pub = pools_public($u1['state'], $vlans, $u1['usage']);
    assert(array_keys($pub) === ['since', 'message', 'items']);
    assert($pub['since'] === $now1 && $pub['message'] === '');
    assert(count($pub['items']) === 3);
    assert(array_keys($pub['items'][0]) === ['index', 'label', 'iface', 'start', 'end', 'peak', 'peak_at', 'usage']);
    assert($pub['items'][0] === [
        'index' => 0,
        'label' => 'Grünes Netz',
        'iface' => 'lan',
        'start' => '10.0.0.10',
        'end' => '10.0.0.19',
        'peak' => 2,
        'peak_at' => $now1,
        'usage' => $usage0,
    ]);
    assert($pub['items'][1]['usage'] === null && $pub['items'][1]['start'] === '' && $pub['items'][1]['peak'] === 0);
    assert($pub['items'][2]['label'] === 'Peripherie' && $pub['items'][2]['iface'] === 'opt10');
    assert($pub['items'][2]['usage'] === $usage2);

    assert(pools_usage_header() === "Time;Network;Used;Capacity;Static;Dynamic;StaticHandedOutAsDynamic\n");
}

function leases_test_pool_save_ranges(): void
{
    $vlans = leases_test_vlans();
    $now1 = '2026-12-17 14:00';
    $now2 = '2026-12-17 14:05';
    $state = ['since' => $now1, 'pools' => [
        ['start' => '10.0.0.10', 'end' => '10.0.0.19', 'peak' => 2, 'peak_at' => $now1, 'logged' => ['used' => 2]],
        ['start' => '', 'end' => '', 'peak' => 0, 'peak_at' => '', 'logged' => null],
        ['start' => '10.2.0.1', 'end' => '10.2.0.10', 'peak' => 1, 'peak_at' => $now1, 'logged' => ['used' => 1]],
    ]];

    // Unchanged ranges keep peaks/peak_at (trimmed comparison), but clear logged.
    $sameRanges = [
        ['start' => ' 10.0.0.10 ', 'end' => ' 10.0.0.19 '],
        ['start' => '', 'end' => ''],
        ['start' => '10.2.0.1', 'end' => '10.2.0.10'],
    ];
    $savedSame = pools_save_ranges($state, $sameRanges, $vlans);
    assert($savedSame['ok'] === true && $savedSame['error'] === '');
    assert($savedSame['state']['since'] === $now1);
    assert($savedSame['state']['pools'][0] === [
        'start' => '10.0.0.10', 'end' => '10.0.0.19', 'peak' => 2, 'peak_at' => $now1, 'logged' => null,
    ]);
    assert($savedSame['state']['pools'][1] === [
        'start' => '', 'end' => '', 'peak' => 0, 'peak_at' => '', 'logged' => null,
    ]);
    assert($savedSame['state']['pools'][2] === [
        'start' => '10.2.0.1', 'end' => '10.2.0.10', 'peak' => 1, 'peak_at' => $now1, 'logged' => null,
    ]);

    // Cleared logged means next refresh logs fresh samples even for identical usage.
    $vlansStatics = [[leases_test_lease('s1', '10.0.0.10', 'AA:00:00:00:00:01')], [], []];
    $dyn = [
        leases_test_dynamic('10.0.0.11', 'BB:00:00:00:00:02', 'active', 'Grünes Netz'),
        leases_test_dynamic('10.2.0.5', 'EE:00:00:00:00:05', 'active', 'Peripherie'),
    ];
    $afterSave = pools_update($savedSame['state'], $vlansStatics, $dyn, $vlans, $now2);
    assert($afterSave['lines'] === [
        '2026-12-17 14:05;Grünes Netz;2;10;1;1;0',
        '2026-12-17 14:05;Peripherie;1;10;0;1;0',
    ]);
    assert($afterSave['changed'] === true);
    assert($afterSave['state']['since'] === $now1);
    assert($afterSave['state']['pools'][0]['peak'] === 2 && $afterSave['state']['pools'][0]['peak_at'] === $now1);

    // Changed range resets peak/peak_at/logged; unchanged pool keeps peak but clears logged.
    $changedRanges = [
        ['start' => '10.0.0.20', 'end' => '10.0.0.29'],
        ['start' => '', 'end' => ''],
        ['start' => '10.2.0.1', 'end' => '10.2.0.10'],
    ];
    $savedChanged = pools_save_ranges($state, $changedRanges, $vlans);
    assert($savedChanged['ok'] === true);
    assert($savedChanged['state']['since'] === $now1);
    assert($savedChanged['state']['pools'][0] === [
        'start' => '10.0.0.20', 'end' => '10.0.0.29', 'peak' => 0, 'peak_at' => '', 'logged' => null,
    ]);
    assert($savedChanged['state']['pools'][2] === [
        'start' => '10.2.0.1', 'end' => '10.2.0.10', 'peak' => 1, 'peak_at' => $now1, 'logged' => null,
    ]);

    // Invalid ranges are rejected as a whole and keep the original state.
    $invalid = pools_save_ranges($state, [
        ['start' => '10.0.0.30', 'end' => '10.0.0.20'],
        ['start' => '', 'end' => ''],
        ['start' => '10.2.0.1', 'end' => '10.2.0.10'],
    ], $vlans);
    assert($invalid['ok'] === false);
    assert($invalid['error'] === 'IPv4-Bereich für Grünes Netz prüfen.');
    assert($invalid['state'] === $state);

    $invalidLater = pools_save_ranges($state, [
        ['start' => '10.0.0.20', 'end' => '10.0.0.29'],
        ['start' => '10.9.0.1', 'end' => ''],
        ['start' => '10.2.0.1', 'end' => '10.2.0.10'],
    ], $vlans);
    assert($invalidLater['ok'] === false);
    assert($invalidLater['error'] === 'IPv4-Bereich für BYOD prüfen.');
    assert($invalidLater['state'] === $state);

    // Empty pairs are allowed and reset changed ranges.
    $cleared = pools_save_ranges($state, [
        ['start' => '', 'end' => ''],
        ['start' => '', 'end' => ''],
        ['start' => '', 'end' => ''],
    ], $vlans);
    assert($cleared['ok'] === true);
    assert($cleared['state']['since'] === $now1);
    assert($cleared['state']['pools'][0]['peak'] === 0 && $cleared['state']['pools'][0]['peak_at'] === '');
    assert($cleared['state']['pools'][2]['peak'] === 0 && $cleared['state']['pools'][2]['peak_at'] === '');
}

function leases_test_static_edit_and_iserv_choice(): void
{
    $vlans = leases_test_vlans();
    $old = ['name' => 'Tablet', 'ip' => '10.7.1.7', 'mac' => '02:11:22:33:44:55'];
    $snap = leases_test_snapshot([[$old], [], []]);

    // Editing an existing static lease: the original row is ignored for conflict checks.
    $d = leases_test_draft(0, 'Tablet-Neu', '10.7.1.8', '02:11:22:33:44:66');
    $d['original'] = $old;
    $r = leases_move_review($d, $snap, $vlans);
    assert($r['ip'] === null && $r['name'] === null && $r['mac'] === null && $r['exists'] === null);
    assert($r['lease_valid'] === true && $r['update']['ok'] === true);
    assert(str_contains($r['update']['description'], 'Aktualisiert Tablet-Neu · 10.7.1.8 · 02:11:22:33:44:66'));
    $p = leases_move_prepare($d, 'update', $snap, $vlans, $old);
    assert($p['ok'] === true && $p['path'] === 'update_static_lease');
    assert($p['body'] === [
        'if' => 'lan',
        'hostname' => 'Tablet-Neu',
        'ip' => '10.7.1.8',
        'mac' => '02:11:22:33:44:66',
        'oldmac' => '02:11:22:33:44:55',
    ]);

    // Stale original and conflicts with another lease block the update.
    $missing = ['name' => 'Weg', 'ip' => '10.7.1.99', 'mac' => '02:00:00:00:00:99'];
    $dMissing = $d;
    $dMissing['original'] = $missing;
    assert(leases_move_review($dMissing, $snap, $vlans)['update']['ok'] === false);
    assert(leases_move_prepare($dMissing, 'update', $snap, $vlans, $missing)['ok'] === false);
    $other = ['name' => 'Andere', 'ip' => '10.7.1.8', 'mac' => '02:00:00:00:00:88'];
    $conflict = leases_move_review($d, leases_test_snapshot([[$old, $other], [], []]), $vlans);
    assert($conflict['lease_valid'] === true && $conflict['update']['ok'] === false);
    assert($conflict['update']['error'] === 'Ein anderes statisches Lease verwendet einen ausgewählten Wert.');
    assert($conflict['free_ip'] === '10.7.1.2');

    // Deleting an existing static lease requires a fresh matching original.
    $del = leases_move_prepare(leases_test_draft(0), 'delete', $snap, $vlans, $old);
    assert($del['ok'] === true && $del['path'] === 'del_static_lease');
    assert($del['body'] === ['if' => 'lan', 'ip' => '10.7.1.7', 'mac' => '02:11:22:33:44:55']);
    assert(str_starts_with($del['description'], 'Gelöscht Tablet'));
    assert(leases_move_prepare(leases_test_draft(0), 'delete', $snap, $vlans, $missing)['ok'] === false);

    // iserv_add is kept separate from OPNsense reservation simulation and runs before deletes.
    $choices = [
        ['id' => 0, 'verb' => 'iserv_add', 'lease' => $old, 'blockers' => []],
        ['id' => 1, 'verb' => 'delete', 'lease' => $old, 'blockers' => []],
    ];
    $ops = leases_batch_ops($choices, [0, 1]);
    assert(array_column($ops, 'verb') === ['iserv_add', 'delete']);
    assert(leases_batch_validate($ops, [$old]) === null);
    assert(leases_reservations_check(leases_reservations_state([$old]), $ops[0]) === null);
    assert(leases_op_description($ops[0]) === 'In IServ anlegen Tablet · 10.7.1.7 · 02:11:22:33:44:55');
}

function leases_test_iserv_choices(): void
{
    $tfk = [
        ['name' => 'neu', 'ip' => '10.7.1.5', 'mac' => '02:00:00:00:00:01'],
        ['name' => 'pc-neu', 'ip' => '10.7.1.6', 'mac' => '02:00:00:00:00:02'],
        ['name' => 'gleich', 'ip' => '10.7.1.7', 'mac' => '02:00:00:00:00:03'],
        ['name' => '', 'ip' => '10.7.1.9', 'mac' => '02:00:00:00:00:04'],
    ];
    $iserv = [
        ['name' => 'pc-alt', 'ip' => '10.7.1.6', 'mac' => '02:00:00:00:00:02'],
        ['name' => 'Gleich', 'ip' => '10.7.1.7', 'mac' => '02:00:00:00:00:03'],
        ['name' => 'drucker', 'ip' => '10.7.1.8', 'mac' => '02:00:00:00:00:04'],
    ];
    $entries = array_map(static fn ($l) => ['status' => 'missing', 'lease' => $l], $tfk);
    $c = leases_iserv_choices($entries, $tfk, $iserv, 10);
    assert(array_column($c, 'verb') === ['iserv_add', 'iserv_update', 'iserv_update']);
    assert(array_column($c, 'id') === [10, 11, 12]);
    assert($c[2]['lease']['name'] === 'drucker' && $c[2]['lease']['ip'] === '10.7.1.9');
    assert(!in_array(true, array_column($c, 'selected'), true));

    // Replaced network card: same name, new MAC on the TFK.
    $swap = leases_iserv_choices([], [['name' => 'pc', 'ip' => '10.7.1.5', 'mac' => '02:00:00:00:00:0b']],
        [['name' => 'PC', 'ip' => '10.7.1.5', 'mac' => '02:00:00:00:00:0a']], 0);
    assert(array_column($swap, 'verb') === ['iserv_update'] && $swap[0]['old']['mac'] === '02:00:00:00:00:0a');

    $ops = leases_batch_ops($c, [11]);
    assert($ops[0]['verb'] === 'iserv_update' && $ops[0]['old']['name'] === 'pc-alt');
    assert(leases_batch_validate($ops, $tfk) === null);
    assert(str_starts_with(leases_op_description($ops[0]), 'In IServ aktualisieren pc-alt'));
    $both = array_merge($ops, [['verb' => 'delete', 'lease' => $tfk[1], 'old' => null]]);
    assert(str_contains((string)leases_batch_validate($both, $tfk), 'nur eine Richtung') === false);
    assert(str_contains((string)leases_batch_validate($both, $tfk), 'Nur eine Richtung'));
}

// ---------------------------------------------------------------------------
// Run all
// ---------------------------------------------------------------------------

leases_test_csv_parsing();
leases_test_normalize_and_helpers();
leases_test_compare();
leases_test_move_prepare();
leases_test_move_review();
leases_test_batch_choices_and_ops();
leases_test_batch_change();
leases_test_reservations();
leases_test_batch_validate_and_simulation();
leases_test_pool_usage();
leases_test_pool_state_and_update();
leases_test_pool_save_ranges();
leases_test_static_edit_and_iserv_choice();
leases_test_iserv_choices();
