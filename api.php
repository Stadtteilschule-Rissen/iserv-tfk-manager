<?php
declare(strict_types=1);

require_once __DIR__ . '/lib/bootstrap.php';
require_once __DIR__ . '/lib/state.php';
require_once __DIR__ . '/lib/creds.php';
require_once __DIR__ . '/lib/iserv.php';
require_once __DIR__ . '/lib/opnsense.php';
require_once __DIR__ . '/lib/leases.php';
require_once __DIR__ . '/lib/monitor.php';
require_once __DIR__ . '/lib/devices.php';

final class ApiError extends RuntimeException
{
    public function __construct(string $message, public array $extra = [])
    {
        parent::__construct($message);
    }
}

function api_respond(array $data, int $httpStatus = 200): never
{
    http_response_code($httpStatus);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function api_default_opn(): array
{
    return ['cookies' => [], 'csrf' => null, 'expired' => false, 'disconnected' => false];
}

function api_session_payload(array $cfg, int $uid): array
{
    $vlans = tfk_vlans($cfg);
    return [
        'ok' => true,
        'version' => TFK_VERSION,
        'iserv_user' => (string)($_SESSION['iserv_user'] ?? ''),
        'remote_enabled' => !empty($cfg['remote_enabled']),
        'config' => [
            'opnsense_url' => (string)($cfg['opnsense_url'] ?? ''),
            'vlans' => array_map(static fn(array $v): array => ['label' => $v['label'], 'iface' => $v['iface'], 'aliases' => $v['aliases']], $vlans),
        ],
        'opnsense' => api_opn_state($cfg, $uid),
    ];
}

function api_opn_state(array $cfg, int $uid): array
{
    if (!isset($_SESSION['opn']) || !is_array($_SESSION['opn'])) {
        $_SESSION['opn'] = api_default_opn();
    }
    return [
        'connected' => !empty($_SESSION['opn']['cookies']),
        'username' => creds_username($uid),
        'saved' => creds_exists($uid),
        'disconnected' => !empty($_SESSION['opn']['disconnected']),
    ];
}

function api_opn_error_payload(OpnError $e, array $extra = []): array
{
    $p = ['ok' => false, 'error' => $e->getMessage()];
    if ($e->needsLogin) {
        $p['needs_login'] = true;
        $p['username'] = $e->username;
    }
    if ($e->uncertain) {
        $p['uncertain'] = true;
    }
    return array_merge($p, $extra);
}

function api_user(): string
{
    return (string)($_SESSION['iserv_user'] ?? '');
}

function api_record_history(array $lines): void
{
    try {
        state_record_history(api_user(), $lines);
    } catch (Throwable $e) {
        // History must never break a lease operation or a refresh.
    }
}

function api_network_index(array $vlans, mixed $value): array
{
    if (is_string($value) && ctype_digit($value)) {
        $value = (int)$value;
    }
    if (!is_int($value) || !isset($vlans[$value])) {
        throw new ApiError('Unbekanntes VLAN.');
    }
    return [$value, $vlans[$value]];
}

/** Client for OPNsense-backed endpoints; silently signs in with saved credentials when needed. */
function api_opn_client(array $cfg, int $uid): OpnClient
{
    $client = new OpnClient($cfg, $uid, $_SESSION['opn']);
    if (!$client->hasCookies()) {
        $saved = creds_exists($uid);
        $disconnected = !empty($_SESSION['opn']['disconnected']);
        if ($saved && !$disconnected) {
            $client->relogin();
        } else {
            throw new OpnError('Bitte bei OPNsense anmelden.', true, false, false, creds_username($uid));
        }
    }
    return $client;
}

function api_pools_update(array $cfg, array $vlans, array $staticsByVlan, array $dynamic): array
{
    $saved = state_read_json('pools.json', null);
    $state = pools_load(is_array($saved) ? $saved : null, $vlans);
    $res = pools_update($state, $staticsByVlan, $dynamic, $vlans, date('Y-m-d H:i'));
    $message = '';
    try {
        if (!empty($res['lines'])) {
            try {
                state_append_file('usage.csv', pools_usage_header(), implode("\n", $res['lines']) . "\n");
            } catch (Throwable $e) {
                $message = 'Auslastung konnte nicht aufgezeichnet werden: ' . $e->getMessage();
            }
        }
        if (!empty($res['lines']) || !empty($res['changed'])) {
            state_write_json('pools.json', pools_persist_payload($res['state']));
        }
    } catch (Throwable $e) {
        $message = $message ?: 'Zustand konnte nicht gespeichert werden: ' . $e->getMessage();
    }
    $public = pools_public($res['state'], $vlans, $res['usage']);
    $public['message'] = $message;
    return [$res['state'], $public];
}

function api_incoming(array $body, array $cfg, int $network): array
{
    $vlans = tfk_vlans($cfg);
    if (!isset($vlans[$network])) {
        throw new ApiError('Unbekanntes VLAN.');
    }
    $source = (string)($body['source'] ?? 'csv');
    if ($source === 'iserv') {
        $norm = leases_normalize_rows(iserv_hosts_rows(tfk_db($cfg)));
        return [
            'source' => 'iserv',
            'label' => 'IServ',
            'rows' => $norm['rows'],
            'ignored' => $norm['ignored'],
        ];
    }
    if ($source !== 'csv') {
        throw new ApiError('Unbekannte Inventarquelle.');
    }
    $text = '';
    if (isset($body['text_b64']) && is_string($body['text_b64']) && trim($body['text_b64']) !== '') {
        $bytes = base64_decode($body['text_b64'], true);
        if ($bytes === false) {
            throw new ApiError('Datei konnte nicht gelesen werden.');
        }
        $text = tfk_decode_csv_bytes($bytes);
    } elseif (isset($body['text']) && is_string($body['text'])) {
        $text = $body['text'];
    }
    $label = trim((string)($body['label'] ?? ''));
    if ($label === '') {
        $label = 'CSV';
    }
    $parsed = leases_parse_csv($text);
    return [
        'source' => 'csv',
        'label' => $label,
        'rows' => $parsed['rows'],
        'ignored' => $parsed['ignored'],
    ];
}

function api_status_labels(): array
{
    return [
        'added' => 'Neu',
        'conflict' => 'Konflikt',
        'duplicate' => 'Doppelt',
        'missing' => 'Nur vorhanden',
        'same' => 'Unverändert',
        'incoming' => 'Eingehend',
        'existing' => 'Vorhanden',
    ];
}

function api_draft_from_body(array $body, array $vlans): array
{
    [$network] = api_network_index($vlans, $body['network'] ?? null);
    return [
        'network' => $network,
        'name' => (string)($body['name'] ?? ''),
        'ip' => (string)($body['ip'] ?? ''),
        'mac' => (string)($body['mac'] ?? ''),
        'update_ip' => array_key_exists('update_ip', $body) ? (bool)$body['update_ip'] : true,
        'update_mac' => array_key_exists('update_mac', $body) ? (bool)$body['update_mac'] : true,
    ];
}

/** Execute one queued live-batch operation (shared by batch/next and remote batch/run). */
function api_batch_next_step(array $cfg, int $uid, array $vlans): array
{
    if (empty($_SESSION['batch_exec']) || !is_array($_SESSION['batch_exec'])) {
        throw new ApiError('Kein Stapel aktiv.');
    }
    $ex = &$_SESSION['batch_exec'];
    $total = (int)$ex['total'];
    if ((int)$ex['cursor'] >= $total || !empty($ex['halted'])) {
        $log = $ex['log'] ?: ['Keine Vorgänge ausgeführt.'];
        unset($_SESSION['batch_exec']);
        api_record_history($log);
        return ['done' => true, 'lines' => [], 'total' => $total];
    }
    $idx = (int)$ex['cursor'];
    $op = $ex['ops'][$idx];
    $state = leases_reservations_state($ex['current']);
    foreach ($ex['outcomes'] as $oc) {
        if (($oc['status'] ?? '') === 'ok') {
            $state = leases_reservations_record($state, $ex['ops'][(int)$oc['index']]);
        }
    }
    $opError = leases_reservations_check($state, $op);
    $desc = leases_op_description($op);
    $line = '';
    if ($opError !== null) {
        $line = 'Übersprungen · ' . $desc . ': ' . $opError;
        $ex['outcomes'][] = ['index' => $idx, 'status' => 'skipped'];
        $ex['cursor'] = $idx + 1;
        $ex['log'][] = $line;
    } else {
        $change = leases_batch_change($op, (int)$ex['network'], $vlans);
        if (($change['description'] ?? '') !== '') {
            $desc = (string)$change['description'];
        }
        try {
            $client = api_opn_client($cfg, $uid);
            $client->applyChange((string)$change['path'], $change['body']);
            $line = 'OK · ' . $desc;
            $ex['outcomes'][] = ['index' => $idx, 'status' => 'ok'];
            $ex['cursor'] = $idx + 1;
            $ex['log'][] = $line;
        } catch (OpnError $e) {
            $msg = $e->getMessage();
            $transport = str_contains($msg, 'OPNsense-Anfrage fehlgeschlagen')
                || str_contains($msg, 'OPNsense-Zertifikat')
                || str_contains($msg, 'OPNsense-Adresse')
                || str_contains($msg, 'OPNsense ist in den Einstellungen');
            if ($e->uncertain) {
                $remaining = $total - $idx - 1;
                $line = 'Unbestätigt · ' . $desc . ': ' . $msg . '. ' . $remaining . ' verbleibende Vorgänge übersprungen.';
                $ex['outcomes'][] = ['index' => $idx, 'status' => 'uncertain'];
                $ex['halted'] = true;
                $ex['cursor'] = $total;
                $ex['log'][] = $line;
            } elseif ($e->needsLogin || $transport) {
                $line = 'Abgebrochen · ' . $desc . ': ' . $msg . ' Restliche Vorgänge übersprungen.';
                $ex['outcomes'][] = ['index' => $idx, 'status' => 'skipped'];
                $ex['halted'] = true;
                $ex['cursor'] = $total;
                $ex['log'][] = $line;
            } else {
                $line = 'Abgelehnt · ' . $desc . ': ' . $msg;
                $ex['outcomes'][] = ['index' => $idx, 'status' => 'rejected'];
                $ex['cursor'] = $idx + 1;
                $ex['log'][] = $line;
            }
        }
    }
    $done = ((int)$ex['cursor'] >= $total) || !empty($ex['halted']);
    if ($done) {
        $log = $ex['log'];
        unset($_SESSION['batch_exec']);
        api_record_history($log);
    }
    return ['done' => $done, 'lines' => [$line], 'total' => $total];
}

function api_dispatch(string $path, array $body, array $cfg, int $uid): array
{
    $user = api_user();

    switch ($path) {
        // --- OPNsense session -------------------------------------------------
        case 'opnsense/connect': {
            $opn = &$_SESSION['opn'];
            if (!empty($opn['cookies'])) {
                return ['opnsense' => api_opn_state($cfg, $uid)];
            }
            $force = !empty($body['force']);
            $saved = creds_exists($uid);
            $disconnected = !empty($opn['disconnected']);
            if ($saved && (!$disconnected || $force)) {
                try {
                    $client = new OpnClient($cfg, $uid, $_SESSION['opn']);
                    $client->relogin();
                } catch (OpnError $e) {
                    if ($e->needsLogin) {
                        $uname = $e->username ?? creds_username($uid);
                        $msg = $e->rejected || str_contains($e->getMessage(), 'abgelehnt')
                            ? 'Die gespeicherte OPNsense-Anmeldung wurde abgelehnt. Bitte erneut anmelden.'
                            : $e->getMessage();
                        throw new ApiError($msg, ['needs_login' => true, 'username' => $uname]);
                    }
                    throw new ApiError($e->getMessage(), ['needs_login' => false]);
                }
                return ['opnsense' => api_opn_state($cfg, $uid)];
            }
            $uname = creds_username($uid);
            throw new ApiError('', ['needs_login' => true, 'username' => $uname]);
        }

        case 'opnsense/login': {
            $username = (string)($body['username'] ?? '');
            $password = (string)($body['password'] ?? '');
            if (trim($username) === '' || $password === '') {
                throw new ApiError('Benutzername und Passwort eingeben.', ['needs_login' => true, 'username' => $username]);
            }
            try {
                $client = new OpnClient($cfg, $uid, $_SESSION['opn']);
                $client->loginFresh($username, $password);
            } catch (OpnError $e) {
                $msg = $e->rejected
                    ? 'Anmeldung bei OPNsense fehlgeschlagen. Benutzername oder Passwort prüfen.'
                    : $e->getMessage();
                throw new ApiError($msg, ['needs_login' => true, 'username' => $username]);
            }
            $_SESSION['opn']['disconnected'] = false;
            try {
                creds_save($uid, $username, $password);
            } catch (Throwable $e) {
                // Logged in for this browser session, but the auto-login record could not be stored.
                error_log('iserv-tfk-manager credentials: ' . $e->getMessage());
            }
            return ['opnsense' => api_opn_state($cfg, $uid)];
        }

        case 'opnsense/disconnect': {
            $_SESSION['opn'] = ['cookies' => [], 'csrf' => null, 'expired' => false, 'disconnected' => true];
            return ['opnsense' => api_opn_state($cfg, $uid)];
        }

        case 'opnsense/forget': {
            creds_delete($uid);
            $_SESSION['opn'] = ['cookies' => [], 'csrf' => null, 'expired' => false, 'disconnected' => true];
            return ['opnsense' => api_opn_state($cfg, $uid)];
        }

        // --- Leases and pools ---------------------------------------------------
        case 'leases/refresh': {
            $vlans = tfk_vlans($cfg);
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $dynamic = $client->dynamicLeases($vlans);
            [, $pools] = api_pools_update($cfg, $vlans, $snapshot['managed'], $dynamic);
            return ['snapshot' => $snapshot, 'dynamic' => $dynamic, 'pools' => $pools];
        }

        case 'pools/save': {
            $vlans = tfk_vlans($cfg);
            $rangesIn = $body['ranges'] ?? null;
            if (!is_array($rangesIn) || count($rangesIn) !== count($vlans)) {
                throw new ApiError('Bitte für jedes VLAN einen Bereich angeben.');
            }
            $ranges = [];
            foreach ($vlans as $i => $vlan) {
                $r = $rangesIn[$i] ?? null;
                if (!is_array($r)) {
                    throw new ApiError('Bitte für jedes VLAN einen Bereich angeben.');
                }
                $ranges[] = ['start' => (string)($r['start'] ?? ''), 'end' => (string)($r['end'] ?? '')];
            }
            $saved = state_read_json('pools.json', null);
            $state = pools_load(is_array($saved) ? $saved : null, $vlans);
            $res = pools_save_ranges($state, $ranges, $vlans);
            if (empty($res['ok'])) {
                throw new ApiError((string)($res['error'] ?? 'Bereiche konnten nicht gespeichert werden.'));
            }
            state_write_json('pools.json', pools_persist_payload($res['state']));
            $public = pools_public($res['state'], $vlans, array_fill(0, count($vlans), null));
            $public['message'] = 'Bereiche gespeichert. Leases aktualisieren, um die Auslastung neu zu berechnen.';
            return ['pools' => $public];
        }

        case 'pools/detect': {
            $vlans = tfk_vlans($cfg);
            $iface = (string)($body['iface'] ?? '');
            $found = false;
            foreach ($vlans as $vlan) {
                if ($vlan['iface'] === $iface) {
                    $found = true;
                    break;
                }
            }
            if (!$found) {
                throw new ApiError('Unbekannte Schnittstelle.');
            }
            $client = api_opn_client($cfg, $uid);
            $range = $client->dhcpRange($iface);
            return ['start' => $range['start'], 'end' => $range['end']];
        }

        case 'pools/usage_csv': {
            $csv = state_file_text('usage.csv');
            if ($csv === null || trim($csv) === '') {
                throw new ApiError('Noch keine Auslastung aufgezeichnet.');
            }
            if (!str_starts_with($csv, "\xEF\xBB\xBF")) {
                $csv = "\xEF\xBB\xBF" . $csv;
            }
            return ['csv' => $csv];
        }

        // --- Inventory sync -----------------------------------------------------
        case 'inventory/compare': {
            $vlans = tfk_vlans($cfg);
            [$network, $vlan] = api_network_index($vlans, $body['network'] ?? null);
            $incoming = api_incoming($body, $cfg, $network);
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $existing = $snapshot['managed'][$network] ?? [];
            $compare = leases_compare($incoming['rows'], $existing);
            $labels = api_status_labels();
            $entries = [];
            foreach ($compare['entries'] as $e) {
                $entries[] = [
                    'lease' => $e['lease'],
                    'status' => $e['status'],
                    'status_label' => $labels[$e['status']] ?? $e['status'],
                    'matches' => array_values($e['matches'] ?? []),
                ];
            }
            $summary = [];
            foreach ($compare['summary'] as $s) {
                $summary[] = [
                    'status' => $s['status'],
                    'label' => $labels[$s['status']] ?? $s['status'],
                    'count' => (int)$s['count'],
                ];
            }
            return [
                'network' => $network,
                'label' => $vlan['label'],
                'incoming' => ['source' => $incoming['source'], 'label' => $incoming['label'], 'count' => count($incoming['rows'])],
                'existing' => ['label' => 'OPNsense', 'count' => count($existing)],
                'entries' => $entries,
                'summary' => $summary,
                'ignored' => array_values($incoming['ignored']),
            ];
        }

        case 'batch/prepare': {
            $vlans = tfk_vlans($cfg);
            [$network, $vlan] = api_network_index($vlans, $body['network'] ?? null);
            $incoming = api_incoming($body, $cfg, $network);
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $existing = $snapshot['managed'][$network] ?? [];
            $compare = leases_compare($incoming['rows'], $existing);
            $rawChoices = leases_batch_choices($compare['entries']);
            $verbLabels = ['add' => 'Hinzufügen', 'update' => 'Aktualisieren', 'delete' => 'Löschen'];
            $choices = [];
            $counts = ['add' => 0, 'update' => 0, 'delete' => 0];
            foreach ($rawChoices as $c) {
                $verb = (string)$c['verb'];
                $blockers = is_array($c['blockers'] ?? null) ? array_values($c['blockers']) : [];
                $choices[] = [
                    'id' => (int)$c['id'],
                    'verb' => $verb,
                    'verb_label' => $verbLabels[$verb] ?? $verb,
                    'lease' => $c['lease'],
                    'old' => $c['old'] ?? null,
                    'blockers' => $blockers,
                    'selected' => (bool)($c['selected'] ?? false),
                    'blocked' => count($blockers) > 0,
                    'description' => (string)($c['description'] ?? ''),
                ];
                $counts[$verb] = ($counts[$verb] ?? 0) + 1;
            }
            unset($_SESSION['batch_exec']);
            $_SESSION['batch'] = ['network' => $network, 'label' => $vlan['label'], 'choices' => $choices];
            return [
                'network' => $network,
                'label' => $vlan['label'],
                'ignored' => array_values($incoming['ignored']),
                'choices' => $choices,
                'adds' => $counts['add'],
                'updates' => $counts['update'],
                'deletes' => $counts['delete'],
            ];
        }

        case 'batch/apply': {
            if (empty($_SESSION['batch']) || !is_array($_SESSION['batch'])) {
                throw new ApiError('Kein Stapel vorbereitet.');
            }
            $batch = $_SESSION['batch'];
            $network = (int)$batch['network'];
            $label = (string)$batch['label'];
            $choices = $batch['choices'];
            $selected = $body['selected'] ?? [];
            $sel = [];
            if (is_array($selected)) {
                foreach ($selected as $v) {
                    if (is_int($v) || (is_string($v) && ctype_digit($v))) {
                        $sel[] = (int)$v;
                    }
                }
            }
            $sel = array_values(array_unique($sel));
            if (!$sel) {
                throw new ApiError('Keine Änderungen ausgewählt.');
            }
            $ops = leases_batch_ops($choices, $sel);
            if (!$ops) {
                throw new ApiError('Keine Änderungen ausgewählt.');
            }
            $vlans = tfk_vlans($cfg);
            if (!isset($vlans[$network])) {
                throw new ApiError('Unbekanntes VLAN.');
            }
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $fresh = $snapshot['managed'][$network] ?? [];
            $err = leases_batch_validate($ops, $fresh);
            if ($err !== null) {
                unset($_SESSION['batch']);
                throw new ApiError($err, ['stale' => true]);
            }
            if (!empty($body['dry_run'])) {
                $lines = [];
                foreach ($ops as $op) {
                    $lines[] = 'Probelauf · ' . leases_op_description($op);
                }
                api_record_history(array_merge([$label . ' · ' . count($ops) . ' geplante Änderungen'], $lines));
                return ['dry_run' => true, 'total' => count($ops), 'lines' => $lines];
            }
            unset($_SESSION['batch']);
            $_SESSION['batch_exec'] = [
                'network' => $network,
                'label' => $label,
                'ops' => $ops,
                'total' => count($ops),
                'cursor' => 0,
                'log' => [],
                'current' => $fresh,
                'outcomes' => [],
                'halted' => false,
            ];
            return ['dry_run' => false, 'total' => count($ops)];
        }

        case 'batch/next':
            return api_batch_next_step($cfg, $uid, tfk_vlans($cfg));

        case 'batch/run': {
            if (empty($_SESSION['batch_exec']) || !is_array($_SESSION['batch_exec'])) {
                throw new ApiError('Kein Stapel aktiv.');
            }
            $maxSteps = (int)($body['max_steps'] ?? 10);
            if ($maxSteps < 1) {
                $maxSteps = 1;
            } elseif ($maxSteps > 50) {
                $maxSteps = 50;
            }
            $budgetMs = (int)($body['time_budget_ms'] ?? 12000);
            if ($budgetMs < 2000) {
                $budgetMs = 2000;
            } elseif ($budgetMs > 30000) {
                $budgetMs = 30000;
            }
            $vlans = tfk_vlans($cfg);
            $total = (int)($_SESSION['batch_exec']['total'] ?? 0);
            $start = microtime(true);
            $lines = [];
            $done = false;
            $steps = 0;
            while ($steps < $maxSteps) {
                $step = api_batch_next_step($cfg, $uid, $vlans);
                $lines = array_merge($lines, $step['lines']);
                $steps++;
                $done = (bool)$step['done'];
                if ($done) {
                    break;
                }
                if (((microtime(true) - $start) * 1000.0) >= $budgetMs) {
                    break;
                }
            }
            $doneSteps = $total;
            if (!$done && !empty($_SESSION['batch_exec']) && is_array($_SESSION['batch_exec'])) {
                $doneSteps = (int)($_SESSION['batch_exec']['cursor'] ?? 0);
            }
            return [
                'done' => $done,
                'lines' => $lines,
                'total' => $total,
                'progress' => ['done_steps' => $doneSteps, 'total' => $total],
            ];
        }

        case 'batch/cancel': {
            if (empty($_SESSION['batch_exec']) || !is_array($_SESSION['batch_exec'])) {
                throw new ApiError('Kein Stapel aktiv.');
            }
            $ex = $_SESSION['batch_exec'];
            $total = (int)$ex['total'];
            $pos = min((int)$ex['cursor'] + 1, max(1, $total));
            $line = 'Abgebrochen vor Vorgang ' . $pos . ' von ' . $total . '.';
            $log = $ex['log'];
            $log[] = $line;
            unset($_SESSION['batch_exec']);
            api_record_history($log);
            return ['lines' => [$line]];
        }

        // --- Move dynamic lease to static --------------------------------------
        case 'leases/move/review': {
            $vlans = tfk_vlans($cfg);
            $draft = api_draft_from_body($body, $vlans);
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $report = leases_move_review($draft, $snapshot, $vlans);
            return ['report' => $report];
        }

        case 'leases/move/apply': {
            $vlans = tfk_vlans($cfg);
            $draft = api_draft_from_body($body, $vlans);
            $action = (string)($body['action'] ?? '');
            if (!in_array($action, ['add', 'update'], true)) {
                throw new ApiError('Unbekannte Aktion.');
            }
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $plan = leases_move_prepare($draft, $action, $snapshot, $vlans);
            if (empty($plan['ok'])) {
                throw new ApiError((string)($plan['error'] ?? 'Änderung konnte nicht vorbereitet werden.'));
            }
            $desc = (string)$plan['description'];
            try {
                $client->applyChange((string)$plan['path'], $plan['body']);
            } catch (OpnError $e) {
                api_record_history(['Fehler · ' . $desc . ': ' . $e->getMessage()]);
                $extra = [];
                if ($e->uncertain) {
                    $extra['uncertain'] = true;
                }
                if ($e->needsLogin) {
                    $extra['needs_login'] = true;
                    $extra['username'] = $e->username;
                }
                throw new ApiError($e->getMessage(), $extra);
            }
            api_record_history(['OK · ' . $desc]);
            return ['description' => $desc];
        }

        // --- History ------------------------------------------------------------
        case 'history/list':
            return ['entries' => state_history()];

        // --- Paired devices (remote executor) -----------------------------------
        case 'devices/list':
            return ['devices' => devices_list_for_user($uid)];

        case 'devices/revoke': {
            $id = is_string($body['id'] ?? null) ? (string)$body['id'] : '';
            if ($id === '' || !preg_match('/^[a-f0-9]{24}$/', $id) || !devices_revoke($id, $uid)) {
                throw new ApiError('Gerät nicht gefunden.');
            }
            devices_destroy_state($id);
            return ['revoked' => true];
        }

        // --- Monitoring: firewall log -------------------------------------------
        case 'firewall/poll': {
            $client = api_opn_client($cfg, $uid);
            $events = $client->firewallPoll(3.0);
            return ['events' => $events];
        }

        // --- Monitoring: services ------------------------------------------------
        case 'services/list': {
            $client = api_opn_client($cfg, $uid);
            $services = mon_services_parse($client->services());
            return ['services' => $services];
        }

        case 'services/action': {
            $action = (string)($body['action'] ?? '');
            $id = (string)($body['id'] ?? '');
            if (!in_array($action, ['start', 'restart', 'stop'], true)) {
                throw new ApiError('Ungültige Dienstaktion.');
            }
            if (!mon_service_valid_id($id)) {
                throw new ApiError('Ungültige Dienst-ID.');
            }
            $client = api_opn_client($cfg, $uid);
            $before = mon_services_parse($client->services());
            $row = null;
            foreach ($before as $s) {
                if ($s['id'] === $id) {
                    $row = $s;
                    break;
                }
            }
            if ($row === null) {
                throw new ApiError('Dienst ' . $id . ' existiert nicht mehr; nichts gesendet.', ['services' => $before]);
            }
            if ($action === 'stop' && !mon_service_can_stop($row)) {
                throw new ApiError('Stoppen von ' . $id . ' ist blockiert; bitte Neustart verwenden.', ['services' => $before]);
            }
            $stateLabel = static fn(?bool $running): string => $running === null ? 'unbekannt' : ($running ? 'läuft' : 'gestoppt');
            $beforeState = $stateLabel((bool)$row['running']);
            $errMsg = null;
            $actionErr = null;
            try {
                $client->serviceAction($action, $id);
            } catch (OpnError $e) {
                $errMsg = $e->getMessage();
                $actionErr = $e;
            }
            sleep(2);
            $after = null;
            $reloadErr = null;
            try {
                $after = mon_services_parse($client->services());
            } catch (Throwable $e) {
                if ($e instanceof OpnError) {
                    $reloadErr = $e;
                }
                if ($after === null) {
                    $after = $before;
                }
            }
            $nowRunning = null;
            foreach ($after as $s) {
                if ($s['id'] === $id) {
                    $nowRunning = (bool)$s['running'];
                    break;
                }
            }
            $change = $beforeState . ' → ' . $stateLabel($nowRunning);
            if ($errMsg === null) {
                return ['message' => $action . ' ' . $id . ': ' . $change, 'services' => $after];
            }
            $extra = ['services' => $after];
            $loginErr = ($actionErr instanceof OpnError && $actionErr->needsLogin) ? $actionErr : null;
            if ($loginErr === null && $reloadErr instanceof OpnError && $reloadErr->needsLogin) {
                $loginErr = $reloadErr;
            }
            if ($loginErr !== null) {
                $extra['needs_login'] = true;
                $extra['username'] = $loginErr->username;
            }
            throw new ApiError($action . ' ' . $id . ': ' . $errMsg . ' (' . $change . ')', $extra);
        }

        // --- Monitoring: system log ----------------------------------------------
        case 'syslog/probe': {
            $log = (string)($body['log'] ?? '');
            if (!mon_syslog_valid_log($log)) {
                throw new ApiError('Ungültiger Logname.');
            }
            $client = api_opn_client($cfg, $uid);
            try {
                $payload = $client->systemLog($log, mon_syslog_request_body($log, 1, 1, '', ''));
                $parsed = mon_syslog_parse($payload);
                return ['log' => $log, 'access' => count($parsed['rows']) === 0 ? 'empty' : 'readable', 'reason' => ''];
            } catch (OpnError $e) {
                if ($e->needsLogin) {
                    throw $e;
                }
                return ['log' => $log, 'access' => 'unreadable', 'reason' => $e->getMessage()];
            } catch (RuntimeException $e) {
                return ['log' => $log, 'access' => 'unreadable', 'reason' => $e->getMessage()];
            }
        }

        case 'syslog/read': {
            $log = (string)($body['log'] ?? '');
            if (!mon_syslog_valid_log($log)) {
                throw new ApiError('Ungültiger Logname.');
            }
            $page = max(1, (int)($body['page'] ?? 1));
            $count = (int)($body['count'] ?? 100);
            if ($count < 1) {
                $count = 100;
            }
            if ($count > 500) {
                $count = 500;
            }
            $severity = (string)($body['severity'] ?? '');
            if ($severity === 'any') {
                $severity = '';
            }
            $search = (string)($body['search'] ?? '');
            $client = api_opn_client($cfg, $uid);
            $payload = $client->systemLog($log, mon_syslog_request_body($log, $page, $count, $severity, $search));
            $parsed = mon_syslog_parse($payload);
            $rows = $parsed['rows'];
            $total = $parsed['total'];
            $loaded = count($rows);
            $hasNext = $total !== null ? (($page * $count) < $total) : ($loaded === $count);
            $pageCount = $total !== null ? max(1, (int)ceil($total / max(1, $count))) : ($hasNext ? $page + 1 : $page);
            return [
                'rows' => $rows,
                'total' => $total,
                'page' => $page,
                'count' => $count,
                'has_next' => $hasNext,
                'page_count' => $pageCount,
            ];
        }

        // --- Monitoring: updates ---------------------------------------------------
        case 'updates/load': {
            $client = api_opn_client($cfg, $uid);
            $errors = [];
            $product = [];
            try {
                $info = $client->systemInformation();
                $time = $client->systemTime();
                $product = mon_updates_product($info, $time);
            } catch (OpnError $e) {
                if ($e->needsLogin) {
                    throw $e;
                }
                $errors[] = 'Version nicht lesbar: ' . $e->getMessage();
            } catch (RuntimeException $e) {
                $errors[] = 'Version nicht lesbar: ' . $e->getMessage();
            }
            $changes = [];
            try {
                $replies = [];
                foreach (['upgraded', 'downgraded', 'installed'] as $phrase) {
                    $replies[] = $client->systemLog('pkg', ['current' => 1, 'rowCount' => 500, 'severity' => '', 'searchPhrase' => $phrase]);
                }
                $collected = mon_updates_collect($replies);
                foreach ($collected as $row) {
                    $changes[] = ['cells' => $row['cells']];
                }
            } catch (OpnError $e) {
                if ($e->needsLogin) {
                    throw $e;
                }
                $errors[] = 'Paket-Log nicht lesbar: ' . $e->getMessage();
            } catch (RuntimeException $e) {
                $errors[] = 'Paket-Log nicht lesbar: ' . $e->getMessage();
            }
            $config = [];
            try {
                $reply = $client->systemLog('audit', ['current' => 1, 'rowCount' => 500, 'severity' => '', 'searchPhrase' => 'changed configuration']);
                $hist = mon_updates_history($reply);
                foreach ($hist as $row) {
                    $config[] = ['cells' => $row['cells']];
                }
            } catch (OpnError $e) {
                if ($e->needsLogin) {
                    throw $e;
                }
                $errors[] = 'Konfigurationsverlauf nicht lesbar: ' . $e->getMessage();
            } catch (RuntimeException $e) {
                $errors[] = 'Konfigurationsverlauf nicht lesbar: ' . $e->getMessage();
            }
            return ['product' => $product, 'changes' => $changes, 'config' => $config, 'errors' => $errors];
        }

        // --- Monitoring: network activity -----------------------------------------
        case 'activity/analyze': {
            $snapshot = is_array($body['snapshot'] ?? null) ? $body['snapshot'] : [];
            $dynamic = is_array($body['dynamic'] ?? null) ? $body['dynamic'] : [];
            $events = is_array($body['events'] ?? null) ? $body['events'] : [];
            return mon_analysis($snapshot, $dynamic, $events, tfk_vlans($cfg));
        }
    }

    throw new ApiError('Unbekannter API-Aufruf.');
}

function api_handle(string $method, string $path, array $cfg): never
{
    header('Content-Type: application/json; charset=utf-8');
    $uid = isset($_SESSION['uid']) ? (int)$_SESSION['uid'] : 0;
    if ($uid <= 0) {
        api_respond(['ok' => false, 'error' => 'Nicht angemeldet.'], 401);
    }
    if (!isset($_SESSION['opn']) || !is_array($_SESSION['opn'])) {
        $_SESSION['opn'] = api_default_opn();
    }
    $path = trim($path, '/');
    if ($path === 'session') {
        if ($method !== 'GET' && $method !== 'POST') {
            api_respond(['ok' => false, 'error' => 'Methode nicht erlaubt.'], 405);
        }
        try {
            api_respond(api_session_payload($cfg, $uid));
        } catch (Throwable $e) {
            error_log('iserv-tfk-manager api: ' . $e->getMessage());
            api_respond(['ok' => false, 'error' => 'Interner Serverfehler.']);
        }
    }
    if ($method !== 'POST') {
        api_respond(['ok' => false, 'error' => 'Methode nicht erlaubt.'], 405);
    }
    $csrf = (string)($_SESSION['csrf'] ?? '');
    $provided = (string)($_SERVER['HTTP_X_TFK_CSRF'] ?? '');
    if ($csrf === '' || $provided === '' || !hash_equals($csrf, $provided)) {
        api_respond(['ok' => false, 'error' => 'Ungültige Sitzung. Bitte Seite neu laden.'], 403);
    }
    $raw = file_get_contents('php://input');
    if ($raw === false) {
        $raw = '';
    }
    if (strlen($raw) > 8 * 1024 * 1024) {
        api_respond(['ok' => false, 'error' => 'Anfrage ist zu groß.']);
    }
    $body = [];
    if (trim($raw) !== '') {
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            api_respond(['ok' => false, 'error' => 'Ungültige Anfrage.']);
        }
        $body = $decoded;
    }
    try {
        $result = api_dispatch($path, $body, $cfg, $uid);
        api_respond(['ok' => true] + $result);
    } catch (OpnError $e) {
        api_respond(api_opn_error_payload($e));
    } catch (ApiError $e) {
        api_respond(['ok' => false, 'error' => $e->getMessage()] + $e->extra);
    } catch (RuntimeException $e) {
        api_respond(['ok' => false, 'error' => $e->getMessage()]);
    } catch (Throwable $e) {
        error_log('iserv-tfk-manager api: ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine());
        api_respond(['ok' => false, 'error' => 'Interner Serverfehler.']);
    }
}
