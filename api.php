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
    return [
        'ok' => true,
        'version' => TFK_VERSION,
        'iserv_user' => (string)($_SESSION['iserv_user'] ?? ''),
        'remote_enabled' => !empty($cfg['remote_enabled']),
        'config' => api_config_payload($cfg),
        'opnsense' => api_opn_state($cfg, $uid),
    ];
}

/** Router address, networks and a pending certificate change, shared by web and remote session. */
function api_config_payload(array $cfg): array
{
    $auto = networks_auto($cfg);
    $cert = null;
    try {
        $cert = cert_state(opn_normalize_base((string)($cfg['opnsense_url'] ?? '')))['changed'] ?? null;
    } catch (OpnError $e) {
        // No usable router address yet.
    }
    return [
        'opnsense_url' => (string)($cfg['opnsense_url'] ?? ''),
        'vlans' => tfk_vlans($cfg),
        'networks_auto' => $auto,
        'interfaces' => $auto ? networks_state($cfg)['interfaces'] : [],
        'cert_changed' => $cert === null ? null : ['fingerprint' => $cert['fingerprint'], 'at' => $cert['at']],
    ];
}

/** Learn which interface carries which network, from the lease API and the router's interface list. */
function api_networks_refresh(array $cfg, OpnClient $client, ?array $staticPayload = null, array $dynamicPayload = []): void
{
    if (!networks_auto($cfg)) {
        return;
    }
    try {
        $staticPayload ??= $client->staticPayload();
        try {
            $list = $client->interfacesInfo();
        } catch (OpnError $e) {
            if ($e->needsLogin) {
                throw $e;
            }
            $list = []; // not offered or not permitted: the lease API alone is enough
        }
        networks_remember($cfg, $list, $dynamicPayload, $staticPayload);
    } catch (OpnError $e) {
        if ($e->needsLogin) {
            throw $e;
        }
    }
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

/** Networks that were never matched against the router may be shown, but not changed. */
function api_require_writable(array $vlan): void
{
    if (($vlan['source'] ?? '') === 'default') {
        throw new ApiError('Die Netze wurden auf dem TFK Router noch nicht erkannt. Bitte zuerst in der Web-Oberfläche unter „Aktuelle Leases“ die Netz-Zuordnung bestätigen.');
    }
}

/** $iface: the interface the client means; a mismatch stops the request instead of hitting another network. */
function api_network_index(array $vlans, mixed $value, mixed $iface = null): array
{
    if (is_string($value) && ctype_digit($value)) {
        $value = (int)$value;
    }
    if (!is_int($value) || !isset($vlans[$value])) {
        throw new ApiError('Unbekanntes VLAN.');
    }
    if (is_string($iface) && $iface !== '' && $iface !== $vlans[$value]['iface']) {
        throw new ApiError('Die Zuordnung der Netze hat sich geändert. Bitte Leases aktualisieren und erneut versuchen.');
    }
    if (!($vlans[$value]['available'] ?? true)) {
        throw new ApiError($vlans[$value]['label'] . ' wurde auf dem TFK Router nicht gefunden.');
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
    $message = '';
    $res = state_with_lock('pools.json', static function () use ($vlans, $staticsByVlan, $dynamic, &$message): array {
        $saved = state_read_json('pools.json', null);
        $state = pools_load(is_array($saved) ? $saved : null, $vlans);
        $res = pools_update($state, $staticsByVlan, $dynamic, $vlans, date('Y-m-d H:i'));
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
        return $res;
    });
    $public = pools_public($res['state'], $vlans, $res['usage']);
    $public['message'] = $message;
    return [$res['state'], $public];
}

function api_filter_incoming_rows(array $rows, array $cidrs): array
{
    if ($cidrs === []) {
        return [$rows, 0];
    }
    $kept = [];
    $filtered = 0;
    foreach ($rows as $row) {
        $ip = is_array($row) ? (string)($row['ip'] ?? '') : '';
        $inNet = false;
        foreach ($cidrs as $cidr) {
            if (opn_ipv4_in_cidr($ip, (string)$cidr)) {
                $inNet = true;
                break;
            }
        }
        if ($inNet) {
            $kept[] = $row;
        } else {
            $filtered++;
        }
    }
    return [$kept, $filtered];
}

function api_incoming(array $body, array $cfg, int $network, array $allowedCidrs = []): array
{
    $vlans = tfk_vlans($cfg);
    if (!isset($vlans[$network])) {
        throw new ApiError('Unbekanntes VLAN.');
    }
    $source = (string)($body['source'] ?? 'csv');
    if ($source === 'iserv') {
        $norm = leases_normalize_rows(iserv_hosts_rows(tfk_db($cfg)));
        [$rows, $filtered] = api_filter_incoming_rows($norm['rows'], $allowedCidrs);
        return [
            'source' => 'iserv',
            'label' => 'IServ',
            'rows' => $rows,
            'ignored' => $norm['ignored'],
            'filtered' => $filtered,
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
    [$rows, $filtered] = api_filter_incoming_rows($parsed['rows'], $allowedCidrs);
    return [
        'source' => 'csv',
        'label' => $label,
        'rows' => $rows,
        'ignored' => $parsed['ignored'],
        'filtered' => $filtered,
    ];
}

function api_status_labels(): array
{
    return [
        'added' => 'Neu',
        'conflict' => 'Konflikt',
        'duplicate' => 'Doppelt',
        'missing' => 'Nur in TFK',
        'same' => 'Unverändert',
        'incoming' => 'Eingehend',
        'existing' => 'Vorhanden',
    ];
}

function api_draft_from_body(array $body, array $vlans): array
{
    [$network] = api_network_index($vlans, $body['network'] ?? null, $body['iface'] ?? null);
    $original = null;
    if (isset($body['original']) && is_array($body['original'])) {
        $original = [
            'name' => (string)($body['original']['name'] ?? ''),
            'ip' => (string)($body['original']['ip'] ?? ''),
            'mac' => (string)($body['original']['mac'] ?? ''),
        ];
    }
    return [
        'network' => $network,
        'name' => (string)($body['name'] ?? ''),
        'ip' => (string)($body['ip'] ?? ''),
        'mac' => (string)($body['mac'] ?? ''),
        'update_ip' => array_key_exists('update_ip', $body) ? (bool)$body['update_ip'] : true,
        'update_mac' => array_key_exists('update_mac', $body) ? (bool)$body['update_mac'] : true,
        'original' => $original,
    ];
}

const API_BATCH_TTL = 86400;

function api_batch_store_path(string $scope): string
{
    return tfk_state_dir() . '/batches/' . hash('sha256', $scope) . '.json';
}

function api_batch_store_read(string $scope, ?int $now = null): array
{
    $now ??= time();
    $file = api_batch_store_path($scope);
    $empty = ['prepared' => null, 'exec' => null, 'updated_at' => 0];
    if (!is_file($file)) {
        return $empty;
    }
    $raw = @file_get_contents($file);
    $data = $raw === false ? null : json_decode($raw, true);
    if (!is_array($data) || !isset($data['updated_at']) || (int)$data['updated_at'] < $now - API_BATCH_TTL) {
        if (is_array($data) && isset($data['exec']) && is_array($data['exec'])) {
            $old = $data['exec'];
            $oldLog = (isset($old['log']) && is_array($old['log'])) ? $old['log'] : [];
            if ($oldLog !== []) {
                $oldTotal = (int)($old['total'] ?? 0);
                $oldPos = min((int)($old['cursor'] ?? 0) + 1, max(1, $oldTotal));
                $oldLog[] = 'Abgebrochen vor Vorgang ' . $oldPos . ' von ' . $oldTotal . ' (Stapel abgelaufen).';
                api_record_history($oldLog);
            }
        }
        @unlink($file);
        return $empty;
    }
    return [
        'prepared' => (isset($data['prepared']) && is_array($data['prepared'])) ? $data['prepared'] : null,
        'exec' => (isset($data['exec']) && is_array($data['exec'])) ? $data['exec'] : null,
        'updated_at' => (int)$data['updated_at'],
    ];
}

function api_batch_store_write(string $scope, array $store, ?int $now = null): void
{
    $data = [
        'prepared' => (isset($store['prepared']) && is_array($store['prepared'])) ? $store['prepared'] : null,
        'exec' => (isset($store['exec']) && is_array($store['exec'])) ? $store['exec'] : null,
        'updated_at' => $now ?? time(),
    ];
    $dir = tfk_state_dir() . '/batches';
    $file = api_batch_store_path($scope);
    if ($data['prepared'] === null && $data['exec'] === null) {
        @unlink($file);
        return;
    }
    tfk_ensure_dir(tfk_state_dir(), 0700);
    tfk_ensure_dir($dir, 0700);
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        throw new RuntimeException('Stapelzustand konnte nicht gespeichert werden.');
    }
    $tmp = @tempnam($dir, '.tmp-');
    if ($tmp === false) {
        throw new RuntimeException('Stapelzustand konnte nicht gespeichert werden.');
    }
    @chmod($tmp, 0600);
    if (@file_put_contents($tmp, $json . "\n", LOCK_EX) === false) {
        @unlink($tmp);
        throw new RuntimeException('Stapelzustand konnte nicht gespeichert werden.');
    }
    if (!@rename($tmp, $file)) {
        @unlink($file);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            throw new RuntimeException('Stapelzustand konnte nicht gespeichert werden.');
        }
    }
    @chmod($file, 0600);
}

/** Scope of the active batch store: per device for the remote API, per browser session otherwise. */
function api_batch_scope(): string
{
    $scope = (string)($_SESSION['batch_scope'] ?? '');
    if ($scope === '') {
        $scope = 'session-' . hash('sha256', session_id() ?: 'cli');
        $_SESSION['batch_scope'] = $scope;
    }
    return $scope;
}

/** Re-check device revocation and the remote_enabled switch before each batch step of a remote device. */
function api_remote_step_guard(array $cfg): ?array
{
    if (empty($_SESSION['remote_device']) || !is_array($_SESSION['remote_device'])) {
        return null; // browser request
    }
    $fresh = $cfg;
    $reloaded = tfk_config_reload();
    if (is_array($reloaded)) {
        $fresh = $reloaded;
    }
    if (empty($fresh['remote_enabled'])) {
        return [
            'reason' => 'remote_disabled',
            'error' => 'Remote-Zugriff ist auf diesem IServ nicht aktiviert.',
            'needs_login' => false,
            'username' => null,
        ];
    }
    $id = (string)($_SESSION['remote_device']['id'] ?? '');
    $path = devices_record_path($id);
    $rec = ($path !== null && is_file($path)) ? devices_read_json($path) : null;
    if ($rec === null || (int)($rec['iserv_uid'] ?? 0) !== (int)($_SESSION['remote_device']['iserv_uid'] ?? 0)) {
        return [
            'reason' => 'device_revoked',
            'error' => 'Gerät wurde widerrufen.',
            'needs_login' => false,
            'username' => null,
        ];
    }
    return null;
}

/**
 * Execute one queued live-batch operation (shared by browser batch/next and remote batch/run).
 * The queue lives in the persistent batch store so session cleanup cannot lose progress/history.
 * Returns structured outcome fields (outcome/halted/uncertain/needs_login/reason/error/done_steps).
 */
function api_batch_next_step(array $cfg, int $uid, array $vlans): array
{
    $scope = api_batch_scope();
    $store = api_batch_store_read($scope);
    if (empty($store['exec']) || !is_array($store['exec'])) {
        throw new ApiError('Kein Stapel aktiv.');
    }
    $ex = $store['exec'];
    $total = (int)($ex['total'] ?? 0);
    $finish = static function (array $log) use (&$store, $scope): void {
        if ($log === []) {
            $log = ['Keine Vorgänge ausgeführt.'];
        }
        api_record_history($log);
        $store['exec'] = null;
        api_batch_store_write($scope, $store);
    };
    $queueAbort = static function (array $guard, int $cursor) use (&$store, $finish, $total): array {
        $pos = min($cursor + 1, max(1, $total));
        $line = 'Abgebrochen vor Vorgang ' . $pos . ' von ' . $total . ': ' . (string)($guard['error'] ?? 'Stapel abgebrochen.') . ' Restliche Vorgänge übersprungen.';
        $log = (isset($store['exec']['log']) && is_array($store['exec']['log'])) ? $store['exec']['log'] : [];
        $log[] = $line;
        $finish($log);
        return [
            'done' => true, 'lines' => [$line], 'total' => $total, 'done_steps' => $total,
            'outcome' => 'queue_aborted', 'halted' => true, 'uncertain' => false,
            'needs_login' => !empty($guard['needs_login']),
            'username' => $guard['username'] ?? null,
            'reason' => (string)($guard['reason'] ?? 'aborted'),
            'error' => (string)($guard['error'] ?? 'Stapel abgebrochen.'),
        ];
    };

    if ((int)($ex['cursor'] ?? 0) >= $total || !empty($ex['halted'])) {
        $log = (isset($ex['log']) && is_array($ex['log']) && $ex['log'] !== []) ? $ex['log'] : ['Keine Vorgänge ausgeführt.'];
        $finish($log);
        return [
            'done' => true, 'lines' => [], 'total' => $total, 'done_steps' => $total,
            'outcome' => 'done', 'halted' => false, 'uncertain' => false,
            'needs_login' => false, 'username' => null, 'reason' => null, 'error' => null,
        ];
    }

    $guard = api_remote_step_guard($cfg);
    if ($guard !== null) {
        return $queueAbort($guard, (int)($ex['cursor'] ?? 0));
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
    $outcome = 'ok';
    $halted = false;
    $uncertain = false;
    $needsLogin = false;
    $reason = null;
    $errText = null;
    $username = null;

    if ($opError !== null) {
        $line = 'Übersprungen · ' . $desc . ': ' . $opError;
        $ex['outcomes'][] = ['index' => $idx, 'status' => 'skipped'];
        $ex['cursor'] = $idx + 1;
        $ex['log'][] = $line;
        $outcome = 'skipped';
    } elseif ((string)($op['verb'] ?? '') === 'iserv_add') {
        $lease = is_array($op['lease'] ?? null) ? $op['lease'] : [];
        try {
            iserv_host_add(tfk_db_write($cfg), $lease);
            $line = 'OK · ' . $desc;
            $ex['outcomes'][] = ['index' => $idx, 'status' => 'ok'];
            $ex['cursor'] = $idx + 1;
            $ex['log'][] = $line;
            $outcome = 'ok';
        } catch (Throwable $e) {
            $line = 'Abgelehnt · ' . $desc . ': ' . $e->getMessage();
            $ex['outcomes'][] = ['index' => $idx, 'status' => 'rejected'];
            $ex['cursor'] = $idx + 1;
            $ex['log'][] = $line;
            $outcome = 'rejected';
        }
    } else {
        $change = leases_batch_change($op, (int)$ex['network'], $vlans);
        if (($change['description'] ?? '') !== '') {
            $desc = (string)$change['description'];
        }
        try {
            $client = api_opn_client($cfg, $uid);
            // Repeat the revocation/disable check immediately before the write (api_opn_client may have re-logged in).
            $guard = api_remote_step_guard($cfg);
            if ($guard !== null) {
                return $queueAbort($guard, $idx);
            }
            $client->applyChange((string)$change['path'], $change['body']);
            $line = 'OK · ' . $desc;
            $ex['outcomes'][] = ['index' => $idx, 'status' => 'ok'];
            $ex['cursor'] = $idx + 1;
            $ex['log'][] = $line;
            $outcome = 'ok';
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
                $outcome = 'uncertain';
                $halted = true;
                $uncertain = true;
                $reason = 'uncertain';
                $errText = 'Schreibvorgang unbestätigt. Bestand aktualisieren und Ergebnis prüfen.';
            } elseif ($e->needsLogin || $transport) {
                $line = 'Abgebrochen · ' . $desc . ': ' . $msg . ' Restliche Vorgänge übersprungen.';
                $ex['outcomes'][] = ['index' => $idx, 'status' => 'skipped'];
                $ex['halted'] = true;
                $ex['cursor'] = $total;
                $ex['log'][] = $line;
                $outcome = 'aborted';
                $halted = true;
                $needsLogin = (bool)$e->needsLogin;
                $reason = $needsLogin ? 'needs_login' : 'transport';
                $username = $needsLogin ? (creds_username($uid) ?? $e->username) : null;
                $errText = $needsLogin
                    ? 'OPNsense-Anmeldung erforderlich.'
                    : 'OPNsense ist nicht erreichbar. Verbleibende Vorgänge übersprungen.';
            } else {
                $line = 'Abgelehnt · ' . $desc . ': ' . $msg;
                $ex['outcomes'][] = ['index' => $idx, 'status' => 'rejected'];
                $ex['cursor'] = $idx + 1;
                $ex['log'][] = $line;
                $outcome = 'rejected';
            }
        }
    }
    $done = ((int)$ex['cursor'] >= $total) || !empty($ex['halted']);
    if ($done) {
        $finish((isset($ex['log']) && is_array($ex['log'])) ? $ex['log'] : []);
    } else {
        $store['exec'] = $ex;
        api_batch_store_write($scope, $store);
    }
    return [
        'done' => $done, 'lines' => [$line], 'total' => $total,
        'done_steps' => $done ? $total : (int)$ex['cursor'],
        'outcome' => $outcome, 'halted' => $halted, 'uncertain' => $uncertain,
        'needs_login' => $needsLogin, 'username' => $username,
        'reason' => $reason, 'error' => $errText,
    ];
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
                api_networks_refresh($cfg, $client);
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
            api_networks_refresh($cfg, $client);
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
            $client = api_opn_client($cfg, $uid);
            $dynamicPayload = $client->dynamicPayload();
            $staticPayload = $client->staticPayload();
            api_networks_refresh($cfg, $client, $staticPayload, $dynamicPayload);
            $vlans = tfk_vlans($cfg);
            $snapshot = opn_parse_snapshot($staticPayload, $vlans);
            $dynamic = opn_parse_dynamic($dynamicPayload, $vlans);
            [, $pools] = api_pools_update($cfg, $vlans, $snapshot['managed'], $dynamic);
            $config = api_config_payload($cfg);
            if ($config['networks_auto'] && $config['interfaces'] === []) {
                $config['interfaces'] = networks_from_static($staticPayload);
            }
            return ['snapshot' => $snapshot, 'dynamic' => $dynamic, 'pools' => $pools, 'config' => $config];
        }

        case 'networks/save': {
            if (!networks_auto($cfg)) {
                throw new ApiError('Die Netze sind in den IServ-Einstellungen fest eingetragen.');
            }
            $ifaces = $body['ifaces'] ?? null;
            networks_choose($cfg, is_array($ifaces) ? $ifaces : null);
            return ['config' => api_config_payload($cfg)];
        }

        case 'router/trust': {
            cert_accept(opn_normalize_base((string)($cfg['opnsense_url'] ?? '')), (string)($body['fingerprint'] ?? ''));
            return ['config' => api_config_payload($cfg)];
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
            $res = state_with_lock('pools.json', static function () use ($ranges, $vlans): array {
                $saved = state_read_json('pools.json', null);
                $state = pools_load(is_array($saved) ? $saved : null, $vlans);
                $res = pools_save_ranges($state, $ranges, $vlans);
                if (empty($res['ok'])) {
                    throw new ApiError((string)($res['error'] ?? 'Bereiche konnten nicht gespeichert werden.'));
                }
                state_write_json('pools.json', pools_persist_payload($res['state']));
                return $res;
            });
            $public = pools_public($res['state'], $vlans, array_fill(0, count($vlans), null));
            $public['message'] = 'Bereiche gespeichert. Leases aktualisieren, um die Auslastung neu zu berechnen.';
            return ['pools' => $public];
        }

        case 'pools/detect': {
            $vlans = tfk_vlans($cfg);
            $iface = (string)($body['iface'] ?? '');
            $found = false;
            foreach ($vlans as $vlan) {
                if ($iface !== '' && $vlan['iface'] === $iface) {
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
            [$network, $vlan] = api_network_index($vlans, $body['network'] ?? null, $body['iface'] ?? null);
            $client = api_opn_client($cfg, $uid);
            $networks = $client->interfaceNetworks($vlans);
            $incoming = api_incoming($body, $cfg, $network, $networks[$network] ?? []);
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
                'incoming' => ['source' => $incoming['source'], 'label' => $incoming['label'], 'count' => count($incoming['rows']), 'filtered' => (int)($incoming['filtered'] ?? 0)],
                'existing' => ['label' => 'OPNsense', 'count' => count($existing)],
                'entries' => $entries,
                'summary' => $summary,
                'ignored' => array_values($incoming['ignored']),
            ];
        }

        case 'batch/prepare': {
            $vlans = tfk_vlans($cfg);
            [$network, $vlan] = api_network_index($vlans, $body['network'] ?? null, $body['iface'] ?? null);
            $client = api_opn_client($cfg, $uid);
            $networks = $client->interfaceNetworks($vlans);
            $incoming = api_incoming($body, $cfg, $network, $networks[$network] ?? []);
            $snapshot = $client->reservationSnapshot($vlans);
            $existing = $snapshot['managed'][$network] ?? [];
            $compare = leases_compare($incoming['rows'], $existing);
            $rawChoices = leases_batch_choices($compare['entries']);
            $verbLabels = ['add' => 'Hinzufügen', 'update' => 'Aktualisieren', 'delete' => 'Löschen', 'iserv_add' => 'In IServ anlegen'];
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
            if (empty($_SESSION['remote_device'])) {
                $nextChoiceId = 0;
                foreach ($choices as $choice) {
                    $nextChoiceId = max($nextChoiceId, (int)$choice['id'] + 1);
                }
                foreach ($compare['entries'] as $entry) {
                    if (($entry['status'] ?? '') !== 'missing' || !is_array($entry['lease'] ?? null)) {
                        continue;
                    }
                    $choices[] = [
                        'id' => $nextChoiceId++,
                        'verb' => 'iserv_add',
                        'verb_label' => $verbLabels['iserv_add'],
                        'lease' => $entry['lease'],
                        'old' => null,
                        'blockers' => [],
                        'selected' => false,
                        'blocked' => false,
                        'description' => leases_describe('iserv_add', $entry['lease'], null),
                    ];
                }
            }
            $scope = api_batch_scope();
            $store = api_batch_store_read($scope);
            if (!empty($store['exec']) && is_array($store['exec'])) {
                // A new preparation replaces a queued/partial live batch: finalize its history first.
                $old = $store['exec'];
                $oldLog = (isset($old['log']) && is_array($old['log'])) ? $old['log'] : [];
                if ($oldLog !== []) {
                    $oldTotal = (int)($old['total'] ?? 0);
                    $oldPos = min((int)($old['cursor'] ?? 0) + 1, max(1, $oldTotal));
                    $oldLog[] = 'Abgebrochen vor Vorgang ' . $oldPos . ' von ' . $oldTotal . ' (neuer Stapel vorbereitet).';
                    api_record_history($oldLog);
                }
            }
            $store['prepared'] = ['network' => $network, 'label' => $vlan['label'], 'choices' => $choices];
            $store['exec'] = null;
            api_batch_store_write($scope, $store);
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
            $scope = api_batch_scope();
            $store = api_batch_store_read($scope);
            if (empty($store['prepared']) || !is_array($store['prepared'])) {
                throw new ApiError('Kein Stapel vorbereitet.');
            }
            $batch = $store['prepared'];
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
            api_network_index($vlans, $network);
            if (empty($body['dry_run'])) {
                api_require_writable($vlans[$network]);
            }
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $fresh = $snapshot['managed'][$network] ?? [];
            $err = leases_batch_validate($ops, $fresh);
            if ($err !== null) {
                $store['prepared'] = null;
                api_batch_store_write($scope, $store);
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
            $store['prepared'] = null;
            $store['exec'] = [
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
            api_batch_store_write($scope, $store);
            return ['dry_run' => false, 'total' => count($ops)];
        }

        case 'batch/next': {
            $res = api_batch_next_step($cfg, $uid, tfk_vlans($cfg));
            return ['done' => $res['done'], 'lines' => $res['lines'], 'total' => $res['total']];
        }

        case 'batch/run': {
            $scope = api_batch_scope();
            $store = api_batch_store_read($scope);
            if (empty($store['exec']) || !is_array($store['exec'])) {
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
            $total = (int)($store['exec']['total'] ?? 0);
            $start = microtime(true);
            $lines = [];
            $steps = 0;
            $done = false;
            $halted = false;
            $uncertain = false;
            $needsLogin = false;
            $username = null;
            $reason = null;
            $error = null;
            $processed = 0;
            $doneSteps = 0;
            $counts = ['ok' => 0, 'rejected' => 0, 'skipped' => 0, 'uncertain' => 0];
            while ($steps < $maxSteps) {
                $step = api_batch_next_step($cfg, $uid, $vlans);
                $lines = array_merge($lines, $step['lines']);
                $steps++;
                $doneSteps = (int)($step['done_steps'] ?? $doneSteps);
                $outcome = (string)($step['outcome'] ?? 'done');
                if ($outcome !== 'queue_aborted' && $outcome !== 'done') {
                    $processed++;
                    if ($outcome === 'ok') {
                        $counts['ok']++;
                    } elseif ($outcome === 'rejected') {
                        $counts['rejected']++;
                    } elseif ($outcome === 'uncertain') {
                        $counts['uncertain']++;
                    } else {
                        $counts['skipped']++;
                    }
                }
                if (!empty($step['halted'])) {
                    $halted = true;
                    $uncertain = array_key_exists('uncertain', $step) ? (bool)$step['uncertain'] : false;
                    $needsLogin = array_key_exists('needs_login', $step) ? (bool)$step['needs_login'] : false;
                    if (array_key_exists('username', $step)) {
                        $username = $step['username'];
                    }
                    if (array_key_exists('reason', $step)) {
                        $reason = $step['reason'];
                    }
                    if (array_key_exists('error', $step)) {
                        $error = $step['error'];
                    }
                }
                $done = (bool)$step['done'];
                if ($done) {
                    break;
                }
                if (((microtime(true) - $start) * 1000.0) >= $budgetMs) {
                    break;
                }
            }
            return [
                'done' => $done,
                'halted' => $halted,
                'uncertain' => $uncertain,
                'needs_login' => $needsLogin,
                'username' => $username,
                'reason' => ($done && !$halted) ? null : $reason,
                'error' => $error,
                'lines' => $lines,
                'total' => $total,
                'processed' => $processed,
                'counts' => $counts,
                'progress' => ['done_steps' => $doneSteps, 'total' => $total],
            ];
        }

        case 'batch/cancel': {
            $scope = api_batch_scope();
            $store = api_batch_store_read($scope);
            if (empty($store['exec']) || !is_array($store['exec'])) {
                throw new ApiError('Kein Stapel aktiv.');
            }
            $ex = $store['exec'];
            $total = (int)$ex['total'];
            $pos = min((int)$ex['cursor'] + 1, max(1, $total));
            $line = 'Abgebrochen vor Vorgang ' . $pos . ' von ' . $total . '.';
            $log = (isset($ex['log']) && is_array($ex['log'])) ? $ex['log'] : [];
            $log[] = $line;
            api_record_history($log);
            $store['exec'] = null;
            api_batch_store_write($scope, $store);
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
            if (!in_array($action, ['add', 'update', 'delete'], true)) {
                throw new ApiError('Unbekannte Aktion.');
            }
            api_require_writable($vlans[$draft['network']]);
            $client = api_opn_client($cfg, $uid);
            $snapshot = $client->reservationSnapshot($vlans);
            $original = isset($draft['original']) && is_array($draft['original']) ? $draft['original'] : null;
            $plan = leases_move_prepare($draft, $action, $snapshot, $vlans, $original);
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
                throw new ApiError('Dienst ' . $id . ' existiert nicht mehr; nichts wurde gesendet.', ['services' => $before]);
            }
            if ($action === 'stop' && !mon_service_can_stop($row)) {
                throw new ApiError('Stoppen von ' . $id . ' ist gesperrt; stattdessen neu starten.', ['services' => $before]);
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
                $errors[] = 'Paketprotokoll nicht lesbar: ' . $e->getMessage();
            } catch (RuntimeException $e) {
                $errors[] = 'Paketprotokoll nicht lesbar: ' . $e->getMessage();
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
    if ($uid === 0) {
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
    // Browser batches are scoped to this PHP session (remote requests use their device id).
    if (session_id() !== '') {
        $_SESSION['batch_scope'] = 'session-' . hash('sha256', (string)session_id());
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
