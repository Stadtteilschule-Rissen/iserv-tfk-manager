<?php
declare(strict_types=1);

// Tests for persistent batch store helpers and the remote batch step guard.

function remote_guard_test_rmdir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    foreach (scandir($dir) ?: [] as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        $path = $dir . '/' . $entry;
        is_dir($path) ? remote_guard_test_rmdir($path) : @unlink($path);
    }
    @rmdir($dir);
}

$guardTmp = sys_get_temp_dir() . '/tfk-guard-test-' . bin2hex(random_bytes(4));
mkdir($guardTmp, 0700, true);
putenv('TFK_STATE_DIR=' . $guardTmp);
putenv('TFK_CONFIG=');
register_shutdown_function(static function () use ($guardTmp): void {
    remote_guard_test_rmdir($guardTmp);
});

$savedSession = $_SESSION ?? null;
$_SESSION = [];

// --- api_remote_step_guard ----------------------------------------------------
$cfg = ['remote_enabled' => true];
assert(api_remote_step_guard($cfg) === null, 'browser request (no remote_device) is not guarded');

$issued = devices_issue_tokens(7, 'alice', 'Guard iPad', time());
$deviceId = $issued['device']['id'];
$_SESSION['remote_device'] = ['id' => $deviceId, 'iserv_uid' => 7, 'iserv_user' => 'alice'];
$_SESSION['batch_scope'] = 'device-' . $deviceId;
assert(api_remote_step_guard($cfg) === null, 'active remote device with remote enabled is allowed');

$denied = api_remote_step_guard(['remote_enabled' => false]);
assert($denied !== null && $denied['reason'] === 'remote_disabled');

// A changed generated config file is noticed even if $cfg still says enabled.
$configFile = $guardTmp . '/config.php';
file_put_contents($configFile, "<?php return ['remote_enabled' => false];\n");
putenv('TFK_CONFIG=' . $configFile);
$denied = api_remote_step_guard($cfg);
assert($denied !== null && $denied['reason'] === 'remote_disabled', 'reloaded config disables remote mid-chunk');
file_put_contents($configFile, "<?php return ['remote_enabled' => true];\n");
putenv('TFK_CONFIG=');
assert(api_remote_step_guard($cfg) === null, 'restored config allows again');

// Revoking the device record stops the next step even though the session context is still loaded.
assert(devices_revoke($deviceId, 7) === true);
$denied = api_remote_step_guard($cfg);
assert($denied !== null && $denied['reason'] === 'device_revoked');

// --- persistent batch store ---------------------------------------------------
$scope = 'test-scope-' . bin2hex(random_bytes(4));
$empty = ['prepared' => null, 'exec' => null, 'updated_at' => 0];
assert(api_batch_store_read($scope) === $empty);
$path = api_batch_store_path($scope);
assert(str_ends_with($path, hash('sha256', $scope) . '.json'), 'scope is hashed in file name');
$t = 1_700_000_000;
api_batch_store_write($scope, ['prepared' => ['network' => 0, 'choices' => [['id' => 1]]], 'exec' => ['cursor' => 3]], $t);
$st = api_batch_store_read($scope, $t + 5);
assert($st['prepared']['choices'][0]['id'] === 1 && $st['exec']['cursor'] === 3 && $st['updated_at'] === $t);
api_batch_store_write($scope, ['prepared' => $st['prepared'], 'exec' => null], $t + 10);
$st = api_batch_store_read($scope, $t + 15);
assert($st['prepared']['network'] === 0 && $st['exec'] === null, 'prepared survives clearing exec');
api_batch_store_write($scope, ['prepared' => null, 'exec' => null], $t + 20);
assert(!is_file($path), 'empty store file removed');

// TTL cleanup removes abandoned stores.
api_batch_store_write($scope, ['prepared' => ['x' => 1], 'exec' => null], $t);
assert(is_file($path));
assert(api_batch_store_read($scope, $t + API_BATCH_TTL + 1) === $empty, 'expired store treated as empty');
assert(!is_file($path), 'expired store file removed');

// --- batch step guard aborts a queued remote batch when the device is revoked / remote disabled ---
$_SESSION['iserv_user'] = 'alice';
$vlans = [['label' => 'Grünes Netz', 'iface' => 'lan', 'aliases' => ['lan']]];
$queue = [
    'network' => 0, 'label' => 'Grünes Netz',
    'ops' => [['verb' => 'add', 'lease' => ['name' => 'pc-1', 'ip' => '10.0.0.5', 'mac' => 'AA:BB:CC:DD:EE:01'], 'old' => null]],
    'total' => 1, 'cursor' => 0, 'log' => [], 'current' => [], 'outcomes' => [], 'halted' => false,
];
// devices_authenticate revoked the device earlier; the guard must abort before any OPNsense call.
$deviceScope = 'device-' . $deviceId;
$_SESSION['batch_scope'] = $deviceScope;
api_batch_store_write($deviceScope, ['prepared' => null, 'exec' => $queue]);
$res = api_batch_next_step($cfg, 7, $vlans);
assert($res['done'] === true && $res['halted'] === true && $res['uncertain'] === false && $res['needs_login'] === false, 'guard abort flags');
assert($res['outcome'] === 'queue_aborted' && $res['reason'] === 'device_revoked' && $res['error'] !== '', 'guard abort reason');
assert(count($res['lines']) === 1 && str_starts_with($res['lines'][0], 'Abgebrochen vor Vorgang 1 von 1: Gerät wurde widerrufen.'), 'guard abort line');
assert(api_batch_store_read($deviceScope)['exec'] === null, 'guard abort clears queue');
$history = state_history();
assert(count($history) === 1 && $history[0]['user'] === 'alice' && str_contains($history[0]['text'], 'Abgebrochen vor Vorgang 1 von 1'), 'guard abort records history');

// Remote disabled via freshly reloaded config file aborts the next queued step as well.
$_SESSION['remote_device'] = ['id' => $issued['device']['id'], 'iserv_uid' => 7, 'iserv_user' => 'alice'];
file_put_contents($configFile, "<?php return ['remote_enabled' => false];\n");
putenv('TFK_CONFIG=' . $configFile);
// create a valid device record so only the config switch denies
$issued2 = devices_issue_tokens(7, 'alice', 'Guard iPad 2', time());
$deviceId2 = $issued2['device']['id'];
$_SESSION['remote_device'] = ['id' => $deviceId2, 'iserv_uid' => 7, 'iserv_user' => 'alice'];
$_SESSION['batch_scope'] = 'device-' . $deviceId2;
api_batch_store_write('device-' . $deviceId2, ['prepared' => null, 'exec' => $queue]);
$res = api_batch_next_step($cfg, 7, $vlans);
assert($res['done'] === true && $res['halted'] === true && $res['outcome'] === 'queue_aborted' && $res['reason'] === 'remote_disabled', 'config reload abort');
assert(api_batch_store_read('device-' . $deviceId2)['exec'] === null, 'remote_disabled abort clears queue');
putenv('TFK_CONFIG=');

// An abandoned partial batch that expires after the TTL is finalized into history, not silently dropped.
$expireScope = 'expire-scope-' . bin2hex(random_bytes(4));
api_batch_store_write($expireScope, [
    'prepared' => null,
    'exec' => ['network' => 0, 'label' => 'Test', 'ops' => [], 'total' => 2, 'cursor' => 1, 'log' => ['OK · eins'], 'current' => [], 'outcomes' => [], 'halted' => false],
], $t);
$expiredStored = api_batch_store_read($expireScope, $t + API_BATCH_TTL + 1);
assert($expiredStored['exec'] === null && !is_file(api_batch_store_path($expireScope)), 'expired partial queue removed');
$latestHistory = state_history();
assert(count($latestHistory) === 3 && str_contains($latestHistory[0]['text'], "OK · eins\nAbgebrochen vor Vorgang 2 von 2 (Stapel abgelaufen)."), 'expired partial queue history finalized');

if (is_array($savedSession)) {
    $_SESSION = $savedSession;
}
