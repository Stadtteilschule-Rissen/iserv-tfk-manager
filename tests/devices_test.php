<?php
declare(strict_types=1);

// Remote executor device pairing / token tests.

function devices_test_rmdir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    foreach (scandir($dir) ?: [] as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        $path = $dir . '/' . $entry;
        is_dir($path) ? devices_test_rmdir($path) : @unlink($path);
    }
    @rmdir($dir);
}

$devTmp = sys_get_temp_dir() . '/tfk-devices-test-' . bin2hex(random_bytes(4));
mkdir($devTmp, 0700, true);
putenv('TFK_STATE_DIR=' . $devTmp);
register_shutdown_function(static function () use ($devTmp): void {
    devices_test_rmdir($devTmp);
});

$verifier = tfk_b64url(random_bytes(48));
$challenge = tfk_b64url(hash('sha256', $verifier, true));
$pairParams = [
    'redirect_uri' => TFK_PAIR_REDIRECT_URI,
    'state' => 'appstate-123',
    'code_challenge' => $challenge,
    'code_challenge_method' => 'S256',
    'device_name' => "  iPad\nTestgerät  ",
];

// --- Pair request validation ------------------------------------------------
$v = devices_validate_pair_request($pairParams);
assert($v['ok'] === true && $v['request']['device_name'] === 'iPad Testgerät');
assert($v['request']['state'] === 'appstate-123' && $v['request']['code_challenge'] === $challenge);
foreach ([
    ['redirect_uri' => 'https://evil.example/cb'],
    ['redirect_uri' => 'tfkmanager://pair2'],
    ['state' => ''],
    ['state' => str_repeat('x', 257)],
    ['state' => "bad\nstate"],
    ['code_challenge_method' => 'plain'],
    ['code_challenge' => 'short'],
    ['code_challenge' => str_repeat('a', 44)],
] as $override) {
    $bad = devices_validate_pair_request(array_merge($pairParams, $override));
    assert($bad['ok'] === false && $bad['error'] !== '', 'invalid pair param rejected: ' . json_encode($override));
}
$defaultName = devices_validate_pair_request(array_merge($pairParams, ['device_name' => " \t\n"]));
assert($defaultName['ok'] === true && $defaultName['request']['device_name'] === 'Gerät');
assert(strlen(devices_sanitize_name(str_repeat('ä', 200))) <= 80 * 2);
assert(devices_sanitize_name("a\x00b\x1fc") === 'abc');
assert(devices_request_valid($v['request']) !== null);
assert(devices_request_valid(['redirect_uri' => 'https://evil.example']) === null);

// --- Pairing code creation, hashing, one-time consumption --------------------
$created = devices_create_pairing_code($v['request'], 7, 'alice', 1_000_000);
assert($created['ok'] === true && $created['state'] === 'appstate-123');
$code = $created['code'];
$codeFile = devices_pairing_dir() . '/' . hash('sha256', $code) . '.json';
assert(is_file($codeFile));
assert(!str_contains((string)file_get_contents($codeFile), $code), 'pairing code stored only as hash');
assert(devices_pair_redirect_url(['code' => $code, 'state' => 'appstate-123']) === TFK_PAIR_REDIRECT_URI . '?code=' . $code . '&state=appstate-123');

// Wrong PKCE verifier consumes the code (single use).
$wrong = devices_exchange_code($code, tfk_b64url(random_bytes(48)), 1_000_001);
assert($wrong['ok'] === false && $wrong['code'] === 'pkce_failed');
assert(!is_file($codeFile));
$again = devices_exchange_code($code, $verifier, 1_000_001);
assert($again['ok'] === false && $again['code'] === 'pairing_invalid');

// Expired code.
$exp = devices_create_pairing_code($v['request'], 7, 'alice', 1_000_000);
$late = devices_exchange_code($exp['code'], $verifier, 1_000_000 + DEVICES_PAIR_CODE_TTL + 1);
assert($late['ok'] === false && $late['code'] === 'pairing_expired');
assert(!is_file(devices_pairing_dir() . '/' . hash('sha256', $exp['code']) . '.json'));
$clean = devices_create_pairing_code($v['request'], 7, 'alice', 1_000_000);
$cleanup = devices_create_pairing_code($v['request'], 7, 'alice', 1_000_000 + DEVICES_PAIR_CODE_TTL + 5);
assert($cleanup['ok'] === true);
assert(!is_file(devices_pairing_dir() . '/' . hash('sha256', $clean['code']) . '.json'), 'old pairing code cleaned up');

// Weird verifier formats rejected.
$vc = devices_create_pairing_code($v['request'], 7, 'alice', 2_000_000);
assert(devices_exchange_code($vc['code'], 'too-short', 2_000_001)['ok'] === false);
$vc = devices_create_pairing_code($v['request'], 7, 'alice', 2_000_000);
assert(devices_exchange_code($vc['code'], str_repeat('a', 43) . '!', 2_000_001)['ok'] === false);

// --- Exchange + token records -----------------------------------------------
$t0 = 2_000_000;
$pc = devices_create_pairing_code($v['request'], 7, 'alice', $t0);
$tok = devices_exchange_code($pc['code'], $verifier, $t0 + 5);
assert($tok['ok'] === true && $tok['token_type'] === 'Bearer');
assert(preg_match('/^[A-Za-z0-9_-]{43}$/', $tok['access_token']) === 1);
assert(preg_match('/^[A-Za-z0-9_-]{43}$/', $tok['refresh_token']) === 1);
assert($tok['access_token'] !== $tok['refresh_token']);
assert($tok['expires_in'] === DEVICES_ACCESS_TTL);
assert($tok['device']['device_name'] === 'iPad Testgerät' && $tok['device']['iserv_user'] === 'alice');
assert($tok['device']['last_seen_at'] === null);
$deviceId = $tok['device']['id'];
$recPath = devices_base_dir() . '/' . $deviceId . '.json';
$recRaw = (string)file_get_contents($recPath);
assert(!str_contains($recRaw, $tok['access_token']) && !str_contains($recRaw, $tok['refresh_token']), 'tokens stored only as hashes');
assert(str_contains($recRaw, hash('sha256', $tok['access_token'])));

// Lookup by token.
$found = devices_find_by_token($tok['access_token'], 'access', $t0 + 10);
assert($found['ok'] === true && $found['record']['id'] === $deviceId);
assert(devices_find_by_token('not-a-token', 'access', $t0 + 10)['code'] === 'token_invalid');
assert(devices_find_by_token(tfk_b64url(random_bytes(32)), 'access', $t0 + 10)['code'] === 'token_invalid');

// Access expiry.
assert(devices_find_by_token($tok['access_token'], 'access', $t0 + DEVICES_ACCESS_TTL + 10)['code'] === 'token_expired');

// --- IServ access check + last_seen touch -----------------------------------
$cfg = ['allowed_groups' => ['admins'], 'allowed_roles' => []];
$accessCheck = static function (array $cfg, string $username): ?int {
    $users = $GLOBALS['tfk_test_iserv_users'] ?? [];
    return isset($users[$username]) ? (int)$users[$username] : null;
};
$GLOBALS['tfk_test_iserv_users'] = ['alice' => 7];
$auth = devices_authenticate($tok['access_token'], $cfg, $t0 + 100, $accessCheck);
assert($auth['ok'] === true && $auth['record']['id'] === $deviceId && $auth['record']['last_seen_at'] === $t0 + 100);
$GLOBALS['tfk_test_iserv_users'] = ['alice' => 8];
$authWrongUid = devices_authenticate($tok['access_token'], $cfg, $t0 + 101, $accessCheck);
assert($authWrongUid['ok'] === false && $authWrongUid['http'] === 403 && $authWrongUid['code'] === 'forbidden');
$GLOBALS['tfk_test_iserv_users'] = [];
$authNone = devices_authenticate($tok['access_token'], $cfg, $t0 + 101, $accessCheck);
assert($authNone['ok'] === false && $authNone['code'] === 'forbidden');
$GLOBALS['tfk_test_iserv_users'] = ['alice' => 7];
// last_seen is throttled (less than 55 s later stays unchanged) and updates afterwards.
$later = devices_authenticate($tok['access_token'], $cfg, $t0 + 120, $accessCheck);
assert($later['ok'] === true && $later['record']['last_seen_at'] === $t0 + 100);
$muchLater = devices_authenticate($tok['access_token'], $cfg, $t0 + 200, $accessCheck);
assert($muchLater['ok'] === true && $muchLater['record']['last_seen_at'] === $t0 + 200);

// --- Refresh rotation --------------------------------------------------------
$r = devices_refresh($tok['refresh_token'], $t0 + 200);
assert($r['ok'] === true && $r['access_token'] !== $tok['access_token'] && $r['refresh_token'] !== $tok['refresh_token']);
assert($r['device']['id'] === $deviceId);
assert(devices_find_by_token($tok['access_token'], 'access', $t0 + 200)['code'] === 'token_invalid', 'old access token invalid after refresh');
assert(devices_find_by_token($tok['refresh_token'], 'refresh', $t0 + 200)['code'] === 'refresh_invalid', 'old refresh token invalid after refresh');
assert(devices_refresh($tok['refresh_token'], $t0 + 200)['code'] === 'refresh_invalid');
$access2 = $r['access_token'];
$refresh2 = $r['refresh_token'];
assert(devices_authenticate($access2, $cfg, $t0 + 300, $accessCheck)['ok'] === true);
assert(devices_refresh($refresh2, $t0 + 300 + DEVICES_REFRESH_TTL + 1)['code'] === 'refresh_invalid');

// --- Devices list / revoke / ownership / expiry cleanup ----------------------
$list = devices_list_for_user(7, $t0 + 310);
assert(count($list) === 1 && $list[0]['id'] === $deviceId && $list[0]['device_name'] === 'iPad Testgerät');
assert($list[0]['created_at'] === devices_iso($t0 + 5));
assert($list[0]['last_seen_at'] === devices_iso($t0 + 300));
assert(devices_list_for_user(8, $t0 + 310) === []);
assert(devices_revoke($deviceId, 8) === false, 'other IServ user cannot revoke');
assert(devices_revoke('../../etc/passwd', 7) === false);
assert(devices_authenticate($access2, $cfg, $t0 + 310, $accessCheck)['ok'] === true);
assert(devices_authenticate($access2, $cfg, $t0 + DEVICES_ACCESS_TTL + 400, $accessCheck)['code'] === 'token_expired');

// Second device for uid 7; expiry cleanup removes only expired records.
$tok2 = devices_issue_tokens(7, 'alice', 'Zweites iPad', $t0 + 500);
$list2 = devices_list_for_user(7, $t0 + 510);
assert(count($list2) === 2 && $list2[0]['id'] === $tok2['device']['id'], 'newest device first');
assert(devices_revoke($deviceId, 7) === true);
assert(!is_file($recPath));
assert(count(devices_list_for_user(7, $t0 + 520)) === 1);
assert(devices_list_for_user(7, $t0 + 500 + DEVICES_REFRESH_TTL + 1) === []);
assert(!is_file(devices_base_dir() . '/' . $tok2['device']['id'] . '.json'), 'expired device record cleaned up');
