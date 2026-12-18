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
$longName = devices_sanitize_name(str_repeat('ä', 200));
assert(strlen($longName) <= 80 * 2 && preg_match('//u', $longName) === 1, 'long UTF-8 name stays valid UTF-8');
assert(devices_sanitize_name("a\x00b\x1fc") === 'abc');
$invalidUtf8Name = devices_sanitize_name("Bad\xFFiPad");
assert($invalidUtf8Name === 'BadiPad' && preg_match('//u', $invalidUtf8Name) === 1, 'invalid UTF-8 bytes removed');
assert(devices_request_valid($v['request']) !== null);
assert(devices_request_valid(['redirect_uri' => 'https://evil.example']) === null);

// Loopback redirect for the desktop app: only http://127.0.0.1:<1024..65535>/pair, exact.
foreach ([
    'http://127.0.0.1:1024/pair',
    'http://127.0.0.1:8765/pair',
    'http://127.0.0.1:65535/pair',
] as $loopbackUri) {
    $lv = devices_validate_pair_request(array_merge($pairParams, ['redirect_uri' => $loopbackUri]));
    assert($lv['ok'] === true && $lv['request']['redirect_uri'] === $loopbackUri, 'accepted loopback redirect: ' . $loopbackUri);
}
foreach ([
    'http://localhost:8765/pair',
    'http://127.0.0.2:8765/pair',
    'http://192.168.0.1:8765/pair',
    'https://127.0.0.1:8765/pair',
    'http://127.0.0.1:1023/pair',
    'http://127.0.0.1:01024/pair',
    'http://127.0.0.1:08765/pair',
    'http://127.0.0.1:65536/pair',
    'http://127.0.0.1:0/pair',
    'http://127.0.0.1:/pair',
    'http://127.0.0.1/pair',
    'http://127.0.0.1:8765/pair/',
    'http://127.0.0.1:8765/other',
    'http://127.0.0.1:8765/pair?x=1',
    'http://127.0.0.1:8765/pair?',
    'http://127.0.0.1:8765/pair#frag',
    'http://user@127.0.0.1:8765/pair',
    'http://127.0.0.1@evil.example:8765/pair',
    'http://127.0.0.1:8765@evil.example/pair',
    ' http://127.0.0.1:8765/pair',
    'http://127.0.0.1:8765/pair ',
    "http://127.0.0.1:8765/pair\n",
    "tfkmanager://pair\n",
    'https://evil.example/cb',
    'tfkmanager://pair2',
] as $badRedirect) {
    $bad = devices_validate_pair_request(array_merge($pairParams, ['redirect_uri' => $badRedirect]));
    assert(
        $bad['ok'] === false && $bad['error'] === 'Ungültige Weiterleitungsadresse.',
        'invalid redirect rejected: ' . $badRedirect
    );
}
$loopRequest = devices_validate_pair_request(array_merge($pairParams, ['redirect_uri' => 'http://127.0.0.1:8765/pair']));
assert(devices_request_valid($loopRequest['request']) !== null, 'stored loopback request stays valid');
$loopCreated = devices_create_pairing_code($loopRequest['request'], 7, 'alice', 1_000_000);
assert($loopCreated['ok'] === true && $loopCreated['redirect_uri'] === 'http://127.0.0.1:8765/pair');
$loopStored = json_decode((string)file_get_contents(devices_pairing_dir() . '/' . hash('sha256', $loopCreated['code']) . '.json'), true);
assert(is_array($loopStored) && $loopStored['redirect_uri'] === 'http://127.0.0.1:8765/pair', 'loopback redirect stored with pairing code');

// --- Pairing code creation, hashing, one-time consumption --------------------
$created = devices_create_pairing_code($v['request'], 7, 'alice', 1_000_000);
assert($created['ok'] === true && $created['state'] === 'appstate-123');
$code = $created['code'];
$codeFile = devices_pairing_dir() . '/' . hash('sha256', $code) . '.json';
assert(is_file($codeFile));
assert(!str_contains((string)file_get_contents($codeFile), $code), 'pairing code stored only as hash');
assert(devices_pair_redirect_url(['code' => $code, 'state' => 'appstate-123']) === TFK_PAIR_REDIRECT_URI . '?code=' . $code . '&state=appstate-123');
$loopRedirect = 'http://127.0.0.1:8765/pair';
assert(devices_pair_redirect_url(['code' => $code, 'state' => 'appstate-123'], $loopRedirect) === $loopRedirect . '?code=' . $code . '&state=appstate-123');
assert(devices_pair_redirect_url(['error' => 'access_denied', 'state' => 'appstate-123'], $loopRedirect) === $loopRedirect . '?error=access_denied&state=appstate-123');
assert(devices_pair_redirect_url(['error' => 'access_denied', 'state' => 'appstate-123'], TFK_PAIR_REDIRECT_URI) === TFK_PAIR_REDIRECT_URI . '?error=access_denied&state=appstate-123');
assert(devices_pair_redirect_url(['code' => $code], 'https://evil.example/cb') === TFK_PAIR_REDIRECT_URI . '?code=' . $code, 'invalid redirect URL falls back to custom scheme');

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
$staleRecord = $muchLater['record'];

// --- Refresh rotation --------------------------------------------------------
$r = devices_refresh($tok['refresh_token'], $t0 + 200);
assert($r['ok'] === true && $r['access_token'] !== $tok['access_token'] && $r['refresh_token'] !== $tok['refresh_token']);
assert($r['device']['id'] === $deviceId);
assert(devices_find_by_token($tok['access_token'], 'access', $t0 + 200)['code'] === 'token_invalid', 'old access token invalid after refresh');
assert(devices_find_by_token($tok['refresh_token'], 'refresh', $t0 + 200)['code'] === 'refresh_invalid', 'old refresh token invalid after refresh');
assert(devices_refresh($tok['refresh_token'], $t0 + 200)['code'] === 'refresh_invalid');
$access2 = $r['access_token'];
$refresh2 = $r['refresh_token'];
// A stale touch based on the pre-refresh record must not roll back the rotated hashes.
assert(devices_touch($staleRecord, $t0 + 250) === null, 'stale touch rejected after rotation');
assert(devices_find_by_token($access2, 'access', $t0 + 250)['ok'] === true, 'new access token survives stale touch');
assert(devices_find_by_token($refresh2, 'refresh', $t0 + 250)['ok'] === true, 'new refresh token survives stale touch');
assert(devices_find_by_token($access2, 'access', $t0 + 250)['record']['last_seen_at'] === $t0 + 200, 'stale touch did not modify last_seen');
assert(devices_authenticate($access2, $cfg, $t0 + 300, $accessCheck)['ok'] === true);
assert(devices_refresh($refresh2, $t0 + 300 + DEVICES_REFRESH_TTL + 1)['code'] === 'refresh_invalid');

// Concurrent interleaving: a refresh rotates tokens while an old-token request waits for the
// IServ access check. That stale request must be rejected and must not roll the rotation back.
$race = devices_issue_tokens(7, 'alice', 'Race iPad', $t0 + 600);
$oldAccessRace = $race['access_token'];
$oldRefreshRace = $race['refresh_token'];
$raceRefreshResult = null;
$raceCheck = static function (array $cfg, string $username) use (&$raceRefreshResult, $oldRefreshRace, $t0): ?int {
    $raceRefreshResult = devices_refresh($oldRefreshRace, $t0 + 601);
    return $username === 'alice' ? 7 : null;
};
$raceAuth = devices_authenticate($oldAccessRace, $cfg, $t0 + 602, $raceCheck);
assert($raceRefreshResult['ok'] === true, 'concurrent refresh succeeded');
assert($raceAuth['ok'] === false && $raceAuth['http'] === 401 && $raceAuth['code'] === 'token_invalid', 'stale request after concurrent refresh is rejected');
assert(devices_find_by_token($raceRefreshResult['access_token'], 'access', $t0 + 603)['ok'] === true, 'new access token survives stale request');
assert(devices_find_by_token($raceRefreshResult['refresh_token'], 'refresh', $t0 + 603)['ok'] === true, 'new refresh token survives stale request');
assert(devices_find_by_token($oldAccessRace, 'access', $t0 + 603)['code'] === 'token_invalid', 'old access token stays invalid');
assert(devices_revoke($race['device']['id'], 7) === true);

// --- Devices list / revoke / ownership / expiry cleanup ----------------------
$list = devices_list_for_user(7, $t0 + 310);
assert(count($list) === 1 && $list[0]['id'] === $deviceId && $list[0]['device_name'] === 'iPad Testgerät');
assert($list[0]['created_at'] === devices_iso($t0 + 5));
assert($list[0]['last_seen_at'] === devices_iso($t0 + 300));
assert(devices_list_for_user(8, $t0 + 310) === []);
assert(devices_revoke($deviceId, 8) === false, 'other IServ user cannot revoke');
assert(devices_revoke('../../etc/passwd', 7) === false);
$currentAuth = devices_authenticate($access2, $cfg, $t0 + 310, $accessCheck);
assert($currentAuth['ok'] === true);
$currentRecord = $currentAuth['record'];
assert(devices_authenticate($access2, $cfg, $t0 + DEVICES_ACCESS_TTL + 400, $accessCheck)['code'] === 'token_expired');

// Second device for uid 7; expiry cleanup removes only expired records.
$tok2 = devices_issue_tokens(7, 'alice', 'Zweites iPad', $t0 + 500);
$list2 = devices_list_for_user(7, $t0 + 510);
assert(count($list2) === 2 && $list2[0]['id'] === $tok2['device']['id'], 'newest device first');
assert(devices_revoke($deviceId, 7) === true);
assert(!is_file($recPath));
assert(devices_touch($currentRecord, $t0 + 520) === null, 'touch after revoke does not recreate file');
assert(!is_file($recPath));
assert(count(devices_list_for_user(7, $t0 + 520)) === 1);
assert(devices_list_for_user(7, $t0 + 500 + DEVICES_REFRESH_TTL + 1) === []);
assert(!is_file(devices_base_dir() . '/' . $tok2['device']['id'] . '.json'), 'expired device record cleaned up');

// Negative IServ account ids are valid for pairing, token refresh and listing.
$negCode = devices_create_pairing_code($v['request'], -10085, 'soeren.schroeder', 500_000);
assert($negCode['ok'] === true);
$negTok = devices_exchange_code($negCode['code'], $verifier, 500_005);
assert($negTok['ok'] === true);
$negRec = devices_find_by_token($negTok['access_token'], 'access', 500_010);
assert($negRec['ok'] === true && $negRec['record']['iserv_uid'] === -10085);
$negRefresh = devices_refresh($negTok['refresh_token'], 500_020);
assert($negRefresh['ok'] === true);
$negAfter = devices_find_by_token($negRefresh['access_token'], 'access', 500_025);
assert($negAfter['ok'] === true && $negAfter['record']['iserv_uid'] === -10085);
assert(count(devices_list_for_user(-10085, 500_030)) === 1);
assert(devices_revoke($negTok['device']['id'], -10085) === true);
assert(devices_create_pairing_code($v['request'], 0, 'nobody', 500_000)['ok'] === false);
