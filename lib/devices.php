<?php
declare(strict_types=1);

// Device pairing + bearer tokens for the remote executor used by paired apps (iOS/desktop).
// Pairing codes and device tokens are stored only as SHA-256 hashes under the state directory;
// the plaintext values are returned once to the client. No browser session or CSRF is involved.

const TFK_PAIR_REDIRECT_URI = 'tfkmanager://pair';
const DEVICES_ACCESS_TTL = 604800;       // 7 days
const DEVICES_REFRESH_TTL = 7776000;     // 90 days
const DEVICES_PAIR_CODE_TTL = 120;       // 2 minutes
const DEVICES_MAX_NAME_LEN = 80;

function devices_base_dir(): string
{
    return tfk_state_dir() . '/devices';
}

function devices_pairing_dir(): string
{
    return tfk_state_dir() . '/pairing';
}

function devices_locks_dir(): string
{
    return tfk_state_dir() . '/device-locks';
}

function devices_ensure_dir(string $dir): void
{
    tfk_ensure_dir(tfk_state_dir(), 0700);
    tfk_ensure_dir($dir, 0700);
}

/** Serialize all mutations of one device record with an exclusive flock on a lock file. */
function devices_with_lock(string $id, callable $fn): mixed
{
    if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
        throw new InvalidArgumentException('Ungültige Geräte-ID.');
    }
    $dir = devices_locks_dir();
    devices_ensure_dir($dir);
    $lockPath = $dir . '/' . $id . '.lock';
    $fh = @fopen($lockPath, 'c');
    if ($fh === false) {
        throw new RuntimeException('Gerätesperre konnte nicht geöffnet werden.');
    }
    try {
        if (!flock($fh, LOCK_EX)) {
            throw new RuntimeException('Gerätesperre konnte nicht gesetzt werden.');
        }
        return $fn();
    } finally {
        @flock($fh, LOCK_UN);
        @fclose($fh);
    }
}

function devices_write_json(string $path, array $data): void
{
    $dir = dirname($path);
    devices_ensure_dir($dir);
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    if ($json === false) {
        throw new RuntimeException('Gerätedaten konnten nicht gespeichert werden.');
    }
    $tmp = @tempnam($dir, '.tmp-');
    if ($tmp === false) {
        throw new RuntimeException('Gerätedaten konnten nicht gespeichert werden.');
    }
    @chmod($tmp, 0600);
    if (@file_put_contents($tmp, $json . "\n", LOCK_EX) === false) {
        @unlink($tmp);
        throw new RuntimeException('Gerätedaten konnten nicht gespeichert werden.');
    }
    if (!@rename($tmp, $path)) {
        @unlink($path);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new RuntimeException('Gerätedaten konnten nicht gespeichert werden.');
        }
    }
    @chmod($path, 0600);
}

function devices_read_json(string $path): ?array
{
    if (!is_file($path)) {
        return null;
    }
    $raw = @file_get_contents($path);
    if ($raw === false || trim($raw) === '') {
        return null;
    }
    $data = json_decode($raw, true);
    return is_array($data) ? $data : null;
}

function devices_iso(int $ts): string
{
    return gmdate('Y-m-d\TH:i:s\Z', $ts);
}

function devices_sanitize_name(string $name): string
{
    if (preg_match('//u', $name) !== 1) {
        // Query-string names can contain invalid UTF-8; keep printable ASCII bytes only.
        $name = preg_replace('/[^\x20-\x7E]/', '', $name) ?? '';
    }
    $name = trim(str_replace(["\r", "\n", "\t"], ' ', $name));
    $clean = preg_replace('/[\x00-\x1F\x7F]/u', '', $name);
    if ($clean === null) {
        $clean = preg_replace('/[\x00-\x1F\x7F]/', '', $name) ?? '';
    }
    $clean = trim($clean);
    if ($clean === '') {
        return '';
    }
    if (function_exists('mb_substr')) {
        return mb_substr($clean, 0, DEVICES_MAX_NAME_LEN, 'UTF-8');
    }
    return substr($clean, 0, DEVICES_MAX_NAME_LEN);
}

/** True for the custom app scheme or an exact loopback HTTP callback on 127.0.0.1. */
function devices_pair_redirect_valid(string $uri): bool
{
    if ($uri === TFK_PAIR_REDIRECT_URI) {
        return true;
    }
    if (preg_match('#^http://127\.0\.0\.1:([1-9][0-9]{3,4})/pair\z#', $uri, $m) !== 1) {
        return false;
    }
    $port = (int)$m[1];
    return $port >= 1024 && $port <= 65535;
}

/** Validate the query parameters of the pairing entry URL. */
function devices_validate_pair_request(array $params): array
{
    $redirect = is_string($params['redirect_uri'] ?? null) ? (string)$params['redirect_uri'] : '';
    if (!devices_pair_redirect_valid($redirect)) {
        return ['ok' => false, 'error' => 'Ungültige Weiterleitungsadresse.'];
    }
    $state = is_string($params['state'] ?? null) ? (string)$params['state'] : '';
    if ($state === '' || strlen($state) > 256 || preg_match('/[\x00-\x1F\x7F]/', $state)) {
        return ['ok' => false, 'error' => 'Ungültiger Zustandsparameter.'];
    }
    $method = is_string($params['code_challenge_method'] ?? null) ? strtoupper(trim((string)$params['code_challenge_method'])) : 'S256';
    if ($method !== 'S256') {
        return ['ok' => false, 'error' => 'Ungültige PKCE-Methode.'];
    }
    $challenge = is_string($params['code_challenge'] ?? null) ? trim((string)$params['code_challenge']) : '';
    if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $challenge)) {
        return ['ok' => false, 'error' => 'Ungültige PKCE-Angabe.'];
    }
    $name = is_string($params['device_name'] ?? null) ? devices_sanitize_name((string)$params['device_name']) : '';
    if ($name === '') {
        $name = 'Gerät';
    }
    return [
        'ok' => true,
        'error' => '',
        'request' => [
            'redirect_uri' => $redirect,
            'state' => $state,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
            'device_name' => $name,
        ],
    ];
}

/** Re-validate a request stored in the session before showing/confirming it. */
function devices_request_valid(mixed $request): ?array
{
    if (!is_array($request)) {
        return null;
    }
    $check = devices_validate_pair_request([
        'redirect_uri' => $request['redirect_uri'] ?? null,
        'state' => $request['state'] ?? null,
        'code_challenge' => $request['code_challenge'] ?? null,
        'code_challenge_method' => $request['code_challenge_method'] ?? null,
        'device_name' => $request['device_name'] ?? null,
    ]);
    return $check['ok'] ? $check['request'] : null;
}

function devices_cleanup_pairing(?int $now = null): void
{
    $now ??= time();
    $dir = devices_pairing_dir();
    if (!is_dir($dir)) {
        return;
    }
    foreach (glob($dir . '/*.json') ?: [] as $file) {
        $rec = devices_read_json($file);
        if ($rec === null || (int)($rec['expires_at'] ?? 0) <= $now || str_contains($file, '.used-')) {
            @unlink($file);
        }
    }
}

function devices_cleanup_expired(?int $now = null): void
{
    $now ??= time();
    $dir = devices_base_dir();
    if (!is_dir($dir)) {
        return;
    }
    foreach (glob($dir . '/*.json') ?: [] as $file) {
        $id = basename($file, '.json');
        if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
            continue;
        }
        try {
            devices_with_lock($id, static function () use ($file, $now): void {
                if (!is_file($file)) {
                    return;
                }
                $rec = devices_read_json($file);
                if ($rec === null || (int)($rec['refresh_expires_at'] ?? 0) <= $now) {
                    @unlink($file);
                }
            });
        } catch (Throwable $e) {
            // A failing cleanup must not break callers.
        }
    }
}

/** Create a one-time pairing code bound to the pending request and the IServ user. */
function devices_create_pairing_code(array $request, int $uid, string $iservUser, ?int $now = null): array
{
    $now ??= time();
    $valid = devices_request_valid($request);
    if ($valid === null) {
        return ['ok' => false, 'error' => 'Ungültige Kopplungsanfrage.'];
    }
    if ($uid === 0 || trim($iservUser) === '') {
        return ['ok' => false, 'error' => 'Keine gültige IServ-Anmeldung.'];
    }
    devices_cleanup_pairing($now);
    $code = tfk_b64url(random_bytes(32));
    $hash = hash('sha256', $code);
    // Keep the original state for the redirect back to the app (validated length/content above).
    $rec = [
        'code_hash' => $hash,
        'iserv_uid' => $uid,
        'iserv_user' => $iservUser,
        'device_name' => $valid['device_name'],
        'redirect_uri' => $valid['redirect_uri'],
        'code_challenge' => $valid['code_challenge'],
        'state' => (string)$request['state'],
        'created_at' => $now,
        'expires_at' => $now + DEVICES_PAIR_CODE_TTL,
    ];
    devices_write_json(devices_pairing_dir() . '/' . $hash . '.json', $rec);
    return ['ok' => true, 'error' => '', 'code' => $code, 'state' => $rec['state'], 'redirect_uri' => $valid['redirect_uri']];
}

function devices_pair_redirect_url(array $query, string $redirectUri = TFK_PAIR_REDIRECT_URI): string
{
    if (!devices_pair_redirect_valid($redirectUri)) {
        $redirectUri = TFK_PAIR_REDIRECT_URI;
    }
    return $redirectUri . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
}

function devices_public_info(array $rec): array
{
    $last = $rec['last_seen_at'] ?? null;
    return [
        'id' => (string)$rec['id'],
        'device_name' => (string)($rec['device_name'] ?? 'Gerät'),
        'iserv_user' => (string)($rec['iserv_user'] ?? ''),
        'created_at' => devices_iso((int)$rec['created_at']),
        'last_seen_at' => ($last === null || $last === '') ? null : devices_iso((int)$last),
        'access_expires_at' => devices_iso((int)$rec['access_expires_at']),
        'refresh_expires_at' => devices_iso((int)$rec['refresh_expires_at']),
    ];
}

function devices_record_path(string $id): ?string
{
    if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
        return null;
    }
    return devices_base_dir() . '/' . $id . '.json';
}

function devices_issue_tokens(int $uid, string $iservUser, string $deviceName, ?int $now = null): array
{
    $now ??= time();
    $name = devices_sanitize_name($deviceName);
    if ($name === '') {
        $name = 'Gerät';
    }
    $access = tfk_b64url(random_bytes(32));
    $refresh = tfk_b64url(random_bytes(32));
    $rec = [
        'id' => bin2hex(random_bytes(12)),
        'device_name' => $name,
        'iserv_uid' => $uid,
        'iserv_user' => $iservUser,
        'created_at' => $now,
        'last_seen_at' => null,
        'access_expires_at' => $now + DEVICES_ACCESS_TTL,
        'refresh_expires_at' => $now + DEVICES_REFRESH_TTL,
        'access_hash' => hash('sha256', $access),
        'refresh_hash' => hash('sha256', $refresh),
    ];
    devices_write_json(devices_base_dir() . '/' . $rec['id'] . '.json', $rec);
    return [
        'ok' => true,
        'token_type' => 'Bearer',
        'access_token' => $access,
        'refresh_token' => $refresh,
        'expires_in' => DEVICES_ACCESS_TTL,
        'access_expires_at' => devices_iso($rec['access_expires_at']),
        'refresh_expires_at' => devices_iso($rec['refresh_expires_at']),
        'device' => devices_public_info($rec),
    ];
}

/** Consume a pairing code (single use) and issue the first token pair. */
function devices_exchange_code(string $code, string $verifier, ?int $now = null): array
{
    $now ??= time();
    if ($code === '' || strlen($code) > 256 || !preg_match('/^[A-Za-z0-9_-]+$/', $code)) {
        return ['ok' => false, 'code' => 'pairing_invalid', 'error' => 'Kopplungscode ist ungültig oder abgelaufen.'];
    }
    $hash = hash('sha256', $code);
    $src = devices_pairing_dir() . '/' . $hash . '.json';
    if (!is_file($src)) {
        return ['ok' => false, 'code' => 'pairing_invalid', 'error' => 'Kopplungscode ist ungültig oder abgelaufen.'];
    }
    // Consume atomically so two concurrent requests cannot redeem the same code.
    $used = $src . '.used-' . bin2hex(random_bytes(6));
    if (!@rename($src, $used)) {
        return ['ok' => false, 'code' => 'pairing_invalid', 'error' => 'Kopplungscode ist ungültig oder abgelaufen.'];
    }
    $rec = devices_read_json($used);
    @unlink($used);
    if ($rec === null) {
        return ['ok' => false, 'code' => 'pairing_invalid', 'error' => 'Kopplungscode ist ungültig oder abgelaufen.'];
    }
    if ((int)($rec['expires_at'] ?? 0) <= $now) {
        return ['ok' => false, 'code' => 'pairing_expired', 'error' => 'Kopplungscode ist abgelaufen. Bitte erneut koppeln.'];
    }
    if (!preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $verifier)) {
        return ['ok' => false, 'code' => 'pkce_failed', 'error' => 'Sicherheitsprüfung (PKCE) fehlgeschlagen.'];
    }
    $computed = tfk_b64url(hash('sha256', $verifier, true));
    if (!hash_equals((string)($rec['code_challenge'] ?? ''), $computed)) {
        return ['ok' => false, 'code' => 'pkce_failed', 'error' => 'Sicherheitsprüfung (PKCE) fehlgeschlagen.'];
    }
    $uid = (int)($rec['iserv_uid'] ?? 0);
    $user = (string)($rec['iserv_user'] ?? '');
    if ($uid === 0 || $user === '') {
        return ['ok' => false, 'code' => 'pairing_invalid', 'error' => 'Kopplungscode ist ungültig oder abgelaufen.'];
    }
    return devices_issue_tokens($uid, $user, (string)($rec['device_name'] ?? 'Gerät'), $now);
}

/** Find the device record matching a plaintext access or refresh token (hashes only stored). */
function devices_find_by_token(string $token, string $kind = 'access', ?int $now = null): array
{
    $now ??= time();
    $invalidCode = $kind === 'refresh' ? 'refresh_invalid' : 'token_invalid';
    if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $token)) {
        return ['ok' => false, 'code' => $invalidCode];
    }
    $handshake = hash('sha256', $token);
    $hashKey = $kind === 'refresh' ? 'refresh_hash' : 'access_hash';
    $expKey = $kind === 'refresh' ? 'refresh_expires_at' : 'access_expires_at';
    $dir = devices_base_dir();
    if (!is_dir($dir)) {
        return ['ok' => false, 'code' => $invalidCode];
    }
    foreach (glob($dir . '/*.json') ?: [] as $file) {
        $rec = devices_read_json($file);
        if ($rec === null || !isset($rec[$hashKey], $rec[$expKey])) {
            continue;
        }
        if (!hash_equals((string)$rec[$hashKey], $handshake)) {
            continue;
        }
        if ((int)$rec[$expKey] <= $now) {
            if ($kind === 'refresh') {
                return ['ok' => false, 'code' => 'refresh_invalid'];
            }
            return ['ok' => false, 'code' => 'token_expired'];
        }
        return ['ok' => true, 'record' => $rec];
    }
    return ['ok' => false, 'code' => $invalidCode];
}

/** Rotate both tokens; the old access and refresh tokens stop working immediately. */
function devices_refresh(string $refreshToken, ?int $now = null): array
{
    $now ??= time();
    $invalid = ['ok' => false, 'code' => 'refresh_invalid', 'error' => 'Anmeldung ist abgelaufen. Bitte Gerät neu koppeln.'];
    $found = devices_find_by_token($refreshToken, 'refresh', $now);
    if (!$found['ok']) {
        return $invalid;
    }
    $id = (string)($found['record']['id'] ?? '');
    if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
        return $invalid;
    }
    $tokenHash = hash('sha256', $refreshToken);
    try {
        return devices_with_lock($id, static function () use ($id, $tokenHash, $now, $invalid): array {
            $path = devices_record_path($id);
            if ($path === null || !is_file($path)) {
                return $invalid;
            }
            $rec = devices_read_json($path);
            // Re-check under the lock: another refresh or a revoke may have won the race.
            if (
                $rec === null
                || !isset($rec['refresh_hash'], $rec['refresh_expires_at'])
                || !hash_equals((string)$rec['refresh_hash'], $tokenHash)
                || (int)$rec['refresh_expires_at'] <= $now
            ) {
                return $invalid;
            }
            $access = tfk_b64url(random_bytes(32));
            $refresh = tfk_b64url(random_bytes(32));
            $rec['access_hash'] = hash('sha256', $access);
            $rec['refresh_hash'] = hash('sha256', $refresh);
            $rec['access_expires_at'] = $now + DEVICES_ACCESS_TTL;
            $rec['refresh_expires_at'] = $now + DEVICES_REFRESH_TTL;
            devices_write_json($path, $rec);
            return [
                'ok' => true,
                'token_type' => 'Bearer',
                'access_token' => $access,
                'refresh_token' => $refresh,
                'expires_in' => DEVICES_ACCESS_TTL,
                'access_expires_at' => devices_iso($rec['access_expires_at']),
                'refresh_expires_at' => devices_iso($rec['refresh_expires_at']),
                'device' => devices_public_info($rec),
            ];
        });
    } catch (Throwable $e) {
        return $invalid;
    }
}

function devices_iserv_user_allowed(array $cfg, string $username): ?int
{
    return iserv_user_allowed(tfk_db($cfg), $cfg, $username);
}

/** Deterministic server-side PHP session id holding a device's OPNsense/batch state. */
function devices_state_session_id(string $deviceId): string
{
    return 'tfkremote' . substr(hash('sha256', $deviceId), 0, 32);
}

/** Best-effort removal of the per-device state session file (on revoke). */
function devices_destroy_state(string $deviceId): void
{
    if (!preg_match('/^[a-f0-9]{24}$/', $deviceId)) {
        return;
    }
    $path = (string)session_save_path();
    if ($path === '') {
        $path = sys_get_temp_dir();
    } elseif (str_contains($path, ';')) {
        $parts = explode(';', $path);
        $path = (string)end($parts);
    }
    $path = rtrim($path, '/\\');
    if ($path !== '') {
        @unlink($path . '/sess_' . devices_state_session_id($deviceId));
    }
}

/**
 * Authenticate a bearer access token and verify the IServ user still exists and is allowed.
 * Returns ['ok'=>true,'record'=>...] or ['ok'=>false,'http'=>int,'code'=>string,'error'=>string].
 */
function devices_authenticate(string $token, array $cfg, ?int $now = null, ?callable $accessCheck = null): array
{
    $now ??= time();
    $found = devices_find_by_token($token, 'access', $now);
    if (!$found['ok']) {
        $expired = $found['code'] === 'token_expired';
        return [
            'ok' => false,
            'http' => 401,
            'code' => $found['code'],
            'error' => $expired ? 'Zugriffstoken ist abgelaufen.' : 'Zugriffstoken ist ungültig.',
        ];
    }
    $rec = $found['record'];
    try {
        $check = $accessCheck ?? 'devices_iserv_user_allowed';
        $allowedUid = $check($cfg, (string)($rec['iserv_user'] ?? ''));
    } catch (Throwable $e) {
        return ['ok' => false, 'http' => 503, 'code' => 'access_check_failed', 'error' => 'Berechtigung konnte nicht geprüft werden.'];
    }
    if ($allowedUid === null || $allowedUid !== (int)($rec['iserv_uid'] ?? 0)) {
        return ['ok' => false, 'http' => 403, 'code' => 'forbidden', 'error' => 'Kein Zugriff auf TFK Manager.'];
    }
    $touched = devices_touch($rec, $now);
    if ($touched === null) {
        // The record was removed or its tokens rotated while we waited for the access check.
        return ['ok' => false, 'http' => 401, 'code' => 'token_invalid', 'error' => 'Zugriffstoken ist ungültig.'];
    }
    return ['ok' => true, 'record' => $touched];
}

/**
 * Update last_seen_at under the device lock, only if the record still exists and its
 * access token hash matches $rec (so a stale request can never roll back a token rotation).
 * Returns the fresh record, or null if the record is gone or rotated.
 */
function devices_touch(array $rec, ?int $now = null): ?array
{
    $now ??= time();
    $id = (string)($rec['id'] ?? '');
    if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
        return null;
    }
    $incomingHash = (string)($rec['access_hash'] ?? '');
    if ($incomingHash === '') {
        return null;
    }
    try {
        return devices_with_lock($id, static function () use ($id, $incomingHash, $now): ?array {
            $path = devices_record_path($id);
            if ($path === null || !is_file($path)) {
                return null;
            }
            $fresh = devices_read_json($path);
            if ($fresh === null || !isset($fresh['access_hash']) || !hash_equals((string)$fresh['access_hash'], $incomingHash)) {
                return null;
            }
            $last = $fresh['last_seen_at'] ?? null;
            if ($last !== null && (int)$last > $now - 55) {
                return $fresh;
            }
            $fresh['last_seen_at'] = $now;
            devices_write_json($path, $fresh);
            return $fresh;
        });
    } catch (Throwable $e) {
        return null;
    }
}

/** Revoke a device owned by $uid (or pass the device's own uid for self-revocation). */
function devices_revoke(string $id, int $uid): bool
{
    if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
        return false;
    }
    try {
        return devices_with_lock($id, static function () use ($id, $uid): bool {
            $path = devices_record_path($id);
            if ($path === null || !is_file($path)) {
                return false;
            }
            $rec = devices_read_json($path);
            if ($rec === null || (int)($rec['iserv_uid'] ?? 0) !== $uid) {
                return false;
            }
            if (!@unlink($path)) {
                return false;
            }
            clearstatcache(true, $path);
            return !is_file($path);
        });
    } catch (Throwable $e) {
        return false;
    }
}

/** Active paired devices of one IServ user, newest first. */
function devices_list_for_user(int $uid, ?int $now = null): array
{
    $now ??= time();
    $dir = devices_base_dir();
    if (!is_dir($dir)) {
        return [];
    }
    $records = [];
    foreach (glob($dir . '/*.json') ?: [] as $file) {
        $id = basename($file, '.json');
        if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
            continue;
        }
        try {
            $rec = devices_with_lock($id, static function () use ($file, $uid, $now): ?array {
                if (!is_file($file)) {
                    return null;
                }
                $rec = devices_read_json($file);
                if ($rec === null || (int)($rec['refresh_expires_at'] ?? 0) <= $now) {
                    @unlink($file);
                    return null;
                }
                if ((int)($rec['iserv_uid'] ?? 0) !== $uid) {
                    return null;
                }
                return $rec;
            });
        } catch (Throwable $e) {
            continue;
        }
        if (is_array($rec)) {
            $records[] = $rec;
        }
    }
    usort($records, static function (array $a, array $b): int {
        return [(int)($b['created_at'] ?? 0), (string)($b['id'] ?? '')] <=> [(int)($a['created_at'] ?? 0), (string)($a['id'] ?? '')];
    });
    return array_map('devices_public_info', $records);
}
