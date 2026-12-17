<?php
declare(strict_types=1);

// Remote executor API for the iPad app: Bearer device tokens, no browser session/cookies.
// Reuses the web operation handlers in api.php with per-device server-side state.

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/state.php';
require_once __DIR__ . '/creds.php';
require_once __DIR__ . '/iserv.php';
require_once __DIR__ . '/opnsense.php';
require_once __DIR__ . '/leases.php';
require_once __DIR__ . '/monitor.php';
require_once __DIR__ . '/devices.php';
require_once dirname(__DIR__) . '/api.php';

function remote_respond(array $data, int $httpStatus = 200): never
{
    http_response_code($httpStatus);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function remote_error(string $code, string $message, int $httpStatus = 200, array $extra = []): never
{
    remote_respond(['ok' => false, 'code' => $code, 'error' => $message] + $extra, $httpStatus);
}

function remote_bearer_token(): string
{
    $header = '';
    foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $key) {
        if (!empty($_SERVER[$key])) {
            $header = (string)$_SERVER[$key];
            break;
        }
    }
    if ($header === '' && function_exists('getallheaders')) {
        foreach ((getallheaders() ?: []) as $name => $value) {
            if (strcasecmp((string)$name, 'Authorization') === 0) {
                $header = (string)$value;
                break;
            }
        }
    }
    if (preg_match('/^\s*Bearer\s+(\S+)\s*$/i', $header, $m)) {
        return $m[1];
    }
    return '';
}

/** Start a cookie-less PHP session keyed by the device id (persists OPNsense cookies and batch queues). */
function remote_begin_device_session(array $device): void
{
    $sid = devices_state_session_id((string)$device['id']);
    @ini_set('session.use_cookies', '0');
    @ini_set('session.use_only_cookies', '0');
    @ini_set('session.use_trans_sid', '0');
    session_cache_limiter('');
    session_name('TFKREMOTE');
    session_id($sid);
    session_start();
    if (!isset($_SESSION['opn']) || !is_array($_SESSION['opn'])) {
        $_SESSION['opn'] = ['cookies' => [], 'csrf' => null, 'expired' => false, 'disconnected' => false];
    }
    $_SESSION['uid'] = (int)$device['iserv_uid'];
    $_SESSION['iserv_user'] = (string)$device['iserv_user'];
    $_SESSION['remote_device'] = [
        'id' => (string)$device['id'],
        'iserv_uid' => (int)$device['iserv_uid'],
        'iserv_user' => (string)$device['iserv_user'],
    ];
    $_SESSION['batch_scope'] = 'device-' . (string)$device['id'];
}

/** Token endpoint envelope (shared by device/token and device/refresh). */
function remote_token_response(array $res, string $iserv, string $base): array
{
    if (empty($res['ok'])) {
        return [
            'ok' => false,
            'code' => (string)($res['code'] ?? 'invalid_request'),
            'error' => (string)($res['error'] ?? 'Anfrage fehlgeschlagen.'),
        ];
    }
    return [
        'ok' => true,
        'token_type' => 'Bearer',
        'access_token' => (string)$res['access_token'],
        'refresh_token' => (string)$res['refresh_token'],
        'expires_in' => (int)$res['expires_in'],
        'access_expires_at' => (string)$res['access_expires_at'],
        'refresh_expires_at' => (string)$res['refresh_expires_at'],
        'device' => [
            'id' => (string)$res['device']['id'],
            'device_name' => (string)$res['device']['device_name'],
            'created_at' => (string)$res['device']['created_at'],
        ],
        'user' => ['iserv_user' => (string)$res['device']['iserv_user']],
        'server' => [
            'product' => 'iserv-tfk-manager',
            'version' => TFK_VERSION,
            'instance' => $iserv,
            'api_base' => $iserv . $base . '/remote-api/v1',
            'pair_url' => $iserv . $base . '/remote/pair',
        ],
    ];
}

/**
 * Handle /remote-api/<path>. Called before the browser session starts.
 * $sub is the path after "/remote-api" (e.g. "/v1/meta").
 */
function remote_handle(string $method, string $sub, array $cfg, string $iserv, string $base): never
{
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('Referrer-Policy: no-referrer');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'none'");
    header_remove('Set-Cookie');

    $sub = trim($sub, '/');
    $enabled = !empty($cfg['remote_enabled']);
    $iserv = rtrim($iserv, '/');
    $basePath = rtrim($base, '/');

    try {
        if ($sub === 'v1/meta') {
            if ($method !== 'GET') {
                remote_error('method_not_allowed', 'Methode nicht erlaubt.', 405);
            }
            remote_respond([
                'ok' => true,
                'product' => 'iserv-tfk-manager',
                'version' => TFK_VERSION,
                'instance' => $iserv,
                'remote_enabled' => $enabled,
                'api_base' => $iserv . $basePath . '/remote-api/v1',
                'pair_url' => $iserv . $basePath . '/remote/pair',
            ]);
        }
        if (!str_starts_with($sub, 'v1/')) {
            remote_error('not_found', 'Unbekannter Remote-API-Aufruf.', 404);
        }
        $route = substr($sub, 3);
        if ($method !== 'POST') {
            remote_error('method_not_allowed', 'Methode nicht erlaubt.', 405);
        }
        $raw = file_get_contents('php://input');
        if ($raw === false) {
            $raw = '';
        }
        if (strlen($raw) > 8 * 1024 * 1024) {
            remote_error('payload_too_large', 'Anfrage ist zu groß.', 413);
        }
        $body = [];
        if (trim($raw) !== '') {
            $decoded = json_decode($raw, true);
            if (!is_array($decoded)) {
                remote_error('invalid_request', 'Ungültige Anfrage.', 400);
            }
            $body = $decoded;
        }

        // --- Unauthenticated device pairing / refresh endpoints ---------------
        if ($route === 'device/token' || $route === 'device/refresh') {
            if (!$enabled) {
                remote_error('remote_disabled', 'Remote-Zugriff ist auf diesem IServ nicht aktiviert.', 403);
            }
            if ($route === 'device/token') {
                $code = is_string($body['code'] ?? null) ? (string)$body['code'] : '';
                $verifier = is_string($body['code_verifier'] ?? null) ? (string)$body['code_verifier'] : '';
                if ($code === '' || $verifier === '') {
                    remote_error('invalid_request', 'Kopplungscode und PKCE-Prüfer fehlen.', 400);
                }
                $res = devices_exchange_code($code, $verifier);
                if (empty($res['ok'])) {
                    remote_respond(remote_token_response($res, $iserv, $basePath), 401);
                }
                remote_respond(remote_token_response($res, $iserv, $basePath), 200);
            }
            $refresh = is_string($body['refresh_token'] ?? null) ? (string)$body['refresh_token'] : '';
            if ($refresh === '') {
                remote_error('refresh_invalid', 'Anmeldung ist abgelaufen. Bitte Gerät neu koppeln.', 401);
            }
            $found = devices_find_by_token($refresh, 'refresh');
            if (empty($found['ok'])) {
                remote_error('refresh_invalid', 'Anmeldung ist abgelaufen. Bitte Gerät neu koppeln.', 401);
            }
            $rec = $found['record'];
            try {
                $allowedUid = devices_iserv_user_allowed($cfg, (string)($rec['iserv_user'] ?? ''));
            } catch (Throwable $e) {
                remote_error('access_check_failed', 'Berechtigung konnte nicht geprüft werden.', 503);
            }
            if ($allowedUid === null || $allowedUid !== (int)($rec['iserv_uid'] ?? 0)) {
                remote_error('forbidden', 'Kein Zugriff auf TFK Manager.', 403);
            }
            $res = devices_refresh($refresh);
            if (empty($res['ok'])) {
                remote_respond(remote_token_response($res, $iserv, $basePath), 401);
            }
            remote_respond(remote_token_response($res, $iserv, $basePath), 200);
        }

        // --- All other routes need a valid bearer device token ---------------
        if (!$enabled) {
            remote_error('remote_disabled', 'Remote-Zugriff ist auf diesem IServ nicht aktiviert.', 403);
        }
        $token = remote_bearer_token();
        if ($token === '') {
            remote_error('token_invalid', 'Zugriffstoken fehlt.', 401);
        }
        $auth = devices_authenticate($token, $cfg);
        if (empty($auth['ok'])) {
            remote_error((string)$auth['code'], (string)$auth['error'], (int)$auth['http']);
        }
        $device = $auth['record'];

        if ($route === 'device/revoke') {
            $revoked = devices_revoke((string)$device['id'], (int)$device['iserv_uid']);
            devices_destroy_state((string)$device['id']);
            remote_respond(['ok' => true, 'revoked' => $revoked]);
        }

        $allowedRoutes = [
            'session',
            'opnsense/connect', 'opnsense/login', 'opnsense/disconnect', 'opnsense/forget',
            'leases/refresh',
            'pools/save', 'pools/detect', 'pools/usage_csv',
            'inventory/compare',
            'batch/prepare', 'batch/apply', 'batch/run', 'batch/cancel',
            'leases/move/review', 'leases/move/apply',
            'firewall/poll',
            'services/list', 'services/action',
            'syslog/probe', 'syslog/read',
            'updates/load',
            'activity/analyze',
            'history/list',
        ];
        if (!in_array($route, $allowedRoutes, true)) {
            remote_error('not_found', 'Unbekannter Remote-API-Aufruf.', 404);
        }

        remote_begin_device_session($device);
        if ($route === 'session') {
            $vlans = tfk_vlans($cfg);
            remote_respond([
                'ok' => true,
                'version' => TFK_VERSION,
                'iserv_user' => (string)$device['iserv_user'],
                'remote_enabled' => true,
                'config' => [
                    'opnsense_url' => (string)($cfg['opnsense_url'] ?? ''),
                    'vlans' => array_map(static fn(array $v): array => ['label' => $v['label'], 'iface' => $v['iface'], 'aliases' => $v['aliases']], $vlans),
                ],
                'opnsense' => api_opn_state($cfg, (int)$device['iserv_uid']),
            ]);
        }
        $result = api_dispatch($route, $body, $cfg, (int)$device['iserv_uid']);
        remote_respond(['ok' => true] + $result);
    } catch (OpnError $e) {
        remote_respond(api_opn_error_payload($e));
    } catch (ApiError $e) {
        remote_respond(['ok' => false, 'error' => $e->getMessage()] + $e->extra);
    } catch (RuntimeException $e) {
        remote_respond(['ok' => false, 'error' => $e->getMessage()]);
    } catch (Throwable $e) {
        error_log('iserv-tfk-manager remote: ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine());
        remote_respond(['ok' => false, 'code' => 'internal_error', 'error' => 'Interner Serverfehler.'], 500);
    }
}
