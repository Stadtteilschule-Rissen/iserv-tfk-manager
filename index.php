<?php
declare(strict_types=1);

// Front controller: static assets, IServ OAuth login, page shell, API dispatch.

require_once __DIR__ . '/lib/bootstrap.php';
require_once __DIR__ . '/lib/iserv.php';
require_once __DIR__ . '/lib/devices.php';

$cfg = tfk_config();
$iserv = rtrim(str_replace(["\r", "\n"], '', (string)($cfg['iserv_url'] ?? '')), '/');
$base = tfk_base_path($cfg);
$rel = (string)(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/');
if ($base !== '' && ($rel === $base || str_starts_with($rel, $base . '/'))) {
    if ($rel === $base) {
        header('Location: ' . $base . '/', true, 301);
        exit;
    }
    $rel = substr($rel, strlen($base));
}
if ($rel === '' || $rel[0] !== '/') {
    $rel = '/' . $rel;
}

// Static app assets (served through the PHP router; works behind nginx and php -S).
if (preg_match('#^/assets/([a-z0-9_-]+\.(js|css))$#', $rel, $m)) {
    $asset = __DIR__ . '/assets/' . $m[1];
    if (is_file($asset)) {
        header('Content-Type: ' . (str_ends_with($m[1], '.css') ? 'text/css' : 'text/javascript') . '; charset=utf-8');
        header('Cache-Control: no-cache');
        header('X-Content-Type-Options: nosniff');
        readfile($asset);
        exit;
    }
    http_response_code(404);
    exit;
}

// Remote executor API for paired apps (bearer tokens, no browser session/cookies).
if ($rel === '/remote-api' || str_starts_with($rel, '/remote-api/')) {
    require_once __DIR__ . '/lib/remote.php';
    remote_handle((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'), substr($rel, strlen('/remote-api')), $cfg, $iserv, $base);
}

$frameAncestors = $iserv !== '' ? $iserv : "'self'";
header("Content-Security-Policy: frame-ancestors {$frameAncestors}; default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self' tfkmanager: http://127.0.0.1:*");
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
session_name(TFK_SESSION_NAME);
session_set_cookie_params([
    'lifetime' => 0,
    'path' => $base === '' ? '/' : $base . '/',
    'secure' => $https,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

if (!isset($_SESSION['opn']) || !is_array($_SESSION['opn'])) {
    $_SESSION['opn'] = ['cookies' => [], 'csrf' => null, 'expired' => false, 'disconnected' => false];
}

// API requests are handled before the page/OAuth flow (api.php returns 401 JSON for a missing login).
if ($rel === '/api' || str_starts_with($rel, '/api/')) {
    require_once __DIR__ . '/api.php';
    api_handle((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'), substr($rel, 5), $cfg);
}

function index_fail(int $code, string $message): never
{
    http_response_code($code);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>TFK Manager</title><style>body{margin:0;padding:32px;font:16px/1.4 "Source Sans Pro","Open Sans",Arial,sans-serif;background:#f2f2f2;color:#1a1a1a}'
        . '.box{max-width:520px;margin:10vh auto;background:#fff;padding:24px;box-shadow:0 1px 1px rgba(0,0,0,.08)}'
        . 'h1{font-size:20px;margin:0 0 8px}p{margin:0}</style></head><body><div class="box"><h1>TFK Manager</h1><p>'
        . htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</p></div></body></html>';
    exit;
}

function index_http(string $method, string $url, array $headers = [], ?string $body = null): array
{
    $ch = curl_init($url);
    $opts = [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT => 15,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ];
    if ($method === 'POST') {
        $opts[CURLOPT_POST] = true;
        $opts[CURLOPT_POSTFIELDS] = $body ?? '';
    }
    curl_setopt_array($ch, $opts);
    $response = curl_exec($ch);
    $errno = curl_errno($ch);
    $error = curl_error($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if ($response === false || $errno !== 0) {
        throw new RuntimeException('IServ request failed: ' . $error);
    }
    return ['status' => $status, 'body' => (string)$response];
}

function index_esc(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Small standalone page for pairing confirmation / pairing errors (shown inside ASWebAuthenticationSession). */
function index_pair_page(int $code, string $title, string $bodyHtml): never
{
    http_response_code($code);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<meta name="color-scheme" content="light dark"><title>TFK Manager – ' . index_esc($title) . '</title><style>'
        . ':root{--bg:#f2f2f2;--card:#fff;--text:#1a1a1a;--muted:#666;--border:#e6e6e6;--brand:#0062b3;--danger:#d92638}'
        . '@media (prefers-color-scheme:dark){:root{--bg:#0d0d0d;--card:#1a1a1a;--text:#fff;--muted:#999;--border:#404040;--brand:#66baff;--danger:#ff6b7a}}'
        . '*{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--text);font:16px/1.45 "Source Sans Pro","Open Sans",Arial,sans-serif}'
        . '.box{max-width:520px;margin:8vh auto;background:var(--card);padding:24px;border:1px solid var(--border);border-radius:6px;box-shadow:0 1px 2px rgba(0,0,0,.06)}'
        . 'h1{font-size:20px;margin:0 0 12px}p{margin:0 0 12px}dl{margin:0 0 16px}dt{font-size:13px;color:var(--muted)}dd{margin:0 0 8px;font-weight:600;word-break:break-word}'
        . '.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}button{font:inherit;font-weight:600;padding:9px 16px;border-radius:4px;border:1px solid var(--border);cursor:pointer}'
        . 'button.primary{background:var(--brand);border-color:var(--brand);color:#fff}button.secondary{background:var(--card);color:var(--text)}'
        . 'code{font-family:Consolas,monospace;font-size:13px;background:rgba(127,127,127,.12);padding:1px 4px;border-radius:3px}'
        . '</style></head><body><div class="box"><h1>TFK Manager – ' . index_esc($title) . '</h1>' . $bodyHtml . '</div></body></html>';
    exit;
}

function index_pair_confirm(array $request, string $user, string $iserv): never
{
    $device = (string)($request['device_name'] ?? 'Gerät');
    $csrf = (string)($_SESSION['csrf'] ?? '');
    $body = '<p>Die App möchte sich mit diesem IServ verbinden und TFK Manager aus der Ferne bedienen.</p>'
        . '<dl><dt>Gerätename</dt><dd>' . index_esc($device) . '</dd>'
        . '<dt>IServ-Benutzer</dt><dd>' . index_esc($user) . '</dd>'
        . '<dt>IServ</dt><dd>' . index_esc($iserv) . '</dd></dl>'
        . '<p>Nach dem Koppeln kann die App mit Ihrem OPNsense-Zugang Leases lesen und ändern, solange sie unter „Geräte“ nicht widerrufen wird.</p>'
        . '<form method="post" class="actions"><input type="hidden" name="csrf" value="' . index_esc($csrf) . '">'
        . '<button type="submit" name="action" value="confirm" class="primary">Koppeln</button>'
        . '<button type="submit" name="action" value="cancel" class="secondary">Abbrechen</button></form>';
    index_pair_page(200, 'Gerät koppeln', $body);
}

$redirectUri = rtrim((string)($cfg['base_url'] ?? ''), '/') . '/callback';

// --- Device pairing for paired apps (ASWebAuthenticationSession / loopback) -
if ($rel === '/remote/pair' || $rel === '/remote/pair/') {
    if (empty($cfg['remote_enabled'])) {
        index_pair_page(403, 'Remote-Zugriff deaktiviert', '<p>Remote-Zugriff ist auf diesem IServ nicht aktiviert. Aktivieren Sie die Einstellung <code>TfkmanagerRemoteEnabled</code> unter Verwaltung &gt; Einstellungen &gt; Modul: TFK Manager und führen Sie <code>iservchk</code> aus.</p>');
    }
    $pairMethod = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    if ($pairMethod === 'POST') {
        if (empty($_SESSION['uid'])) {
            index_pair_page(403, 'Anmeldung erforderlich', '<p>IServ-Anmeldung erforderlich. Bitte die Kopplung erneut starten.</p>');
        }
        $postedCsrf = (string)($_POST['csrf'] ?? '');
        $sessionCsrf = (string)($_SESSION['csrf'] ?? '');
        if ($sessionCsrf === '' || $postedCsrf === '' || !hash_equals($sessionCsrf, $postedCsrf)) {
            index_pair_page(403, 'Ungültige Sitzung', '<p>Die Sitzung ist abgelaufen. Bitte die Kopplung erneut starten.</p>');
        }
        $pairRequest = devices_request_valid($_SESSION['pair_request'] ?? null);
        if ($pairRequest === null) {
            index_pair_page(400, 'Keine Kopplungsanfrage', '<p>Keine Kopplungsanfrage vorhanden. Bitte die Kopplung erneut starten.</p>');
        }
        $pairAction = (string)($_POST['action'] ?? '');
        $pairState = (string)($pairRequest['state'] ?? '');
        $pairRedirect = (string)($pairRequest['redirect_uri'] ?? TFK_PAIR_REDIRECT_URI);
        if ($pairAction === 'confirm') {
            $created = devices_create_pairing_code($pairRequest, (int)$_SESSION['uid'], (string)($_SESSION['iserv_user'] ?? ''), time());
            unset($_SESSION['pair_request']);
            if (empty($created['ok'])) {
                $failMessage = trim((string)($created['error'] ?? ''));
                if ($failMessage === '') {
                    $failMessage = 'Kopplung fehlgeschlagen. Bitte erneut versuchen.';
                }
                index_pair_page(400, 'Kopplung fehlgeschlagen', '<p>' . index_esc($failMessage) . '</p>');
            }
            header('Location: ' . devices_pair_redirect_url(['code' => (string)$created['code'], 'state' => $pairState], $pairRedirect), true, 302);
            exit;
        }
        unset($_SESSION['pair_request']);
        header('Location: ' . devices_pair_redirect_url(['error' => 'access_denied', 'state' => $pairState], $pairRedirect), true, 302);
        exit;
    }
    $hasPairParams = array_key_exists('redirect_uri', $_GET) || array_key_exists('code_challenge', $_GET);
    if ($hasPairParams) {
        $validated = devices_validate_pair_request($_GET);
        if (empty($validated['ok'])) {
            index_pair_page(400, 'Ungültige Kopplungsanfrage', '<p>' . index_esc((string)$validated['error']) . '</p>');
        }
        $_SESSION['pair_request'] = $validated['request'];
        if (!empty($_SESSION['uid'])) {
            index_pair_confirm($validated['request'], (string)($_SESSION['iserv_user'] ?? ''), $iserv);
        }
        // Not logged in yet: let the IServ OAuth block below run, then return to /remote/pair.
        $_SESSION['oauth_return'] = '/remote/pair';
    } else {
        if (empty($_SESSION['uid'])) {
            index_pair_page(400, 'Ungültige Kopplungsanfrage', '<p>Ungültige Kopplungsanfrage. Bitte die Kopplung erneut starten.</p>');
        }
        $pairRequest = devices_request_valid($_SESSION['pair_request'] ?? null);
        if ($pairRequest === null) {
            index_pair_page(400, 'Keine Kopplungsanfrage', '<p>Keine Kopplungsanfrage vorhanden. Bitte die Kopplung erneut starten.</p>');
        }
        index_pair_confirm($pairRequest, (string)($_SESSION['iserv_user'] ?? ''), $iserv);
    }
}

// --- OAuth callback ---------------------------------------------------------
if ($rel === '/callback') {
    $state = $_SESSION['oauth_state'] ?? null;
    unset($_SESSION['oauth_state']);
    if (!$state || !hash_equals((string)$state, (string)($_GET['state'] ?? '')) || empty($_GET['code'])) {
        index_fail(400, 'Ungültige Anmeldung. Bitte Seite neu laden.');
    }
    try {
        $oauth = tfk_oauth_credentials($cfg);
        $tokenRes = index_http('POST', $iserv . '/iserv/auth/public/token', [
            'Content-Type: application/x-www-form-urlencoded',
        ], http_build_query([
            'client_id' => $oauth['client_id'],
            'client_secret' => $oauth['client_secret'],
            'grant_type' => 'authorization_code',
            'code' => (string)$_GET['code'],
            'redirect_uri' => $redirectUri,
            'code_verifier' => (string)($_SESSION['pkce'] ?? ''),
        ], '', '&', PHP_QUERY_RFC1738));
        unset($_SESSION['pkce']);
        if ($tokenRes['status'] !== 200) {
            throw new RuntimeException('token endpoint HTTP ' . $tokenRes['status']);
        }
        $token = json_decode($tokenRes['body'], true, 512, JSON_THROW_ON_ERROR);
        $access = (string)($token['access_token'] ?? '');
        if ($access === '') {
            throw new RuntimeException('token response has no access_token');
        }
        $infoRes = index_http('GET', $iserv . '/iserv/auth/userinfo', [
            'Authorization: Bearer ' . $access,
            'Accept: application/json',
        ]);
        if ($infoRes['status'] !== 200) {
            throw new RuntimeException('userinfo HTTP ' . $infoRes['status']);
        }
        $info = json_decode($infoRes['body'], true, 512, JSON_THROW_ON_ERROR);
        $username = trim((string)($info['preferred_username'] ?? ''));
        if ($username === '') {
            throw new RuntimeException('userinfo has no preferred_username');
        }
        $uid = iserv_user_allowed(tfk_db($cfg), $cfg, $username);
    } catch (Throwable $e) {
        error_log('iserv-tfk-manager oauth: ' . $e->getMessage());
        index_fail(502, 'IServ-Anmeldung fehlgeschlagen.');
    }
    if ($uid === null) {
        index_fail(403, 'Kein Zugriff auf TFK Manager. Diese Seite ist nur für berechtigte Administratoren freigegeben.');
    }
    session_regenerate_id(true);
    // Never carry OPNsense cookies or batch state across an IServ login.
    unset($_SESSION['opn'], $_SESSION['batch'], $_SESSION['batch_exec'], $_SESSION['pkce']);
    $_SESSION['opn'] = ['cookies' => [], 'csrf' => null, 'expired' => false, 'disconnected' => false];
    $_SESSION['uid'] = $uid;
    $_SESSION['iserv_user'] = $username;
    $_SESSION['csrf'] = tfk_b64url(random_bytes(24));
    $return = $_SESSION['oauth_return'] ?? null;
    unset($_SESSION['oauth_return']);
    $target = $base === '' ? '/' : $base . '/';
    if (is_string($return) && preg_match('#^/[A-Za-z0-9_/-]*$#', $return) && !str_starts_with($return, '//')) {
        $target = ($base === '' ? '' : $base) . $return;
    }
    header('Location: ' . $target, true, 302);
    exit;
}

// --- Not logged in: start IServ OAuth (silent when the IServ session exists) -
if (empty($_SESSION['uid'])) {
    try {
        $oauth = tfk_oauth_credentials($cfg);
    } catch (Throwable $e) {
        error_log('iserv-tfk-manager oauth config: ' . $e->getMessage());
        index_fail(500, 'OAuth ist nicht konfiguriert.');
    }
    $_SESSION['oauth_state'] = tfk_b64url(random_bytes(24));
    $_SESSION['pkce'] = tfk_b64url(random_bytes(48));
    header('Location: ' . $iserv . '/iserv/auth/auth?' . http_build_query([
        'response_type' => 'code',
        'client_id' => $oauth['client_id'],
        'redirect_uri' => $redirectUri,
        'scope' => 'openid profile',
        'state' => $_SESSION['oauth_state'],
        'code_challenge' => tfk_b64url(hash('sha256', $_SESSION['pkce'], true)),
        'code_challenge_method' => 'S256',
    ], '', '&', PHP_QUERY_RFC1738));
    exit;
}

$_SESSION['csrf'] ??= tfk_b64url(random_bytes(24));
$csrf = (string)$_SESSION['csrf'];
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="csrf-token" content="<?= htmlspecialchars($csrf, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
<title>TFK Manager</title>
<link rel="stylesheet" href="assets/app.css">
<script src="assets/app.js" defer></script>
</head>
<body>
<div id="app"><noscript><p style="margin:24px;font-family:sans-serif">TFK Manager benötigt JavaScript.</p></noscript></div>
</body>
</html>
