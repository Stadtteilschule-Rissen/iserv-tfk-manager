<?php
declare(strict_types=1);

// OPNsense client for the direct GUI-session API used by TFK Manager.
// Per-user session cookies live in $_SESSION['opn']; passwords only in the encrypted store.
// Reads re-login once on an expired session; writes are sent at most once and never retried.

final class OpnError extends RuntimeException
{
    public function __construct(
        string $message,
        public bool $needsLogin = false,
        public bool $uncertain = false,
        public bool $rejected = false,
        public ?string $username = null,
    ) {
        parent::__construct($message);
    }
}

/** Validate an appliance origin and default to port 81 when no port is explicit. */
function opn_normalize_base(string $url): string
{
    $url = trim($url);
    if ($url === '') {
        throw new OpnError('OPNsense-Adresse ist in den Einstellungen nicht hinterlegt.');
    }
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        throw new OpnError('Ungültige OPNsense-Adresse in den Einstellungen.');
    }
    if (strtolower((string)$parts['scheme']) !== 'https') {
        throw new OpnError('Die OPNsense-Adresse muss HTTPS verwenden.');
    }
    if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
        throw new OpnError('Ungültige OPNsense-Adresse in den Einstellungen.');
    }
    $path = (string)($parts['path'] ?? '');
    if ($path !== '' && $path !== '/') {
        throw new OpnError('Bitte nur die OPNsense-Adresse ohne Pfad angeben.');
    }
    $host = (string)$parts['host'];
    if (!str_starts_with($host, '[') && str_contains($host, ':')) {
        $host = '[' . $host . ']';
    }
    $port = isset($parts['port']) ? (int)$parts['port'] : 81;
    if ($port < 1 || $port > 65535) {
        throw new OpnError('Ungültige OPNsense-Adresse in den Einstellungen.');
    }
    return 'https://' . $host . ':' . $port;
}

/** Canonical dotted IPv4 or null. */
function opn_canonical_ipv4(string $ip): ?string
{
    $ip = trim($ip);
    if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
        return null;
    }
    $long = ip2long($ip);
    return $long === false ? null : long2ip($long);
}

/** Case-insensitive field lookup on a decoded OPNsense JSON object (strings only, trimmed). */
function opn_field(array $item, array $aliases): string
{
    foreach ($aliases as $alias) {
        foreach ($item as $k => $v) {
            if (is_string($k) && strcasecmp($k, $alias) === 0 && is_string($v)) {
                $v = trim($v);
                if ($v !== '') {
                    return $v;
                }
            }
        }
    }
    return '';
}

function opn_json_body(?array $body): ?string
{
    if ($body === null) {
        return null;
    }
    if ($body === []) {
        return '{}';
    }
    $json = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        throw new OpnError('Anfrage konnte nicht kodiert werden.');
    }
    return $json;
}

function opn_lease_from_row(array $row, ?string $label = null): ?array
{
    $ip = opn_field($row, ['ip', 'ipv4', 'address']);
    $mac = opn_field($row, ['mac']);
    if ($ip === '' && $mac === '') {
        return null;
    }
    $mac = strtoupper($mac);
    $canonical = opn_canonical_ipv4($ip);
    if ($label !== null) {
        if ($mac === '') {
            throw new OpnError("Inhalt des statischen Bestands für {$label} ist unvollständig.");
        }
        if ($canonical === null) {
            throw new OpnError("Ungültige statische IPv4-Adresse im Bestand für {$label}.");
        }
    } elseif ($mac === '' || $canonical === null) {
        // Other interfaces only feed conflict checks; skip rows that cannot conflict.
        return ['__skip' => true];
    }
    $name = opn_field($row, ['hostname', 'name']);
    return ['name' => $name, 'ip' => $canonical, 'mac' => $mac];
}

/** Recursive lease collection mirroring opnsense.rs collect_static. */
function opn_collect_static(mixed $node, array &$out, array &$seen, bool $strict = false, ?string $label = null): void
{
    if (is_array($node)) {
        if (array_is_list($node)) {
            foreach ($node as $item) {
                opn_collect_static($item, $out, $seen, $strict, $label);
            }
            return;
        }
        $ip = opn_field($node, ['ip', 'ipv4', 'address']);
        $mac = opn_field($node, ['mac']);
        if ($ip !== '' || $mac !== '') {
            if (!$strict) {
                $lease = opn_lease_from_row($node);
                if ($lease === null || isset($lease['__skip'])) {
                    return;
                }
                $key = $lease['name'] . "\0" . $lease['ip'] . "\0" . $lease['mac'];
                if (!isset($seen[$key])) {
                    $seen[$key] = true;
                    $out[] = $lease;
                }
                return;
            }
            $lease = opn_lease_from_row($node, $label);
            $key = $lease['name'] . "\0" . $lease['ip'] . "\0" . $lease['mac'];
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $out[] = $lease;
            }
            return;
        }
        foreach ($node as $value) {
            opn_collect_static($value, $out, $seen, $strict, $label);
        }
    }
}

/** Map static lease rows to managed VLAN buckets + other-interface rows (for conflict checks). */
function opn_parse_snapshot(array $payload, array $vlans): array
{
    $root = (isset($payload['rows']) && is_array($payload['rows'])) ? $payload['rows'] : $payload;
    if (!is_array($root)) {
        throw new OpnError('Antwort ohne Schnittstellen-Buckets.');
    }
    $managed = [];
    $required = min(2, count($vlans));
    foreach ($vlans as $i => $vlan) {
        $rows = [];
        $found = false;
        $seen = [];
        foreach ($vlan['aliases'] as $alias) {
            if (!array_key_exists($alias, $root)) {
                continue;
            }
            $bucket = $root[$alias];
            $leases = (is_array($bucket) && isset($bucket['leases'])) ? $bucket['leases'] : $bucket;
            if (!is_array($leases)) {
                throw new OpnError("Ungültiger Bestand für {$vlan['label']}.");
            }
            opn_collect_static($leases, $rows, $seen, true, $vlan['label']);
            $found = true;
        }
        if (!$found && $i < $required && ($vlan['available'] ?? true) && ($vlan['source'] ?? '') !== 'default') {
            throw new OpnError("Bestand für {$vlan['label']} fehlt in der Antwort.");
        }
        $managed[] = $rows;
    }
    $other = [];
    $seenOther = [];
    foreach ($root as $key => $bucket) {
        if (!is_string($key)) {
            continue;
        }
        $isManaged = false;
        foreach ($vlans as $vlan) {
            if (in_array($key, $vlan['aliases'], true)) {
                $isManaged = true;
                break;
            }
        }
        if ($isManaged) {
            continue;
        }
        $leases = (is_array($bucket) && isset($bucket['leases'])) ? $bucket['leases'] : $bucket;
        opn_collect_static($leases, $other, $seenOther, false);
    }
    return ['managed' => $managed, 'other' => $other];
}

/** Dynamic leases from /api/tfk/dhcp/dynamic_leases; iface mapped to VLAN label when possible. */
function opn_parse_dynamic(array $payload, array $vlans): array
{
    $rows = $payload['rows'] ?? null;
    if (!is_array($rows) || !array_is_list($rows)) {
        throw new OpnError('Dynamische Lease-Zeilen fehlen.');
    }
    $out = [];
    $seen = [];
    foreach ($rows as $row) {
        if (!is_array($row)) {
            continue;
        }
        $iface = opn_field($row, ['iface']);
        $ip = opn_field($row, ['ip']);
        $mac = strtoupper(opn_field($row, ['mac']));
        if ($iface === '' || $ip === '' || $mac === '') {
            continue;
        }
        $key = $iface . "\0" . $ip . "\0" . $mac;
        if (isset($seen[$key])) {
            continue;
        }
        $seen[$key] = true;
        $onlineRaw = $row['online'] ?? null;
        if (is_bool($onlineRaw)) {
            $online = $onlineRaw;
        } elseif (is_int($onlineRaw) || is_float($onlineRaw)) {
            $online = $onlineRaw != 0;
        } elseif (is_string($onlineRaw)) {
            $online = in_array(strtolower(trim($onlineRaw)), ['1', 'true', 'yes', 'y', 'on'], true);
        } else {
            $online = false;
        }
        $mapped = $iface;
        foreach ($vlans as $vlan) {
            if (in_array($iface, $vlan['aliases'], true)) {
                $mapped = $vlan['label'];
                break;
            }
        }
        $out[] = [
            'iface' => $mapped,
            'ip' => $ip,
            'mac' => $mac,
            'name' => opn_field($row, ['hostname']),
            'start' => opn_field($row, ['start']),
            'end' => opn_field($row, ['end']),
            'status' => opn_field($row, ['status']),
            'online' => $online,
        ];
    }
    return $out;
}

/** True when an IPv4 address lies inside the IPv4 CIDR (e.g. 10.6.168.0/24). */
function opn_ipv4_in_cidr(string $ip, string $cidr): bool
{
    $slash = strpos($cidr, '/');
    if ($slash === false) {
        return false;
    }
    $net = substr($cidr, 0, $slash);
    $prefix = substr($cidr, $slash + 1);
    $ipCanonical = opn_canonical_ipv4($ip);
    $netCanonical = opn_canonical_ipv4($net);
    if ($ipCanonical === null || $netCanonical === null || $prefix === '' || !ctype_digit($prefix)) {
        return false;
    }
    $bits = (int)$prefix;
    if ($bits < 0 || $bits > 32) {
        return false;
    }
    $ipLong = ip2long($ipCanonical);
    $netLong = ip2long($netCanonical);
    if ($ipLong === false || $netLong === false) {
        return false;
    }
    $mask = $bits === 0 ? 0 : ((0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF);
    return (($ipLong & $mask) === ($netLong & $mask));
}

/** Map configured VLAN aliases to their IPv4 interface networks from interfacesInfo. */
function opn_parse_interface_networks(array $payload, array $vlans): array
{
    $byIface = [];
    $rows = $payload['rows'] ?? [];
    if (is_array($rows)) {
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $cfg = is_array($row['config'] ?? null) ? $row['config'] : [];
            $id = trim((string)($row['identifier'] ?? ($cfg['identifier'] ?? '')));
            if ($id === '') {
                continue;
            }
            $cidrs = [];
            foreach (($row['routes'] ?? []) as $route) {
                if (!is_string($route)) {
                    continue;
                }
                $route = trim($route);
                if (strpos($route, '/') !== false && opn_ipv4_in_cidr(explode('/', $route, 2)[0], $route)) {
                    $cidrs[] = $route;
                }
            }
            if ($cidrs === []) {
                foreach (($row['ipv4'] ?? []) as $entry) {
                    $addr = is_array($entry) ? (string)($entry['ipaddr'] ?? '') : (is_string($entry) ? $entry : '');
                    if ($addr !== '' && strpos($addr, '/') !== false && opn_ipv4_in_cidr(explode('/', $addr, 2)[0], $addr)) {
                        $cidrs[] = $addr;
                    }
                }
            }
            $byIface[$id] = array_values(array_unique($cidrs));
        }
    }
    $out = [];
    foreach ($vlans as $i => $vlan) {
        $sets = [];
        foreach (($vlan['aliases'] ?? []) as $alias) {
            if (isset($byIface[$alias])) {
                $sets = array_merge($sets, $byIface[$alias]);
            }
        }
        $out[$i] = array_values(array_unique($sets));
    }
    return $out;
}

/** Values of hidden inputs, in document order, for the OPNsense login form. */
function opn_hidden_fields(string $html): array
{
    $fields = [];
    if (trim($html) === '') {
        return $fields;
    }
    $prev = libxml_use_internal_errors(true);
    try {
        $doc = new DOMDocument();
        if (!@$doc->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NOERROR | LIBXML_NOWARNING)) {
            return $fields;
        }
        $xp = new DOMXPath($doc);
        foreach ($xp->query('//input[@type="hidden"][@name]') ?: [] as $node) {
            if ($node instanceof DOMElement) {
                $fields[$node->getAttribute('name')] = $node->getAttribute('value');
            }
        }
    } finally {
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
    }
    return $fields;
}

function opn_csrf_token(string $html): ?string
{
    if (preg_match('/X-CSRFToken"\s*,\s*"([^"]+)"/', $html, $m)) {
        return $m[1];
    }
    $hidden = opn_hidden_fields($html);
    foreach ($hidden as $name => $value) {
        if (stripos($name, 'csrf') !== false) {
            return $value;
        }
    }
    foreach ($hidden as $value) {
        return $value; // first hidden input, same fallback as the native app
    }
    return null;
}

/** True when a redirect target is the OPNsense login entry point (expired session). */
function opn_redirect_is_login(string $location): bool
{
    $location = trim($location);
    if ($location === '') {
        return true;
    }
    $path = parse_url($location, PHP_URL_PATH);
    if (!is_string($path) || $path === '') {
        return true;
    }
    $path = '/' . trim($path, '/');
    return $path === '/' || $path === '/index.php' || stripos($path, 'login') !== false;
}

/** Parse the hidden range_from/range_to inputs of services_dhcp.php. */
function opn_parse_dhcp_range(string $html): ?array
{
    if (trim($html) === '') {
        return null;
    }
    $prev = libxml_use_internal_errors(true);
    try {
        $doc = new DOMDocument();
        if (!@$doc->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NOERROR | LIBXML_NOWARNING)) {
            return null;
        }
        $xp = new DOMXPath($doc);
        $value = static function (string $name) use ($xp): ?string {
            $nodes = $xp->query('//input[@name="' . $name . '"]/@value');
            if (!$nodes instanceof DOMNodeList || $nodes->length === 0) {
                return null;
            }
            $v = trim((string)$nodes->item(0)?->nodeValue);
            return opn_canonical_ipv4($v);
        };
        $from = $value('range_from');
        $to = $value('range_to');
        return ($from !== null && $to !== null) ? ['start' => $from, 'end' => $to] : null;
    } finally {
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
    }
}

// ---------------------------------------------------------------- router certificate

const CERT_FILE = 'router-cert.json';

/** ['pin' => base64 sha256 of the public key, 'fingerprint' => sha256 of the certificate] */
function cert_describe(string $pem): ?array
{
    $cert = @openssl_x509_read($pem);
    $key = $cert === false ? false : openssl_pkey_get_public($cert);
    $details = $key === false ? false : openssl_pkey_get_details($key);
    if ($cert === false || $details === false) {
        return null;
    }
    $der = base64_decode((string)preg_replace('/-----[^-]+-----|\s/', '', $details['key']));
    return [
        'pin' => base64_encode(hash('sha256', $der, true)),
        'fingerprint' => (string)openssl_x509_fingerprint($cert, 'sha256'),
    ];
}

function cert_state(string $base): array
{
    $state = state_read_json(CERT_FILE, []);
    return is_array($state) && ($state['base'] ?? null) === $base ? $state : ['base' => $base];
}

function cert_trusted_pin(string $base): ?string
{
    $pin = cert_state($base)['trusted']['pin'] ?? null;
    return is_string($pin) && $pin !== '' ? $pin : null;
}

/** Trust the first key; record a different one until an admin confirms it or the old one is back. */
function cert_observe(string $base, string $pem): void
{
    $seen = cert_describe($pem);
    if ($seen === null) {
        return;
    }
    $needs = static function (array $state) use ($seen): bool {
        if (!isset($state['trusted']['pin'])) {
            return true;
        }
        return $state['trusted']['pin'] === $seen['pin']
            ? isset($state['changed'])
            : ($state['changed']['pin'] ?? null) !== $seen['pin'];
    };
    if (!$needs(cert_state($base))) {
        return;
    }
    state_with_lock(CERT_FILE, static function () use ($base, $seen, $needs): void {
        $state = cert_state($base);
        if (!$needs($state)) {
            return;
        }
        if (!isset($state['trusted']['pin'])) {
            $state['trusted'] = $seen;
        } elseif ($state['trusted']['pin'] === $seen['pin']) {
            unset($state['changed']);
        } else {
            $state['changed'] = $seen + ['at' => gmdate('Y-m-d\TH:i:s\Z')];
            error_log('iserv-tfk-manager: certificate of ' . $base . ' changed, sha256 ' . $seen['fingerprint']);
        }
        state_write_json(CERT_FILE, $state);
    });
}

/** Accept the changed certificate the admin was shown. */
function cert_accept(string $base, string $fingerprint): void
{
    state_with_lock(CERT_FILE, static function () use ($base, $fingerprint): void {
        $state = cert_state($base);
        if (!isset($state['changed']) || !hash_equals((string)$state['changed']['fingerprint'], $fingerprint)) {
            throw new RuntimeException('Das Zertifikat hat sich erneut geändert. Bitte Seite neu laden und erneut prüfen.');
        }
        $state['trusted'] = ['pin' => $state['changed']['pin'], 'fingerprint' => $state['changed']['fingerprint']];
        unset($state['changed']);
        state_write_json(CERT_FILE, $state);
    });
}

final class OpnClient
{
    private const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

    private string $base;
    private int $uid;
    /** @var array reference to $_SESSION['opn'] */
    private $opn;
    private bool $strictCert;

    public function __construct(array $cfg, int $uid, array &$opnSession)
    {
        $this->base = opn_normalize_base((string)($cfg['opnsense_url'] ?? ''));
        $this->uid = $uid;
        $this->opn = &$opnSession;
        if (!isset($this->opn['cookies']) || !is_array($this->opn['cookies'])) {
            $this->opn['cookies'] = [];
        }
        if (!array_key_exists('csrf', $this->opn)) {
            $this->opn['csrf'] = null;
        }
        if (!isset($this->opn['expired'])) {
            $this->opn['expired'] = false;
        }
        if (!isset($this->opn['disconnected'])) {
            $this->opn['disconnected'] = false;
        }
        $this->strictCert = !empty($cfg['pin_router']);
    }

    public function hasCookies(): bool
    {
        return !empty($this->opn['cookies']) && is_array($this->opn['cookies']);
    }

    private function cookieHeaderValue(): string
    {
        $parts = [];
        foreach (($this->opn['cookies'] ?? []) as $name => $value) {
            $parts[] = $name . '=' . $value;
        }
        return implode('; ', $parts);
    }

    private function storeSetCookieHeaders(array $lines): void
    {
        foreach ($lines as $line) {
            $parts = explode(';', $line);
            $first = array_shift($parts);
            if ($first === null) {
                continue;
            }
            $eq = strpos($first, '=');
            if ($eq === false) {
                continue;
            }
            $name = trim(substr($first, 0, $eq));
            $value = trim(substr($first, $eq + 1));
            if ($name === '') {
                continue;
            }
            $delete = false;
            foreach ($parts as $attr) {
                $attr = trim($attr);
                if (stripos($attr, 'expires=') === 0) {
                    $expires = substr($attr, 8);
                    $ts = strtotime($expires);
                    if ($ts !== false && $ts < time()) {
                        $delete = true;
                    }
                } elseif (preg_match('/^max-age\s*=\s*0$/i', $attr)) {
                    $delete = true;
                }
            }
            if (strtolower($value) === 'deleted') {
                $delete = true;
            }
            if ($delete || $value === '') {
                unset($this->opn['cookies'][$name]);
            } else {
                $this->opn['cookies'][$name] = $value;
            }
        }
    }

    /**
     * TFK Routers ship expired self-signed certificates, so chain checks cannot work. The key is
     * remembered instead: a change is reported, or refused when 'pin_router' is set.
     */
    private function certOptions(): array
    {
        $opts = [CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_CERTINFO => true];
        $pin = $this->strictCert ? cert_trusted_pin($this->base) : null;
        if ($pin !== null) {
            $opts[CURLOPT_PINNEDPUBLICKEY] = 'sha256//' . $pin;
        }
        return $opts;
    }

    private function observeCert(CurlHandle $ch): void
    {
        $info = curl_getinfo($ch, CURLINFO_CERTINFO);
        $pem = is_array($info) ? ($info[0]['Cert'] ?? null) : null;
        if (is_string($pem)) {
            try {
                cert_observe($this->base, $pem);
            } catch (Throwable $e) {
                error_log('iserv-tfk-manager certificate: ' . $e->getMessage());
            }
        }
    }

    /** The refused certificate, read with a handshake only: no request, cookie or login is sent. */
    private function probeCert(): void
    {
        $ch = curl_init($this->base . '/');
        curl_setopt_array($ch, [
            CURLOPT_CONNECT_ONLY => true, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_CERTINFO => true,
        ]);
        if (curl_exec($ch) !== false) {
            $this->observeCert($ch);
        }
    }

    private function transportError(int $errno, string $error): OpnError
    {
        if ($errno === 90) {
            $this->probeCert();
            return new OpnError('Das Zertifikat des TFK Routers hat sich geändert, die Verbindung wurde gestoppt. Bitte in der Web-Oberfläche prüfen und bestätigen.');
        }
        $tlsErrors = [35, 51, 53, 54, 58, 59, 60, 66, 77, 80, 82, 83, 91, 98];
        if (in_array($errno, $tlsErrors, true)) {
            return new OpnError('Sichere Verbindung zum TFK Router fehlgeschlagen: ' . $error);
        }
        return new OpnError('OPNsense-Anfrage fehlgeschlagen: ' . ($error !== '' ? $error : 'Netzwerkfehler ' . $errno));
    }

    /**
     * Single HTTP exchange without following redirects; maintains the cookie jar.
     * @return array{status:int, headers:array<string,list<string>>, body:string}
     */
    private function http(string $method, string $url, array $headers = [], ?string $body = null): array
    {
        $headerLines = [];
        $status = 0;
        $cookie = $this->cookieHeaderValue();
        $sendHeaders = $headers;
        if ($cookie !== '') {
            $sendHeaders[] = 'Cookie: ' . $cookie;
        }
        $ch = curl_init($url);
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HEADER => false,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 60,
            CURLOPT_USERAGENT => self::UA,
            CURLOPT_HTTPHEADER => $sendHeaders,
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$headerLines, &$status): int {
                $trim = rtrim($line, "\r\n");
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', $trim, $m)) {
                    $status = (int)$m[1];
                    $headerLines = [];
                } elseif ($trim !== '') {
                    $headerLines[] = $trim;
                }
                return strlen($line);
            },
        ];
        $opts += $this->certOptions();
        if ($method === 'POST') {
            $opts[CURLOPT_POST] = true;
            $opts[CURLOPT_POSTFIELDS] = $body ?? '';
        } elseif ($method !== 'GET') {
            $opts[CURLOPT_CUSTOMREQUEST] = $method;
            if ($body !== null) {
                $opts[CURLOPT_POSTFIELDS] = $body;
            }
        }
        curl_setopt_array($ch, $opts);
        $responseBody = curl_exec($ch);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        $infoStatus = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        if ($responseBody === false || $errno !== 0) {
            throw $this->transportError($errno, $error);
        }
        $this->observeCert($ch);
        if ($status === 0) {
            $status = $infoStatus;
        }
        $respHeaders = [];
        $setCookies = [];
        foreach ($headerLines as $line) {
            $pos = strpos($line, ':');
            if ($pos === false) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $pos)));
            $value = trim(substr($line, $pos + 1));
            if ($name === 'set-cookie') {
                $setCookies[] = $value;
            } else {
                $respHeaders[$name][] = $value;
            }
        }
        if ($setCookies) {
            $this->storeSetCookieHeaders($setCookies);
        }
        return ['status' => (int)$status, 'headers' => $respHeaders, 'body' => (string)$responseBody];
    }

    private function header(array $res, string $name): string
    {
        $vals = $res['headers'][strtolower($name)] ?? [];
        return isset($vals[0]) ? (string)$vals[0] : '';
    }

    private function looksExpired(int $status, string $contentType): bool
    {
        return ($status >= 300 && $status < 400)
            || $status === 401
            || stripos($contentType, 'text/html') !== false;
    }

    private function sameOrigin(string $url): bool
    {
        $p = parse_url($url);
        if (!is_array($p) || empty($p['scheme']) || empty($p['host'])) {
            return false;
        }
        $b = parse_url($this->base);
        $scheme = strtolower((string)$p['scheme']);
        $bScheme = strtolower((string)($b['scheme'] ?? ''));
        if ($scheme !== $bScheme) {
            return false;
        }
        $host = strtolower((string)$p['host']);
        $bHost = strtolower((string)($b['host'] ?? ''));
        if (trim($host, '[]') !== trim($bHost, '[]')) {
            return false;
        }
        $port = (int)($p['port'] ?? ($scheme === 'https' ? 443 : 80));
        $bPort = (int)($b['port'] ?? ($bScheme === 'https' ? 443 : 80));
        return $port === $bPort;
    }

    private function resolveRedirect(string $currentUrl, string $location): string
    {
        $location = trim($location);
        if ($location === '') {
            throw new OpnError('Weiterleitung ohne Ziel bei der OPNsense-Anmeldung.');
        }
        if (str_starts_with($location, '//')) {
            $scheme = parse_url($currentUrl, PHP_URL_SCHEME) ?: 'https';
            $next = $scheme . ':' . $location;
        } elseif (preg_match('#^https?://#i', $location)) {
            $next = $location;
        } elseif (str_starts_with($location, '/')) {
            $next = $this->base . $location;
        } else {
            $path = parse_url($currentUrl, PHP_URL_PATH) ?: '/';
            $dir = rtrim(str_replace('\\', '/', dirname($path)), '/');
            $next = $this->base . ($dir === '' ? '/' : $dir . '/') . $location;
        }
        if (!$this->sameOrigin($next)) {
            throw new OpnError('Anmeldung wurde von der konfigurierten OPNsense-Appliance weggeleitet.');
        }
        return $next;
    }

    private function followResponse(array $res, string $currentUrl, int $hops = 0): array
    {
        if ($res['status'] >= 300 && $res['status'] < 400) {
            if ($hops >= 8) {
                throw new OpnError('Zu viele Weiterleitungen bei der OPNsense-Anmeldung.');
            }
            $loc = $this->header($res, 'location');
            $next = $this->resolveRedirect($currentUrl, $loc);
            $nextRes = $this->http('GET', $next, ['Accept: text/html,application/xhtml+xml,*/*']);
            return $this->followResponse($nextRes, $next, $hops + 1);
        }
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new OpnError('OPNsense-Anfrage fehlgeschlagen: HTTP ' . $res['status'] . '.');
        }
        return ['body' => $res['body'], 'url' => $currentUrl];
    }

    private function followGet(string $url): array
    {
        $res = $this->http('GET', $url, ['Accept: text/html,application/xhtml+xml,*/*']);
        return $this->followResponse($res, $url);
    }

    private function isLoginPage(string $html): bool
    {
        if (stripos($html, 'anmelden') !== false) {
            return true;
        }
        return (bool)preg_match('/name\s*=\s*["\']?usernamefld|id\s*=\s*["\']?usernamefld/i', $html);
    }

    /** Sign in with username/password; stores cookies + CSRF in the session. */
    public function loginFresh(string $username, string $password): void
    {
        $this->opn['cookies'] = [];
        $this->opn['csrf'] = null;
        $this->opn['expired'] = false;
        try {
            $login = $this->followGet($this->base . '/');
            $loginHtml = $login['body'];
            $fields = opn_hidden_fields($loginHtml);
            $fields['usernamefld'] = $username;
            $fields['passwordfld'] = $password;
            $fields['login'] = '1';
            $res = $this->http('POST', $this->base . '/', [
                'Accept: text/html,application/xhtml+xml,*/*',
                'Content-Type: application/x-www-form-urlencoded',
                'Referer: ' . $this->base . '/',
                'Origin: ' . $this->base,
            ], http_build_query($fields, '', '&', PHP_QUERY_RFC1738));
            $afterLogin = $this->followResponse($res, $this->base . '/');
            $dashboard = $this->followGet($this->base . '/ui/core/dashboard');
            $dashHtml = $dashboard['body'];
            if ($this->isLoginPage($dashHtml)) {
                throw new OpnError('Anmeldung abgelehnt oder Sitzung abgelaufen.', false, false, true, $username);
            }
            $csrf = opn_csrf_token($dashHtml);
            if ($csrf === null) {
                $csrf = opn_csrf_token($afterLogin['body']);
            }
            if ($csrf === null) {
                $csrf = opn_csrf_token($loginHtml);
            }
            $this->opn['csrf'] = $csrf;
            $this->opn['expired'] = false;
            $this->opn['disconnected'] = false;
        } catch (Throwable $e) {
            $this->opn['cookies'] = [];
            $this->opn['csrf'] = null;
            $this->opn['expired'] = false;
            throw $e;
        }
    }

    /** Sign in again using the encrypted per-IServ-user credentials. */
    public function relogin(): void
    {
        $saved = null;
        $savedName = creds_username($this->uid);
        try {
            $saved = creds_load($this->uid);
        } catch (RuntimeException $e) {
            throw new OpnError('Gespeicherte Zugangsdaten konnten nicht gelesen werden. Bitte erneut anmelden.', true, false, false, $savedName);
        }
        if ($saved === null) {
            throw new OpnError('Bitte bei OPNsense anmelden.', true, false, false, $savedName);
        }
        try {
            $this->loginFresh($saved['username'], $saved['password']);
        } catch (OpnError $e) {
            if ($e->rejected) {
                creds_delete($this->uid);
                throw new OpnError('Die gespeicherte OPNsense-Anmeldung wurde abgelehnt. Bitte erneut anmelden.', true, false, true, $saved['username']);
            }
            // Network/TLS error: keep the saved record and report the connectivity problem.
            throw new OpnError($e->getMessage(), false, $e->uncertain, false, $saved['username']);
        }
    }

    private function buildHeaders(bool $jsonBody, bool $text = false): array
    {
        $h = [
            $text ? 'Accept: text/html,application/xhtml+xml,*/*' : 'Accept: application/json',
            'X-Requested-With: XMLHttpRequest',
            'Origin: ' . $this->base,
            'Referer: ' . $this->base . '/ui/core/dashboard',
        ];
        if (!empty($this->opn['csrf'])) {
            $h[] = 'X-CSRFToken: ' . $this->opn['csrf'];
        }
        if ($jsonBody) {
            $h[] = 'Content-Type: application/json';
        }
        return $h;
    }

    private function httpErrorMessage(int $status, string $body = ''): string
    {
        if ($status === 403) {
            return 'OPNsense verweigert den Zugriff (HTTP 403).';
        }
        $data = json_decode($body, true);
        if (is_array($data)) {
            foreach (['message', 'error'] as $key) {
                if (isset($data[$key]) && is_string($data[$key]) && trim($data[$key]) !== '') {
                    return 'OPNsense antwortete mit HTTP ' . $status . ': ' . trim($data[$key]);
                }
            }
        }
        return 'OPNsense antwortete mit HTTP ' . $status . '.';
    }

    /**
     * JSON read (or text page when $expectJson=false) with one re-login + retry on expiry.
     * @return array|string
     */
    private function readResource(string $method, string $path, ?array $body, bool $expectJson): array|string
    {
        if (!empty($this->opn['expired'])) {
            $this->relogin();
        }
        $isPost = $method !== 'GET';
        $payload = $isPost ? opn_json_body($body ?? []) : null;
        $url = $this->base . $path;
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $headers = $this->buildHeaders($isPost, !$expectJson);
            $res = $this->http($method, $url, $headers, $isPost ? $payload : null);
            $ct = $this->header($res, 'content-type');
            if ($expectJson) {
                $expired = $this->looksExpired($res['status'], $ct);
            } else {
                $isRedirect = $res['status'] >= 300 && $res['status'] < 400;
                $expired = $res['status'] === 401
                    || ($isRedirect && opn_redirect_is_login($this->header($res, 'location')))
                    || (stripos($ct, 'text/html') !== false && $this->isLoginPage((string)$res['body']));
            }
            if ($expired) {
                $this->opn['expired'] = true;
                if ($attempt === 0) {
                    $this->relogin();
                    continue;
                }
                throw new OpnError('Sitzung abgelaufen. Bitte erneut anmelden.', true, false, false, creds_username($this->uid));
            }
            if (!$expectJson && $res['status'] >= 300 && $res['status'] < 400) {
                $target = $this->header($res, 'location');
                throw new OpnError('Kein Zugriff auf die OPNsense-DHCP-Seite' . ($target !== '' ? ' (Weiterleitung an ' . $target . ')' : '') . '. Bitte Adressbereich manuell eintragen.');
            }
            if ($res['status'] < 200 || $res['status'] >= 300) {
                throw new OpnError($this->httpErrorMessage($res['status'], $res['body']));
            }
            $this->opn['expired'] = false;
            if (!$expectJson) {
                return $res['body'];
            }
            $data = json_decode($res['body'], true);
            if (!is_array($data)) {
                if (trim($res['body']) === '') {
                    return [];
                }
                throw new OpnError('Unerwartete Antwort von OPNsense. Berechtigungen des Kontos prüfen.');
            }
            return $data;
        }
        throw new OpnError('Sitzung abgelaufen. Bitte erneut anmelden.', true, false, false, creds_username($this->uid));
    }

    public function getJson(string $path): array
    {
        return $this->readResource('GET', $path, null, true);
    }

    public function postJson(string $path, array $body = []): array
    {
        return $this->readResource('POST', $path, $body, true);
    }

    public function getText(string $path): string
    {
        return $this->readResource('GET', $path, null, false);
    }

    /** Write request: relogin only before sending if the session is known to be expired; never retried. */
    private function postWriteRaw(string $path, array $body): array
    {
        if (!empty($this->opn['expired'])) {
            $this->relogin();
        }
        $url = $this->base . $path;
        try {
            $res = $this->http('POST', $url, $this->buildHeaders(true), opn_json_body($body));
        } catch (OpnError $e) {
            throw new OpnError('Antwort auf Schreibvorgang nicht verfügbar. Bestand aktualisieren und Ergebnis prüfen. (' . $e->getMessage() . ')', false, true);
        }
        $ct = $this->header($res, 'content-type');
        if ($this->looksExpired($res['status'], $ct)) {
            $this->opn['expired'] = true;
            return ['status' => $res['status'], 'data' => null, 'raw' => $res['body'], 'expired' => true];
        }
        $data = json_decode($res['body'], true);
        return ['status' => $res['status'], 'data' => is_array($data) ? $data : null, 'raw' => $res['body'], 'expired' => false];
    }

    /** POST /api/tfk/dhcp/{add,update,del}_static_lease with outcome classification. */
    public function applyChange(string $path, array $body): void
    {
        if (!in_array($path, ['add_static_lease', 'update_static_lease', 'del_static_lease'], true)) {
            throw new OpnError('Unbekannte Lease-Operation.');
        }
        foreach (['mac', 'oldmac'] as $key) {
            if (isset($body[$key]) && is_string($body[$key])) {
                $body[$key] = strtolower(str_replace('-', ':', $body[$key]));
            }
        }
        $r = $this->postWriteRaw('/api/tfk/dhcp/' . $path, $body);
        if ($r['expired']) {
            throw new OpnError('Sitzung während des Schreibvorgangs abgelaufen. Bestand aktualisieren und Ergebnis prüfen.', false, true);
        }
        $status = (int)$r['status'];
        $data = $r['data'];
        if (!is_array($data)) {
            if ($status >= 200 && $status < 300) {
                throw new OpnError('Unbekannte Antwort auf Schreibvorgang (HTTP ' . $status . '). Bestand aktualisieren und Ergebnis prüfen.', false, true);
            }
            throw new OpnError('OPNsense antwortete mit HTTP ' . $status . '.', false, false);
        }
        $outcome = strtolower(opn_field($data, ['result', 'status']));
        $success = $status >= 200 && $status < 300 && (
            in_array($outcome, ['ok', 'success', 'saved', 'done'], true)
            || ($path === 'add_static_lease' && $outcome === 'added')
            || ($path === 'del_static_lease' && $outcome === 'deleted')
            || ($path === 'update_static_lease' && $outcome === 'updated')
        );
        if ($success) {
            return;
        }
        $detail = trim(opn_field($data, ['error', 'message']));
        $field = trim(opn_field($data, ['fieldName', 'field']));
        if ($detail !== '' && $field !== '' && stripos($detail, $field) === false) {
            $detail = $field . ': ' . $detail;
        }
        $msg = trim('OPNsense-Antwort (HTTP ' . $status . '): ' . $outcome . ($detail !== '' ? ' – ' . $detail : ''));
        if (in_array($outcome, ['failed', 'validation_failed', 'find_lease_failed', 'error'], true)) {
            throw new OpnError($msg, false, false);
        }
        throw new OpnError($msg, false, true);
    }

    public function serviceAction(string $action, string $id): array
    {
        if (!in_array($action, ['start', 'restart', 'stop'], true) || !mon_service_valid_id($id)) {
            throw new OpnError('Ungültige Dienstaktion.');
        }
        $r = $this->postWriteRaw('/api/core/service/' . $action . '/' . $id, []);
        if ($r['expired']) {
            throw new OpnError('Antwort auf Dienstvorgang nicht verfügbar. Status neu laden.', false, true);
        }
        $status = (int)$r['status'];
        if ($status < 200 || $status >= 300) {
            throw new OpnError('OPNsense antwortete HTTP ' . $status . ': ' . ($r['raw'] !== '' ? $r['raw'] : json_encode($r['data'])));
        }
        return $r['data'] ?? [];
    }

    public function systemLog(string $log, array $body): array
    {
        if (!mon_syslog_valid_log($log)) {
            throw new OpnError('Ungültiger Logname.');
        }
        return $this->postJson('/api/diagnostics/log/core/' . $log, $body);
    }

    public function services(): array
    {
        return $this->getJson('/api/core/service/search');
    }

    public function systemInformation(): array
    {
        return $this->getJson('/api/diagnostics/system/systemInformation');
    }

    public function systemTime(): array
    {
        return $this->getJson('/api/diagnostics/system/systemTime');
    }

    public function reservationSnapshot(array $vlans): array
    {
        return opn_parse_snapshot($this->staticPayload(), $vlans);
    }

    /** Unmapped reply: one bucket of leases per interface. */
    public function staticPayload(): array
    {
        return $this->getJson('/api/tfk/dhcp/static_leases');
    }

    /** Unmapped reply: rows name their network the way the router does (e.g. Gruen, WLANBYOD). */
    public function dynamicPayload(): array
    {
        return $this->getJson('/api/tfk/dhcp/dynamic_leases');
    }

    /** The router's interface list, used to find the networks by name. */
    public function interfacesInfo(): array
    {
        return $this->getJson('/api/interfaces/overview/interfacesInfo');
    }

    /** IPv4 interface networks (CIDR lists) per configured VLAN, best effort. */
    public function interfaceNetworks(array $vlans): array
    {
        try {
            $data = $this->interfacesInfo();
        } catch (Throwable $e) {
            return array_fill(0, count($vlans), []);
        }
        return opn_parse_interface_networks($data, $vlans);
    }

    public function dhcpRange(string $iface): array
    {
        if (!preg_match('/^[A-Za-z0-9_.-]+$/', $iface)) {
            throw new OpnError('Ungültige Schnittstelle.');
        }
        $html = $this->getText('/services_dhcp.php?if=' . rawurlencode($iface));
        $range = opn_parse_dhcp_range($html);
        if ($range === null) {
            throw new OpnError('Auf der OPNsense-Seite wurde kein DHCP-Bereich gefunden.');
        }
        return $range;
    }

    /** Short read window on the firewall SSE stream, used for polling from the browser. */
    public function firewallPoll(float $seconds = 3.0): array
    {
        if (!empty($this->opn['expired'])) {
            $this->relogin();
        }
        $url = $this->base . '/api/diagnostics/firewall/streamLog';
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $headers = [
                'Accept: text/event-stream, application/json, */*',
                'X-Requested-With: XMLHttpRequest',
                'Origin: ' . $this->base,
                'Referer: ' . $this->base . '/ui/diagnostics/firewall/log',
            ];
            if (!empty($this->opn['csrf'])) {
                $headers[] = 'X-CSRFToken: ' . $this->opn['csrf'];
            }
            $cookie = $this->cookieHeaderValue();
            if ($cookie !== '') {
                $headers[] = 'Cookie: ' . $cookie;
            }
            $body = '';
            $status = 0;
            $contentType = '';
            $ch = curl_init($url);
            $opts = [
                CURLOPT_RETURNTRANSFER => false,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_HEADER => false,
                CURLOPT_CONNECTTIMEOUT => 10,
                CURLOPT_TIMEOUT_MS => max(500, (int)round($seconds * 1000)),
                CURLOPT_USERAGENT => self::UA,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body): int {
                    $body .= $chunk;
                    if (strlen($body) > 2 * 1024 * 1024) {
                        return 0; // stop reading an oversized stream, keep parsed events
                    }
                    return strlen($chunk);
                },
                CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$status, &$contentType): int {
                    $trim = rtrim($line, "\r\n");
                    if (preg_match('#^HTTP/\S+\s+(\d{3})#', $trim, $m)) {
                        $status = (int)$m[1];
                        $contentType = '';
                    } elseif (stripos($trim, 'content-type:') === 0) {
                        $contentType = trim(substr($trim, 13));
                    }
                    return strlen($line);
                },
            ];
            $opts += $this->certOptions();
            curl_setopt_array($ch, $opts);
            curl_exec($ch);
            $errno = curl_errno($ch);
            $error = curl_error($ch);
            $totalTime = (float)curl_getinfo($ch, CURLINFO_TOTAL_TIME);
            $infoStatus = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $this->observeCert($ch);
            if ($status === 0) {
                $status = $infoStatus;
            }
            if ($this->looksExpired($status, $contentType)) {
                $this->opn['expired'] = true;
                if ($attempt === 0) {
                    $this->relogin();
                    continue;
                }
                throw new OpnError('Sitzung abgelaufen. Bitte erneut anmelden.', true, false, false, creds_username($this->uid));
            }
            if ($status === 0) {
                throw $this->transportError($errno, $error);
            }
            if ($status < 200 || $status >= 300) {
                throw new OpnError($this->httpErrorMessage($status));
            }
            if ($errno !== 0 && !in_array($errno, [28, 23], true)) {
                $events = mon_firewall_parse_stream($body);
                if ($events) {
                    return $events;
                }
                throw new OpnError('TFK-Router-Verbindung unterbrochen.');
            }
            $events = mon_firewall_parse_stream($body);
            if ($errno === 0 && !$events && $totalTime < 1.0) {
                throw new OpnError('TFK-Router-Stream von der Appliance beendet.');
            }
            return $events;
        }
        throw new OpnError('Sitzung abgelaufen. Bitte erneut anmelden.', true, false, false, creds_username($this->uid));
    }
}
