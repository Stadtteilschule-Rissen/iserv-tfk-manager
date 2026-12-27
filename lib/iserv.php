<?php
declare(strict_types=1);

// Read-only access to the IServ database: access check (groups/roles) and the built-in
// host/device inventory (table "hosts") for the "Aus IServ importieren" button.

/** PDO connection as the read-only DB role (peer auth over the socket, no password). */
if (!function_exists('tfk_db')) {
    function tfk_db(array $cfg): PDO
    {
        static $pdo = null;
        if ($pdo instanceof PDO) {
            return $pdo;
        }
        $host = getenv('TFK_DB_HOST');
        if ($host === false || $host === '') {
            $host = '/run/postgresql';
        }
        $name = getenv('TFK_DB_NAME');
        if ($name === false || $name === '') {
            $name = 'iserv';
        }
        $user = (string)($cfg['db_user'] ?? (getenv('TFK_DB_USER') ?: 'tfkmanager'));
        if ($user === '') {
            $user = 'tfkmanager';
        }
        $dsn = "pgsql:host={$host};dbname={$name};options='-c default_transaction_read_only=on -c statement_timeout=5000'";
        return $pdo = new PDO($dsn, $user, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }
}

/** Writable peer-auth connection for IServ host inventory updates (separate from the read-only connection). */
if (!function_exists('tfk_db_write')) {
    function tfk_db_write(array $cfg): PDO
    {
        static $pdo = null;
        if ($pdo instanceof PDO) {
            return $pdo;
        }
        $host = getenv('TFK_DB_HOST');
        if ($host === false || $host === '') {
            $host = '/run/postgresql';
        }
        $name = getenv('TFK_DB_NAME');
        if ($name === false || $name === '') {
            $name = 'iserv';
        }
        $user = (string)($cfg['db_user'] ?? (getenv('TFK_DB_USER') ?: 'tfkmanager'));
        if ($user === '') {
            $user = 'tfkmanager';
        }
        $dsn = "pgsql:host={$host};dbname={$name};options='-c statement_timeout=5000'";
        return $pdo = new PDO($dsn, $user, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }
}

/** Validate and normalise a lease for creation in the IServ hosts table. */
function iserv_host_normalize_lease(array $lease): array
{
    $name = trim((string)($lease['name'] ?? ''));
    $ip = trim((string)($lease['ip'] ?? ''));
    $mac = strtolower(str_replace('-', ':', trim((string)($lease['mac'] ?? ''))));
    if ($name === '') {
        return ['ok' => false, 'error' => 'Hostname fehlt für IServ.', 'lease' => null];
    }
    if (preg_match('/^[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?\z/', $name) !== 1) {
        return ['ok' => false, 'error' => 'Hostname „' . $name . '“ ist für IServ ungültig (Buchstaben, Ziffern, Bindestrich; muss mit Buchstabe beginnen).', 'lease' => null];
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
        return ['ok' => false, 'error' => 'Ungültige IPv4-Adresse für IServ: ' . $ip, 'lease' => null];
    }
    if (preg_match('/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z/', $mac) !== 1) {
        return ['ok' => false, 'error' => 'Ungültige MAC-Adresse für IServ: ' . $mac, 'lease' => null];
    }
    return ['ok' => true, 'error' => '', 'lease' => ['name' => $name, 'ip' => $ip, 'mac' => $mac]];
}

/** Insert a host into the IServ inventory; throws RuntimeException with a German message on failure. */
function iserv_host_add(PDO $db, array $lease): void
{
    $norm = iserv_host_normalize_lease($lease);
    if (empty($norm['ok'])) {
        throw new RuntimeException((string)$norm['error']);
    }
    $l = $norm['lease'];
    try {
        $st = $db->prepare('INSERT INTO hosts (name, ip, mac) VALUES (?, ?, ?)');
        $st->execute([$l['name'], $l['ip'], $l['mac']]);
    } catch (PDOException $e) {
        throw iserv_host_error($e, $l);
    }
}

/** Change the IServ device that still looks like $old to the name, IP and MAC of $lease. */
function iserv_host_update(PDO $db, array $lease, array $old): void
{
    $norm = iserv_host_normalize_lease($lease);
    if (empty($norm['ok'])) {
        throw new RuntimeException((string)$norm['error']);
    }
    $l = $norm['lease'];
    try {
        $st = $db->prepare('UPDATE hosts SET name = ?, ip = ?, mac = ? WHERE mac = ? AND name = ? AND host(ip) = ?');
        $st->execute([$l['name'], $l['ip'], $l['mac'], (string)($old['mac'] ?? ''), (string)($old['name'] ?? ''), (string)($old['ip'] ?? '')]);
    } catch (PDOException $e) {
        throw iserv_host_error($e, $l);
    }
    if ($st->rowCount() !== 1) {
        throw new RuntimeException('Das IServ-Gerät wurde inzwischen geändert. Erneut prüfen.');
    }
}

/** Ask the root path unit to run IServ's newhosts (this service has NoNewPrivileges, so no sudo). */
function iserv_request_newhosts(): void
{
    if (!@touch(tfk_state_dir() . '/newhosts.trigger')) {
        error_log('tfk-manager: could not request newhosts');
    }
}

function iserv_host_error(PDOException $e, array $l): RuntimeException
{
    $msg = $e->getMessage();
    if (str_contains($msg, 'hosts_lower_name_key') || str_contains($msg, 'hosts_name_key')) {
        return new RuntimeException('In IServ existiert bereits ein Gerät mit Hostname „' . $l['name'] . '“.');
    }
    if (str_contains($msg, 'hosts_ip_key')) {
        return new RuntimeException('In IServ existiert bereits ein Gerät mit IP-Adresse ' . $l['ip'] . '.');
    }
    if (str_contains($msg, 'hosts_mac_key')) {
        return new RuntimeException('In IServ existiert bereits ein Gerät mit MAC-Adresse ' . $l['mac'] . '.');
    }
    if (str_contains($msg, 'hosts_check') || str_contains($msg, 'hosts_mac_check')) {
        return new RuntimeException('IServ lehnte Hostname oder MAC-Adresse als ungültig ab.');
    }
    return new RuntimeException('IServ-Gerät konnte nicht gespeichert werden: ' . $msg);
}

function iserv_lower_list(array $items): array
{
    $out = [];
    foreach ($items as $item) {
        $item = strtolower(trim((string)$item));
        if ($item !== '') {
            $out[] = $item;
        }
    }
    return array_values(array_unique($out));
}

/**
 * User id when the IServ account is active and belongs to at least one allowed group
 * (account group or group name) or allowed role. Null otherwise; empty config = nobody.
 * The function_exists guard lets local test rigs provide a read-only access-check stub.
 */
if (!function_exists('iserv_user_allowed')) {
    function iserv_user_allowed(PDO $db, array $cfg, string $username): ?int
    {
        $groups = iserv_lower_list(is_array($cfg['allowed_groups'] ?? null) ? $cfg['allowed_groups'] : []);
        $roles = iserv_lower_list(is_array($cfg['allowed_roles'] ?? null) ? $cfg['allowed_roles'] : []);
        if (!$groups && !$roles) {
            return null;
        }
        $conditions = [];
        $params = [$username];
        if ($roles) {
            $ph = implode(',', array_fill(0, count($roles), '?'));
            $conditions[] = 'exists (select 1 from idm_user_role ur join idm_role r on r.id = ur.role_id'
                . ' where ur.user_id = u.id and lower(r.name) in (' . $ph . '))';
            array_push($params, ...$roles);
        }
        if ($groups) {
            $ph = implode(',', array_fill(0, count($groups), '?'));
            $conditions[] = 'exists (select 1 from idm_user_group ug join idm_group g on g.id = ug.group_id'
                . ' where ug.user_id = u.id and g.deleted is null'
                . ' and (lower(g."group") in (' . $ph . ') or lower(g.name) in (' . $ph . ')))';
            array_push($params, ...$groups, ...$groups);
        }
        $sql = 'select u.id from idm_user u where u."user" = ? and u.deleted is null and (' . implode(' or ', $conditions) . ')';
        $st = $db->prepare($sql);
        $st->execute($params);
        $id = $st->fetchColumn();
        return $id === false ? null : (int)$id;
    }
}

/** Host/device rows from the built-in IServ inventory for the import button. */
function iserv_hosts_rows(PDO $db): array
{
    $st = $db->query('select name, host(ip) as ip, mac from hosts order by name, ip');
    $rows = [];
    foreach ($st as $r) {
        $rows[] = [
            'name' => (string)($r['name'] ?? ''),
            'ip' => (string)($r['ip'] ?? ''),
            'mac' => (string)($r['mac'] ?? ''),
        ];
    }
    return $rows;
}
