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
