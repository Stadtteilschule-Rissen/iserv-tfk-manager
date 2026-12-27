-- Applied by chkdb. Column grants only: no password hashes, only what access checks and inventory sync need.
CREATE USER tfkmanager;

-- Access check (peer auth over socket as system user tfkmanager): IServ user account,
-- group membership (account name, display name, deleted flag) and group roles.
GRANT SELECT (id, "user", deleted) ON idm_user TO tfkmanager;
GRANT SELECT (id, name) ON idm_role TO tfkmanager;
GRANT SELECT (user_id, role_id) ON idm_user_role TO tfkmanager;
GRANT SELECT (id, "group", name, deleted) ON idm_group TO tfkmanager;
GRANT SELECT (user_id, group_id) ON idm_user_group TO tfkmanager;

-- Inventory sync: built-in IServ host/device inventory (name, IP, MAC), also allows creating
-- and updating devices from the OPNsense lease list. Table-level grants keep IServ's chkdb parser happy.
GRANT SELECT, INSERT, UPDATE ON hosts TO tfkmanager;
GRANT USAGE ON SEQUENCE hosts_id_seq TO tfkmanager;
