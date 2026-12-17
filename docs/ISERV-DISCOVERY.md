# IServ-Installation: Festgestellte Werte

Bei der Einrichtung auf dem Schul-IServ (Dezember 2026) geprüfte, rein lesende Abfragen.
Diese Werte erklären die Standardeinstellungen des Pakets; bei einer anderen IServ-Instanz
können sie abweichen und werden in `Verwaltung > Einstellungen > Modul: TFK Manager` angepasst.

- **PHP:** 8.5.13 mit `curl`, `dom`, `openssl`, `PDO`, `pdo_pgsql`, `pgsql`, `sodium`, `xml`.
- **Zugriffsgruppen:** In `idm_group` existieren `Admins` (Konto `admins`) und
  `Domain Admins` (Konto `domain.admins`). Es gibt keine eigene Rolle „Domain Admin“; die
  Grundberechtigung des Pakets sind deshalb diese beiden Gruppen (`TfkmanagerAllowedGroups`).
  Zusätzliche Rollen können über `TfkmanagerAllowedRoles` freigegeben werden.
- **Gerätebestand:** Das eingebaute IServ-Modul führt Geräte in `public.hosts`
  (`name`, `ip` als `inet`, `mac`). Der Import nutzt
  `select name, host(ip) as ip, mac from hosts order by name, ip`.
  Einträge ohne MAC-Adresse werden wie fehlerhafte CSV-Zeilen als „ignoriert“ angezeigt.
- Die Rolle `tfkmanager` wird vom Paket per `z_tfkmanager.sql` angelegt; sie hat ausschließlich
  Spalten-Leserechte auf `idm_user`, `idm_role`, `idm_user_role`, `idm_group`, `idm_user_group`
  und `hosts`. Es gibt keine Schreibrechte auf IServ-Tabellen.
