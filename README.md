# IServ TFK Manager

TFK Manager als IServ-Anwendung: zeigt und verwaltet DHCP-Leases und statische Reservierungen
eines OPNsense-Schulnetzes direkt im Browser unter `https://<iserv>/tfk-manager/`.

Die Oberfläche ist deutschsprachig und spricht direkt mit der OPNsense-Firewall (kein
delegierter Servermodus, kein Webfilter).

## Funktionen

- **Inventarabgleich:** Inventarliste als CSV (Name; MAC; IP) oder direkt aus dem
  IServ-Gerätebestand mit den Reservierungen der Firewall vergleichen, Unterschiede prüfen
  (Neu, Konflikt, Doppelt, Nur vorhanden, Unverändert) und als Stapel anwenden – mit Probelauf.
  Jeder Vorgang wird einzeln protokolliert, ein Abbruch stoppt zwischen den Vorgängen.
- **Aktuelle Leases:** statische Reservierungen und dynamische Leases, Export als CSV,
  Umwandlung **dynamisch → statisch** inklusive Konfliktprüfung und Änderungsvorschlägen.
- **Adressbereiche und Auslastung:** belegte, statische, dynamische und freie Adressen je Netz,
  Fehlvergaben, Höchststand mit Datum, Erkennen der DHCP-Bereiche aus OPNsense und CSV-Export
  des Auslastungsverlaufs.
- **Firewall-Log live:** erlaubte, blockierte und umgeleitete Verbindungen durchsuchbar.
  Der OPNsense-Ereignisstream wird dabei in kurzen Fenstern abgefragt (Polling, keine dauerhafte
  Verbindung); Ereignisse zwischen zwei Abfragen können fehlen.
- **Dienste:** OPNsense-Dienste starten, neu starten oder stoppen (nach Rückfrage); zentrale
  Dienste lassen sich nicht stoppen.
- **Systemlog:** alle lesbaren Logdateien seitenweise mit Schweregrad, Suche und CSV-Export.
- **Netzwerkaktivität:** Auslastung und Firewall-Auswertung pro Segment und Gerät.
- **Verlauf:** alle angewendeten Änderungen mit Ergebnis.
- **Updates:** OPNsense-Version, Betriebszeit, Paketänderungen und Konfigurationsverlauf.
- **OPNsense-Zugangsdaten:** werden je IServ-Benutzer verschlüsselt gespeichert und können
  getrennt bzw. gelöscht werden.

## Wie es funktioniert

- Läuft als systemd-Dienst `iserv-tfk-manager.service` unter dem Systembenutzer `tfkmanager`
  mit dem PHP-Built-in-Server auf `127.0.0.1:8712`; davor liegt eine nginx-Location
  `https://<iserv>/tfk-manager/` (Schriften kommen aus `/usr/share/iserv/css/assets/fonts/`).
- Anmeldung per IServ-OAuth als vertrauenswürdiger Client `tfkmanager` (im IServ eingeloggt =
  keine zusätzliche Abfrage). Client-Datei: `/var/lib/iserv/auth/clients/tfkmanager.json`,
  Zugangsdaten: `/var/lib/iserv/auth/credentials/tfkmanager.php`.
- Nutzt die IServ-Datenbank nur lesend per Peer-Authentifizierung über den Socket als
  Systembenutzer `tfkmanager` und nur mit Spaltenrechten:
  `idm_user`, `idm_group`, `idm_role`, `idm_user_group`, `idm_user_role` für die
  Berechtigungsprüfung, `hosts` für den Gerätebestand.
- Konfiguration und Geheimnisse kommen über systemd-Credentials: OAuth-Client (`oauth`),
  `/etc/tfkmanager/trust.php` (`trust`) und `/etc/tfkmanager/secret.key` (`secret`).
- `/var/lib/iserv-tfk-manager` (Modus 0700, `StateDirectory=iserv-tfk-manager`) enthält
  `pools.json`, `usage.csv`, `history.jsonl` und `credentials/<uid>.json`.

## Installation als Paket (Verwaltung > Pakete)

Einmalig als root die Paketquelle eintragen:

    curl -fsSL https://apt.campus-rissen.de/key.asc | gpg --dearmor -o /usr/share/keyrings/campus-rissen.gpg
    echo "deb [signed-by=/usr/share/keyrings/campus-rissen.gpg] https://apt.campus-rissen.de stable main" \
      > /etc/apt/sources.list.d/campus-rissen.list
    apt-get update

Danach erscheint das Paket `iserv-tfk-manager` in der IServ-Paketverwaltung und lässt sich dort
installieren. Das anschließende `iservchk` legt alles an:

- DB-Rolle `tfkmanager` mit den benötigten Spaltenrechten (Peer-Anmeldung ohne Passwort),
- OAuth-Client `tfkmanager` (vertrauenswürdig, Scopes `openid` und `profile`,
  Weiterleitung `https://<iserv>/tfk-manager/callback`),
- nginx-Location `https://<iserv>/tfk-manager/`,
- Dienst `iserv-tfk-manager` (wird von `iservchk` gestartet),
- `/etc/tfkmanager/config.php` aus dem Einstellungsmodul „Modul: TFK Manager“,
- einmalig den Navigationseintrag „TFK Manager“ (eingebettet, zunächst nur für Admins sichtbar).

Sichtbarkeit des Navigationseintrags entweder unter Verwaltung > Navigation pflegen oder über die
Einstellung `TfkmanagerMenuGroups` (Gruppenkonto oder Name): ist sie gesetzt, überträgt
`iservchk` die Liste bei jedem Lauf und überschreibt Änderungen in der Navigation. Passt kein
Name auf eine Gruppe, bleibt die Sichtbarkeit unverändert.

Einstellungen: **Verwaltung > Einstellungen > Modul: TFK Manager**, danach `iservchk`.

## Einstellungen

Die Einstellungen werden von `iservchk` in die nicht-geheime Datei `/etc/tfkmanager/config.php`
(0644, root:root) geschrieben:

| Einstellung | Schlüssel in `config.php` | Bedeutung | Standard |
|---|---|---|---|
| `TfkmanagerOpnsenseUrl` | `opnsense_url` | OPNsense-Adresse, z. B. `https://firewall.schule.de` (Port 81 wird ergänzt, wenn keiner angegeben ist) | leer |
| `TfkmanagerVlans` | `vlans` | Verwaltete VLANs je Eintrag `Label\|Schnittstelle\|Aliase` (Komma-getrennt) | Grünes Netz\|lan\|lan,Gruen; BYOD\|opt4\|opt4,WLANBYOD; Peripherie\|opt10\|opt10,Peripherie |
| `TfkmanagerAllowedGroups` | `allowed_groups` | IServ-Gruppenkonten oder Gruppennamen, die die Seite nutzen dürfen | `admins`, `domain.admins` (Admins und Domain Admins) |
| `TfkmanagerAllowedRoles` | `allowed_roles` | zusätzliche IServ-Rollen, die die Seite nutzen dürfen (optional) | leer |
| `TfkmanagerMenuGroups` | – | Navigationseintrag sichtbar für (Gruppenkonto oder Name); leer = unter Verwaltung > Navigation pflegen, sonst bei jedem `iservchk` überschreiben | leer |

`base_url`, `iserv_url` und `db_user` (`tfkmanager`) ergänzt der Generator automatisch.

## Dateien und Schlüssel

- `/etc/tfkmanager/config.php` – von `iservchk` erzeugt, nicht von Hand bearbeiten.
- `/etc/tfkmanager/trust.php` – optionales CA-Zertifikat (PEM) für die OPNsense-Appliance,
  Modus 0600 root:root. Wird bei der Installation aus `/usr/share/iserv-tfk-manager/trust.example.php`
  angelegt und bei Upgrades nie überschrieben. Format:
  `<?php return ['ca_file' => '/pfad/zum/ca.pem'];` – leer (`''`) bedeutet Systemvertrauen.
  Nach Änderung: `systemctl restart iserv-tfk-manager`.
- `/etc/tfkmanager/secret.key` – Schlüssel zur Verschlüsselung der gespeicherten
  OPNsense-Zugangsdaten, Modus 0600 root:root, wird bei der Installation einmalig aus 32
  Zufallsbytes erzeugt und bei Upgrades beibehalten. Nicht verlieren oder austauschen, sonst
  müssen die gespeicherten OPNsense-Anmeldungen neu eingegeben werden.
- `/var/lib/iserv-tfk-manager/` – Zustandsdaten des Dienstes (`pools.json`, `usage.csv`,
  `history.jsonl`, verschlüsselte Zugangsdaten unter `credentials/<uid>.json`).
- `/usr/share/iserv-tfk-manager/` – Anwendungsdateien, darunter `trust.example.php`.

Beim Entfernen des Pakets werden OAuth-Client und Navigationseintrag aufgeräumt; erst beim
Purge verschwinden `/etc/tfkmanager`, `/var/lib/iserv-tfk-manager`, die OAuth-Zugangsdaten und
der Systembenutzer.

## Zugriff, Datenschutz und Sicherheit

- Der Zugriff wird über IServ-Gruppen und -Rollen geprüft. Berechtigt sind standardmäßig
  Mitglieder der Gruppen `admins` und `domain.admins` (Admins und Domain Admins) sowie
  Mitglieder der in `TfkmanagerAllowedRoles` genannten Rollen.
- Keine Cloud: der Browser spricht nur mit dem IServ, der Dienst nur mit IServ-Datenbank und
  OPNsense-Firewall.
- Die IServ-Datenbank wird ausschließlich lesend und nur über die genannten Spalten gelesen.
- OPNsense-Zugangsdaten werden pro IServ-Benutzer verschlüsselt lokal gespeichert; „Trennen“
  beendet nur die Sitzung, „Zugangsdaten löschen“ entfernt die gespeicherten Daten.
- TLS nutzt das Systemvertrauen; für selbstsignierte Firewall-Zertifikate kann in
  `/etc/tfkmanager/trust.php` eine eigene CA hinterlegt werden.
- Schreibvorgänge werden vorher geprüft und nie automatisch wiederholt; Änderungen erscheinen
  im Verlauf.
- Der Dienst läuft mit `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`
  und eigenem Zustandsverzeichnis.

## Tests

Voraussetzung: PHP 8.2+. Im Repository-Wurzelverzeichnis:

    php -d zend.assertions=1 -d assert.exception=1 test.php

## Release

Neue Version in `debian/changelog` eintragen, Tag `v<Version>` pushen. Der Workflow
`.github/workflows/release.yml` prüft die Version, führt die Tests aus, baut die `.deb`-Datei und
hängt sie an das GitHub-Release; [Stadtteilschule-Rissen/apt](https://github.com/Stadtteilschule-Rissen/apt)
veröffentlicht sie innerhalb einer Stunde in der Paketquelle.

## Lizenz

[PolyForm Noncommercial 1.0.0](LICENSE) – frei für nichtkommerzielle Nutzung, z. B. an Schulen.
