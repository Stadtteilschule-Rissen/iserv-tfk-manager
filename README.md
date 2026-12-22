# IServ TFK Manager

TFK Manager als IServ-Anwendung: zeigt und verwaltet statische und dynamische DHCP-Leases
eines OPNsense-Schulnetzes direkt im Browser unter `https://<iserv>/tfk-manager/`.

Die Oberfläche ist deutschsprachig und spricht direkt mit dem TFK Router (kein
delegierter Servermodus, kein Webfilter). Ab Version 1.1.0 kann die iPad-App die IServ-Instanz
zusätzlich über eine Remote-API als Remote-Ausführer nutzen.

## Funktionen

- **Inventarabgleich:** Inventarliste als CSV (Name; MAC; IP) oder direkt aus dem
  IServ-Gerätebestand mit den statischen Reservierungen auf dem TFK Router vergleichen, Unterschiede prüfen
  (Neu, Konflikt, Doppelt, Nur in TFK, Unverändert) und gesammelt anwenden – mit Probelauf.
  Leases, die nur auf dem TFK Router liegen, können dabei auch in den IServ-Gerätebestand
  übernommen werden.
  Jeder Vorgang wird einzeln protokolliert, ein Abbruch stoppt zwischen den Vorgängen.
- **Aktuelle Leases:** statische Leases direkt anlegen, bearbeiten oder löschen
  (Konflikte mit Vorschlägen für freie IP/Hostname auflösen), dynamische Leases in statische
  umwandeln, Export als CSV,
  Umwandlung **dynamisch → statisch** inklusive Konfliktprüfung und Änderungsvorschlägen.
- **Adressbereiche und Auslastung:** belegte, statische, dynamische und freie Adressen je Netz,
  Fehlvergaben, Höchststand mit Datum, Erkennen der DHCP-Bereiche aus OPNsense und CSV-Export
  des Auslastungsverlaufs.
- **TFK-Router-Log live:** erlaubte, blockierte und umgeleitete Verbindungen durchsuchbar.
  Der OPNsense-Ereignisstream wird dabei in kurzen Fenstern abgefragt (Polling, keine dauerhafte
  Verbindung); Ereignisse zwischen zwei Abfragen können fehlen.
- **Dienste:** OPNsense-Dienste starten, neu starten oder stoppen (nach Rückfrage); zentrale
  Dienste lassen sich nicht stoppen.
- **Systemlog:** alle lesbaren Logdateien seitenweise mit Schweregrad, Suche und CSV-Export.
- **Netzwerkaktivität:** Auslastung und TFK-Router-Auswertung pro Segment und Gerät.
- **Verlauf:** alle angewendeten Änderungen mit Ergebnis.
- **Updates:** OPNsense-Version, Laufzeit, Paketänderungen und Konfigurationsänderungen.
- **OPNsense-Zugangsdaten:** werden je IServ-Benutzer verschlüsselt gespeichert und können
  getrennt bzw. gelöscht werden.
- **Remote-API für gekoppelte Apps (iPad- und Desktop-App, ab Version 1.1.0):** Gerätekopplung
  per `ASWebAuthenticationSession`/Loopback-Listener und PKCE (`tfkmanager://pair` bzw.
  `http://127.0.0.1:<port>/pair`), Geräteverwaltung mit Widerruf
  unter „Geräte“ sowie dieselben OPNsense-Operationen wie in der Web-Oberfläche – auch als
  Stapel in Teilen für langsame Verbindungen. Details: [docs/REMOTE_API.md](docs/REMOTE_API.md).

## Wie es funktioniert

- Läuft als systemd-Dienst `iserv-tfk-manager.service` unter dem Systembenutzer `tfkmanager`
  mit dem PHP-Built-in-Server auf `127.0.0.1:8713`; davor liegt eine nginx-Location
  `https://<iserv>/tfk-manager/` (Schriften kommen aus `/usr/share/iserv/css/assets/fonts/`).
- Anmeldung per IServ-OAuth als vertrauenswürdiger Client `tfkmanager` (im IServ eingeloggt =
  keine zusätzliche Abfrage). Client-Datei: `/var/lib/iserv/auth/clients/tfkmanager.json`,
  Zugangsdaten: `/var/lib/iserv/auth/credentials/tfkmanager.php`.
- Nutzt die IServ-Datenbank per Peer-Authentifizierung über den Socket als
  Systembenutzer `tfkmanager` und nur mit Spaltenrechten:
  `idm_user`, `idm_group`, `idm_role`, `idm_user_group`, `idm_user_role` für die
  Berechtigungsprüfung, `hosts` für den Gerätebestand.
- Konfiguration und Geheimnisse kommen über systemd-Credentials: OAuth-Client (`oauth`),
  und `/etc/tfkmanager/secret.key` (`secret`).
- `/var/lib/iserv-tfk-manager` (Modus 0700, `StateDirectory=iserv-tfk-manager`) enthält
  `pools.json`, `usage.csv`, `history.jsonl`, `networks.json`, `router-cert.json`, `credentials/<uid>.json` sowie `devices/`,
  `pairing/` (Token- und Kopplungscode-Hashes), `device-locks/` (Sperrdateien) und `batches/`
  (vorbereitete/laufende Stapel, gehashte Scope-Dateien, 24 h TTL; Dateien Modus 0600).
- Die Remote-API liegt unter `https://<iserv>/tfk-manager/remote-api/v1/`, die Kopplungsseite
  unter `/tfk-manager/remote/pair`. Sie nutzt denselben vertraulichen IServ-OAuth-Client wie
  die Browser-Anmeldung; das Client-Secret bleibt serverseitig. Pro Gerät führt der Dienst eine
  eigene serverseitige Session (`TFKREMOTE`) für die OPNsense-Cookies; vorbereitete und laufende
  Stapel liegen persistent unter `/var/lib/iserv-tfk-manager/batches/` und überdauern damit
  auch eine PHP-Session-Bereinigung.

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
| `TfkmanagerOpnsenseUrl` | `opnsense_url` | OPNsense-Adresse, z. B. `https://tfk-router.schule.de` (Port 81 wird ergänzt, wenn keiner angegeben ist) | leer |
| `TfkmanagerVlans` | `vlans` | Nur für Sonderfälle: Netze fest eintragen, je Eintrag `Label\|Schnittstelle\|Aliase` (Komma-getrennt). Leer = automatische Erkennung am Namen (siehe [Netze](#netze)) | leer |
| `TfkmanagerAllowedGroups` | `allowed_groups` | IServ-Gruppenkonten oder Gruppennamen, die die Seite nutzen dürfen | `admins`, `domain.admins` (Admins und Domain Admins) |
| `TfkmanagerAllowedRoles` | `allowed_roles` | zusätzliche IServ-Rollen, die die Seite nutzen dürfen (optional) | leer |
| `TfkmanagerMenuGroups` | – | Navigationseintrag sichtbar für (Gruppenkonto oder Name); leer = unter Verwaltung > Navigation pflegen, sonst bei jedem `iservchk` überschreiben | leer |
| `TfkmanagerRemoteEnabled` | `remote_enabled` | Remote-API für iOS- und Desktop-App erlauben (`1` = an, `0` = aus) | `0` |
| `TfkmanagerPinRouter` | `pin_router` | `1` = Verbindung stoppen, wenn sich das Zertifikat des TFK Routers ändert, bis ein Admin es bestätigt; `0` = nur warnen | `0` |

`base_url`, `iserv_url` und `db_user` (`tfkmanager`) ergänzt der Generator automatisch;
`TfkmanagerRemoteEnabled` wird als boolesches `remote_enabled` geschrieben (`1`/`true`/`yes`/`on`
= `true`, `0`/`false`/`no`/`off` = `false`).

### Netze

Grünes Netz, BYOD und Peripherie heißen auf jedem TFK Router gleich, liegen aber je nach Schule auf
unterschiedlichen Schnittstellen (`lan`, `opt4`, …). Das Paket liest die Schnittstellen deshalb nach
der Anmeldung vom TFK Router und ordnet sie am Namen zu. Quellen sind die Lease-Schnittstelle
(Name je Schnittstelle), die Schnittstellenliste und zuletzt die dynamischen Leases (Netzname und
Adressbereich).

- Fehlt ein Netz, wird es ausgeblendet.
- Passen mehrere Schnittstellen zu einem Netz oder ist die Liste nicht lesbar, fragt die
  Web-Oberfläche unter „Aktuelle Leases“ nach der Zuordnung. Ohne erkannte oder bestätigte Zuordnung
  sind Änderungen gesperrt.
- Der früher ausgelieferte Standardwert von `TfkmanagerVlans` zählt als leer; bestehende
  Installationen wechseln also von selbst zur automatischen Erkennung.

## Remote-API für die iPad-App

Ab Version 1.1.0 kann die iPad-App die IServ-Instanz als Remote-Ausführer nutzen, wenn die
TFK Router aus dem mobilen Netz nicht direkt erreichbar ist. Die vollständige
Schnittstellenspezifikation für die App-Entwicklung steht in
[docs/REMOTE_API.md](docs/REMOTE_API.md).

### Aktivieren

Die Funktion ist standardmäßig ausgeschaltet. In **Verwaltung > Einstellungen > Modul: TFK
Manager** die Einstellung `TfkmanagerRemoteEnabled` auf `1` setzen (akzeptiert werden
`1`/`true`/`yes`/`on`; `0`/`false`/`no`/`off` schalten aus) und anschließend `iservchk` ausführen.
Der Generator schreibt daraus den booleschen Schlüssel `remote_enabled` nach
`/etc/tfkmanager/config.php`. Ist die Funktion aus, liefert `/remote-api/v1/meta`
`"remote_enabled": false`, die Kopplungsseite antwortet mit HTTP 403 und alle übrigen
Remote-Endpunkte mit HTTP 403 `remote_disabled`; die Web-Oberfläche im Browser bleibt unverändert
nutzbar.

Berechtigt sind dieselben IServ-Gruppen und -Rollen wie für die Web-Oberfläche
(`TfkmanagerAllowedGroups`/`TfkmanagerAllowedRoles`) und nur aktive IServ-Konten. Bei jeder
Remote-Anfrage wird die Berechtigung des IServ-Benutzers erneut geprüft; wird ihm der Zugriff
entzogen, antwortet die API mit HTTP 403 `forbidden`. Die OPNsense-Benutzerrechte gelten
unverändert, und die App verwendet den OPNsense-Zugang des angemeldeten IServ-Benutzers.

### Koppeln

Die App öffnet die Kopplungsseite mit `ASWebAuthenticationSession` unter
`GET <pair_url>?redirect_uri=tfkmanager://pair&state=<state>&code_challenge=<43 Zeichen Base64url, S256>&code_challenge_method=S256&device_name=<optional>`
(`pair_url` ist `https://<iserv>/tfk-manager/remote/pair`). Für die Desktop-App kann
`redirect_uri` stattdessen eine Loopback-Adresse `http://127.0.0.1:<port>/pair` sein (Port
1024–65535, keine führenden Nullen, reines HTTP, Host exakt `127.0.0.1`, Pfad exakt `/pair`,
ohne Query/Fragment/Userinfo); `TFK_PAIR_REDIRECT_URI` bleibt das feste iOS-Schema
`tfkmanager://pair`. Besteht noch keine IServ-Anmeldung, leitet die Kopplungsseite über die
IServ-OAuth-Anmeldung des Pakets zurück zu `/remote/pair`; das Confidential-Client-Secret des
Pakets bleibt dabei serverseitig und wird nie an die App ausgegeben.

Die deutsche Bestätigungsseite zeigt Gerätename, IServ-Benutzer und IServ und fragt mit den
Buttons „Koppeln“ und „Abbrechen“ (CSRF-geschützter POST). „Koppeln“ erzeugt einen einmaligen
Kopplungscode (120 s gültig, nur als Hash gespeichert, an PKCE gebunden) und leitet auf das
gespeicherte `redirect_uri` zurück (`tfkmanager://pair?code=<code>&state=<state>` bzw.
`http://127.0.0.1:<port>/pair?code=<code>&state=<state>`); „Abbrechen“ leitet entsprechend mit
`error=access_denied&state=<state>` um. Ungültige Parameter zeigen eine HTML-Fehlerseite mit
HTTP 400, eine deaktivierte Remote-Funktion eine HTML-Seite mit HTTP 403. Die App tauscht den
Code anschließend per `POST <api_base>/device/token` mit `code` und `code_verifier` gegen
Tokens.

### Meta-Endpunkt und URLs

`GET <api_base>/meta` ist ohne Anmeldung erreichbar (nur GET, funktioniert auch bei
deaktivierter Remote-Funktion) und liefert die Basis-URLs sowie den Aktivierungsstatus:

```json
{
  "ok": true,
  "product": "iserv-tfk-manager",
  "version": "1.1.0",
  "instance": "https://iserv.schule.de",
  "remote_enabled": true,
  "api_base": "https://iserv.schule.de/tfk-manager/remote-api/v1",
  "pair_url": "https://iserv.schule.de/tfk-manager/remote/pair"
}
```

Die URLs werden aus `config.base_url` abgeleitet (üblich ist der Pfad `/tfk-manager`); die App
sollte die Werte aus `meta` verwenden. Die Operationsendpunkte unter `<api_base>/…` entsprechen
den Browser-Aufrufen aus [docs/API.md](docs/API.md) (gleiche JSON-Nutzlasten und Antworten) und
benötigen `Authorization: Bearer <access_token>` sowie POST mit JSON. Für langsame Verbindungen
liefert `batch/apply` nur den geplanten Stapel; die App führt ihn in Teilen mit `batch/run`
(`max_steps` 1–50, Standard 10; `time_budget_ms` 2000–30000, Standard 12000) bis `done: true`
aus und kann zwischen Teilen mit `batch/cancel` abbrechen. Die Web-Oberfläche nutzt weiterhin
`batch/next` (ein Schreibvorgang pro Anfrage).

### Tokens und Widerruf

`device/token` und `device/refresh` liefern ein Zugriffstoken (7 Tage,
`DEVICES_ACCESS_TTL=604800` Sekunden) und ein Refresh-Token (90 Tage,
`DEVICES_REFRESH_TTL=7776000` Sekunden). Beide sind opake 43-stellige
Base64url-Zeichenketten (256 Bit Zufall), werden serverseitig nur als SHA-256-Hash gespeichert
und nur einmal im Klartext ausgegeben. Beim Refresh werden beide Tokens rotiert; altes
Access- und altes Refresh-Token sind sofort ungültig, die Geräte-ID bleibt gleich. Vor der
Rotation prüft das Paket erneut die IServ-Berechtigung. Abgelaufene Access-Tokens beantworten
die Operationsendpunkte mit HTTP 401 `token_expired` – die App ruft dann einmal `device/refresh`
auf und wiederholt die Anfrage. Bei `token_invalid` oder `refresh_invalid` ist eine erneute
Kopplung nötig. `forbidden` bedeutet, dass die IServ-Berechtigung gerade fehlt; bestehende
Tokens funktionieren innerhalb ihrer Laufzeit wieder, sobald der Zugriff erneut erteilt wurde
(sonst nach Ablauf neu koppeln).

Geräte und Kopplungscodes liegen unter `/var/lib/iserv-tfk-manager/devices/` bzw.
`/var/lib/iserv-tfk-manager/pairing/` (nur Hashes, Dateimodus 0600). Angemeldete Geräte listet
die Web-Oberfläche über die Schaltfläche „Geräte“ in der Statusleiste (Modal mit Name, Erstellt,
Zuletzt gesehen, Zugang gültig bis und „Gerät widerrufen“ mit Rückfrage; bei deaktivierter
Remote-API mit Warnhinweis). Ein Widerruf löscht den Geräteeintrag und den gerätegebundenen
Serverzustand sofort; die App muss sich neu koppeln. Die App kann ihr eigenes Gerät auch über
`POST <api_base>/device/revoke` widerrufen. Die Browser-Endpunkte `api/devices/list` und
`api/devices/revoke` sind nur mit Browser-Sitzung und CSRF-Token erreichbar und keine
Remote-Routen.

### Zugang, OPNsense-Zugangsdaten und Zustand

Die App nutzt denselben OPNsense-Zugang wie die Web-Oberfläche: `opnsense/login` meldet an der
OPNsense an und speichert die Zugangsdaten verschlüsselt für den IServ-Benutzer unter
`/var/lib/iserv-tfk-manager/credentials/<uid>.json` (gemeinsam mit der Web-Oberfläche).
`opnsense/disconnect` beendet nur die OPNsense-Sitzung des aktuellen Geräts und behält die
gespeicherten Zugangsdaten; `opnsense/forget` löscht die gespeicherten Zugangsdaten des
IServ-Benutzers (auch für die Web-Oberfläche). Die TLS-Prüfung zur OPNsense ist deaktiviert,
damit selbstsignierte oder abgelaufene OPNsense-Zertifikate akzeptiert werden.

Jedes Gerät hat einen eigenen serverseitigen Zustand, getrennt von der Browser-Sitzung: Die
OPNsense-Sitzungscookies liegen in einer gerätegebundenen PHP-Session (`TFKREMOTE`, ohne Cookies
an den Client), vorbereitete und laufende Stapel in `/var/lib/iserv-tfk-manager/batches/`
(24 h TTL, überdauern eine Session-Bereinigung). Beides übersteht einen Token-Refresh. Vor jedem
Schritt eines laufenden Remote-Stapels prüft der Dienst erneut, ob das Gerät noch existiert und
`remote_enabled` gesetzt ist; nach Widerruf oder Deaktivierung werden die restlichen Vorgänge
übersprungen und im Verlauf protokolliert. `last_seen_at` wird höchstens etwa einmal pro Minute
aktualisiert; Geräteänderungen sind pro Gerät per `flock` gesperrt.

### Direkt zuerst, Remote als Rückfallweg

Die iPad-App kann zuerst die direkte OPNsense-Verbindung im Schulnetz versuchen und nur bei
Nichterreichbarkeit auf die konfigurierte IServ-Instanz als Remote-Ausführer zurückfallen. Vor
der Kopplung fragt sie `GET <api_base>/meta` ab (funktioniert ohne Token und meldet
`remote_enabled`); die Antwort liefert `instance`, `api_base` und `pair_url`. Die App speichert
Tokens im Keychain und protokolliert niemals Tokens, Kopplungscodes oder PKCE-Verifier. Bei
`token_expired` ruft sie einmal `device/refresh` und wiederholt die Anfrage; bei `token_invalid`
oder `refresh_invalid` koppelt sie neu; bei `forbidden` zeigt sie an, dass die
IServ-Berechtigung fehlt (bestehende Tokens funktionieren nach Wiederherstellung innerhalb ihrer
Laufzeit wieder); bei `remote_disabled` zeigt sie an, dass der Remote-Zugriff auf dem IServ
deaktiviert ist. Als `redirect_uri` sind exakt `tfkmanager://pair` (iPad-App) oder
`http://127.0.0.1:<port>/pair` (Desktop-App, Port 1024–65535, keine führenden Nullen, reines
HTTP, Host exakt `127.0.0.1`, Pfad exakt `/pair`, ohne Query/Fragment/Userinfo) erlaubt.

## Dateien und Schlüssel

- `/etc/tfkmanager/config.php` – von `iservchk` erzeugt, nicht von Hand bearbeiten.
- `/etc/tfkmanager/secret.key` – Schlüssel zur Verschlüsselung der gespeicherten
  OPNsense-Zugangsdaten, Modus 0600 root:root, wird bei der Installation einmalig aus 32
  Zufallsbytes erzeugt und bei Upgrades beibehalten. Nicht verlieren oder austauschen, sonst
  müssen die gespeicherten OPNsense-Anmeldungen neu eingegeben werden.
- `/var/lib/iserv-tfk-manager/` – Zustandsdaten des Dienstes (`pools.json`, `usage.csv`,
  `history.jsonl`, verschlüsselte Zugangsdaten unter `credentials/<uid>.json`, gekoppelte
  Geräte unter `devices/` und Kopplungscodes unter `pairing/`; Token- und Code-Hashes,
  Dateien Modus 0600).
- `/usr/share/iserv-tfk-manager/` – Anwendungsdateien.

Beim Entfernen des Pakets werden OAuth-Client und Navigationseintrag aufgeräumt; erst beim
Purge verschwinden `/etc/tfkmanager`, `/var/lib/iserv-tfk-manager`, die OAuth-Zugangsdaten und
der Systembenutzer.

## Zugriff, Datenschutz und Sicherheit

- Der Zugriff wird über IServ-Gruppen und -Rollen geprüft. Berechtigt sind standardmäßig
  Mitglieder der Gruppen `admins` und `domain.admins` (Admins und Domain Admins) sowie
  Mitglieder der in `TfkmanagerAllowedRoles` genannten Rollen.
- Keine Cloud: der Browser spricht nur mit dem IServ, der Dienst nur mit IServ-Datenbank und
  TFK Router.
- Aus der IServ-Datenbank werden nur die genannten Spalten gelesen. Geschrieben wird nur an einer
  Stelle: „In IServ anlegen“ fügt ausgewählte Geräte mit Name, IP und MAC in den Gerätebestand
  (`hosts`) ein.
- OPNsense-Zugangsdaten werden pro IServ-Benutzer verschlüsselt lokal gespeichert; „Trennen“
  beendet nur die Sitzung, „Gespeicherte Zugangsdaten löschen“ entfernt die gespeicherten Daten.
- TFK Router verwenden abgelaufene, selbstsignierte Zertifikate; eine übliche Prüfung ist deshalb
  nicht möglich. Das Paket merkt sich stattdessen den Schlüssel des Routers bei der ersten Verbindung
  und meldet jede Änderung. Mit `TfkmanagerPinRouter` = `1` wird die Verbindung dann gestoppt, bevor
  Zugangsdaten gesendet werden.
- Schreibvorgänge werden vorher geprüft und nie automatisch wiederholt; Änderungen erscheinen
  im Verlauf.
- Der Dienst läuft mit `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`
  und eigenem Zustandsverzeichnis.
- Die Remote-API nutzt dieselbe IServ-Berechtigungsprüfung, widerrufbare, nur als Hash
  gespeicherte Geräte-Tokens und den OPNsense-Zugang des jeweiligen IServ-Benutzers; das
  OAuth-Client-Secret bleibt serverseitig.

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
