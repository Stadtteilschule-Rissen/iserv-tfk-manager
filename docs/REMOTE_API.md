# TFK Manager – Remote-API für gekoppelte Apps (Version 1.1.0)

Die Remote-API erlaubt gekoppelten Apps (iPad-App und Desktop-App), OPNsense-Operationen über
eine IServ-Instanz auszuführen, wenn der TFK Router aus dem mobilen Netz nicht direkt erreichbar
ist. Sie verwendet dieselben Operationen und JSON-Formen wie die Web-API in
[`docs/API.md`](API.md), authentifiziert Geräte aber mit Bearer-Tokens statt mit
Browser-Session und CSRF-Token.

- Paketversion: `1.1.0` (`version` in Antworten)
- Produktkennung: `iserv-tfk-manager`
- Übertragung: HTTPS, JSON UTF-8 (`Content-Type: application/json`); alle Zeitstempel sind UTC
  im Format `YYYY-MM-DDTHH:MM:SSZ` (z. B. `2026-12-17T10:00:00Z`)
- Keine Cookies: Die Remote-API setzt keine Cookies und verwendet keine Browser-Session.
  Gerätegebundene OPNsense-Cookies liegen in einer eigenen serverseitigen PHP-Session
  (`TFKREMOTE`), vorbereitete/laufende Stapel persistent im Stapelspeicher des IServ
  (`batches/`, 24 h TTL); beides überdauert einen Token-Refresh.
- Pairing-Seite: `GET/POST <iserv>/tfk-manager/remote/pair` (HTML, deutsch); erlaubte
  `redirect_uri`-Werte sind das feste App-Schema `tfkmanager://pair` (`TFK_PAIR_REDIRECT_URI`)
  und für die Desktop-App eine Loopback-Adresse `http://127.0.0.1:<port>/pair`
  (Port 1024–65535, keine führenden Nullen, reines HTTP, Host exakt `127.0.0.1`, Pfad exakt
  `/pair`, ohne Query/Fragment/Userinfo).
- Basis-Pfad: Die URLs unterhalb werden mit dem üblichen Basis-Pfad `/tfk-manager` gezeigt.
  Der Pfad stammt aus `config.base_url`; die App sollte die von `meta` gelieferten Werte
  `instance`, `api_base` und `pair_url` verwenden.

## Endpunktübersicht

| Methode | Pfad | Authentifizierung | Zweck |
|---|---|---|---|
| `GET` | `<api_base>/meta` | keine | Produkt-/Versionsinfo, `remote_enabled`, URLs |
| `POST` | `<api_base>/device/token` | Kopplungscode + PKCE-Verifier | Einmalcode gegen Tokenpaar tauschen |
| `POST` | `<api_base>/device/refresh` | Refresh-Token | Tokenpaar rotieren |
| `POST` | `<api_base>/device/revoke` | Bearer-Access-Token | Eigenes Gerät widerrufen |
| `POST` | `<api_base>/session` | Bearer-Access-Token | Sitzungs-, Konfig- und OPNsense-Status |
| `POST` | `<api_base>/<operation>` | Bearer-Access-Token | Operationen gemäß [`docs/API.md`](API.md) |

`<api_base>` ist z. B. `https://iserv.schule.de/tfk-manager/remote-api/v1`, `<pair_url>` z. B.
`https://iserv.schule.de/tfk-manager/remote/pair`.

## Aktivierung und Berechtigung

Die Remote-Funktion wird in **Verwaltung > Einstellungen > Modul: TFK Manager** über die
IServ-Einstellung `TfkmanagerRemoteEnabled` gesteuert. Sie ist eine Zeichenketten-Einstellung mit
Standard `0`. Der Generator (`40config.pl`) schreibt daraus den booleschen Schlüssel
`remote_enabled` in `/etc/tfkmanager/config.php`: `1`, `true`, `yes`, `on` (sowie jeder andere
nicht-leere Wert außer `false`, `0`, `no`, `off`) ergeben `true`, sonst `false`. Nach dem Ändern
muss `iservchk` laufen.

Ist die Funktion aus (`remote_enabled` = `false`):

- `GET <api_base>/meta` antwortet weiterhin mit HTTP 200 und `"remote_enabled": false`.
- Die Pairing-Seite `/remote/pair` zeigt eine deutsche HTML-Seite mit HTTP 403
  („Remote-Zugriff deaktiviert“).
- `device/token`, `device/refresh` und alle authentifizierten Routen antworten mit HTTP 403
  `{"ok":false,"code":"remote_disabled","error":"Remote-Zugriff ist auf diesem IServ nicht aktiviert."}`.
- Die Web-Oberfläche im Browser bleibt unverändert nutzbar; deren `session` meldet
  `"remote_enabled": false`.

Berechtigt sind dieselben IServ-Gruppen und -Rollen wie für die Web-Oberfläche
(`TfkmanagerAllowedGroups`, `TfkmanagerAllowedRoles`) und nur aktive IServ-Konten. Die Prüfung
wird bei jeder authentifizierten Anfrage wiederholt; auch `device/refresh` prüft die
Berechtigung vor der Rotation. Wird dem Benutzer der Zugriff entzogen oder passt die
Benutzer-ID nicht mehr zum Gerät, antwortet die API mit HTTP 403 `forbidden`. Schlägt die
Datenbankprüfung technisch fehl, antwortet sie mit HTTP 503 `access_check_failed`. Die
OPNsense-Benutzerrechte des verwendeten OPNsense-Kontos gelten unverändert.

## Meta-Endpunkt

`GET <api_base>/meta` ist ohne Anmeldung erreichbar, akzeptiert nur `GET` und funktioniert auch
bei deaktivierter Remote-Funktion.

Antwort (HTTP 200):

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

| Feld | Bedeutung |
|---|---|
| `ok` | Immer `true` bei HTTP 200 |
| `product` | `iserv-tfk-manager` |
| `version` | Paketversion, z. B. `1.1.0` |
| `instance` | IServ-Ursprung ohne Basis-Pfad, z. B. `https://iserv.schule.de` |
| `remote_enabled` | `true`, wenn die Remote-API auf diesem IServ aktiviert ist, sonst `false` |
| `api_base` | Basis-URL der Remote-API (`<instance><base_path>/remote-api/v1`) |
| `pair_url` | URL der Pairing-Seite (`<instance><base_path>/remote/pair`) |

Fehler: falsche Methode (z. B. `POST`) → HTTP 405 `method_not_allowed`; unbekannter Pfad außerhalb
`v1/` → HTTP 404 `not_found`; unerwarteter Serverfehler → HTTP 500 `internal_error`.

## Gerätekopplung (Pairing)

### Ablauf mit ASWebAuthenticationSession

1. Die App ruft zuerst `GET <api_base>/meta` auf und prüft `remote_enabled` sowie `pair_url`.
2. Die App erzeugt einen PKCE-Verifier (43–128 Zeichen aus `[A-Za-z0-9._~-]`, üblich sind 43
   Zeichen Base64url) und daraus die Challenge
   `code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))` (43 Zeichen Base64url ohne
   Padding). Außerdem erzeugt sie einen zufälligen `state` (nicht leer, höchstens 256 Zeichen,
   keine Steuerzeichen) und merkt sich beides.
3. Die App öffnet die Pairing-Seite in `ASWebAuthenticationSession` (iOS, Callback-Schema
   `tfkmanager`) oder einem Browser mit lokalem Loopback-Listener (Desktop):

   ```text
   GET <pair_url>?redirect_uri=tfkmanager%3A%2F%2Fpair&state=<state>&code_challenge=<challenge>&code_challenge_method=S256&device_name=<optional>
   ```

   Für die Desktop-App kann `redirect_uri` stattdessen `http://127.0.0.1:<port>/pair`
   (URL-kodiert) sein. Erlaubt sind ausschließlich dekodiert exakt `tfkmanager://pair` oder
   `http://127.0.0.1:<port>/pair` mit dezimalem Port 1024–65535 ohne führende Nullen, reinem
   `http://`, Host exakt `127.0.0.1`, Pfad exakt `/pair` und ohne Query, Fragment oder Userinfo.
   Der Standard und bestehende iOS-Vertrag bleibt `tfkmanager://pair`. `device_name` ist optional;
   der Wert wird bereinigt (Zeilenumbrüche/Tabs werden zu Leerzeichen, Steuerzeichen entfernt,
   Leerzeichen am Rand entfernt), auf 80 Zeichen gekürzt und ist bei leerem Wert `Gerät`.

4. Besteht im Browser der `ASWebAuthenticationSession` noch keine IServ-Anmeldung, leitet die
   Pairing-Seite durch den IServ-OAuth-Login (Scopes `openid profile`) über den
   vertrauenswürdigen OAuth-Client des Pakets und kehrt danach zu `/remote/pair` zurück. Die App
   erhält niemals das OAuth-Client-Secret; es bleibt serverseitig im Paket. Die App muss
   `redirect_uri` nicht auf den OAuth-Callback des Pakets setzen – der App-Callback bleibt das
   gewählte `redirect_uri` (`tfkmanager://pair` für iOS bzw. die Loopback-Adresse für Desktop).
5. Die deutschsprachige Bestätigungsseite zeigt Gerätename, IServ-Benutzer und IServ-Adresse und
   erklärt, dass die App mit dem OPNsense-Zugang des Benutzers Leases lesen und ändern
   kann, bis sie unter „Geräte“ widerrufen wird. Sie enthält ein CSRF-geschütztes Formular
   (`POST /remote/pair`) mit den Buttons „Koppeln“ (`action=confirm`) und „Abbrechen“
   (`action=cancel`).
6. Nach „Koppeln“ erzeugt der Server einen einmaligen Kopplungscode (43 Zeichen Base64url,
   Gültigkeit 120 Sekunden, nur als SHA-256-Hash gespeichert, an PKCE-Challenge, `state`,
   Gerätename und IServ-Benutzer gebunden) und antwortet mit HTTP 302 auf das bei der Anfrage
   übergebene, gespeicherte `redirect_uri`:

   ```text
   tfkmanager://pair?code=<kopplungscode>&state=<state>
   http://127.0.0.1:<port>/pair?code=<kopplungscode>&state=<state>
   ```

   Nach „Abbrechen“ antwortet der Server mit HTTP 302 auf:

   ```text
   tfkmanager://pair?error=access_denied&state=<state>
   http://127.0.0.1:<port>/pair?error=access_denied&state=<state>
   ```

7. Die App prüft, dass der zurückgegebene `state` dem erzeugten entspricht, und wertet
   `error=access_denied` (oder einen vom Benutzer geschlossenen Dialog) als Abbruch. Bei
   erfolgreichem Callback tauscht sie den Code mit dem ursprünglichen `code_verifier` gegen das
   Tokenpaar (`device/token`, siehe unten). Schließt der Benutzer die Anmeldung ohne Callback,
   startet die App die Kopplung erneut.

Die Pairing-Seite ist nur für den Browser gedacht und liefert HTML, keine JSON-Antworten.
Fehlerfälle der Seite:

| Situation | HTTP | Anzeige |
|---|---|---|
| `redirect_uri` weder `tfkmanager://pair` noch gültige Loopback-Adresse `http://127.0.0.1:<port>/pair` (Port 1024–65535, keine führenden Nullen, reines HTTP, Host exakt `127.0.0.1`, Pfad exakt `/pair`, ohne Query/Fragment/Userinfo) | 400 | „Ungültige Kopplungsanfrage“ / „Ungültige Weiterleitungsadresse.“ |
| `state` leer, > 256 Zeichen oder mit Steuerzeichen | 400 | „Ungültige Kopplungsanfrage“ / „Ungültiger Zustandsparameter.“ |
| `code_challenge_method` nicht `S256` | 400 | „Ungültige Kopplungsanfrage“ / „Ungültige PKCE-Methode.“ |
| `code_challenge` nicht 43 Zeichen `[A-Za-z0-9_-]` | 400 | „Ungültige Kopplungsanfrage“ / „Ungültige PKCE-Angabe.“ |
| Keine gültige Kopplungsanfrage (GET ohne Parameter bzw. POST ohne gespeicherte Anfrage) | 400 | „Keine Kopplungsanfrage“ / „Ungültige Kopplungsanfrage“ |
| Remote-Funktion deaktiviert | 403 | „Remote-Zugriff deaktiviert“ |
| POST ohne IServ-Anmeldung | 403 | „Anmeldung erforderlich“ |
| POST mit ungültigem CSRF-Token | 403 | „Ungültige Sitzung“ |

### Code gegen Tokens tauschen: `POST <api_base>/device/token`

Anfrage ohne `Authorization`-Header, JSON-Body:

```json
{
  "code": "<code aus <redirect_uri>?code=...>",
  "code_verifier": "<ursprünglicher PKCE-Verifier, 43–128 Zeichen>"
}
```

Der Kopplungscode ist einmalig verwendbar und wird beim ersten Tauschversuch atomar
verbraucht – auch wenn die PKCE-Prüfung fehlschlägt. Ein erneuter Versuch mit demselben Code
liefert `pairing_invalid`. Der Verifier muss 43–128 Zeichen aus `[A-Za-z0-9._~-]` haben; seine
SHA-256-Challenge (Base64url) muss zur gespeicherten `code_challenge` passen.

Erfolgsantwort (HTTP 200):

```json
{
  "ok": true,
  "token_type": "Bearer",
  "access_token": "wX3d9mJ2kQ7pL0vN4cR8bT6yH1sF5gA2zE9uK3iO7jM",
  "refresh_token": "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4c",
  "expires_in": 604800,
  "access_expires_at": "2026-12-24T10:00:00Z",
  "refresh_expires_at": "2027-03-17T10:00:00Z",
  "device": {
    "id": "0123456789abcdef01234567",
    "device_name": "iPad Testgerät",
    "created_at": "2026-12-17T10:00:00Z"
  },
  "user": {
    "iserv_user": "muster"
  },
  "server": {
    "product": "iserv-tfk-manager",
    "version": "1.1.0",
    "instance": "https://iserv.schule.de",
    "api_base": "https://iserv.schule.de/tfk-manager/remote-api/v1",
    "pair_url": "https://iserv.schule.de/tfk-manager/remote/pair"
  }
}
```

| Feld | Bedeutung |
|---|---|
| `ok` | `true` |
| `token_type` | Immer `Bearer` |
| `access_token` | Opakes Zugriffstoken, 43 Zeichen Base64url, 7 Tage gültig |
| `refresh_token` | Opakes Refresh-Token, 43 Zeichen Base64url, 90 Tage gültig |
| `expires_in` | `604800` Sekunden (Access-Token-TTL, `DEVICES_ACCESS_TTL`) |
| `access_expires_at` | Ablauf des Access-Tokens (UTC) |
| `refresh_expires_at` | Ablauf des Refresh-Tokens (UTC) |
| `device.id` | Geräte-ID, 24 Hex-Zeichen; bleibt über Refreshes gleich |
| `device.device_name` | Bereinigter Gerätename (Standard `Gerät`) |
| `device.created_at` | Zeitpunkt der Token-Ausgabe (UTC) |
| `user.iserv_user` | IServ-Benutzername |
| `server` | Produkt, Version und Basis-URLs der Instanz |

Fehler:

| HTTP | `code` | Auslöser |
|---|---|---|
| 400 | `invalid_request` | Ungültiges JSON (`Ungültige Anfrage.`) oder leeres/fehlendes `code` bzw. `code_verifier` (`Kopplungscode und PKCE-Prüfer fehlen.`) |
| 401 | `pairing_invalid` | Code unbekannt, ungültig, bereits verbraucht oder nicht mehr vorhanden (`Kopplungscode ist ungültig oder abgelaufen.`) |
| 401 | `pairing_expired` | Code älter als 120 Sekunden (`Kopplungscode ist abgelaufen. Bitte erneut koppeln.`) |
| 401 | `pkce_failed` | `code_verifier` fehlerhaft oder Challenge passt nicht (`Sicherheitsprüfung (PKCE) fehlgeschlagen.`); Code ist verbraucht |
| 403 | `remote_disabled` | Remote-Funktion auf dem IServ deaktiviert |
| 413 | `payload_too_large` | Request-Body größer als 8 MiB |
| 405 | `method_not_allowed` | Nicht `POST` |
| 500 | `internal_error` | Unerwarteter Serverfehler (`Interner Serverfehler.`) |

Fehlerantworten haben die Form `{"ok":false,"code":"<code>","error":"<deutsche Meldung>"}`.

## Tokens, Refresh und Widerruf

### Token-Eigenschaften

- Access- und Refresh-Token sind opake Zeichenketten aus 43 Base64url-Zeichen (256 Bit
  Zufall, Format `^[A-Za-z0-9_-]{43}$`), keine JWTs. Die App darf sie nicht interpretieren.
- Das Access-Token ist 7 Tage gültig (`DEVICES_ACCESS_TTL = 604800` Sekunden), das
  Refresh-Token 90 Tage (`DEVICES_REFRESH_TTL = 7776000` Sekunden).
- Der Server speichert nur SHA-256-Hashes der Tokens. Der Klartext wird ausschließlich in der
  Antwort auf `device/token` bzw. `device/refresh` einmal zurückgegeben und ist danach nicht
  mehr abrufbar.
- Ein Refresh rotiert **beide** Tokens. Das alte Access-Token und das alte Refresh-Token werden
  sofort ungültig; die Geräte-ID bleibt gleich. Die neuen Ablaufzeiten werden ab dem Zeitpunkt
  der Rotation berechnet (Access + 7 Tage, Refresh + 90 Tage).
- Refreshes sind nicht idempotent. Parallele Refresh-Aufrufe mit demselben Refresh-Token
  dürfen nicht vorkommen; die App muss Refreshes serialisieren. Geht die Antwort auf einen
  Refresh verloren (Timeout/Verbindungsabbruch), sind die alten Tokens bereits ungültig und die
  App muss neu koppeln.

### Token erneuern: `POST <api_base>/device/refresh`

Anfrage ohne `Authorization`-Header, JSON-Body:

```json
{"refresh_token": "<refresh_token>"}
```

Ablauf: Der Server sucht das Refresh-Token anhand seines Hashes und prüft dessen Ablauf,
prüft anschließend die IServ-Berechtigung des gespeicherten Benutzers erneut und rotiert dann
beide Tokens. Die Antwort hat bei Erfolg (HTTP 200) dasselbe Umschlagformat wie `device/token`
– mit neuen `access_token`- und `refresh_token`-Werten, `expires_in: 604800`, neuen
`access_expires_at`- und `refresh_expires_at`-Zeitpunkten, gleicher `device.id` und gleichem
`device.created_at` sowie `user` und `server`.

Fehler:

| HTTP | `code` | Auslöser |
|---|---|---|
| 400 | `invalid_request` | Ungültiges JSON |
| 401 | `refresh_invalid` | `refresh_token` fehlt, hat ungültiges Format, ist unbekannt, abgelaufen oder wurde bereits rotiert (`Anmeldung ist abgelaufen. Bitte Gerät neu koppeln.`) |
| 403 | `forbidden` | IServ-Berechtigung des Benutzers entfernt oder Benutzer-ID passt nicht mehr (`Kein Zugriff auf TFK Manager.`) |
| 403 | `remote_disabled` | Remote-Funktion deaktiviert |
| 503 | `access_check_failed` | IServ-Berechtigungsprüfung technisch fehlgeschlagen (`Berechtigung konnte nicht geprüft werden.`) |
| 413 | `payload_too_large` | Request-Body größer als 8 MiB |
| 405 | `method_not_allowed` | Nicht `POST` |
| 500 | `internal_error` | Unerwarteter Serverfehler |

### Eigenes Gerät widerrufen: `POST <api_base>/device/revoke`

Erfordert `Authorization: Bearer <access_token>`; kein Body nötig (`{}` oder leerer Body sind
ebenfalls gültig). Antwort (HTTP 200):

```json
{"ok": true, "revoked": true}
```

Der Aufruf löscht den Geräteeintrag des aufrufenden Geräts und dessen gerätegebundenen
Serverzustand (OPNsense-Cookies und vorbereiteten/laufenden Stapel). Access- und Refresh-Token
sind danach sofort ungültig; weitere Aufrufe mit dem Access-Token liefern HTTP 401
`token_invalid`. Bereits widerrufene oder unbekannte Tokens werden von der
Authentifizierung abgewiesen (HTTP 401 `token_invalid`), sodass die App den Widerruf lokal
abschließen kann.

Im Browser kann der Benutzer Geräte unter der Schaltfläche „Geräte“ in der Statusleiste
verwalten. Das Modal listet die eigenen gekoppelten Geräte (Name, Erstellt, Zuletzt gesehen,
Zugang gültig bis) und widerruft ein Gerät nach Rückfrage. Bei deaktivierter Remote-Funktion
zeigt das Modal einen Warnhinweis. Die Browser-Endpunkte `POST api/devices/list` und
`POST api/devices/revoke` (mit CSRF-Token) sind ausschließlich für die Web-Oberfläche gedacht
und keine Remote-Routen; `devices/list` und `devices/revoke` (Plural) sind über
`/remote-api/v1/` nicht verfügbar.

## Authentifizierung und Fehlermodell

Alle Routen außer `GET meta`, `POST device/token` und `POST device/refresh` benötigen den Header

```http
Authorization: Bearer <access_token>
```

und (außer `device/revoke`, das ohne Body auskommt) einen JSON-Body. Ein leerer Body wird wie
`{}` behandelt. Die Authentifizierung prüft der Reihe nach:

1. Ist die Remote-Funktion aktiviert? Sonst HTTP 403 `remote_disabled`.
2. Ist ein Bearer-Token vorhanden und hat es Format `^[A-Za-z0-9_-]{43}$`? Sonst HTTP 401
   `token_invalid` (`Zugriffstoken fehlt.` bzw. `Zugriffstoken ist ungültig.`).
3. Existiert ein Geräteeintrag mit passendem SHA-256-Hash und ist das Access-Token noch nicht
   abgelaufen? Bei abgelaufenem Token HTTP 401 `token_expired` (`Zugriffstoken ist abgelaufen.`);
   sonst/danach bei unbekanntem Token oder widerrufenem Gerät HTTP 401 `token_invalid`.
4. Ist der IServ-Benutzer weiterhin aktiv und in einer erlaubten Gruppe/Rolle, und passt seine
   IServ-ID (UID) zur im Gerät gespeicherten UID? Sonst HTTP 403 `forbidden`. Wirft die
   Datenbankprüfung einen Fehler, HTTP 503 `access_check_failed`.
5. Bei Erfolg wird `last_seen_at` aktualisiert (höchstens etwa einmal pro Minute; der Server
   aktualisiert erst wieder nach mindestens 55 Sekunden Abstand).

Bei den authentifizierten Routen ist `remote_disabled` vorgelagert: Ist die Remote-Funktion aus,
antworten auch Aufrufe ohne/mit ungültigem Token mit HTTP 403 `remote_disabled`, nicht mit 401.
Bei `device/token` und `device/refresh` wird die Remote-Aktivierung ebenfalls vor der
Code-/Tokenprüfung geprüft. Die JSON- und Größenprüfung des Bodys läuft bei allen
`v1/`-POST-Routen vor der weiteren Verarbeitung (ungültiges JSON → 400 `invalid_request`,
Body > 8 MiB → 413 `payload_too_large`).

### HTTP-Fehler (Transport, Authentifizierung, Pairing)

Diese Antworten haben die Form `{"ok":false,"code":"<code>","error":"<deutsche Meldung>"}`
und einen HTTP-Status ungleich 200:

| HTTP | `code` | Bedeutung | Empfehlung für die App |
|---|---|---|---|
| 400 | `invalid_request` | Ungültiges JSON oder fehlende Pflichtfelder (`code`/`code_verifier` bei `device/token`) | Anfrage korrigieren; nicht automatisch wiederholen |
| 401 | `pairing_invalid` | Kopplungscode unbekannt/ungültig/bereits verbraucht | Neu koppeln |
| 401 | `pairing_expired` | Kopplungscode abgelaufen (120 s) | Neu koppeln |
| 401 | `pkce_failed` | PKCE-Prüfung fehlgeschlagen; Code ist verbraucht | Neu koppeln; Verifier/Challenge prüfen |
| 401 | `refresh_invalid` | Refresh-Token fehlt, ungültig, abgelaufen oder bereits rotiert | Neu koppeln; Token im Keychain löschen |
| 401 | `token_invalid` | Access-Token fehlt, unbekannt, ungültig, widerrufen oder alt (nach Rotation) | Neu koppeln (Refresh löst das nicht); Token löschen |
| 401 | `token_expired` | Access-Token abgelaufen, Refresh-Token aber noch gültig | Einmal `device/refresh` aufrufen, neue Tokens speichern, Anfrage einmal wiederholen |
| 403 | `forbidden` | IServ-Berechtigung entfernt oder UID passt nicht | Zugriff nicht möglich; nach Wiederherstellung der IServ-Berechtigung funktionieren bestehende Tokens innerhalb ihrer Laufzeit wieder, sonst neu koppeln |
| 403 | `remote_disabled` | Remote-Funktion auf dem IServ deaktiviert | Dem Benutzer melden, dass Remote-Zugriff auf dem IServ deaktiviert ist; nicht wiederholt anfragen |
| 404 | `not_found` | Unbekannte Remote-Route bzw. unbekannter Pfad | URL/App-Version prüfen |
| 405 | `method_not_allowed` | Falsche HTTP-Methode (`meta` nur `GET`, alle anderen `v1/`-Routen `POST`) | Client korrigieren |
| 413 | `payload_too_large` | Request-Body größer als 8 MiB | Nutzlast verkleinern |
| 500 | `internal_error` | Unerwarteter Serverfehler | Lesende Aufrufe ggf. mit Backoff wiederholen; Schreibvorgänge niemals automatisch wiederholen |
| 503 | `access_check_failed` | IServ-Berechtigungsprüfung vorübergehend fehlgeschlagen | Später mit Backoff erneut versuchen; Tokens behalten |

### Operationsebene (HTTP 200 `{ok:false,...}`)

Fachliche Fehler einer Operation entsprechen der bestehenden Web-API und werden mit HTTP 200
und `{"ok":false,"error":"<deutsche Meldung>",...}` beantwortet (ohne `code`-Feld). Dazu gehören
insbesondere:

- `needs_login: true` mit `username`: OPNsense-Login erforderlich; Login-Maske mit
  vorausgefülltem Benutzernamen und der Meldung `error` anzeigen.
- `needs_login: false` (z. B. bei `opnsense/connect` mit Netzwerk-/TLS-Fehler): Fehler anzeigen,
  Verbindung erneut versuchen.
- `uncertain: true`: Ergebnis eines Schreibvorgangs unklar; niemals automatisch wiederholen,
  Zustand neu laden und den Benutzer informieren.
- `stale: true` (bei `batch/apply`): Live-Leases haben sich geändert; vorbereiteter
  Stapel wurde verworfen, neu vorbereiten.
- `services`: aktuelle Dienstliste bei Fehlern von `services/action` bzw. unbekannter ID.
- Weitere operationstypische Fehlertexte und Erfolgsformen siehe [`docs/API.md`](API.md).

Die App muss daher zuerst den HTTP-Status und `ok` auswerten: Transport-/Auth-Fehler anhand des
HTTP-Status und `code`, fachliche Fehler anhand `ok:false` bei HTTP 200 und den Zusatzfeldern.

## Sitzung, OPNsense und Zugangsdaten

### `POST <api_base>/session`

Body `{}`, Bearer-Access-Token. Antwort (HTTP 200):

```json
{
  "ok": true,
  "version": "1.1.0",
  "iserv_user": "muster",
  "remote_enabled": true,
  "config": {
    "opnsense_url": "https://10.6.168.2:81",
    "vlans": [
      {"label": "Grünes Netz", "iface": "lan", "aliases": ["lan", "Gruen"]},
      {"label": "BYOD", "iface": "opt4", "aliases": ["opt4", "WLANBYOD"]},
      {"label": "Peripherie", "iface": "opt10", "aliases": ["opt10", "Peripherie"]}
    ]
  },
  "opnsense": {
    "connected": false,
    "username": null,
    "saved": false,
    "disconnected": false
  }
}
```

- `remote_enabled` ist auf der Remote-Route immer `true` (bei deaktivierter Funktion liefert
  die Route vorher HTTP 403 `remote_disabled`). Ein `devices`-Feld gibt es nicht.
- `opnsense.connected` bedeutet, dass die gerätegebundene Server-Session dieses Geräts bereits
  OPNsense-Cookies enthält.
- `opnsense.username` ist der gemerkte OPNsense-Benutzername oder `null`;
  `opnsense.saved` sagt, ob verschlüsselte Zugangsdaten für diesen IServ-Benutzer existieren
  (gemeinsam mit der Web-Oberfläche); `opnsense.disconnected` ist nach „Trennen“ in der
  Geräte-Session `true`.
- Die Konfiguration (`config`) entspricht der Web-Oberfläche, siehe „Networks and router certificate“ in
  [`docs/API.md`](API.md). `network` ist immer die Position in `config.vlans`, nicht eine feste Nummer
  der App; Apps senden zusätzlich `iface` aus demselben Eintrag, damit eine abweichende Zuordnung
  abgelehnt wird. Netze mit `available: false` gibt es auf diesem TFK Router nicht.

### OPNsense-Operationen

`opnsense/connect`, `opnsense/login`, `opnsense/disconnect` und `opnsense/forget` haben dieselben
Nutzlasten und Antworten wie in [`docs/API.md`](API.md):

- `opnsense/connect`: `{}` oder `{"force": true}`. Ohne Cookies im Gerätezustand versucht der
  Server bei gespeicherten Zugangsdaten (und nicht `disconnected` oder `force`) einen stillen
  Login; sonst `needs_login: true` (ggf. mit `username`).
- `opnsense/login`: `{"username": "...", "password": "..."}` meldet an der OPNsense an und
  speichert die Zugangsdaten verschlüsselt für den IServ-Benutzer unter
  `/var/lib/iserv-tfk-manager/credentials/<uid>.json` (AES-256-GCM mit
  `/etc/tfkmanager/secret.key`). Diese Speicherung ist mit der Web-Oberfläche gemeinsam: Eine
  Anmeldung in der iPad-App ermöglicht auch der Web-Oberfläche die automatische Anmeldung und
  umgekehrt.
- `opnsense/disconnect`: beendet nur die OPNsense-Sitzung des aktuellen Geräts (löscht dessen
  Session-Cookies, setzt `disconnected: true`), behält die gespeicherten Zugangsdaten.
- `opnsense/forget`: löscht die gespeicherten Zugangsdaten des IServ-Benutzers (damit auch für
  die Web-Oberfläche) und beendet die OPNsense-Sitzung des aktuellen Geräts.
- Die OPNsense-Benutzerrechte des angemeldeten OPNsense-Kontos gelten weiterhin. Die
  TLS-Zertifikatsprüfung zur OPNsense ist deaktiviert; selbstsignierte und abgelaufene
  Zertifikate werden akzeptiert.

### Gerätegebundener Serverzustand

Die OPNsense-Session-Cookies jedes gekoppelten Geräts liegen in einer separaten serverseitigen
PHP-Session mit dem Namen `TFKREMOTE`, die deterministisch aus der Geräte-ID abgeleitet und ohne
Cookies an den Client geführt wird (`session.use_cookies=0`, `Set-Cookie` wird entfernt). Sie ist
von der Browser-Sitzung (`TFKMANAGERSESS`) getrennt, überdauert einen Token-Refresh (weil die
Geräte-ID gleich bleibt) und wird beim Widerruf des Geräts gelöscht. Ein neues Gerät beginnt mit
leerem OPNsense-Zustand, kann aber die für den IServ-Benutzer gespeicherten Zugangsdaten nutzen
(eine abgelaufene Session wird transparent per Auto-Login ersetzt).

Vorbereitete und laufende Stapel (`batch`/`batch_exec`) liegen **nicht** in der PHP-Session,
sondern persistent unter `/var/lib/iserv-tfk-manager/batches/` (Dateiname = SHA-256 des
Scopes aus Geräte-ID bzw. Browser-Session, Modus 0600, 24 h TTL). Dadurch überdauern sie eine
PHP-Session-Bereinigung oder einen Neustart; ein laufender Stapel kann nach einer
Session-Bereinigung mit dem nächsten `batch/run` fortgesetzt werden (OPNsense meldet sich dabei
ggf. automatisch mit den gespeicherten Zugangsdaten an). Geräteeinträge werden pro Gerät per
`flock` (`device-locks/`) serialisiert: `last_seen_at` wird unter der Sperre nur aktualisiert,
wenn der Access-Token-Hash noch zum aktuellen Stand passt (ein paralleler Request kann eine
Token-Rotation nicht zurückdrehen), und Refresh/Widerruf sind gegeneinander und gegen
gleichzeitige Refreshs abgesichert.

## Operationsendpunkte

Alle folgenden Routen werden mit `POST <api_base>/<route>`, Header
`Authorization: Bearer <access_token>` und JSON-Body aufgerufen. Nutzlasten, Antwortformen und
fachliche Fehler entsprechen den gleichnamigen Abschnitten in [`docs/API.md`](API.md); die
Antwort enthält zusätzlich `"ok": true` (bei Erfolg) bzw. `"ok": false` (bei fachlichem Fehler,
HTTP 200).

| Route | Zweck | Nutzlast / Parameter (siehe [`docs/API.md`](API.md)) |
|---|---|---|
| `session` | Sitzungs- und OPNsense-Status | `{}` (siehe oben) |
| `opnsense/connect` | OPNsense-Verbindung herstellen | `{}` oder `{"force": true}` |
| `opnsense/login` | OPNsense-Anmeldung | `{"username": "...", "password": "..."}` |
| `opnsense/disconnect` | OPNsense-Sitzung dieses Geräts trennen | `{}` |
| `opnsense/forget` | Gespeicherte Zugangsdaten löschen | `{}` |
| `leases/refresh` | Statische und dynamische Leases sowie Pools laden | `{}` |
| `pools/save` | Adressbereiche je VLAN speichern | `{"ranges": [{"start": "...", "end": "..."}, ...]}` |
| `pools/detect` | DHCP-Bereich aus OPNsense lesen | `{"iface": "lan"}` |
| `pools/usage_csv` | Auslastungsverlauf als CSV | `{}` |
| `inventory/compare` | Inventar mit statischen Leases vergleichen | `{"network": 0, "source": "csv"|"iserv", "text"?: "...", "text_b64"?: "...", "label"?: "..."}` |
| `batch/prepare` | Änderungsstapel vorbereiten | wie `inventory/compare` (CSV-Felder bzw. `source: "iserv"`) |
| `batch/apply` | Stapel validieren und Probelauf starten oder einreihen | `{"selected": [ids], "dry_run": true|false}` |
| `batch/run` | Eingereihten Stapel in Teilen ausführen | `{"max_steps"?: 1..50, "time_budget_ms"?: 2000..30000}` (siehe unten) |
| `batch/cancel` | Laufenden Stapel zwischen Teilen abbrechen | `{}` |
| `leases/move/review` | Anlegen, Umwandeln oder Bearbeiten prüfen | `{"network": 0, "name": "...", "ip": "...", "mac": "...", "update_ip": true, "update_mac": true}`; zum Bearbeiten zusätzlich `"original": {"name": "...", "ip": "...", "mac": "..."}` (bisherige Werte) |
| `leases/move/apply` | Statisches Lease anlegen, ändern oder löschen | Felder wie `review` plus `"action": "add"|"update"|"delete"`; `delete` braucht `original` |
| `firewall/poll` | TFK-Router-Ereignisse für ein kurzes Zeitfenster abfragen | `{}` |
| `services/list` | OPNsense-Dienste laden | `{}` |
| `services/action` | Dienst starten/neu starten/stoppen | `{"action": "start"|"restart"|"stop", "id": "..."}` |
| `syslog/probe` | Systemlog auf Lesbarkeit prüfen | `{"log": "system"}` |
| `syslog/read` | Systemlog seitenweise lesen | `{"log": "...", "page": 1, "count": 100, "severity": "", "search": ""}` |
| `updates/load` | OPNsense-Version, Paket- und Konfigurationsverlauf | `{}` |
| `activity/analyze` | Netzwerkaktivität auswerten | `{"snapshot": {...}, "dynamic": [...], "events": [...]}` |
| `history/list` | Änderungsverlauf laden | `{}` |

Nicht als Remote-Routen verfügbar: `batch/next` (wird von der Web-Oberfläche für den
Einzelschritt verwendet; die Remote-API nutzt stattdessen `batch/run`), `devices/list` und
`devices/revoke` (Browser-API mit CSRF-Schutz). Ein Aufruf von `batch/next` über die
Remote-API liefert bei gültigem Token HTTP 404 `not_found`. Ein unbekannter POST-Pfad unter
`v1/` liefert ebenfalls HTTP 404 `not_found`.

## Stapelausführung in Teilen (`batch/apply`, `batch/run`, `batch/cancel`)

Die Web-Oberfläche führt einen live angewendeten Stapel mit `batch/next` aus (ein
Schreibvorgang pro Anfrage). Für langsame Verbindungen kann die App stattdessen die
Chunk-Ausführung der Remote-API verwenden:

1. `POST batch/prepare` mit den Inventarparametern berechnet die Auswahlmöglichkeiten und legt
   sie im persistenten Stapelspeicher des Geräts ab. Die Antwort enthält `choices` mit `id`,
   `verb`, `lease`, `old`, `blockers`, `selected`, `blocked`, `description` sowie
   `adds`/`updates`/`deletes` (siehe [`docs/API.md`](API.md)). Ein erneutes `batch/prepare`
   verwirft einen zuvor eingereihten oder teilweise ausgeführten Stapel; wurden daraus bereits
   Vorgänge ausgeführt (Log nicht leer), wird dessen Verlauf vorher mit
   `Abgebrochen vor Vorgang X von Y (neuer Stapel vorbereitet).` abgeschlossen.
2. `POST batch/apply` mit `{"selected": [choiceIds], "dry_run": false}` prüft die Auswahl gegen
   einen frisch geladenen Live-Snapshot der statischen Leases. Weicht der Snapshot vom vorbereiteten
   Stand ab, antwortet der Server mit HTTP 200 `{"ok":false,"stale":true,"error":"Lease geändert: ..."}`
   und verwirft den vorbereiteten Stapel. Andernfalls reiht er die Vorgänge ein (Reihenfolge:
   Löschungen, dann Aktualisierungen, dann Hinzufügungen), **schreibt noch nichts** und
   antwortet:

   ```json
   {"ok": true, "dry_run": false, "total": 3}
   ```

   Mit `dry_run: true` wird nichts eingereiht und nichts geschrieben; die Antwort enthält
   `{"ok":true,"dry_run":true,"total":N,"lines":["Probelauf · <Beschreibung>", ...]}` (der
   Probelauf wird im Verlauf protokolliert). Ohne vorheriges `batch/prepare` oder ohne
   ausgewählte Änderungen kommt HTTP 200 `{"ok":false,"error":"Kein Stapel vorbereitet."}` bzw.
   `"Keine Änderungen ausgewählt."`.
3. Solange `done` nicht `true` ist, ruft die App `POST batch/run` mit einem JSON-Body auf:

   ```json
   {"max_steps": 10, "time_budget_ms": 12000}
   ```

   Beide Felder sind optional. `max_steps` hat Standard `10` und wird auf `1..50` begrenzt
   (Werte < 1 werden `1`, Werte > 50 werden `50`); `time_budget_ms` hat Standard `12000` und wird
   auf `2000..30000` begrenzt (Werte < 2000 werden `2000`, Werte > 30000 werden `30000`). Die
   Werte werden als Ganzzahl gelesen. Ein Aufruf führt mindestens einen und höchstens
   `max_steps` Schritte aus und prüft das Zeitbudget nach jedem Schritt; er kann daher durch
   einen einzelnen OPNsense-Schreibvorgang etwas über `time_budget_ms` hinaus dauern. Antwort
   (HTTP 200):

   ```json
   {
     "ok": true,
     "done": false,
     "halted": false,
     "uncertain": false,
     "needs_login": false,
     "username": null,
     "reason": null,
     "error": null,
     "lines": ["OK · Hinzufügen pc-1 · 10.6.1.5 · AA:BB:CC:DD:EE:FF"],
     "total": 3,
     "processed": 1,
     "counts": {"ok": 1, "rejected": 0, "skipped": 0, "uncertain": 0},
     "progress": {"done_steps": 1, "total": 3}
   }
   ```

   - `lines` enthält die Ergebniszeilen der in diesem Aufruf ausgeführten Schritte (deutsch).
   - `progress.done_steps` ist der aktuelle Fortschritt (bei `done: true` gleich `total`),
     `total` die Gesamtzahl der eingereihten Vorgänge. `processed` und `counts` beschreiben nur
     diesen Aufruf (`ok`, `rejected`, `uncertain`; ein OPNsense-Login-/Transport-Abbruch zählt als
     `skipped`; bricht die Vorabprüfung vor einem Schritt ab, bleiben sie unverändert).
   - **Strukturierte Ergebnisse statt nur Text:** Bei normalem Abschluss (auch mit abgelehnten
     Zeilen) sind `halted`, `uncertain`, `needs_login` `false` und `reason`/`error` `null`;
     `counts.rejected` meldet abgelehnte Zeilen. Hält der Stapel sicherheitshalber an, ist
     `done: true` **und** `halted: true`; `reason` ist dann `uncertain`, `needs_login`,
     `transport`, `device_revoked` oder `remote_disabled`, `error` enthält
     eine deutsche Zusammenfassung, `uncertain`/`needs_login` spiegeln die kritischen Fälle und
     `username` den gemerkten OPNsense-Benutzernamen (bei `needs_login`). Die App darf einen
     solchen Abschluss nicht als erfolgreich behandeln.
   - **Widerruf/Deaktivierung während eines Chunks:** Vor jedem Schritt prüft der Dienst erneut,
     ob der Geräteeintrag noch existiert und `remote_enabled` in der aktuellen Konfiguration
     gesetzt ist. Fehlt das Gerät (`device_revoked`) oder ist Remote deaktiviert
     (`remote_disabled`), wird der Stapel mit einer Abbruchzeile beendet, der Rest übersprungen
     und der Verlauf geschrieben; es folgt kein weiterer OPNsense-Schreibvorgang.
   - Die Schleife endet, sobald `done: true` ist; bei `halted: true` zeigt die App `error` an und
     aktualisiert/verifiziert den Bestand. Ein erneuter `batch/run`-Aufruf nach `done` liefert
     HTTP 200 `{"ok":false,"error":"Kein Stapel aktiv."}`. Auch ohne aktiven Stapel (z. B. nach
     `batch/apply` mit `dry_run: true` oder ohne vorheriges `apply`) kommt `"Kein Stapel aktiv."`.

   Ergebniszeilen der Schritte:

   - `OK · <Beschreibung>`
   - `Abgelehnt · <Beschreibung>: <Meldung>` - OPNsense hat den Vorgang abgelehnt; der Stapel
     läuft mit den verbleibenden Vorgängen weiter.
   - `Übersprungen · <Beschreibung>: <Meldung>` - Vorgang wurde gegen den simulierten Zustand
     als ungültig erkannt und nicht gesendet; der Stapel läuft weiter.
   - `Unbestätigt · <Beschreibung>: <Meldung>. <n> verbleibende Vorgänge übersprungen.` - der
     Schreibvorgang ist im Ergebnis unklar (`uncertain`, `halted: true`); der Stapel hält sofort
     an, die verbleibenden Vorgänge werden übersprungen und nicht gesendet.
   - `Abgebrochen · <Beschreibung>: <Meldung> Restliche Vorgänge übersprungen.` - OPNsense-
     Anmeldung erforderlich (`needs_login: true`, `reason: "needs_login"`) oder Transportfehler
     (`reason: "transport"`); der Stapel hält an und überspringt den Rest.
   - `Abgebrochen vor Vorgang X von Y: <Meldung> Restliche Vorgänge übersprungen.` - Vorabprüfung
     vor einem Schritt hat den Stapel beendet (z. B. `device_revoked` oder `remote_disabled`);
     dieser Schritt und alle folgenden wurden nicht verarbeitet.

   Schreibvorgänge werden höchstens einmal gesendet. Der Verlaufseintrag wird genau einmal
   geschrieben, wenn der Stapel in `batch/run` abgeschlossen oder angehalten wurde, wenn
   `batch/cancel` aufgerufen wird oder wenn ein neues `batch/prepare` einen bereits teilweise
   ausgeführten Stapel ersetzt. Der laufende Stapel liegt persistent im Stapelspeicher des
   Geräts (24 h TTL) und nicht in der PHP-Session; eine Session-Bereinigung mitten im Stapel
   verliert daher weder Fortschritt noch Verlauf. Läuft ein teilweise ausgeführter Stapel nach
   den 24 h ab, wird sein Verlauf beim nächsten Zugriff mit
   `Abgebrochen vor Vorgang X von Y (Stapel abgelaufen).` abgeschlossen. Bei `done: true` ist der
   Stapel im Gerätezustand gelöscht; `lines` kann in diesem Aufruf mehrere Zeilen enthalten
   (z. B. letzter erfolgreicher Vorgang plus `Unbestätigt · ...` oder `Abgebrochen · ...`).
4. Abbruch zwischen Teilen: Die App beendet die `batch/run`-Schleife (keine weiteren Aufrufe)
   und ruft `POST batch/cancel` mit `{}` auf. Antwort (HTTP 200):

   ```json
   {"ok": true, "lines": ["Abgebrochen vor Vorgang 2 von 3."]}
   ```

   `X` in „vor Vorgang X von Y“ ist der nächste noch nicht ausgeführte Vorgang (Cursor + 1,
   begrenzt auf `total`), `Y` die Gesamtzahl. Der Verlaufseintrag wird mit der Abbruchzeile
   ergänzt und der Stapel gelöscht. Ohne aktiven Stapel antwortet der Server mit HTTP 200
   `{"ok":false,"error":"Kein Stapel aktiv."}`. Ein `batch/cancel` wird nur zwischen zwei
   `batch/run`-Aufrufen wirksam; ein bereits laufender Schreibvorgang wird nicht abgebrochen.

## Direkt-zuerst- und Fallback-Strategie für die iPad-App

Die App kann zuerst den direkten OPNsense-Weg im Schulnetz versuchen und nur bei
Nichterreichbarkeit auf die konfigurierte IServ-Instanz als Remote-Ausführer zurückfallen.
Empfohlenes Verhalten:

1. **Direkt zuerst:** Wenn die TFK Router aus dem aktuellen Netz direkt erreichbar ist,
   nutze den direkten Weg. Sende IServ-Tokens niemals an die OPNsense oder an andere Hosts;
   Remote-Tokens werden ausschließlich an die konfigurierte IServ-Instanz über HTTPS gesendet.
   Wechselt die App wegen eines Fehlers vom direkten Weg auf Remote, darf ein Schreibvorgang
   nicht doppelt gesendet werden: Ein unklarer direkter Schreibversuch wird wie `uncertain`
   behandelt (nicht über Remote wiederholen); zuerst wird der Zustand geprüft.
2. **Meta zuerst abfragen:** Vor der Kopplung `GET <api_base>/meta` (ohne Anmeldung, nur `GET`);
   die Antwort funktioniert auch bei deaktivierter Remote-Funktion und meldet
   `remote_enabled`. Prüfe `ok: true` und `product: "iserv-tfk-manager"`. Verwende die
   gelieferten Werte `instance`, `api_base` und `pair_url` statt Basis-Pfade fest zu verdrahten
   (üblich ist `/tfk-manager`). Ist `remote_enabled: false`, zeige einen Hinweis, dass der
   Remote-Zugriff auf diesem IServ deaktiviert ist (Aktivierung durch `TfkmanagerRemoteEnabled`
   und `iservchk`), und starte keine Kopplung.
3. **Koppeln:** Ohne gespeicherte Tokens öffnet die App `ASWebAuthenticationSession` mit dem
   Callback-Schema `tfkmanager` und der Pairing-URL aus `meta`. `redirect_uri` ist
   `tfkmanager://pair` (iPad-App) oder für die Desktop-App `http://127.0.0.1:<port>/pair`
   (Port 1024–65535, keine führenden Nullen, reines HTTP, Host exakt `127.0.0.1`, Pfad exakt
   `/pair`, ohne Query/Fragment/Userinfo); `state` und PKCE (`S256`) werden erzeugt und geprüft.
   Nach Bestätigung durch den Benutzer tauscht die App `code` + `code_verifier` per
   `device/token` gegen Tokens.
   Speichere Access-Token, Refresh-Token, Ablaufzeiten und Geräte-ID im **Keychain** (z. B.
   gruppiert nach IServ-`instance`), nicht in `UserDefaults` oder Logs. Tokens, Kopplungscodes,
   PKCE-Verifier und `Authorization`-Header dürfen niemals protokolliert werden.
4. **Authentifizierte Aufrufe:** Sende `Authorization: Bearer <access_token>` und JSON. Werte
   den HTTP-Status und `ok` aus:
   - **HTTP 401 `token_expired`:** Rufe einmal `POST <api_base>/device/refresh` mit dem
     gespeicherten Refresh-Token auf (Refreshs serialisieren, damit nicht zwei parallele Aufrufe
     dasselbe Refresh-Token rotieren). Bei Erfolg speichere das neue Tokenpaar atomar und
     wiederhole die ursprüngliche Anfrage genau einmal. Schlägt der Refresh fehl, behandle den
     Fehler wie unten beschrieben.
   - **HTTP 401 `refresh_invalid`:** Refresh-Token ungültig/abgelaufen/bereits rotiert → Tokens
     löschen und neu koppeln. Auch bei einem Timeout/Verbindungsabbruch während des Refreshs
     können die alten Tokens bereits rotiert und damit ungültig sein; dann ist eine erneute
     Kopplung nötig.
   - **HTTP 401 `token_invalid`:** Access-Token ungültig, unbekannt oder widerrufen (auch nach
     Rotation oder Widerruf unter „Geräte“) → Tokens löschen und neu koppeln.
   - **HTTP 403 `forbidden`:** IServ-Berechtigung wurde entzogen → nicht in einer Schleife weiter
     versuchen; Hinweis anzeigen. Nach Wiederherstellung der Berechtigung funktionieren
     bestehende Tokens innerhalb ihrer Laufzeit wieder; ist das Token inzwischen abgelaufen oder
     wurde das Gerät widerrufen, neu koppeln.
   - **HTTP 403 `remote_disabled`:** Dem Benutzer anzeigen, dass der Remote-Zugriff auf dem IServ
     deaktiviert ist; keine Wiederholungsschleife.
   - **HTTP 503 `access_check_failed`:** Vorübergehender Fehler der IServ-Berechtigungsprüfung →
     Tokens behalten, später mit Backoff erneut versuchen.
   - **HTTP 404 `not_found` / 405 `method_not_allowed`:** Ursache ist Route/Methode oder eine
     nicht passende App-/Serverversion; nicht automatisch wiederholen.
   - **HTTP 400 `invalid_request`, 413 `payload_too_large`, 500 `internal_error`:** Client- bzw.
     Serverfehler; bei 500 lesende Aufrufe ggf. mit Backoff wiederholen, Schreibvorgänge nie
     automatisch wiederholen.
   - **HTTP 200 `{ok:false,...}`:** Fachlicher Fehler gemäß [`docs/API.md`](API.md) behandeln:
     `needs_login` → OPNsense-Login-Maske mit `username`; `uncertain` → nicht wiederholen,
     Zustand prüfen; `stale` → Stapel neu vorbereiten; `services` → Dienstliste aktualisieren.
5. **Widerruf:** Der Benutzer kann das Gerät im Browser unter „Geräte“ widerrufen; die App kann
   das eigene Gerät mit `POST device/revoke` abmelden. Danach Keychain-Tokens löschen und beim
   nächsten Bedarf neu koppeln. Erkennt die App HTTP 401 `token_invalid` nach einem Widerruf,
   verhält sie sich ebenso.

## Sicherheit, Datenschutz und Grenzen

- **Kein Client-Secret in der App:** Der Pairing-Login nutzt den vertrauenswürdigen,
  vertraulichen IServ-OAuth-Client des Pakets serverseitig (`/var/lib/iserv/auth/clients/tfkmanager.json`
  bzw. die OAuth-Zugangsdaten des Dienstes). Die App erhält kein Client-Secret. Der App-Redirect
  ist entweder fest `tfkmanager://pair` (`TFK_PAIR_REDIRECT_URI`) oder für die Desktop-App die
  exakte Loopback-Adresse `http://127.0.0.1:<port>/pair` (Port 1024–65535, keine führenden
  Nullen, reines HTTP, Host exakt `127.0.0.1`, Pfad exakt `/pair`, ohne Query/Fragment/Userinfo).
- **PKCE und Einmalcode:** `code_challenge_method` ist ausschließlich `S256`; die Challenge hat
  43 Base64url-Zeichen. Der Kopplungscode ist 43 Zeichen Base64url (256 Bit Zufall), 120 Sekunden
  gültig, an die PKCE-Challenge, `state`, den Gerätenamen und den IServ-Benutzer gebunden und wird
  serverseitig nur als SHA-256-Hash gespeichert. Er ist einmalig und wird beim ersten
  Tauschversuch verbraucht, auch wenn die PKCE-Prüfung fehlschlägt.
- **Tokens:** 43 Zeichen Base64url (256 Bit Zufall); serverseitig nur als SHA-256-Hashes;
  Klartext nur einmal in der Antwort. Access-Token 7 Tage, Refresh-Token 90 Tage; beim Refresh
  werden beide rotiert und das alte Paar sofort ungültig gemacht; die IServ-Berechtigung wird
  vorher erneut geprüft.
- **Dateien und Zustand:** Geräteeinträge liegen unter
  `/var/lib/iserv-tfk-manager/devices/<id>.json`, Kopplungscodes unter
  `/var/lib/iserv-tfk-manager/pairing/<hash>.json`, Sperrdateien unter `device-locks/` und
  Stapel unter `batches/<hash>.json` (24 h TTL); Dateien haben Modus 0600, Verzeichnisse 0700,
  und es werden keine Klartext-Tokens/-Codes gespeichert. Geräteänderungen (Refresh, Widerruf,
  `last_seen_at`) sind pro Gerät per `flock` serialisiert; ein paralleler Request mit altem
  Tokenstand kann eine Rotation nicht zurückdrehen und wird mit `token_invalid` abgewiesen. Die
  genannten Dateien liegen im `StateDirectory` des Dienstes; die gerätegebundene PHP-Session
  (nur OPNsense-Cookies) liegt im Session-Verzeichnis des Dienstes. OPNsense-Zugangsdaten liegen
  verschlüsselt (AES-256-GCM) pro IServ-Benutzer unter
  `/var/lib/iserv-tfk-manager/credentials/<uid>.json`; der Schlüssel liegt in
  `/etc/tfkmanager/secret.key` (Modus 0600). TLS-Zertifikate der OPNsense werden ungeprüft
  akzeptiert (selbstsigniert/abgelaufen).
- **Berechtigung und Widerruf:** Jede authentifizierte Anfrage prüft die IServ-Gruppen/-Rollen
  (`TfkmanagerAllowedGroups`, `TfkmanagerAllowedRoles`) und das aktive Konto erneut. Ein
  Widerruf löscht Geräteeintrag und gerätegebundenen Sessionzustand sofort; beide Tokens werden
  ungültig. Ein bereits laufender `batch/run`-Chunk prüft vor jedem weiteren Schritt erneut, ob
  das Gerät noch existiert und `remote_enabled` gesetzt ist, und bricht sonst mit
  `device_revoked`/`remote_disabled` ab. Geräte gehören dem IServ-Benutzer, der sie gekoppelt
  hat; die Browserliste zeigt nur eigene Geräte. `last_seen_at` wird höchstens etwa einmal pro
  Minute aktualisiert (mindestens 55 Sekunden Abstand).
- **Header und Cookies:** Remote-Antworten setzen `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `Content-Security-Policy: default-src 'none'` und entfernen `Set-Cookie`. Die Authentifizierung
  erfolgt ausschließlich per Bearer-Header, nicht per Cookie.
- **Grenzen:** Request-Body maximal 8 MiB (`8 * 1024 * 1024` Bytes), sonst HTTP 413
  `payload_too_large`. `device_name` maximal 80 Zeichen (bereinigt, Standard `Gerät`); `state`
  nicht leer und maximal 256 Zeichen ohne Steuerzeichen; `code_challenge` genau 43 Zeichen
  `[A-Za-z0-9_-]`; `code_verifier` 43–128 Zeichen `[A-Za-z0-9._~-]`; Access-/Refresh-Token und
  Kopplungscode 43 Base64url-Zeichen; Geräte-ID 24 Hex-Zeichen. `batch/run`: `max_steps` 1–50
  (Standard 10), `time_budget_ms` 2000–30000 (Standard 12000). Schreibvorgänge werden niemals
  automatisch wiederholt.

## curl-Beispiele

Die Beispiele verwenden die übliche Basis-URL und Platzhalter für Tokens/Codes. Für echte
Aufrufe HTTPS verwenden und Tokens nicht in Shell-Verläufen oder Logs ausgeben.

```bash
BASE="https://iserv.schule.de/tfk-manager"
API="$BASE/remote-api/v1"
```

### Meta

```bash
curl -sS "$API/meta"
```

```json
{"ok":true,"product":"iserv-tfk-manager","version":"1.1.0","instance":"https://iserv.schule.de","remote_enabled":true,"api_base":"https://iserv.schule.de/tfk-manager/remote-api/v1","pair_url":"https://iserv.schule.de/tfk-manager/remote/pair"}
```

### Kopplungscode gegen Tokens tauschen

`code` stammt aus dem Redirect `<redirect_uri>?code=...&state=...` (z. B. `tfkmanager://pair?code=...&state=...` oder `http://127.0.0.1:<port>/pair?code=...&state=...`); `code_verifier` ist der
ursprüngliche PKCE-Verifier, dessen S256-Challenge beim Öffnen der Pairing-Seite gesendet wurde.

```bash
curl -sS -X POST "$API/device/token" \
  -H 'Content-Type: application/json' \
  -d '{"code":"<kopplungscode_aus_redirect>","code_verifier":"<pkce_verifier_43_bis_128_zeichen>"}'
```

Antwort (gekürztes Beispiel; alle Felder siehe oben):

```json
{"ok":true,"token_type":"Bearer","access_token":"<access_token>","refresh_token":"<refresh_token>","expires_in":604800,"access_expires_at":"2026-12-24T10:00:00Z","refresh_expires_at":"2027-03-17T10:00:00Z","device":{"id":"0123456789abcdef01234567","device_name":"iPad Testgerät","created_at":"2026-12-17T10:00:00Z"},"user":{"iserv_user":"muster"},"server":{"product":"iserv-tfk-manager","version":"1.1.0","instance":"https://iserv.schule.de","api_base":"https://iserv.schule.de/tfk-manager/remote-api/v1","pair_url":"https://iserv.schule.de/tfk-manager/remote/pair"}}
```

### Authentifizierte Session abfragen

```bash
ACCESS_TOKEN="<access_token>"
AUTH="Authorization: Bearer $ACCESS_TOKEN"

curl -sS -X POST "$API/session" \
  -H "$AUTH" \
  -H 'Content-Type: application/json' \
  -d '{}'
```

### Leases aktualisieren

```bash
curl -sS -X POST "$API/leases/refresh" \
  -H "$AUTH" \
  -H 'Content-Type: application/json' \
  -d '{}'
```

### Stapel anwenden und in Teilen ausführen

Voraussetzung ist ein vorheriger `POST "$API/batch/prepare"` mit den Inventarparametern
(`network`, `source`, ggf. `text`/`text_b64` und `label`), dessen `choices[].id` die hier
ausgewählten IDs liefert. `batch/apply` schreibt noch nichts, sondern reiht den Stapel nur ein.

```bash
curl -sS -X POST "$API/batch/apply" \
  -H "$AUTH" \
  -H 'Content-Type: application/json' \
  -d '{"selected":[0,1],"dry_run":false}'
# -> {"ok":true,"dry_run":false,"total":2}

while :; do
  RESP="$(curl -sS -X POST "$API/batch/run" \
    -H "$AUTH" \
    -H 'Content-Type: application/json' \
    -d '{"max_steps":1,"time_budget_ms":12000}')"
  printf '%s\n' "$RESP"
  # Bei halted=true nicht als Erfolg werten: error anzeigen, Bestand aktualisieren.
  [ "$(printf '%s' "$RESP" | jq -r '.done // false')" = "true" ] && break
done
# Beispiel letzte Antwort:
# {"ok":true,"done":true,"halted":false,"uncertain":false,"needs_login":false,"username":null,"reason":null,"error":null,"lines":["OK · Hinzufügen pc-1 · 10.6.1.5 · AA:BB:CC:DD:EE:FF"],"total":2,"processed":1,"counts":{"ok":1,"rejected":0,"skipped":0,"uncertain":0},"progress":{"done_steps":2,"total":2}}
```

Abbruch zwischen zwei Teilen (statt weiterem `batch/run`):

```bash
curl -sS -X POST "$API/batch/cancel" \
  -H "$AUTH" \
  -H 'Content-Type: application/json' \
  -d '{}'
# -> {"ok":true,"lines":["Abgebrochen vor Vorgang 2 von 2."]}
```

Probelauf ohne Schreiben und Reihen:

```bash
curl -sS -X POST "$API/batch/apply" \
  -H "$AUTH" \
  -H 'Content-Type: application/json' \
  -d '{"selected":[0,1],"dry_run":true}'
# -> {"ok":true,"dry_run":true,"total":2,"lines":["Probelauf · Hinzufügen pc-1 · ...","Probelauf · ..."]}
```

### Tokens erneuern

```bash
REFRESH_TOKEN="<refresh_token>"

curl -sS -X POST "$API/device/refresh" \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH_TOKEN\"}"
# -> HTTP 200 mit demselben Umschlag wie device/token, neuen Tokens und gleicher device.id;
#    altes Access- und altes Refresh-Token sind danach sofort ungültig.
```

### Eigenes Gerät widerrufen

```bash
curl -sS -X POST "$API/device/revoke" \
  -H "$AUTH" \
  -H 'Content-Type: application/json' \
  -d '{}'
# -> {"ok":true,"revoked":true}
```
