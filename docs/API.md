# TFK Manager (IServ) – Web API contract

The page is served at `https://<iserv>/tfk-manager/`. The frontend lives in `assets/app.js`
and `assets/app.css`, loaded by `index.php`. It talks to the PHP backend with relative URLs:

- `GET api/session`
- every other call: `POST api/<name>` with JSON body (`Content-Type: application/json`) and
  header `X-TFK-CSRF: <content of meta[name="csrf-token"]>`.

The shell HTML provides:

```html
<meta name="csrf-token" content="...">
```

Rules:

- Successful calls: HTTP 200, JSON with `"ok": true`.
- Application errors (validation, OPNsense errors, TLS, …): HTTP 200, JSON
  `{"ok": false, "error": "<German message>", ...}`. The frontend checks `res.ok` and shows
  `res.error`.
- Session expired (IServ OAuth): HTTP 401 → the frontend calls `location.reload()` (OAuth starts
  again).
- Bad CSRF token: HTTP 403 JSON error.
- **`needs_login: true`** on a failed response (`ok: false`) means the OPNsense login must be
  shown. Every view must handle it: show the login screen with the returned `error` and prefilled
  `username`. OPNsense-backed calls auto-connect using saved credentials when possible, so this
  only happens when there are no usable saved credentials or OPNsense rejected them.
- All user-visible texts are German.

## Remote API

The package also exposes a remote executor API for paired apps (iPad and desktop) under
`https://<iserv>/tfk-manager/remote-api/v1/` (device pairing and Bearer tokens instead of the
browser session/CSRF header); see [`docs/REMOTE_API.md`](REMOTE_API.md). It shares the operation
payloads and response shapes documented here and additionally offers `batch/run` for chunked
batch execution. Browser-only endpoints that are not remote routes are `devices/list`,
`devices/revoke` and the `batch/next` loop used by the web frontend.

## Session / OPNsense login

`GET api/session` →

```json
{
  "ok": true,
  "version": "1.1.0",
  "iserv_user": "muster",
  "remote_enabled": false,
  "config": {
    "opnsense_url": "https://10.6.168.2:81",
    "vlans": [{"label": "Grünes Netz", "iface": "lan", "aliases": ["lan", "Gruen"]}, {"label": "BYOD", "iface": "opt4", "aliases": ["opt4", "WLANBYOD"]}, {"label": "Peripherie", "iface": "opt10", "aliases": ["opt10", "Peripherie"]}]
  },
  "opnsense": {
    "connected": false,
    "username": "admin",
    "saved": true,
    "disconnected": false
  }
}
```

`opnsense.connected` means this browser session already has OPNsense cookies.
`username` is the remembered OPNsense username (or `null`); `saved` says whether encrypted
credentials exist for this IServ user; `disconnected` is `true` after *Trennen* in this browser
session. `remote_enabled` mirrors the IServ setting `TfkmanagerRemoteEnabled` (whether the
remote executor API for paired apps is enabled); it does not restrict the browser API.

On app start:

1. `GET api/session`. If `opnsense.connected` is true → show the app.
2. Otherwise call `POST api/opnsense/connect` with `{}`. If `ok: true` → show the app.
   If `needs_login: true` → show the login screen (prefill `username`, show `error` if non-empty).
   Otherwise (`ok: false, needs_login: false`, e.g. network/TLS error) → show the login screen with
   the error banner and a „Erneut versuchen“ button that repeats `connect`.

`POST api/opnsense/connect` body `{}` or `{"force": true}`:

- Already connected → `{ok:true, opnsense}`.
- Else if saved credentials exist and (`!disconnected` or `force`) → silent login.
  - success → `{ok:true, opnsense}`
  - OPNsense explicitly rejected the credentials → the saved record is deleted;
    `{ok:false, needs_login:true, username:"<old>", error:"Die gespeicherte OPNsense-Anmeldung wurde abgelehnt. Bitte erneut anmelden."}`
  - network/TLS error → saved record kept; `{ok:false, needs_login:false, error:"..."}`
- Else → `{ok:false, needs_login:true, username: <saved username or null>, error: ""}`.

`POST api/opnsense/login` body `{"username":"...","password":"..."}`:

- success: saves credentials encrypted for this IServ user, sets session cookies, clears
  `disconnected` → `{ok:true, opnsense}`.
- failure: `{ok:false, needs_login:true, username, error:"..."}`.

`POST api/opnsense/disconnect` body `{}` → clears OPNsense cookies for this browser session, sets
`disconnected=true`, keeps saved credentials → `{ok:true, opnsense}` (`connected:false,
saved:true, disconnected:true`).

`POST api/opnsense/forget` body `{}` → deletes saved credentials, clears cookies, sets
`disconnected=true` → `{ok:true, opnsense}` (`connected:false, username:null, saved:false,
disconnected:true`).

Login screen while `saved: true` (e.g. after *Trennen*): offer a button
„Mit gespeicherten Zugangsdaten verbinden“ that calls `POST api/opnsense/connect` with
`{"force": true}`. The password form is always available.

### Networks and router certificate

`config` in `session` and `leases/refresh` also carries:

- `vlans[].available` (`false`: this router has no such network; the position stays the same) and
  `vlans[].source`: `detected`, `ambiguous`, `chosen`, `configured`, or `default` (not recognised yet:
  readable, but writes are refused).
- `networks_auto`, `interfaces` (`[{"iface","name","cidrs"}]`) for the manual assignment.
- `cert_changed`: `null` or `{"fingerprint","at"}`.

`POST api/networks/save` body `{"ifaces":["lan","opt4",""]}` (`""` = not present) or `{"ifaces":null}`
for automatic; `POST api/router/trust` body `{"fingerprint":"..."}`. Both return `config` and are
browser-only.

`network` in `inventory/compare`, `batch/prepare` and `leases/move/*` is the position in
`config.vlans`. Clients should also send `iface`; the server refuses the request if it does not match.

## Leases and pools

Shapes used across endpoints:

- Lease: `{"name":"host","ip":"10.6.1.5","mac":"AA:BB:CC:DD:EE:FF"}`
- Snapshot: `{"managed": [[Lease, ...], ...], "other": [Lease, ...]}`
  (`managed` has one array per configured VLAN, same order; `other` = reservations on other
  interfaces for conflict checks)
- Dynamic lease: `{"iface":"Grünes Netz","ip":"10.6.1.20","mac":"...","name":"...","start":"...","end":"...","status":"active","online":true}`
  (`iface` is already mapped to the configured VLAN label when it matches, otherwise the raw
  interface name)
- Pools object:

```json
{
  "since": "2026-12-17 14:00",
  "message": "",
  "items": [
    {
      "index": 0,
      "label": "Grünes Netz",
      "iface": "lan",
      "start": "10.6.0.10",
      "end": "10.6.0.250",
      "peak": 12,
      "peak_at": "2026-12-17 14:00",
      "usage": {
        "used": 10, "capacity": 241, "statics": 8, "dynamic": 3, "clashes": 0,
        "percent": 4, "level": "success"
      }
    }
  ]
}
```

`usage` is `null` when no valid range is configured for the VLAN. `level` is
`success` (< 85 %), `warning` (>= 85 %) or `danger` (>= 95 %). The fullest pool drives the
status-bar chip.

`POST api/leases/refresh` body `{}` →

```json
{"ok": true, "snapshot": {...}, "dynamic": [...], "pools": {...}}
```

Fetches static reservations and dynamic leases from OPNsense, updates pool usage/peaks/`usage.csv`
and returns everything. On OPNsense failure `{ok:false, error, needs_login?}`.

`POST api/pools/save` body `{"ranges":[{"start":"10.6.0.10","end":"10.6.0.250"}, ...]}`
(one entry per VLAN, in config order; empty strings = not configured) →
`{ok:true, pools}` or `{ok:false, error}`. Changing a range resets its peak; `usage` stays
`null` until the next refresh.

`POST api/pools/detect` body `{"iface":"lan"}` → reads the DHCP range from OPNsense:
`{ok:true, start:"10.6.0.10", end:"10.6.0.250"}` or `{ok:false, error}`.

`POST api/pools/usage_csv` body `{}` → `{ok:true, csv:"\uFEFFTime;Network;..."}` or
`{ok:false, error:"Noch keine Auslastung aufgezeichnet."}`. The frontend offers it as download
`usage-history.csv`.

## Inventory sync

`POST api/inventory/compare` body
`{"network": 0, "source": "csv"|"iserv", "text": "<CSV text>", "label": "inventar.csv"}`
(`text`/`label` only for `csv`; `text` may be empty). Instead of `text` the frontend may send
`"text_b64": "<base64 of raw file bytes>"` when a CSV file was opened, so the server can decode
UTF-8 or Windows-1252 like the native app. →

```json
{
  "ok": true,
  "network": 0,
  "label": "Grünes Netz",
  "incoming": {"source": "iserv", "label": "IServ", "count": 740, "filtered": 29},
  "existing": {"label": "OPNsense", "count": 700},
  "entries": [
    {
      "lease": {"name": "pc-1", "ip": "10.6.1.5", "mac": "AA:BB:CC:DD:EE:FF"},
      "status": "added",
      "status_label": "Neu",
      "matches": []
    }
  ],
  "summary": [{"status": "added", "label": "Neu", "count": 1}],
  "ignored": ["Zeile 2: Fehlende Felder: MAC  (...)"]
}
```

- `status` is one of `added` (Neu), `conflict` (Konflikt), `duplicate` (Doppelt),
  `missing` (Nur in TFK), `same` (Unverändert). `matches` lists the conflicting existing
  reservations for `conflict`, otherwise `[]`.
- `entries` includes the incoming rows plus `missing` existing rows. The frontend sorts by IP
  (`ip` as IPv4), filters by status/search, and lets the user export the visible rows as
  `lease-review.csv` (`Name;IP;MAC;Status`).
- Incoming rows whose IP is outside the selected OPNsense interface networks are excluded from
  the comparison and counted in `incoming.filtered` (shown in the UI caption as "nicht in diesem
  Netz"); this prevents cross-network devices from being submitted as static leases for the
  wrong interface.
- `source:"iserv"` reads the IServ `hosts` table server-side (no `text`); ignored rows use the
  same numbering.
- `source:"csv"` parses semicolon CSV with headers Name/Geraet, IP/IP-Adresse/IPAdresse,
  MAC/MAC-Adresse/MACAdresse; rows with missing/invalid fields are returned in `ignored` (not
  fatal); missing required columns or unreadable input → `{ok:false, error}`.
- `summary` only contains statuses with count > 0, order: added, conflict, duplicate, missing,
  same.

`POST api/batch/prepare` body
`{"network": 0, "source": "csv"|"iserv", "text": "...", "text_b64": "...", "label": "..."}`
(same CSV fields as `compare`)

The server fetches a fresh live snapshot, parses the incoming list, computes the review choices
and stores them in the session. Response:

```json
{
  "ok": true,
  "network": 0,
  "label": "Grünes Netz",
  "ignored": ["..."],
  "choices": [
    {
      "id": 0, "verb": "add", "verb_label": "Hinzufügen",
      "lease": {"name": "pc-1", "ip": "10.6.1.5", "mac": "AA:BB:CC:DD:EE:FF"},
      "old": null, "blockers": [],
      "selected": true, "blocked": false,
      "description": "Hinzufügen pc-1 · 10.6.1.5 · AA:BB:CC:DD:EE:FF"
    }
  ],
  "adds": 1, "updates": 0, "deletes": 0
}
```

- `verb`: `add` (Hinzufügen), `update` (Aktualisieren), `delete` (Löschen).
  `old` and `blockers` are Lease objects, `blockers` may be empty. For a `conflict` with several
  existing matches the update is `blocked: true` (not selected) and selecting it would delete the
  blocker rows; show them in red:
  „Diese Aktualisierung löscht außerdem <name> · <ip> · <mac>“.
- `selected` defaults: adds true, updates true when `blockers` is empty, deletes false, blocked
  updates false. For rows with status `missing` (only on the OPNsense router), the browser
  response additionally offers `verb:"iserv_add"` / `In IServ anlegen` (selected false) to create
  the device in the IServ `hosts` inventory. The remote API keeps only add/update/delete.
- `description` examples: `Hinzufügen pc-1 · 10.6.1.5 · AA:...`,
  `Aktualisieren alt · 10.0.0.5 · AA:... → neu · 10.0.0.6 · BB:...`, `Löschen pc-2 · ...`.
- When there are no choices, the response still has `ok:true, choices:[]`; the frontend shows
  „Keine Änderungen nötig.“.

`POST api/batch/apply` body `{"selected": [choiceIds], "dry_run": true|false}`:

- The server re-fetches a fresh live snapshot and validates the selected batch against it.
  If the live reservations changed: `{ok:false, stale:true, error:"Lease geändert: ..."}`.
- Dry run (`dry_run:true`): no writes; response
  `{ok:true, dry_run:true, total:N, lines:["Probelauf · <description>", ...]}`.
- Live apply (`dry_run:false`): validates, queues the batch (deletions first, then updates, then
  adds; see `bulk.rs`), **does not write yet**, returns `{ok:true, dry_run:false, total:N}`.
  The frontend then loops `POST api/batch/next` one request per write so cancel can stop between
  writes.
- Requires a previous `batch/prepare` in this session; otherwise `{ok:false, error:"Kein Stapel vorbereitet."}`.
- Empty `selected` → `{ok:false, error:"Keine Änderungen ausgewählt."}`.

`POST api/batch/next` body `{}`:

- Executes the next queued write (re-checking it against the simulated reservation state) and
  returns `{ok:true, done:bool, lines:["OK · <description>", ...]}`. `lines` contains report lines
  of this step, e.g.:
  - `OK · <description>`
  - `Abgelehnt · <description>: <msg>`
  - `Übersprungen · <description>: <msg>`
  - `Unbestätigt · <description>: <msg>. <n> verbleibende Vorgänge übersprungen.`
- When the queue is finished (`done:true`) or halted after an uncertain write, the server records
  one run-history entry with all lines and clears the queue. The final response has `done:true`
  and `lines`.
- No queue active → `{ok:false, error:"Kein Stapel aktiv."}`.
- Writes are sent at most once: a rejected write is reported and the batch continues; an
  uncertain write stops the batch (remaining operations are skipped, not sent).

Prepared choices and running queues are stored persistently under the state directory
(`batches/`, scoped per browser session or remote device id, 24 h TTL), so PHP session cleanup
cannot lose partial progress or its history. Preparing a new batch finalizes the history of a
previously started partial queue (`Abgebrochen vor Vorgang X von Y (neuer Stapel vorbereitet).`);
an expired partial queue is finalized with `Abgebrochen vor Vorgang X von Y (Stapel abgelaufen).`
when its scope is next read.

`POST api/batch/run` body `{"max_steps": 10, "time_budget_ms": 12000}` (both optional):

- Runs queued live-batch steps with the same per-step logic as `batch/next` in chunks. `max_steps`
  defaults to 10 and is clamped to 1..50; `time_budget_ms` defaults to 12000 and is clamped to
  2000..30000 (values are read as integers). Each call runs at least one step while a queue is
  active and checks the time budget after each step, so a call may exceed the budget by one write.
- Response: `{ok:true, done, halted, uncertain, needs_login, username, reason, error, lines:[...],
  total:N, processed:N, counts:{ok,rejected,skipped,uncertain}, progress:{done_steps:N,total:N}}`.
  `lines` contains the German report lines of the executed steps (same formats as `batch/next`).
  `processed` and `counts` describe this call only (an OPNsense login/transport abort counts as
  `skipped`; a pre-step revocation/disable abort leaves them unchanged). `halted:true` means the
  queue stopped early: `reason` is `uncertain`, `needs_login`, `transport`, `device_revoked` or
  `remote_disabled`, with `error` as a German summary;
  `uncertain:true` / `needs_login:true` mirror the safety-critical cases and `username` carries
  the remembered OPNsense username when login is needed. On normal completion (including batches
  with rejected rows) `halted`, `uncertain`, `needs_login` are `false`, `reason`/`error` are
  `null`, and `counts.rejected` reports rejected rows.
- Always stop looping when `done:true`; if `halted:true` show `error` and refresh/verify rather
  than treating the batch as fully successful. A finished/halted batch records its one history
  entry and clears the queue. `progress.done_steps` is the current cursor, or `total` when `done`
  is true (also on a halt, where `processed`/`counts` give the actual per-call numbers).
- No active queue → `{ok:false, error:"Kein Stapel aktiv."}`.
- This chunk loop is the contract used by the remote API (see `docs/REMOTE_API.md`); the web
  frontend keeps using `batch/next` (one write per request).

`POST api/batch/cancel` body `{}` → stops a queued live batch between steps, records the history
entry including „Abgebrochen vor Vorgang X von Y.“ and clears the queue → `{ok:true,
lines:["Abgebrochen vor Vorgang X von Y."]}`; no queue → `{ok:false, error:"Kein Stapel aktiv."}`.

### Move dynamic lease to static

`POST api/leases/move/review` body
`{"network": 0, "name": "...", "ip": "...", "mac": "...", "update_ip": true, "update_mac": true}`
→

```json
{
  "ok": true,
  "report": {
    "ip": {"name": "...", "ip": "...", "mac": "..."} ,
    "name": null,
    "mac": null,
    "exists": null,
    "free_ip": "10.6.1.42",
    "free_name": "tablet-2",
    "target": null,
    "target_on_network": false,
    "lease_valid": true,
    "lease_error": "",
    "add": {"ok": true, "description": "Hinzugefügt tablet · 10.6.1.7 · ... auf Grünes Netz", "error": ""},
    "update": {"ok": false, "description": "", "error": "..."}
  }
}
```

- Top-level conflict fields are the conflicting existing reservation or `null` (`ip`: IP taken,
  `name`: name taken, `mac`: MAC taken, `exists`: already reserved with same IP and MAC).
  `target` = first of `ip`, `name`, `mac`, `exists` (as in `conversion.rs`), and
  `target_on_network` says whether `target` belongs to this VLAN's managed static reservations.
- `free_ip` suggestion is only non-null when there is an IP conflict; `free_name` only when there
  is a name conflict (suffix `-2`, `-3`, …).
- `add` is the prepared `Hinzufügen` plan for the current draft (valid only when no conflict and
  lease fields valid). `update` is the prepared `Aktualisieren` plan for the current target when
  `target_on_network` (uses `update_ip` / `update_mac`); otherwise `ok:false` with an error text.

`POST api/leases/move/apply` body
`{"network": 0, "name": "...", "ip": "...", "mac": "...", "update_ip": true, "update_mac": true, "action": "add"|"update"|"delete", "original"?: {"name":"...","ip":"...","mac":"..."}}`
→ fetches a fresh snapshot, prepares the change (add, or update of the freshly determined target
on this VLAN), sends the write at most once, records history → `{ok:true, description:"..."}`.
With `original` the update edits that exact existing static lease (including its hostname);
`action:"delete"` deletes the matching `original` lease on the selected VLAN. In the Leases view
the same review endpoint supports creating, editing and conflict checking; it returns `free_ip`
/ `free_name` suggestions and the `update` plan for the selected `original`.
Errors: `{ok:false, error:"...", stale?:true, uncertain?:true}`. The frontend refreshes leases
after both success and failure.

## Run history

`POST api/history/list` body `{}` → `{ok:true, entries:[{"timestamp":"2026-12-17T14:00:00+01:00","user":"muster","text":"..."}]}`
newest first. `text` is the recorded lines joined with `\n`. The frontend shows entries grouped
(newest expandable) and offers exporting a single entry as `run-log.txt`.

## Paired devices (browser API)

These endpoints are called by the „Geräte“ modal in the status bar. They require the browser
session and the `X-TFK-CSRF` header like every other browser POST, and they are not remote routes
(see [`docs/REMOTE_API.md`](REMOTE_API.md) for device pairing, tokens and `device/revoke`).

`POST api/devices/list` body `{}` → `{ok:true, devices:[...]}` with the logged-in IServ user's
paired devices, newest first (`created_at` descending, `id` descending tie-break):

```json
{
  "ok": true,
  "devices": [
    {
      "id": "0123456789abcdef01234567",
      "device_name": "iPad Testgerät",
      "iserv_user": "muster",
      "created_at": "2026-12-17T10:00:00Z",
      "last_seen_at": null,
      "access_expires_at": "2026-12-24T10:00:00Z",
      "refresh_expires_at": "2027-03-17T10:00:00Z"
    }
  ]
}
```

Records whose `refresh_expires_at` has passed are removed and omitted. `last_seen_at` is `null`
until the device authenticates with its access token and is updated at most about once per minute
(55 s minimum interval). All timestamps are UTC ISO strings; `device_name` defaults to `Gerät`.

`POST api/devices/revoke` body `{"id":"<24 lowercase hex>"}` → checks ownership by IServ user and
deletes the device record plus its per-device server state (OPNsense cookies and prepared/
executing batch), so both tokens stop working immediately → `{ok:true, revoked:true}`. Unknown,
malformed or other user's id → HTTP 200 `{ok:false, error:"Gerät nicht gefunden."}`.

UI: the status bar button „Geräte“ opens a modal listing paired devices with name, created
(„Erstellt:“), last seen („Zuletzt gesehen:“, „noch nie“ when `null`) and access valid until
(„Zugang gültig bis:“), plus a „Gerät widerrufen“ button with a confirmation view („Gerät
„<name>“ wirklich widerrufen? Die App muss danach neu gekoppelt werden.“). When the remote API is
disabled, a warning banner explains that devices can only be paired again once
`TfkmanagerRemoteEnabled = 1` is set and `iservchk` has been run.

## Monitoring

### TFK Router log (polling)

`POST api/firewall/poll` body `{}` → opens the TFK Router stream for a short window
(~3 s) and returns `{ok:true, events:[...]}` where each event is
`{"cells": ["<time>","<action>","<dir>","<interface>","<protoname>","<src[:port]>","<dst[:port]>","<label>","<counter>"], "action":"pass", "endpoints":["<src>","<dst>"]}`
(`cells` length 9, `__timestamp__` first; `src`/`dst` include `:port` only when present).
On failure `{ok:false, error, needs_login?}`.

Frontend: start/stop button; while running, poll sequentially (`await` then schedule next ~0.5 s
after response); keep the latest 500 events (newest first) and a running total counter; stop on
leaving the page. Filter by action (`Alle`, `pass`, `block`, `drop`, `reject`, `…` from data) and
search over all cells (lowercase). Display status chip: „TFK-Router-Stream · <visible count>“ or
error text. Events are also used for Network activity (server-side analysis, see below).

### Services

`POST api/services/list` body `{}` → `{ok:true, services:[{"id":"dhcpd","name":"dhcpd","description":"...","running":true,"locked":false,"can_stop":true}]}`.

`POST api/services/action` body `{"action":"start"|"restart"|"stop","id":"<id>"}` → the server
loads the current list, rejects unknown ids and blocks stopping locked/`NO_STOP` services without
sending; otherwise sends the action once, waits ~2 s, reloads:
`{ok:true, message:"restart dhcpd: läuft → läuft", services:[...]}` or
`{ok:false, error:"...", services:[...]?}`. Frontend lists services (search, state chip,
Starten/Neu starten/Stoppen buttons disabled when not allowed; Stop hidden/disabled if `!can_stop`
or `locked`), asks for confirmation („Dienst <id> (<name>) auf dem TFK Router starten?“ /
„… neu starten?“ / „… stoppen?“; stop is destructive style), then calls the endpoint and shows
`message`/`error`, updating the list if returned.

### System log

`POST api/syslog/probe` body `{"log":"system"}` → probes one log (one row) and returns
`{ok:true, log:"system", access:"readable"|"empty"|"unreadable", reason:"<msg>"}` (if the OPNsense
request fails, `ok:true` with `access:"unreadable"` and `reason`). The frontend probes all known
logs sequentially (or small concurrency), marks unreadable ones disabled in the log picker,
sorts readable first, and shows empty ones as „<log> (leer)“. Known logs in order:
`system, audit, configd, gateways, resolver, dhcpd, dnsmasq, openvpn, pkg, filter, TFK Router,
lighttpd, portalauth, ntpd, routing, ipsec, wireguard, suricata, haproxy, unbound, kea, dhcpd6,
radvd, ppps, wireless, monit, squid, nginx`.

`POST api/syslog/read` body `{"log":"system","page":1,"count":100,"severity":"","search":""}` →
`{ok:true, rows:[{"cells":["<time>","<severity>","<process>","<message>"]}], "total":123|null, "page":1, "count":100, "has_next":true, "page_count":2}`
or `{ok:false, error}`.
`severity` is `""` for any or one of `Emergency, Alert, Critical, Error, Warning, Notice,
Informational, Debug`; `count` one of 50/100/250/500. For logs `filter` and `firewall` the
appliance search is skipped (the server sends an empty phrase) — the frontend filters only the
loaded rows locally with the search input (hint „Geladene Zeilen filtern“); for other logs the
search is sent to OPNsense when loading (hint „Suchbegriff“). Page size selector 50/100/250/500.

### Updates

`POST api/updates/load` body `{}` →
`{ok:true, product:[{"label":"Version","value":"..."},{"label":"Laufzeit","value":"..."},{"label":"Letzte Konfigurationsänderung","value":"..."}], changes:[{"cells":["<time>","<package>","<kind>","<from>","<to>"]}], config:[{"cells":["<time>","<user>","<what>"]}], errors:["Version nicht lesbar: ..."]}`.
`changes` kinds are German: `Aktualisiert`, `Herabgestuft`, `Installiert`, `Entfernt`, sorted newest
first, deduplicated. `errors` lists partial failures (`Version nicht lesbar: …`, `Paketprotokoll
nicht lesbar: …`, `Konfigurationsverlauf nicht lesbar: …`); the page still shows what loaded and a
status line (`N Paketänderungen · M Konfigurationsänderungen.`). Two views/tabs: „Pakete“ table
(Zeit, Paket, Änderung, Von, Auf) and „Konfigurationsänderungen“ table (Zeit, Benutzer,
Beschreibung). Empty states show „Nichts aufgezeichnet.“.

### Network activity

`POST api/activity/analyze` body
`{"snapshot": {...}, "dynamic": [...], "events": [{"action":"pass","endpoints":["10.6.1.5","8.8.8.8"],"time":"..."}]}`
(the frontend passes the latest loaded snapshot/dynamic leases and the loaded TFK Router events) →

```json
{
  "ok": true,
  "inactive_static": 12,
  "unknown_warning": "Unbekannte private Adresse 10.6.1.99 tauchte in 7 blockierten Ereignissen auf.",
  "segments": [{"label": "Statisch Grünes Netz", "active": 3, "known": 10, "blocks": 2, "avg_risk": 12}],
  "devices": [
    {
      "ip": "10.6.1.5", "name": "pc-1", "segment_label": "Statisch Grünes Netz",
      "mac": "AA:...", "confidence": "high", "risk": 0, "pass": 4, "block": 0,
      "last": "2026-12-17T14:00:00+01:00", "destinations": [{"ip": "8.8.8.8", "count": 2}]
    }
  ],
  "unknown": [{"ip": "10.6.1.99", "pass": 1, "block": 7}]
}
```

`confidence` is `high`, `medium` or `low` (frontend labels: hoch / mittel / niedrig; a leading
`TFK-Router` name for IPs ending in `.1` is already applied). Devices sorted by risk score
descending, unknown addresses by block+pass. The page shows the „Netzwerkanalyse“ card (warning,
inactive static count, collapsible segments, devices by risk with details and blocked
destinations, unknown private addresses), plus the „Auslastung der Adressbereiche“ pool card
(shared with Live leases). The frontend loads leases on entering the page if none are loaded yet.

## UI notes

- The interface is German only, IServ look: Source Sans Pro via `@font-face` from
  `../fonts/SourceSansPro-Regular.woff2` and `../fonts/SourceSansPro-Semibold.woff2` (provided by
  nginx alias), light/dark via `prefers-color-scheme`, brand blue `#0062b3`.
- No external scripts/CSS/fonts, no inline event handler attributes (`onclick=...`); attach
  listeners in JS. `style-src` allows inline style attributes, `script-src` is `'self'` only.
- Sidebar navigation: Inventarabgleich, Aktuelle Leases, TFK-Router-Log, Dienste, Systemlog,
  Netzwerkaktivität, Verlauf, Updates. Status bar: connection chip
  („Angemeldet als <OPNsense-Benutzer>“), fullest pool chip („<Label> zu <N> % belegt“) when a
  pool has usage, version `v<version>`, and buttons „Geräte“ / „Trennen“ / „Gespeicherte Zugangsdaten löschen“.
- Login screen: appliance URL from `config.opnsense_url`, username prefilled, password field,
  button „Anmelden“; note that credentials are stored encrypted for the IServ user for automatic
  login; error banner; when `saved` is true also „Mit gespeicherten Zugangsdaten verbinden“.
- All writes must be triggered by explicit user buttons with the confirmation rules described
  above; the frontend never retries a write request on its own.
