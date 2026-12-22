(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Constants
  // ---------------------------------------------------------------------------

  var MON_LOGS = [
    'system', 'audit', 'configd', 'gateways', 'resolver', 'dhcpd', 'dnsmasq', 'openvpn',
    'pkg', 'filter', 'firewall', 'lighttpd', 'portalauth', 'ntpd', 'routing', 'ipsec',
    'wireguard', 'suricata', 'haproxy', 'unbound', 'kea', 'dhcpd6', 'radvd', 'ppps',
    'wireless', 'monit', 'squid', 'nginx'
  ];
  var SYSLOG_COUNTS = [50, 100, 250, 500];
  var SEVERITIES = [
    { value: '', label: 'alle' },
    { value: 'Emergency', label: 'Notfall' },
    { value: 'Alert', label: 'Alarm' },
    { value: 'Critical', label: 'Kritisch' },
    { value: 'Error', label: 'Fehler' },
    { value: 'Warning', label: 'Warnung' },
    { value: 'Notice', label: 'Hinweis' },
    { value: 'Informational', label: 'Information' },
    { value: 'Debug', label: 'Debug' }
  ];
  var STATUS_META = {
    added: { label: 'Neu', cls: 'success' },
    conflict: { label: 'Konflikt', cls: 'warning' },
    duplicate: { label: 'Doppelt', cls: 'neutral' },
    missing: { label: 'Nur in TFK', cls: 'danger' },
    same: { label: 'Unverändert', cls: 'muted' }
  };
  var STATUS_ORDER = ['added', 'conflict', 'duplicate', 'missing', 'same'];
  var VERBS = { add: 'Hinzufügen', update: 'Aktualisieren', delete: 'Löschen', iserv_add: 'In IServ anlegen' };
  var SERVICE_ACTIONS = { start: 'Starten', restart: 'Neu starten', stop: 'Stoppen' };
  var CONFIDENCE_LABELS = { high: 'hoch', medium: 'mittel', low: 'niedrig' };
  var FIREWALL_LIMIT = 500;
  var FIREWALL_POLL_MS = 500;
  var FIREWALL_BACKOFF_MS = 2000;
  var FIREWALL_BACKOFF_MAX_MS = 10000;
  var LEASES_AUTO_MS = 120000;
  var SYSLOG_AUTO_MS = 10000;
  var SYSLOG_DEBOUNCE_MS = 300;
  var MOVE_REVIEW_DEBOUNCE_MS = 250;

  var PAGES = [
    {
      id: 'inventory', label: 'Inventarabgleich',
      title: 'Inventarabgleich',
      desc: 'Inventar-CSV mit den Reservierungen auf dem TFK Router vergleichen, Unterschiede prüfen und als einen Stapel anwenden.'
    },
    {
      id: 'leases', label: 'Aktuelle Leases',
      title: 'Aktuelle Leases',
      desc: 'Was der TFK Router gerade vergeben hat: statische Reservierungen und dynamische Leases. Dynamische Leases in Reservierungen umwandeln oder beide Listen exportieren.'
    },
    {
      id: 'firewall', label: 'TFK-Router-Log',
      title: 'TFK-Router-Log',
      desc: 'Erlaubte, blockierte und umgeleitete Verbindungen live von OPNsense.'
    },
    {
      id: 'services', label: 'Dienste',
      title: 'Dienste',
      desc: 'OPNsense-Dienste starten, neu starten und stoppen.'
    },
    {
      id: 'syslog', label: 'Systemlog',
      title: 'Systemlog',
      desc: 'Die OPNsense-Logdateien lesen, auf die dieses Konto zugreifen darf.'
    },
    {
      id: 'activity', label: 'Netzwerkaktivität',
      title: 'Netzwerkaktivität',
      desc: 'Lease- und TFK-Router-Analyse pro Segment und Gerät.'
    },
    {
      id: 'history', label: 'Verlauf',
      title: 'Verlauf',
      desc: 'Aufgezeichnete Lease-Änderungen und Stapelergebnisse.'
    },
    {
      id: 'updates', label: 'Updates',
      title: 'Updates',
      desc: 'Installierte Version, jede protokollierte Paketänderung und die Konfigurationsänderungen im Audit-Protokoll.'
    }
  ];

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------

  function defaultLogin() {
    return {
      username: '', password: '', error: '', info: '',
      busy: false, busyAction: '', retry: false
    };
  }

  function freshBook() {
    return {
      source: null, result: null, loading: false, error: '',
      seq: 0, preparing: false, prepareSeq: 0, pendingSource: null, pendingKind: '',
      acknowledged: false, ignoredOpen: false
    };
  }

  function freshInventory() {
    return { network: 0, books: [], query: '', filterStatus: '', descending: false };
  }

  function freshLeases() {
    return {
      snapshot: null, dynamic: null, pools: null,
      loaded: false, loading: false, error: '', pending: null, seq: 0,
      autoRefresh: true, autoTimer: null, lastLoadedAt: 0,
      activeVlanTab: 0, dynamicFilter: 'all', kindTab: 'static',
      poolEdit: null, poolEditDirty: false, poolDetailsOpen: false
    };
  }

  function freshFirewall() {
    return {
      events: [], total: 0, running: false, error: '',
      actionFilter: 'all', query: '', gen: 0, timer: null, backoff: FIREWALL_POLL_MS
    };
  }

  function freshServices() {
    return { list: null, loading: false, error: '', query: '', actionBusy: false, seq: 0 };
  }

  function freshSyslog() {
    return {
      probed: false, probing: false,
      probe: MON_LOGS.map(function () { return null; }),
      log: 'system', severity: '', search: '', count: 100,
      rows: [], rowsLog: null, total: null, page: 1, page_count: 1, has_next: false,
      loading: false, error: '', loadedOnce: false,
      auto: false, autoTimer: null, seq: 0, debounceTimer: null, probeGen: 0
    };
  }

  function freshActivity() {
    return { data: null, loading: false, error: '', leaseWarning: '', seq: 0, loaded: false };
  }

  function freshHistory() {
    return { entries: null, loading: false, error: '', seq: 0 };
  }

  function freshUpdates() {
    return { data: null, loading: false, error: '', tab: 'packages', seq: 0, loaded: false };
  }

  var S = {
    screen: 'boot',
    version: '',
    iservUser: '',
    remoteEnabled: false,
    config: { opnsense_url: '', vlans: [] },
    opnsense: { connected: false, username: null, saved: false, disconnected: false },
    connected: false,
    entering: false,
    page: 'inventory',
    shell: null,
    login: defaultLogin(),
    activeModal: null,
    leaseAutoBusy: false,
    statusBusy: false,
    statusBusyAction: '',
    leases: freshLeases(),
    inv: freshInventory(),
    firewall: freshFirewall(),
    services: freshServices(),
    syslog: freshSyslog(),
    activity: freshActivity(),
    history: freshHistory(),
    updates: freshUpdates()
  };

  var appEl = null;
  var toastWrap = null;
  var currentView = null;
  var modalSeq = 0;

  // ---------------------------------------------------------------------------
  // DOM helpers (safe: only textContent / createTextNode, never innerHTML)
  // ---------------------------------------------------------------------------

  function reportError(err) {
    try { console.error(err); } catch (e) { /* ignore */ }
    var msg = err && err.message ? err.message : String(err);
    toast('Unerwarteter Fehler: ' + msg, 'error');
  }

  function guard(fn) {
    return function (ev) {
      try {
        var r = fn.call(this, ev);
        if (r && typeof r.then === 'function') r.catch(reportError);
      } catch (e) {
        reportError(e);
      }
    };
  }

  function fire(p) {
    if (p && typeof p.catch === 'function') p.catch(reportError);
    return p;
  }

  function appendChild(parent, child) {
    if (child === null || child === undefined || child === false || child === true) return;
    if (Array.isArray(child)) {
      for (var i = 0; i < child.length; i++) appendChild(parent, child[i]);
      return;
    }
    if (child instanceof Node) parent.appendChild(child);
    else parent.appendChild(document.createTextNode(String(child)));
  }

  function el(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') node.className = String(v);
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'dataset') {
          Object.keys(v).forEach(function (dk) { node.dataset[dk] = String(v[dk]); });
        } else if (k === 'style' && typeof v === 'object') {
          Object.keys(v).forEach(function (sk) { node.style[sk] = v[sk]; });
        } else if (/^on[a-z]+$/i.test(k)) {
          if (typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), guard(v));
        } else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'hidden' ||
                   k === 'open' || k === 'required' || k === 'multiple') {
          node[k] = !!v;
          if (v === true) node.setAttribute(k, '');
        } else if (k === 'value') {
          node.value = v;
        } else if (k === 'type') {
          if (tag === 'input' || tag === 'button') node.type = v;
          else node.setAttribute('type', String(v));
        } else {
          node.setAttribute(k, v === true ? '' : String(v));
        }
      });
    }
    for (var i = 2; i < arguments.length; i++) appendChild(node, arguments[i]);
    return node;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setBanner(container, text, kind) {
    if (!container) return;
    clear(container);
    if (text) {
      container.appendChild(el('div', {
        class: 'banner banner-' + (kind || 'danger'),
        role: (kind || 'danger') === 'danger' ? 'alert' : 'status',
        text: String(text)
      }));
    }
  }

  function mkButton(label, opts) {
    opts = opts || {};
    var b = el('button', { type: 'button', class: 'btn ' + (opts.cls || 'secondary'), title: opts.title || null });
    var lbl = el('span', { class: 'btn-label', text: label });
    var busy = el('span', { class: 'btn-busy', 'aria-hidden': 'true', text: '…' });
    busy.hidden = true;
    b.append(lbl, busy);
    b._labelEl = lbl;
    b._busyEl = busy;
    if (opts.id) b.id = opts.id;
    if (opts.onclick) b.addEventListener('click', guard(opts.onclick));
    return b;
  }

  function setBtnLabel(btn, label) {
    if (btn && btn._labelEl) btn._labelEl.textContent = label;
  }

  function setBtnState(btn, disabled, busy) {
    if (!btn) return;
    btn.disabled = !!disabled || !!busy;
    if (btn._busyEl) btn._busyEl.hidden = !busy;
    btn.setAttribute('aria-busy', busy ? 'true' : 'false');
  }

  function button(label, cls, onclick, title) {
    var b = el('button', { type: 'button', class: 'btn ' + (cls || 'secondary'), text: label, title: title || null });
    if (onclick) b.addEventListener('click', guard(onclick));
    return b;
  }

  function banner(text, kind) {
    return el('div', {
      class: 'banner banner-' + (kind || 'danger'),
      role: (kind || 'danger') === 'danger' ? 'alert' : 'status',
      text: String(text)
    });
  }

  function toast(message, kind) {
    if (!toastWrap) return;
    kind = kind || 'info';
    var node = el('div', {
      class: 'toast ' + kind,
      role: kind === 'error' ? 'alert' : 'status',
      title: 'Zum Schließen klicken',
      text: String(message === null || message === undefined ? '' : message)
    });
    toastWrap.appendChild(node);
    var timer = setTimeout(function () {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 4000);
    node.addEventListener('click', function () {
      clearTimeout(timer);
      if (node.parentNode) node.parentNode.removeChild(node);
    });
    while (toastWrap.children.length > 6) toastWrap.removeChild(toastWrap.firstChild);
  }

  // ---------------------------------------------------------------------------
  // Small utilities
  // ---------------------------------------------------------------------------

  function vlans() {
    return S.config && Array.isArray(S.config.vlans) ? S.config.vlans : [];
  }

  /** Networks keep their position; the ones this router does not have are only hidden. */
  function vlanAvailable(v) {
    return !!v && v.available !== false;
  }

  /** Sent with every request about a network, so the server can refuse a changed assignment. */
  function vlanIface(i) {
    var v = vlans()[i];
    return v && v.iface ? String(v.iface) : '';
  }

  /** The wanted network, or the first one the router has. */
  function usableNetwork(i) {
    var vl = vlans();
    if (vlanAvailable(vl[i])) return i;
    for (var k = 0; k < vl.length; k++) if (vlanAvailable(vl[k])) return k;
    return 0;
  }

  function vlanLabel(i) {
    var v = vlans()[i];
    return v && v.label ? String(v.label) : ('VLAN ' + (i + 1));
  }

  function vlanIndexByLabel(label) {
    var list = vlans();
    for (var i = 0; i < list.length; i++) {
      if (list[i] && list[i].label === label) return i;
    }
    return -1;
  }

  function vlanByLabel(label) {
    var i = vlanIndexByLabel(label);
    return i >= 0 ? vlans()[i] : null;
  }

  function vlanExportAlias(v) {
    if (!v) return '';
    if (Array.isArray(v.aliases) && v.aliases.length > 1 && v.aliases[1]) return String(v.aliases[1]);
    if (v.alias2) return String(v.alias2);
    return String(v.iface || '');
  }

  function csvEscape(v) {
    var s = v === null || v === undefined ? '' : String(v);
    if (/[;"\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function csvLine(cells) {
    return cells.map(csvEscape).join(';');
  }

  function csvText(header, rows) {
    var out = header ? csvLine(header) + '\n' : '';
    for (var i = 0; i < rows.length; i++) out += csvLine(rows[i]) + '\n';
    return out;
  }

  function downloadFile(filename, content, mime) {
    var blob = content instanceof Blob ? content : new Blob([content], { type: mime || 'text/csv;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = el('a', { href: url, download: filename });
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () {
      try { if (a.parentNode) a.parentNode.removeChild(a); } catch (e) { /* ignore */ }
      try { URL.revokeObjectURL(url); } catch (e) { /* ignore */ }
    }, 1000);
  }

  function arrayBufferToBase64(buf) {
    var bytes = new Uint8Array(buf);
    var binary = '';
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function ipSortValue(ip) {
    var s = String(ip === null || ip === undefined ? '' : ip).trim();
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    if (!m) return null;
    var n = 0;
    for (var i = 1; i <= 4; i++) {
      var p = Number(m[i]);
      if (p > 255) return null;
      n = n * 256 + p;
    }
    return n;
  }

  function compareIpAsc(a, b) {
    var na = ipSortValue(a);
    var nb = ipSortValue(b);
    if (na !== null && nb !== null) return na - nb;
    if (na !== null) return -1;
    if (nb !== null) return 1;
    return String(a === null || a === undefined ? '' : a).localeCompare(String(b === null || b === undefined ? '' : b), 'de');
  }

  function leaseLabel(lease) {
    if (!lease) return '';
    if (lease.label !== null && lease.label !== undefined && lease.label !== '') return String(lease.label);
    if (lease.lease_label !== null && lease.lease_label !== undefined && lease.lease_label !== '') return String(lease.lease_label);
    if (lease.name !== null && lease.name !== undefined && lease.name !== '') return String(lease.name);
    return '(kein Hostname)';
  }

  function leaseIp(lease) {
    return lease && lease.ip !== null && lease.ip !== undefined ? String(lease.ip) : '';
  }

  function leaseMac(lease) {
    return lease && lease.mac !== null && lease.mac !== undefined ? String(lease.mac) : '';
  }

  function rowCells(row) {
    var cells = row && Array.isArray(row.cells) ? row.cells : [];
    return [
      cells[0] !== null && cells[0] !== undefined ? String(cells[0]) : '',
      cells[1] !== null && cells[1] !== undefined ? String(cells[1]) : '',
      cells[2] !== null && cells[2] !== undefined ? String(cells[2]) : '',
      cells[3] !== null && cells[3] !== undefined ? String(cells[3]) : ''
    ];
  }

  function levelOfUsage(u) {
    if (u && (u.level === 'success' || u.level === 'warning' || u.level === 'danger')) return u.level;
    var pct = usagePercent(u);
    if (pct >= 95) return 'danger';
    if (pct >= 85) return 'warning';
    return 'success';
  }

  function usagePercent(u) {
    if (!u) return 0;
    if (u.percent !== null && u.percent !== undefined && !isNaN(Number(u.percent))) return Math.round(Number(u.percent));
    var cap = Number(u.capacity) || 0;
    var used = Number(u.used) || 0;
    return cap > 0 ? Math.round((used * 100) / cap) : 0;
  }

  function statusBadge(status, label) {
    var meta = STATUS_META[status] || { label: label || status || '', cls: 'neutral' };
    var text = label || meta.label || status || '';
    return el('span', { class: 'badge badge-' + (STATUS_META[status] ? meta.cls : 'neutral'), text: String(text) });
  }

  function actionBadge(action) {
    var a = String(action || '');
    var cls = 'neutral';
    if (a === 'pass') cls = 'success';
    else if (a === 'block' || a === 'drop') cls = 'danger';
    else if (a === 'reject') cls = 'warning';
    return el('span', { class: 'badge badge-' + cls, text: a || '—' });
  }

  function scansAll(log) {
    return log === 'filter' || log === 'firewall';
  }

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? String(meta.getAttribute('content') || '') : '';
  }

  // ---------------------------------------------------------------------------
  // API helper
  // ---------------------------------------------------------------------------

  function handleNeedsLogin(res) {
    if (S.screen === 'login') {
      if (S.login) {
        S.login.busy = false;
        S.login.busyAction = '';
        S.login.info = '';
        if (res && res.username !== null && res.username !== undefined) S.login.username = String(res.username);
        if (res && res.error) S.login.error = String(res.error);
        renderLogin();
      }
      return;
    }
    S.connected = false;
    S.screen = 'login';
    currentView = null;
    S.shell = null;
    S.page = 'inventory';
    S.entering = false;
    resetTransientLoading();
    stopFirewall(true);
    closeModal(true);
    S.login = defaultLogin();
    S.login.username = res && res.username !== null && res.username !== undefined
      ? String(res.username)
      : (S.opnsense && S.opnsense.username ? String(S.opnsense.username) : '');
    S.login.error = res && res.error ? String(res.error) : '';
    renderLogin();
    refreshSessionQuiet();
  }

  async function api(path, body, opts) {
    opts = opts || {};
    var init = {
      method: 'GET',
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' }
    };
    if (body !== undefined) {
      init.method = 'POST';
      init.headers['Content-Type'] = 'application/json';
      init.headers['X-TFK-CSRF'] = csrfToken();
      init.body = JSON.stringify(body);
    }
    var resp;
    try {
      resp = await fetch('api/' + path, init);
    } catch (e) {
      return {
        ok: false,
        error: 'Netzwerkfehler: ' + (e && e.message ? e.message : 'Verbindung fehlgeschlagen.')
      };
    }
    if (resp.status === 401) {
      location.reload();
      return new Promise(function () { /* wait for reload */ });
    }
    var data = null;
    try {
      data = await resp.json();
    } catch (e) {
      data = null;
    }
    if (!data || typeof data !== 'object') {
      return { ok: false, error: 'Unerwartete Antwort vom Server (HTTP ' + resp.status + ').' };
    }
    if (data.ok === false && data.needs_login === true && !opts.noLoginHandler) {
      try { handleNeedsLogin(data); } catch (e) { reportError(e); }
    }
    return data;
  }

  // ---------------------------------------------------------------------------
  // Session / login / shell
  // ---------------------------------------------------------------------------

  function applyConfig(c) {
    if (!c || typeof c !== 'object') return;
    S.config = {
      opnsense_url: c.opnsense_url ? String(c.opnsense_url) : '',
      vlans: Array.isArray(c.vlans) ? c.vlans : [],
      networks_auto: c.networks_auto === true,
      interfaces: Array.isArray(c.interfaces) ? c.interfaces : [],
      cert_changed: c.cert_changed && typeof c.cert_changed === 'object' ? c.cert_changed : null
    };
  }

  function applySession(sess) {
    if (!sess) return;
    S.version = sess.version !== null && sess.version !== undefined ? String(sess.version) : '';
    S.iservUser = sess.iserv_user !== null && sess.iserv_user !== undefined ? String(sess.iserv_user) : '';
    S.remoteEnabled = sess.remote_enabled === true;
    if (sess.config && typeof sess.config === 'object') {
      applyConfig(sess.config);
    }
    S.opnsense = Object.assign(
      { connected: false, username: null, saved: false, disconnected: false },
      sess.opnsense && typeof sess.opnsense === 'object' ? sess.opnsense : {}
    );
  }

  function applyOpnsense(op) {
    if (op && typeof op === 'object') {
      S.opnsense = Object.assign({}, S.opnsense, op);
    }
  }

  async function refreshSessionQuiet() {
    var s = await api('session', undefined, { noLoginHandler: true });
    if (!s || !s.ok || S.connected) return;
    if (s.version !== null && s.version !== undefined) S.version = String(s.version);
    if (s.iserv_user !== null && s.iserv_user !== undefined) S.iservUser = String(s.iserv_user);
    S.remoteEnabled = s.remote_enabled === true;
    if (s.config && typeof s.config === 'object') {
      applyConfig(s.config);
    }
    if (s.opnsense && typeof s.opnsense === 'object') {
      S.opnsense = Object.assign(
        { connected: false, username: null, saved: false, disconnected: false },
        s.opnsense
      );
    }
    if (S.screen === 'login') renderLogin();
  }

  function brandMark() {
    return el('span', { class: 'brand-mark', 'aria-hidden': 'true' },
      el('i'), el('i'), el('i')
    );
  }

  function renderBoot() {
    if (!appEl) return;
    clear(appEl);
    var box = el('div', { class: 'boot-screen' },
      el('div', { class: 'boot-card' },
        el('div', { class: 'brand login-brand' }, brandMark(), el('span', { class: 'brand-name', text: 'TFK Manager' })),
        el('p', { class: 'muted', text: 'Wird geladen…' })
      )
    );
    appEl.appendChild(box);
  }

  function renderLogin() {
    if (!appEl) return;
    clear(appEl);
    var lg = S.login;
    var card = el('div', { class: 'login-card' });
    card.appendChild(el('div', { class: 'brand login-brand' },
      brandMark(),
      el('span', { class: 'brand-name', text: 'TFK Manager' })
    ));
    card.appendChild(el('h1', { class: 'login-title', text: 'OPNsense-Anmeldung' }));
    if (S.config.opnsense_url) {
      card.appendChild(el('div', { class: 'login-url' },
        el('span', { class: 'muted', text: 'TFK-Router-URL:' }),
        ' ',
        el('span', { class: 'mono', text: S.config.opnsense_url })
      ));
    }
    var banners = el('div', { class: 'login-banners' });
    if (lg.error) banners.appendChild(banner(lg.error, 'danger'));
    if (lg.info) banners.appendChild(banner(lg.info, 'info'));
    card.appendChild(banners);
    if (S.config.cert_changed) {
      var certSlot = el('div');
      card.appendChild(certSlot);
      renderRouterNotices(certSlot, true);
    }

    var busy = !!lg.busy;

    function actionButton(label, cls, action, handler) {
      var b = mkButton(label, { cls: cls + ' block', onclick: handler });
      b.setAttribute('data-login-action', action);
      setBtnState(b, busy, busy && lg.busyAction === action);
      if (busy && lg.busyAction !== action) b.disabled = true;
      return b;
    }

    var form = el('form', { class: 'login-form', novalidate: true });
    var uInput = el('input', {
      class: 'input full', id: 'login-username', name: 'username', type: 'text',
      autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', disabled: busy,
      value: lg.username
    });
    uInput.value = lg.username;
    uInput.addEventListener('input', function () { S.login.username = uInput.value; });
    var pInput = el('input', {
      class: 'input full', id: 'login-password', name: 'password', type: 'password',
      autocomplete: 'current-password', disabled: busy
    });
    pInput.value = lg.password;
    pInput.addEventListener('input', function () { S.login.password = pInput.value; });
    form.appendChild(el('div', { class: 'field' },
      el('label', { for: 'login-username', text: 'Benutzername' }), uInput
    ));
    form.appendChild(el('div', { class: 'field' },
      el('label', { for: 'login-password', text: 'Passwort' }), pInput
    ));
    form.appendChild(actionButton('Anmelden', 'primary', 'login', function () { return loginSubmit(); }));
    form.addEventListener('submit', function (e) { e.preventDefault(); fire(loginSubmit()); });
    form.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && (e.target === uInput || e.target === pInput)) {
        e.preventDefault();
        fire(loginSubmit());
      }
    });
    card.appendChild(form);

    if (S.opnsense && S.opnsense.saved) {
      card.appendChild(el('div', { class: 'login-divider', text: 'oder' }));
      card.appendChild(actionButton('Mit gespeicherten Zugangsdaten verbinden', 'secondary', 'saved', function () {
        return tryConnect(true, 'saved');
      }));
    }
    if (lg.retry) {
      card.appendChild(el('div', { class: 'login-retry' },
        actionButton('Erneut versuchen', 'secondary', 'retry', function () { return tryConnect(false, 'retry'); })
      ));
    }

    card.appendChild(el('p', {
      class: 'login-note muted small',
      text: 'Die Zugangsdaten werden verschlüsselt für dieses IServ-Konto gespeichert und für die automatische Anmeldung an der OPNsense verwendet.'
    }));

    appEl.appendChild(el('div', { class: 'login-screen' }, card));
  }

  async function boot() {
    renderBoot();
    var sess = await api('session', undefined, { noLoginHandler: true });
    if (!sess.ok) {
      S.screen = 'login';
      S.login = defaultLogin();
      S.login.error = sess.error || 'Sitzung konnte nicht geladen werden.';
      S.login.retry = !sess.needs_login;
      renderLogin();
      return;
    }
    applySession(sess);
    if (S.opnsense.connected) {
      await enterApp();
      return;
    }
    await tryConnect(false);
  }

  async function tryConnect(force, action) {
    if (S.screen !== 'login') {
      S.screen = 'login';
      S.login = defaultLogin();
    }
    if (!action) action = force ? 'saved' : 'connect';
    S.login.error = '';
    S.login.info = 'Verbinde mit OPNsense…';
    S.login.retry = action === 'retry';
    S.login.busy = true;
    S.login.busyAction = action;
    renderLogin();
    var res = await api('opnsense/connect', force ? { force: true } : {}, { noLoginHandler: true });
    if (res.opnsense) applyOpnsense(res.opnsense);
    if (res.ok) {
      S.login.busy = false;
      S.login.busyAction = '';
      S.login.info = '';
      await enterApp();
      return;
    }
    S.login.busy = false;
    S.login.busyAction = '';
    S.login.info = '';
    if (res.needs_login) {
      S.login.username = res.username !== null && res.username !== undefined
        ? String(res.username)
        : (S.opnsense.username ? String(S.opnsense.username) : '');
      S.login.error = res.error ? String(res.error) : '';
      S.login.retry = false;
    } else {
      if (!S.login.username && S.opnsense.username) S.login.username = String(S.opnsense.username);
      S.login.error = res.error || 'Verbindung zu OPNsense fehlgeschlagen.';
      S.login.retry = true;
    }
    if (S.screen === 'login' && !S.connected) {
      renderLogin();
      refreshSessionQuiet();
    }
  }

  async function loginSubmit() {
    if (S.login.busy) return;
    var username = String(S.login.username || '').trim();
    var password = String(S.login.password || '');
    S.login.busy = true;
    S.login.busyAction = 'login';
    S.login.error = '';
    S.login.info = '';
    renderLogin();
    var res = await api('opnsense/login', { username: username, password: password }, { noLoginHandler: true });
    if (res.ok) {
      S.login.busy = false;
      S.login.busyAction = '';
      S.login.password = '';
      applyOpnsense(res.opnsense || { connected: true, username: username });
      if (!S.opnsense.username && username) S.opnsense.username = username;
      await enterApp();
      return;
    }
    S.login.busy = false;
    S.login.busyAction = '';
    S.login.username = res.username !== null && res.username !== undefined ? String(res.username) : username;
    S.login.error = res.error || 'Anmeldung fehlgeschlagen.';
    if (S.screen === 'login') renderLogin();
    await refreshSessionQuiet(); // a refused router certificate is confirmed on this page
  }

  async function enterApp() {
    if (S.entering) return;
    S.entering = true;
    try {
      S.connected = true;
      S.screen = 'app';
      S.login = defaultLogin();
      buildShell();
      await refreshLeases();
      if (!S.connected) return;
      navigate('inventory');
    } finally {
      S.entering = false;
    }
  }

  function buildShell() {
    if (!appEl) return;
    clear(appEl);
    var nav = el('nav', { class: 'nav', 'aria-label': 'Hauptnavigation' });
    nav.appendChild(el('div', { class: 'nav-label', text: 'ARBEITSBEREICH' }));
    var navButtons = {};
    PAGES.forEach(function (p) {
      var b = el('button', { type: 'button', class: 'nav-btn', text: p.label });
      b.addEventListener('click', guard(function () { navigate(p.id); }));
      nav.appendChild(b);
      navButtons[p.id] = b;
    });
    var sidebar = el('aside', { class: 'sidebar' },
      el('div', { class: 'brand' }, brandMark(), el('span', { class: 'brand-name', text: 'TFK Manager' })),
      nav
    );
    var main = el('main', { class: 'main', id: 'page-root', tabindex: '-1' });
    var status = el('footer', { class: 'statusbar' });
    var root = el('div', { class: 'app-root' },
      el('div', { class: 'app-body' }, sidebar, main),
      status
    );
    appEl.appendChild(root);
    S.shell = { root: root, sidebar: sidebar, nav: nav, navButtons: navButtons, main: main, pageRoot: main, status: status };
    updateStatusBar();
  }

  function poolsItems() {
    var pools = S.leases && S.leases.pools;
    return pools && Array.isArray(pools.items) ? pools.items : [];
  }

  function poolItemForVlan(i) {
    var items = poolsItems();
    for (var k = 0; k < items.length; k++) {
      if (items[k] && items[k].index === i) return items[k];
    }
    if (items[i] && (items[i].index === null || items[i].index === undefined)) return items[i];
    return items[i] || null;
  }

  function fullestPoolInfo() {
    var best = null;
    poolsItems().forEach(function (it, idx) {
      if (!it || !it.usage) return;
      var u = it.usage;
      var pct = usagePercent(u);
      var level = levelOfUsage(u);
      if (!best || pct > best.percent) {
        best = {
          label: it.label || vlanLabel(it.index !== null && it.index !== undefined ? it.index : idx),
          percent: pct,
          level: level
        };
      }
    });
    return best;
  }

  function updateStatusBar() {
    if (!S.shell || !S.shell.status) return;
    var bar = S.shell.status;
    clear(bar);
    var left = el('div', { class: 'status-left' });
    var right = el('div', { class: 'status-right' });

    var user = (S.opnsense && S.opnsense.username) ? String(S.opnsense.username) : (S.config.opnsense_url || 'OPNsense');
    left.appendChild(el('span', { class: 'chip success' },
      el('span', { class: 'dot', 'aria-hidden': 'true' }),
      el('span', { text: 'Angemeldet als ' + user })
    ));

    var fullest = fullestPoolInfo();
    if (fullest) {
      var chipCls = fullest.level === 'danger' ? 'danger' : (fullest.level === 'warning' ? 'warning' : 'success');
      var poolBtn = el('button', {
        type: 'button',
        class: 'chip chip-btn ' + chipCls,
        title: 'Zu Aktuelle Leases wechseln',
        text: fullest.label + ' zu ' + fullest.percent + ' % belegt'
      });
      poolBtn.addEventListener('click', guard(function () { navigate('leases'); }));
      left.appendChild(poolBtn);
    }

    right.appendChild(el('span', { class: 'version-chip muted', text: 'v' + (S.version || '') }));
    var devicesBtn = mkButton('Geräte', {
      cls: 'secondary small',
      onclick: function () { openDevicesModal(); }
    });
    setBtnState(devicesBtn, S.statusBusy, false);
    var disBtn = mkButton('Trennen', {
      cls: 'secondary small',
      onclick: function () { return disconnectOpn(); }
    });
    setBtnState(disBtn, S.statusBusy, S.statusBusy && S.statusBusyAction === 'disconnect');
    var forgetBtn = mkButton('Gespeicherte Zugangsdaten löschen', {
      cls: 'secondary small',
      onclick: function () { openForgetModal(); }
    });
    setBtnState(forgetBtn, S.statusBusy, S.statusBusy && S.statusBusyAction === 'forget');
    right.append(devicesBtn, disBtn, forgetBtn);
    bar.append(left, right);
  }

  async function disconnectOpn() {
    if (S.statusBusy) return;
    S.statusBusy = true;
    S.statusBusyAction = 'disconnect';
    updateStatusBar();
    var res = await api('opnsense/disconnect', {});
    S.statusBusy = false;
    S.statusBusyAction = '';
    if (res.ok) {
      applyOpnsense(res.opnsense || { connected: false, saved: !!(S.opnsense && S.opnsense.saved), disconnected: true });
      leaveApp('Getrennt. Gespeicherte Zugangsdaten wurden beibehalten.');
    } else if (S.connected) {
      updateStatusBar();
      toast(res.error || 'Trennen fehlgeschlagen.', 'error');
    }
  }

  function openForgetModal() {
    if (S.statusBusy) return;
    var st = { pending: false, error: '', closed: false };
    var m = openModal({
      title: 'Zugangsdaten löschen',
      canClose: function () { return !st.pending; },
      onClose: function () { st.closed = true; }
    });
    m.body.appendChild(el('p', {
      text: 'Gespeicherte OPNsense-Zugangsdaten für dieses IServ-Konto wirklich löschen? Die automatische Anmeldung ist danach nicht mehr möglich, und andere gekoppelte Geräte werden abgemeldet.'
    }));
    var errSlot = el('div');
    m.body.appendChild(errSlot);
    var cancelBtn = button('Abbrechen', 'secondary', function () { if (!st.pending) closeModal(); });
    var confirmBtn = mkButton('Gespeicherte Zugangsdaten löschen', { cls: 'danger' });
    var sync = function () {
      if (st.closed) return;
      setBanner(errSlot, st.error, 'danger');
      cancelBtn.disabled = st.pending;
      setBtnState(confirmBtn, st.pending, st.pending);
      m.closeBtn.disabled = st.pending;
    };
    confirmBtn.addEventListener('click', guard(async function () {
      if (st.pending) return;
      st.pending = true;
      st.error = '';
      S.statusBusy = true;
      S.statusBusyAction = 'forget';
      sync();
      updateStatusBar();
      var res = await api('opnsense/forget', {});
      S.statusBusy = false;
      S.statusBusyAction = '';
      if (st.closed) { st.pending = false; return; }
      st.pending = false;
      if (res.ok) {
        closeModal(true);
        applyOpnsense(res.opnsense || { connected: false, username: null, saved: false, disconnected: true });
        leaveApp('Zugangsdaten gelöscht.');
      } else if (S.connected) {
        st.error = res.error || 'Zugangsdaten konnten nicht gelöscht werden.';
        sync();
        updateStatusBar();
      }
    }));
    m.foot.append(cancelBtn, confirmBtn);
    sync();
  }

  function deviceDisplayName(d) {
    var n = d && d.device_name !== null && d.device_name !== undefined ? String(d.device_name).trim() : '';
    return n || 'Unbenanntes Gerät';
  }

  function formatDeviceTime(value) {
    if (value === null || value === undefined || value === '') return '–';
    var raw = String(value);
    var date = new Date(raw);
    if (isNaN(date.getTime())) return raw;
    try {
      return date.toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
    } catch (e) {
      return raw;
    }
  }

  function openDevicesModal() {
    if (S.statusBusy) return;
    var st = {
      devices: null, loading: false, error: '',
      view: 'list', pendingDevice: null, revoking: false, revokeError: '',
      seq: 0, closed: false
    };
    var m = openModal({
      title: 'Geräte',
      canClose: function () { return !st.revoking; },
      onClose: function () { st.closed = true; }
    });

    var listView = el('div', {},
      el('p', { text: 'Gekoppelte Geräte, die TFK Manager über die Remote-API bedienen können.' }),
      el('p', {
        class: 'hint',
        text: 'Zum Koppeln öffnet die App die Kopplungsseite des IServ und bestätigt die Anfrage hier im Browser. Danach erscheint das Gerät in dieser Liste.'
      })
    );
    if (!S.remoteEnabled) {
      listView.appendChild(banner('Die Remote-API ist derzeit deaktiviert. Geräte können erst wieder gekoppelt werden, wenn TfkmanagerRemoteEnabled = 1 gesetzt und iservchk ausgeführt wurde.', 'warning'));
    }
    var errSlot = el('div');
    var listSlot = el('div');
    listView.append(errSlot, listSlot);

    var confirmText = el('p', { class: 'confirm-question' });
    var confirmErrSlot = el('div');
    var confirmView = el('div', {}, confirmText, confirmErrSlot);
    confirmView.hidden = true;
    m.body.append(listView, confirmView);

    var refreshBtn = mkButton('Aktualisieren', {
      cls: 'secondary',
      onclick: function () { return loadDevices(); }
    });
    var footCloseBtn = button('Schließen', 'secondary', function () {
      if (!st.revoking) closeModal();
    });
    var cancelBtn = button('Abbrechen', 'secondary', function () {
      if (st.revoking) return;
      st.view = 'list';
      st.pendingDevice = null;
      st.revokeError = '';
      sync();
    });
    var confirmBtn = mkButton('Gerät widerrufen', {
      cls: 'danger',
      onclick: function () { return confirmRevoke(); }
    });
    var footView = null;

    async function loadDevices() {
      if (st.closed || st.revoking) return;
      var seq = ++st.seq;
      st.loading = true;
      st.error = '';
      sync();
      var res = await api('devices/list', {});
      if (st.closed || seq !== st.seq) return;
      st.loading = false;
      if (res && res.ok) {
        st.devices = Array.isArray(res.devices) ? res.devices.filter(function (d) {
          return d && typeof d === 'object';
        }) : [];
      } else {
        st.error = res && res.error ? String(res.error) : 'Geräte konnten nicht geladen werden.';
      }
      sync();
    }

    async function confirmRevoke() {
      if (st.revoking || !st.pendingDevice) return;
      st.revoking = true;
      st.revokeError = '';
      sync();
      var res = await api('devices/revoke', { id: st.pendingDevice.id });
      if (st.closed) return;
      st.revoking = false;
      if (res && res.ok) {
        var revokedId = st.pendingDevice.id;
        st.pendingDevice = null;
        st.view = 'list';
        if (Array.isArray(st.devices)) {
          st.devices = st.devices.filter(function (d) {
            return !(d && d.id !== null && d.id !== undefined && String(d.id) === revokedId);
          });
        }
        toast('Gerät widerrufen.', 'success');
        sync();
        await loadDevices();
        return;
      }
      st.revokeError = res && res.error ? String(res.error) : 'Gerät konnte nicht widerrufen werden.';
      sync();
    }

    function kvRow(label, value) {
      return el('div', { class: 'kv-row' },
        el('span', { class: 'kv-label', text: label }),
        el('span', { class: 'kv-value', text: value })
      );
    }

    function renderDevice(d) {
      var name = deviceDisplayName(d);
      var id = d && d.id !== null && d.id !== undefined ? String(d.id) : '';
      var lastSeen = d && d.last_seen_at !== null && d.last_seen_at !== undefined && d.last_seen_at !== ''
        ? formatDeviceTime(d.last_seen_at)
        : 'noch nie';
      var revokeBtn = mkButton('Gerät widerrufen', {
        cls: 'danger small',
        onclick: function () {
          if (st.revoking) return;
          st.view = 'confirm';
          st.pendingDevice = { id: id, name: name };
          st.revokeError = '';
          sync();
          try { cancelBtn.focus(); } catch (e) { /* ignore */ }
        }
      });
      if (!id) revokeBtn.disabled = true;
      return el('div', { class: 'device-item' },
        el('div', { class: 'device-head' },
          el('div', { class: 'device-name', text: name }),
          revokeBtn
        ),
        kvRow('Erstellt:', formatDeviceTime(d ? d.created_at : null)),
        kvRow('Zuletzt gesehen:', lastSeen),
        kvRow('Zugang gültig bis:', formatDeviceTime(d ? d.access_expires_at : null))
      );
    }

    function sync() {
      if (st.closed) return;
      listView.hidden = st.view !== 'list';
      confirmView.hidden = st.view !== 'confirm';
      setBanner(errSlot, st.error, 'danger');
      setBanner(confirmErrSlot, st.revokeError, 'danger');
      confirmText.textContent = st.pendingDevice
        ? 'Gerät „' + st.pendingDevice.name + '“ wirklich widerrufen? Die App muss danach neu gekoppelt werden.'
        : '';
      setBtnState(refreshBtn, st.loading, st.loading);
      footCloseBtn.disabled = st.revoking;
      cancelBtn.disabled = st.revoking;
      setBtnState(confirmBtn, st.revoking, st.revoking);
      m.closeBtn.disabled = st.revoking;
      if (footView !== st.view) {
        footView = st.view;
        clear(m.foot);
        if (st.view === 'confirm') m.foot.append(cancelBtn, confirmBtn);
        else m.foot.append(refreshBtn, footCloseBtn);
      }
      clear(listSlot);
      if (st.loading && !st.devices) {
        listSlot.appendChild(el('div', { class: 'empty-state', text: 'Wird geladen…' }));
      } else if (Array.isArray(st.devices)) {
        if (st.devices.length === 0) {
          listSlot.appendChild(el('div', { class: 'empty-state', text: 'Keine gekoppelten Geräte.' }));
        } else {
          var list = el('div', { class: 'device-list' });
          st.devices.forEach(function (d) { list.appendChild(renderDevice(d)); });
          listSlot.appendChild(list);
        }
      }
    }

    sync();
    fire(loadDevices());
  }

  function leaveApp(infoMsg) {
    S.connected = false;
    S.screen = 'login';
    S.entering = false;
    currentView = null;
    S.shell = null;
    S.page = 'inventory';
    stopLeaseAutoTimer();
    stopSyslogAutoTimer();
    stopFirewall(true);
    closeModal(true);
    resetAppData();
    S.login = defaultLogin();
    S.login.username = S.opnsense && S.opnsense.username ? String(S.opnsense.username) : '';
    S.login.info = infoMsg || '';
    renderLogin();
  }

  function resetTransientLoading() {
    stopLeaseAutoTimer();
    stopSyslogAutoTimer();
    if (S.leases) {
      S.leases.seq = (S.leases.seq || 0) + 1;
      S.leases.loading = false;
      S.leases.pending = null;
    }
    if (S.inv && S.inv.books) {
      for (var bi = 0; bi < S.inv.books.length; bi++) {
        var b = S.inv.books[bi];
        if (!b) continue;
        b.seq = (b.seq || 0) + 1;
        b.prepareSeq = (b.prepareSeq || 0) + 1;
        b.loading = false;
        b.preparing = false;
        b.pendingSource = null;
        b.pendingKind = '';
      }
    }
    if (S.services) {
      S.services.seq = (S.services.seq || 0) + 1;
      S.services.loading = false;
      S.services.actionBusy = false;
    }
    if (S.syslog) {
      var sl = S.syslog;
      if (sl.debounceTimer) { clearTimeout(sl.debounceTimer); sl.debounceTimer = null; }
      sl.seq = (sl.seq || 0) + 1;
      sl.loading = false;
      if (sl.probing) {
        sl.probeGen = (sl.probeGen || 0) + 1;
        sl.probing = false;
        sl.probed = false;
        sl.probe = MON_LOGS.map(function () { return null; });
      }
    }
    if (S.activity) {
      S.activity.seq = (S.activity.seq || 0) + 1;
      S.activity.loading = false;
    }
    if (S.history) {
      S.history.seq = (S.history.seq || 0) + 1;
      S.history.loading = false;
    }
    if (S.updates) {
      S.updates.seq = (S.updates.seq || 0) + 1;
      S.updates.loading = false;
    }
    S.statusBusy = false;
    S.statusBusyAction = '';
  }

  function resetAppData() {
    S.leases = freshLeases();
    S.inv = freshInventory();
    S.firewall = freshFirewall();
    S.services = freshServices();
    S.syslog = freshSyslog();
    S.activity = freshActivity();
    S.history = freshHistory();
    S.updates = freshUpdates();
    S.statusBusy = false;
    S.statusBusyAction = '';
  }

  // ---------------------------------------------------------------------------
  // Routing / views
  // ---------------------------------------------------------------------------

  function viewCall(method) {
    if (!currentView || typeof currentView[method] !== 'function') return;
    var args = Array.prototype.slice.call(arguments, 1);
    try { currentView[method].apply(currentView, args); } catch (e) { reportError(e); }
  }

  function navigate(id) {
    if (!S.connected || !S.shell) return;
    var meta = null;
    for (var i = 0; i < PAGES.length; i++) if (PAGES[i].id === id) meta = PAGES[i];
    if (!meta) { meta = PAGES[0]; id = meta.id; }
    if (currentView) {
      if (typeof currentView.onLeave === 'function') {
        try { currentView.onLeave(); } catch (e) { reportError(e); }
      }
      currentView = null;
    }
    stopLeaseAutoTimer();
    stopSyslogAutoTimer();
    if (S.page === 'firewall' && id !== 'firewall') stopFirewall(true);
    closeModal(true);
    S.page = id;
    var nb = S.shell.navButtons;
    Object.keys(nb).forEach(function (k) {
      var b = nb[k];
      b.classList.toggle('active', k === id);
      if (k === id) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    });
    var root = S.shell.pageRoot;
    clear(root);
    var actions = el('div', { class: 'page-actions' });
    var head = el('div', { class: 'page-head' },
      el('div', { class: 'page-head-text' },
        el('h1', { class: 'page-title', text: meta.title }),
        el('p', { class: 'page-desc', text: meta.desc })
      ),
      actions
    );
    var content = el('div', { class: 'page-content' });
    root.append(head, content);
    var view = VIEWS[id].mount(content, actions) || {};
    view.id = id;
    view.root = root;
    view.content = content;
    view.actions = actions;
    currentView = view;
    if (typeof view.onEnter === 'function') {
      try { view.onEnter(); } catch (e) { reportError(e); }
    }
    root.scrollTop = 0;
  }

  // ---------------------------------------------------------------------------
  // Modal infrastructure
  // ---------------------------------------------------------------------------

  function openModal(opts) {
    opts = opts || {};
    if (S.activeModal) closeModal(true);
    var overlay = el('div', { class: 'modal-overlay' });
    var titleId = 'modal-title-' + (++modalSeq);
    var box = el('div', {
      class: 'modal' + (opts.className ? ' ' + opts.className : ''),
      role: 'dialog',
      'aria-modal': 'true',
      'aria-labelledby': titleId
    });
    var titleEl = el('h2', { class: 'modal-title', id: titleId, text: opts.title || '' });
    var closeBtn = el('button', {
      type: 'button', class: 'btn ghost icon-btn modal-x',
      'aria-label': 'Schließen', title: 'Schließen', text: '×'
    });
    var head = el('div', { class: 'modal-head' }, titleEl, closeBtn);
    var body = el('div', { class: 'modal-body' });
    var foot = el('div', { class: 'modal-foot' });
    box.append(head, body, foot);
    overlay.appendChild(box);
    document.body.appendChild(overlay);
    var m = {
      overlay: overlay, box: box, head: head, titleEl: titleEl, body: body, foot: foot,
      closeBtn: closeBtn, closed: false,
      canClose: opts.canClose || function () { return true; },
      onClose: opts.onClose || null
    };
    S.activeModal = m;
    overlay.addEventListener('mousedown', function (e) {
      if (e.target === overlay) {
        if (m.canClose()) closeModal();
      }
    });
    closeBtn.addEventListener('click', function () {
      if (m.canClose()) closeModal();
    });
    setTimeout(function () {
      if (m.closed) return;
      var target = body.querySelector('input:not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled])') ||
        box.querySelector('button:not([disabled])');
      if (target) { try { target.focus(); } catch (e) { /* ignore */ } }
    }, 0);
    return m;
  }

  function closeModal(force) {
    var m = S.activeModal;
    if (!m) return;
    if (!force && m.canClose && !m.canClose()) return;
    S.activeModal = null;
    if (m.overlay && m.overlay.parentNode) m.overlay.parentNode.removeChild(m.overlay);
    m.closed = true;
    if (m.onClose) {
      try { m.onClose(!!force); } catch (e) { reportError(e); }
    }
  }

  // ---------------------------------------------------------------------------
  // Leases / pools shared
  // ---------------------------------------------------------------------------

  function ensurePoolEdit() {
    var vl = vlans();
    if (!S.leases.poolEdit || S.leases.poolEdit.length !== vl.length) {
      S.leases.poolEdit = vl.map(function () { return { start: '', end: '' }; });
      S.leases.poolEditDirty = false;
      syncPoolEditFromPools();
    }
  }

  function syncPoolEditFromPools() {
    var vl = vlans();
    if (S.leases.poolEditDirty && S.leases.poolEdit && S.leases.poolEdit.length === vl.length) return;
    S.leases.poolEdit = vl.map(function (v, i) {
      var it = poolItemForVlan(i);
      return {
        start: it && it.start !== null && it.start !== undefined ? String(it.start) : '',
        end: it && it.end !== null && it.end !== undefined ? String(it.end) : ''
      };
    });
    S.leases.poolEditDirty = false;
  }

  function renderPoolUsage(container) {
    clear(container);
    var pools = S.leases.pools;
    var items = pools && Array.isArray(pools.items) ? pools.items : [];
    var any = false;
    items.forEach(function (item, idx) {
      if (!item || !item.usage) return;
      any = true;
      var u = item.usage;
      var level = levelOfUsage(u);
      var pct = usagePercent(u);
      var label = item.label || vlanLabel(item.index !== null && item.index !== undefined ? item.index : idx);
      var block = el('div', { class: 'pool-item' });
      block.appendChild(el('div', { class: 'pool-head' },
        el('strong', { class: 'pool-label', text: label }),
        el('span', {
          class: 'pool-count text-' + (level === 'success' ? 'success' : (level === 'warning' ? 'warning' : 'danger')),
          text: (u.used !== null && u.used !== undefined ? u.used : 0) + ' von ' + (u.capacity !== null && u.capacity !== undefined ? u.capacity : 0) +
            ' Adressen belegt (' + pct + ' %)'
        })
      ));
      var bar = el('div', {
        class: 'progress', role: 'progressbar',
        'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(Math.max(0, Math.min(100, pct))),
        'aria-label': label + ' Auslastung'
      });
      var fill = el('div', { class: 'progress-bar bar-' + level });
      fill.style.width = Math.max(0, Math.min(100, pct)) + '%';
      bar.appendChild(fill);
      var cap = Number(u.capacity) || 0;
      var used = Number(u.used) || 0;
      var free = Math.max(0, cap - used);
      block.appendChild(bar);
      block.appendChild(el('div', {
        class: 'pool-sub muted',
        text: (u.statics !== null && u.statics !== undefined ? u.statics : 0) + ' statisch · ' +
          (u.dynamic !== null && u.dynamic !== undefined ? u.dynamic : 0) + ' dynamisch · ' +
          free + ' frei · Bereich ' + (item.start || '') + ' – ' + (item.end || '')
      }));
      if (Number(u.clashes) > 0) {
        block.appendChild(el('div', {
          class: 'pool-warn',
          text: u.clashes + ' reservierte Adressen werden dynamisch an andere Geräte vergeben.'
        }));
      }
      if (Number(item.peak) > 0) {
        block.appendChild(el('div', {
          class: 'pool-peak',
          text: 'Höchststand: ' + item.peak + ' von ' + (u.capacity !== null && u.capacity !== undefined ? u.capacity : 0) +
            ' am ' + (item.peak_at ? item.peak_at : '?')
        }));
      }
      container.appendChild(block);
    });
    if (!any) {
      container.appendChild(el('p', {
        class: 'muted empty-inline',
        text: 'Unten einen Adressbereich eintragen und Leases aktualisieren, um die Auslastung zu sehen.'
      }));
    } else if (pools && pools.since) {
      container.appendChild(el('p', {
        class: 'muted small note',
        text: 'Höchststände umfassen die Zeitpunkte, zu denen diese App seit ' + pools.since + ' Leases aktualisiert hat.'
      }));
    }
    if (pools && pools.message) {
      container.appendChild(el('p', { class: 'muted small note', text: String(pools.message) }));
    }
  }

  function renderPoolsCard(container) {
    var card = el('section', { class: 'card pools-card' });
    card.appendChild(el('div', { class: 'card-head' },
      el('h2', { class: 'card-title', text: 'Auslastung der Adressbereiche' })
    ));
    var errorSlot = el('div');
    var usageEl = el('div', { class: 'pool-usage' });
    var exportBtn = mkButton('Auslastungsverlauf exportieren…', { cls: 'secondary' });
    var actions = el('div', { class: 'pool-actions' }, exportBtn);
    var details = el('details', { class: 'pool-ranges' });
    if (S.leases.poolDetailsOpen) details.open = true;
    details.addEventListener('toggle', function () { S.leases.poolDetailsOpen = details.open; });
    details.appendChild(el('summary', { text: 'Adressbereiche' }));
    var rangesGrid = el('div', { class: 'ranges-grid' });
    details.appendChild(rangesGrid);
    var saveBtn = mkButton('Bereiche speichern', { cls: 'primary' });
    details.appendChild(el('div', { class: 'pool-save-row' },
      saveBtn,
      el('span', { class: 'muted small', text: '* für die Auslastungsstatistik erforderlich' })
    ));
    card.append(errorSlot, usageEl, actions, details);

    var busy = { save: false, export: false, detect: {} };
    var msg = '';
    var inputs = [];
    var detectBtns = [];

    function sync() {
      ensurePoolEdit();
      setBanner(errorSlot, msg, 'danger');
      setBtnState(exportBtn, false, busy.export);
      setBtnState(saveBtn, false, busy.save);
      var edit = S.leases.poolEdit || [];
      inputs.forEach(function (inp, i) {
        var cur = edit[i] || { start: '', end: '' };
        if (inp.start.value !== String(cur.start || '')) inp.start.value = String(cur.start || '');
        if (inp.end.value !== String(cur.end || '')) inp.end.value = String(cur.end || '');
        inp.row.hidden = !vlanAvailable(vlans()[i]);
        inp.start.disabled = busy.save;
        inp.end.disabled = busy.save;
      });
      detectBtns.forEach(function (b, i) {
        setBtnState(b, busy.save, !!busy.detect[i]);
      });
      renderPoolUsage(usageEl);
    }

    async function doExport() {
      if (busy.export) return;
      busy.export = true;
      msg = '';
      sync();
      var res = await api('pools/usage_csv', {});
      busy.export = false;
      if (res.ok) {
        try {
          downloadFile('usage-history.csv', res.csv !== null && res.csv !== undefined ? String(res.csv) : '', 'text/csv;charset=utf-8');
          toast('Auslastungsverlauf exportiert.', 'success');
        } catch (e) {
          msg = 'Export fehlgeschlagen: ' + (e && e.message ? e.message : String(e));
        }
      } else if (S.connected) {
        msg = res.error || 'Export fehlgeschlagen.';
        toast(msg, 'error');
      }
      sync();
    }

    async function doDetect(i) {
      if (busy.detect[i] || busy.save) return;
      busy.detect[i] = true;
      msg = '';
      sync();
      var vlan = vlans()[i];
      if (!vlan) { busy.detect[i] = false; sync(); return; }
      var res = await api('pools/detect', { iface: vlan.iface });
      busy.detect[i] = false;
      if (res.ok) {
        ensurePoolEdit();
        S.leases.poolEdit[i] = {
          start: res.start !== null && res.start !== undefined ? String(res.start) : '',
          end: res.end !== null && res.end !== undefined ? String(res.end) : ''
        };
        S.leases.poolEditDirty = true;
        toast('Bereich erkannt: ' + S.leases.poolEdit[i].start + ' – ' + S.leases.poolEdit[i].end + ' (' + vlan.label + ')', 'success');
      } else if (S.connected) {
        msg = res.error || 'Bereich konnte nicht erkannt werden.';
        toast(msg, 'error');
      }
      sync();
    }

    async function doSave() {
      if (busy.save) return;
      busy.save = true;
      msg = '';
      sync();
      ensurePoolEdit();
      var ranges = vlans().map(function (v, i) {
        var cur = S.leases.poolEdit[i] || { start: '', end: '' };
        return { start: String(cur.start || '').trim(), end: String(cur.end || '').trim() };
      });
      var res = await api('pools/save', { ranges: ranges });
      busy.save = false;
      if (res.ok) {
        if (res.pools) S.leases.pools = res.pools;
        S.leases.poolEdit = ranges.map(function (r) { return { start: r.start, end: r.end }; });
        S.leases.poolEditDirty = false;
        if (res.pools && Array.isArray(res.pools.items)) syncPoolEditFromPools();
        toast('Bereiche gespeichert. Leases aktualisieren, um die Auslastung neu zu berechnen.', 'success');
        updateStatusBar();
        sync();
        await refreshLeases();
      } else if (S.connected) {
        msg = res.error || 'Bereiche konnten nicht gespeichert werden.';
      }
      sync();
    }

    exportBtn.addEventListener('click', guard(doExport));
    saveBtn.addEventListener('click', guard(doSave));

    var vl = vlans();
    vl.forEach(function (v, i) {
      var startInp = el('input', {
        class: 'input mono', type: 'text', placeholder: '10.0.0.10', autocomplete: 'off', spellcheck: 'false',
        'aria-label': 'Startadresse ' + v.label
      });
      var endInp = el('input', {
        class: 'input mono', type: 'text', placeholder: '10.0.0.250', autocomplete: 'off', spellcheck: 'false',
        'aria-label': 'Endadresse ' + v.label
      });
      startInp.addEventListener('input', function () {
        ensurePoolEdit();
        S.leases.poolEdit[i].start = startInp.value;
        S.leases.poolEditDirty = true;
      });
      endInp.addEventListener('input', function () {
        ensurePoolEdit();
        S.leases.poolEdit[i].end = endInp.value;
        S.leases.poolEditDirty = true;
      });
            var db = mkButton('Vom TFK Router erkennen', { cls: 'secondary small' });
      db.addEventListener('click', guard(function () { return doDetect(i); }));
      detectBtns.push(db);
      var row = el('div', { class: 'range-row' },
        el('span', { class: 'range-label', text: v.label + (i < 2 ? ' *' : '') }),
        el('div', { class: 'range-inputs' },
          startInp,
          el('span', { class: 'range-sep', text: '–' }),
          endInp
        ),
        db
      );
      inputs.push({ start: startInp, end: endInp, row: row });
      rangesGrid.appendChild(row);
    });

    container.appendChild(card);
    sync();
    return { el: card, sync: sync };
  }

  async function refreshLeases() {
    if (S.leases.pending) return S.leases.pending;
    var lz = S.leases;
    var seq = ++lz.seq;
    lz.loading = true;
    lz.error = '';
    updateStatusBar();
    if (S.connected) viewCall('onLeasesUpdated');
    var p = (async function () {
      var res = await api('leases/refresh', {});
      if (seq !== lz.seq || S.leases !== lz) return res;
      lz.loading = false;
      lz.pending = null;
      if (res.ok) {
        applyConfig(res.config);
        lz.snapshot = res.snapshot && typeof res.snapshot === 'object' ? res.snapshot : { managed: [], other: [] };
        lz.dynamic = Array.isArray(res.dynamic) ? res.dynamic : [];
        if (res.pools) lz.pools = res.pools;
        lz.loaded = true;
        lz.lastLoadedAt = Date.now();
        lz.error = '';
        if (!lz.poolEdit) ensurePoolEdit();
        else syncPoolEditFromPools();
      } else if (S.connected) {
        lz.error = res.error || 'Leases konnten nicht aktualisiert werden.';
      }
      updateStatusBar();
      if (S.connected) viewCall('onLeasesUpdated');
      return res;
    })();
    lz.pending = p;
    return p;
  }

  function startLeaseAutoTimer() {
    stopLeaseAutoTimer();
    if (!S.leases.autoRefresh) return;
    S.leases.autoTimer = setInterval(function () {
      if (!S.connected || S.page !== 'leases') return;
      if (document.hidden) return;
      if (S.leases.loading || S.leases.pending) return;
      if (S.activeModal) return;
      if (S.leases.autoTimer && S.leases.autoTimer !== null) {
        fire(refreshLeases());
      }
    }, LEASES_AUTO_MS);
  }

  function stopLeaseAutoTimer() {
    if (S.leases && S.leases.autoTimer) {
      clearInterval(S.leases.autoTimer);
      S.leases.autoTimer = null;
    }
  }

  // ---------------------------------------------------------------------------
  // Inventory sync page
  // ---------------------------------------------------------------------------

  function bookFor(i) {
    if (!S.inv.books[i]) S.inv.books[i] = freshBook();
    return S.inv.books[i];
  }

  function compareBody(network, source) {
    var body = { network: network, iface: vlanIface(network), source: source.source };
    if (source.source === 'csv') {
      if (source.text_b64 !== null && source.text_b64 !== undefined) body.text_b64 = String(source.text_b64);
      else body.text = source.text !== null && source.text !== undefined ? String(source.text) : '';
      body.label = source.label !== null && source.label !== undefined ? String(source.label) : 'CSV';
    }
    return body;
  }

  function invSyncIfActive() {
    if (currentView && currentView.id === 'inventory' && typeof currentView.sync === 'function') currentView.sync();
  }

  async function runCompare(network, source, opts) {
    opts = opts || {};
    var book = bookFor(network);
    var seq = ++book.seq;
    book.loading = true;
    book.error = '';
    book.pendingSource = source;
    book.pendingKind = opts.kind || '';
    invSyncIfActive();
    var res = await api('inventory/compare', compareBody(network, source));
    if (seq !== book.seq) return res;
    book.loading = false;
    book.pendingSource = null;
    book.pendingKind = '';
    if (!res.ok) {
      if (S.connected) {
        book.error = res.error || 'Abgleich fehlgeschlagen.';
        if (res.stale) book.result = null;
      }
      invSyncIfActive();
      return res;
    }
    book.source = source;
    book.result = res;
    if (opts.resetAck) book.acknowledged = false;
    book.error = '';
    invSyncIfActive();
    return res;
  }

  async function refreshExistingReservations(network) {
    var book = bookFor(network);
    if (book.loading) return;
    if (book.source) {
      var r = await runCompare(network, book.source, { resetAck: false, kind: 'refresh' });
      if (r && r.ok && S.connected) {
        await refreshLeases();
      }
    } else {
      book.error = '';
      invSyncIfActive();
      var res = await refreshLeases();
      if (!S.connected) return;
      if (res && !res.ok) {
        book.error = res.error || S.leases.error || 'Leases konnten nicht aktualisiert werden.';
      }
      invSyncIfActive();
    }
  }

  function inventoryVisibleRows(book) {
    var entries = book.result && Array.isArray(book.result.entries) ? book.result.entries : [];
    var needle = String(S.inv.query || '').trim().toLowerCase();
    var rows = [];
    for (var i = 0; i < entries.length; i++) {
      var entry = entries[i];
      if (!entry || !entry.lease) continue;
      if (S.inv.filterStatus && entry.status !== S.inv.filterStatus) continue;
      if (needle) {
        var hay = [leaseLabel(entry.lease), entry.lease.name || '', leaseIp(entry.lease), leaseMac(entry.lease)].join(' ').toLowerCase();
        if (hay.indexOf(needle) === -1) continue;
      }
      rows.push({ entry: entry, idx: i });
    }
    rows.sort(function (a, b) {
      var c = compareIpAsc(leaseIp(a.entry.lease), leaseIp(b.entry.lease));
      if (c === 0) return a.idx - b.idx;
      return S.inv.descending ? -c : c;
    });
    return rows;
  }

  function openLeaseDetailsModal(entry) {
    var body = el('div', { class: 'detail-block' });
    body.appendChild(el('div', { class: 'detail-head' }, statusBadge(entry.status, entry.status_label)));
    body.appendChild(el('div', { class: 'lease-line' },
      el('strong', { text: leaseLabel(entry.lease) }),
      el('div', { class: 'mono', text: leaseIp(entry.lease) + '   ' + leaseMac(entry.lease) })
    ));
    var matches = Array.isArray(entry.matches) ? entry.matches : [];
    if (matches.length) {
      body.appendChild(el('hr', { class: 'sep' }));
      body.appendChild(el('div', { class: 'label-muted', text: 'Passende Einträge im bestehenden Export' }));
      matches.forEach(function (m) {
        body.appendChild(el('div', { class: 'lease-line' },
          el('strong', { text: leaseLabel(m) }),
          el('div', { class: 'mono', text: leaseIp(m) + '   ' + leaseMac(m) })
        ));
      });
    }
    var m = openModal({ title: 'Lease-Details' });
    m.body.appendChild(body);
    m.foot.appendChild(button('Schließen', 'secondary', function () { closeModal(); }));
  }

  function openPasteModal(network) {
    var m = openModal({ title: 'Eingehendes Inventar einfügen' });
    m.body.appendChild(el('p', {
      class: 'hint',
      text: 'Semikolon-getrennte CSV mit den Spalten Name, IP und MAC.'
    }));
    var ta = el('textarea', {
      class: 'input full mono', rows: '12', spellcheck: 'false',
      'aria-label': 'CSV-Zeilen', placeholder: 'Name;IP;MAC'
    });
    ta.style.width = '100%';
    ta.style.minHeight = '220px';
    m.body.appendChild(ta);
    var cancelBtn = button('Abbrechen', 'secondary', function () { closeModal(); });
    var importBtn = mkButton('Zeilen importieren', { cls: 'primary' });
    importBtn.addEventListener('click', guard(function () {
      var text = ta.value;
      closeModal(true);
      fire(runCompare(network, { source: 'csv', text: text, label: 'Eingefügt' }, { resetAck: true, kind: 'paste' }));
    }));
    m.foot.append(cancelBtn, importBtn);
    setTimeout(function () { try { ta.focus(); } catch (e) { /* ignore */ } }, 0);
  }

  async function importCsvFile(network, file) {
    var buf;
    try {
      buf = await file.arrayBuffer();
    } catch (e) {
      toast('Datei konnte nicht gelesen werden: ' + (e && e.message ? e.message : String(e)), 'error');
      return;
    }
    var b64;
    try {
      b64 = arrayBufferToBase64(buf);
    } catch (e) {
      toast('Datei konnte nicht gelesen werden: ' + (e && e.message ? e.message : String(e)), 'error');
      return;
    }
    await runCompare(network, { source: 'csv', text_b64: b64, label: file.name }, { resetAck: true, kind: 'file' });
  }

  async function prepareBatch(network) {
    var book = bookFor(network);
    if (book.preparing || !book.source || book.loading) return;
    var pseq = ++book.prepareSeq;
    book.preparing = true;
    book.error = '';
    invSyncIfActive();
    var res = await api('batch/prepare', compareBody(network, book.source));
    if (pseq !== book.prepareSeq) return res;
    book.preparing = false;
    if (!res.ok) {
      if (S.connected) book.error = res.error || 'Änderungen konnten nicht vorbereitet werden.';
      invSyncIfActive();
      return res;
    }
    invSyncIfActive();
    var choices = Array.isArray(res.choices) ? res.choices : [];
    if (choices.length === 0) {
      toast('Keine Änderungen nötig.', 'info');
      return res;
    }
    openBatchModal(res, network, book.source);
    return res;
  }

  function exportInventoryReview(book) {
    var rows = inventoryVisibleRows(book);
    var out = csvText(['Name', 'IP', 'MAC', 'Status'], rows.map(function (r) {
      var e = r.entry;
      var st = e.status_label || (STATUS_META[e.status] ? STATUS_META[e.status].label : e.status || '');
      return [e.lease.name || '', leaseIp(e.lease), leaseMac(e.lease), st];
    }));
    downloadFile('lease-review.csv', out, 'text/csv;charset=utf-8');
  }

  // ---------------------------------------------------------------------------
  // Batch review modal
  // ---------------------------------------------------------------------------

  function batchLocked(st) {
    return !!(st.looping || st.applying || st.cancelBusy || st.loopDone);
  }

  function selectedChoiceIds(st) {
    var ids = [];
    st.choices.forEach(function (c) { if (c.selected) ids.push(c.id); });
    return ids;
  }

  function appendBatchLines(st, lines) {
    if (!Array.isArray(lines)) return;
    if (!Array.isArray(st.logLines)) st.logLines = [];
    for (var i = 0; i < lines.length; i++) st.logLines.push(String(lines[i]));
  }

  function invalidateBatch(st) {
    if (batchLocked(st)) return;
    st.confirmed = false;
    st.error = '';
    st.reportLines = null;
    st.reportTotal = 0;
  }

  async function afterBatchClose(st) {
    if (!S.connected) return;
    await refreshLeases();
    if (!S.connected) return;
    var book = bookFor(st.network);
    book.result = null;
    book.error = '';
    invSyncIfActive();
    if (book.source) {
      await runCompare(st.network, book.source, { resetAck: false, kind: 'refresh' });
    }
  }

  function openBatchModal(prep, network, source) {
    var st = {
      network: network,
      label: prep.label || vlanLabel(network),
      source: source,
      choices: (Array.isArray(prep.choices) ? prep.choices : []).map(function (c) {
        return Object.assign({}, c, {
          blockers: Array.isArray(c.blockers) ? c.blockers : [],
          selected: !!c.selected
        });
      }),
      dryRun: true, confirmed: false, error: '',
      applying: false, applyMode: null, looping: false, loopDone: false,
      cancelRequested: false, cancelBusy: false,
      writesHappened: false, cancelled: false, needsRefresh: false,
      total: 0, doneSteps: 0, progressText: '',
      reportLines: null, reportTotal: 0, logLines: null,
      liveStarted: false,
      modal: null, closed: false
    };
    var m = openModal({
      title: 'Statische Änderungen prüfen · ' + st.label,
      canClose: function () { return !(st.looping || st.applying || st.cancelBusy); },
      onClose: function () {
        st.closed = true;
        if (st.writesHappened || st.cancelled || st.needsRefresh) {
          fire(afterBatchClose(st));
        }
      }
    });
    st.modal = m;
    m.box.classList.add('batch-modal');

    var errorSlot = el('div');
    var selectArea = el('div', { class: 'select-groups' });
    var groupBtns = {};
    var batchVerbs = ['add', 'update', 'delete', 'iserv_add'].filter(function (verb) {
      return st.choices.some(function (c) { return c.verb === verb; });
    });
    batchVerbs.forEach(function (verb) {
      var allBtn = mkButton('Alle auswählen: ' + VERBS[verb], { cls: 'secondary small' });
      var noneBtn = mkButton('Abwählen: ' + VERBS[verb], { cls: 'secondary small' });
      allBtn.addEventListener('click', guard(function () { setGroupSelection(verb, true); }));
      noneBtn.addEventListener('click', guard(function () { setGroupSelection(verb, false); }));
      groupBtns[verb] = { all: allBtn, none: noneBtn };
      selectArea.appendChild(el('div', { class: 'select-group' },
        el('span', { class: 'select-group-label', text: VERBS[verb] }),
        allBtn, noneBtn
      ));
    });

    var choiceList = el('div', { class: 'choice-list' });
    var choiceRefs = st.choices.map(function (c) {
      var cb = el('input', { type: 'checkbox' });
      cb.checked = !!c.selected;
      var blockerIds = [];
      cb.addEventListener('change', function () {
        if (batchLocked(st)) { cb.checked = !!c.selected; return; }
        c.selected = cb.checked;
        invalidateBatch(st);
        syncBatch();
      });
      var lbl = el('label', { class: 'check choice-check' },
        cb,
        el('span', { class: 'choice-desc', text: c.description || ((VERBS[c.verb] || c.verb || '') + ' ' + leaseLabel(c.lease)) })
      );
      var row = el('div', { class: 'choice-row' }, lbl);
      c.blockers.forEach(function (b, bi) {
        var bid = 'batch-blocker-' + c.id + '-' + bi;
        blockerIds.push(bid);
        row.appendChild(el('div', {
          class: 'blocker-line', id: bid,
          text: 'Diese Aktualisierung löscht außerdem ' + leaseLabel(b) + ' · ' + leaseIp(b) + ' · ' + leaseMac(b)
        }));
      });
      if (c.blockers.length) cb.setAttribute('aria-describedby', blockerIds.join(' '));
      choiceList.appendChild(row);
      return { choice: c, cb: cb };
    });

    var dryCb = el('input', { type: 'checkbox' });
    dryCb.checked = true;
    dryCb.addEventListener('change', function () {
      if (batchLocked(st)) { dryCb.checked = st.dryRun; return; }
      st.dryRun = dryCb.checked;
      if (!st.dryRun) st.confirmed = false;
      st.error = '';
      syncBatch();
    });
    var dryLabel = el('label', { class: 'check' }, dryCb, el('span', { text: 'Probelauf' }));

    var targetLine = el('div', { class: 'target-destination' });
    var confirmCb = el('input', { type: 'checkbox' });
    confirmCb.addEventListener('change', function () {
      if (batchLocked(st)) { confirmCb.checked = st.confirmed; return; }
      st.confirmed = confirmCb.checked;
      st.error = '';
      syncBatch();
    });
    var confirmLabel = el('label', { class: 'check' }, confirmCb, el('span', { text: 'Ich bestätige die ausgewählten Änderungen' }));
    var confirmWrap = el('div', { class: 'confirm-wrap' }, targetLine, confirmLabel);

    var reportSlot = el('div', { class: 'report-slot' });

    var cancelBtn = mkButton('Restliche abbrechen', { cls: 'secondary' });
    cancelBtn.hidden = true;
    var closeBtn = button('Schließen', 'secondary', function () { closeModal(); });
    var primaryBtn = mkButton('Vorschau ausführen', { cls: 'primary' });
    primaryBtn.addEventListener('click', guard(function () {
      if (st.dryRun) return runDry(st);
      return runLive(st);
    }));

    m.body.append(errorSlot, selectArea, choiceList,
      el('div', { class: 'batch-options' }, dryLabel, confirmWrap),
      reportSlot
    );
    var footLeft = el('div', { class: 'foot-left' }, cancelBtn);
    var footRight = el('div', { class: 'foot-right' }, closeBtn, primaryBtn);
    m.foot.classList.add('split');
    m.foot.append(footLeft, footRight);

    function setGroupSelection(verb, sel) {
      if (batchLocked(st)) return;
      var changed = false;
      st.choices.forEach(function (c) {
        if (c.verb === verb && c.blockers.length === 0 && !!c.selected !== sel) {
          c.selected = sel;
          changed = true;
        }
      });
      if (!changed) return;
      invalidateBatch(st);
      syncBatch();
    }

    function syncBatch() {
      if (st.closed) return;
      var locked = batchLocked(st);
      setBanner(errorSlot, st.error, 'danger');
      choiceRefs.forEach(function (ref) {
        ref.cb.checked = !!ref.choice.selected;
        ref.cb.disabled = locked;
      });
      batchVerbs.forEach(function (verb) {
        var count = 0;
        st.choices.forEach(function (c) {
          if (c.verb === verb && c.blockers.length === 0) count++;
        });
        var g = groupBtns[verb];
        setBtnState(g.all, count === 0 || locked, false);
        setBtnState(g.none, count === 0 || locked, false);
      });
      dryCb.checked = st.dryRun;
      dryCb.disabled = locked;
      confirmCb.checked = st.confirmed;
      confirmCb.disabled = locked;
      confirmWrap.hidden = st.dryRun;
      var hasIservChoice = st.choices.some(function (c) { return c.verb === 'iserv_add'; });
      targetLine.textContent = 'Ziel: ' + (S.config.opnsense_url || '') + (hasIservChoice ? ' / IServ' : '') + ' · ' + st.label;

      var selectedCount = selectedChoiceIds(st).length;
      var primaryLabel = st.dryRun ? 'Vorschau ausführen' : 'Ausgewählte Änderungen anwenden';
      setBtnLabel(primaryBtn, primaryLabel);
      primaryBtn.classList.toggle('primary', st.dryRun);
      primaryBtn.classList.toggle('danger', !st.dryRun);
      var canRun = selectedCount > 0 && (st.dryRun || st.confirmed) && !locked;
      setBtnState(primaryBtn, !canRun, st.applying);
      var closeDisabled = st.looping || st.applying || st.cancelBusy;
      setBtnState(closeBtn, closeDisabled, false);
      m.closeBtn.disabled = closeDisabled;

      var showCancel = !st.loopDone && (st.liveStarted || (st.applying && st.applyMode === 'live'));
      cancelBtn.hidden = !showCancel;
      setBtnState(cancelBtn, st.cancelRequested, st.cancelBusy);

      clear(reportSlot);
      if (st.reportLines !== null) {
        var box = el('div', { class: 'report-box', tabindex: '0', 'aria-label': 'Probelauf-Ergebnis' });
        box.appendChild(el('div', {
          class: 'report-header',
          text: 'Probelauf · ' + st.label + ' · ' + st.reportTotal + ' geplante Änderungen'
        }));
        st.reportLines.forEach(function (line) {
          box.appendChild(el('div', { class: 'report-line', text: line }));
        });
        reportSlot.appendChild(box);
      }
      if (st.logLines !== null) {
        var lbox = el('div', { class: 'report-box', tabindex: '0', 'aria-label': 'Ergebnisse der Änderungen' });
        lbox.appendChild(el('div', { class: 'report-header', text: 'Ergebnisse · ' + st.label }));
        if (st.progressText) {
          lbox.appendChild(el('div', {
            class: 'report-progress',
            text: st.progressText + (st.cancelBusy ? ' · Abbrechen…' : '')
          }));
        }
        if (!st.logLines.length && st.looping) {
          lbox.appendChild(el('div', { class: 'muted', text: 'Warte auf Ergebnisse…' }));
        }
        st.logLines.forEach(function (line) {
          lbox.appendChild(el('div', { class: 'report-line', text: line }));
        });
        reportSlot.appendChild(lbox);
      }
    }

    async function runDry() {
      if (batchLocked(st)) return;
      st.error = '';
      st.reportLines = null;
      st.reportTotal = 0;
      st.logLines = null;
      st.progressText = '';
      st.cancelRequested = false;
      st.cancelBusy = false;
      st.applying = true;
      st.applyMode = 'dry';
      syncBatch();
      var res = await api('batch/apply', { selected: selectedChoiceIds(st), dry_run: true });
      if (st.closed) { st.applying = false; st.applyMode = null; return; }
      st.applying = false;
      st.applyMode = null;
      if (!res.ok) {
        if (S.connected) {
          st.error = res.error || 'Probelauf fehlgeschlagen.';
          if (res.stale) st.needsRefresh = true;
        }
        syncBatch();
        return;
      }
      st.reportLines = Array.isArray(res.lines) ? res.lines.map(function (l) { return String(l); }) : [];
      st.reportTotal = res.total !== null && res.total !== undefined ? Number(res.total) : st.reportLines.length;
      syncBatch();
    }

    async function runLive() {
      if (batchLocked(st)) return;
      if (!st.confirmed) return;
      var ids = selectedChoiceIds(st);
      st.error = '';
      st.reportLines = null;
      st.reportTotal = 0;
      st.logLines = [];
      st.progressText = '';
      st.applying = true;
      st.applyMode = 'live';
      st.doneSteps = 0;
      st.total = 0;
      st.liveStarted = false;
      st.cancelRequested = false;
      st.cancelBusy = false;
      syncBatch();
      var res = await api('batch/apply', { selected: ids, dry_run: false });
      if (st.closed) { st.applying = false; st.applyMode = null; return; }
      if (!res.ok) {
        st.applying = false;
        st.applyMode = null;
        if (S.connected) {
          st.error = res.error || 'Anwenden fehlgeschlagen.';
          if (res.stale) st.needsRefresh = true;
        }
        syncBatch();
        return;
      }
      st.applying = false;
      st.applyMode = null;
      st.total = res.total !== null && res.total !== undefined && Number(res.total) > 0 ? Number(res.total) : (ids.length || 1);
      st.liveStarted = true;
      st.looping = true;
      st.writesHappened = true;
      st.loopDone = false;
      st.doneSteps = 0;
      syncBatch();
      while (true) {
        if (st.closed || !S.connected) {
          st.looping = false;
          st.loopDone = true;
          st.liveStarted = false;
          return;
        }
        if (st.cancelRequested) {
          st.cancelBusy = true;
          syncBatch();
          var cr = await api('batch/cancel', {});
          st.cancelBusy = false;
          if (st.closed || !S.connected) {
            st.looping = false;
            st.loopDone = true;
            return;
          }
          if (cr.ok) {
            appendBatchLines(st, cr.lines);
            st.cancelled = true;
            st.writesHappened = true;
          } else {
            st.error = cr.error || 'Abbrechen fehlgeschlagen.';
            st.needsRefresh = true;
          }
          st.looping = false;
          st.loopDone = true;
          st.progressText = st.doneSteps > 0
            ? 'Schritt ' + Math.min(st.doneSteps, st.total) + ' von ' + st.total
            : '';
          syncBatch();
          break;
        }
        st.progressText = 'Schritt ' + Math.min(st.doneSteps + 1, st.total) + ' von ' + st.total;
        syncBatch();
        var nr = await api('batch/next', {});
        if (st.closed || !S.connected) {
          st.looping = false;
          st.loopDone = true;
          return;
        }
        if (!nr.ok) {
          st.error = nr.error || 'Änderungen konnten nicht fortgesetzt werden.';
          st.looping = false;
          st.loopDone = true;
          st.progressText = st.doneSteps > 0
            ? 'Schritt ' + Math.min(st.doneSteps, st.total) + ' von ' + st.total
            : '';
          syncBatch();
          break;
        }
        st.writesHappened = true;
        st.doneSteps += 1;
        appendBatchLines(st, nr.lines);
        if (nr.done) {
          st.looping = false;
          st.loopDone = true;
          st.cancelled = false;
          st.progressText = 'Schritt ' + Math.min(st.doneSteps, st.total) + ' von ' + st.total;
          syncBatch();
          break;
        }
        st.progressText = 'Schritt ' + Math.min(st.doneSteps, st.total) + ' von ' + st.total;
        syncBatch();
      }
    }

    syncBatch();
    cancelBtn.addEventListener('click', guard(function () {
      if (st.cancelRequested || st.loopDone) return;
      if (!(st.looping || (st.applying && st.applyMode === 'live'))) return;
      st.cancelRequested = true;
      syncBatch();
    }));
  }

  // ---------------------------------------------------------------------------
  // Leases page + move modal
  // ---------------------------------------------------------------------------

  function dynamicRowsFiltered() {
    var dyn = Array.isArray(S.leases.dynamic) ? S.leases.dynamic : [];
    var filter = S.leases.dynamicFilter || 'all';
    if (filter !== 'all' && vlanIndexByLabel(filter) === -1) {
      filter = 'all';
      S.leases.dynamicFilter = 'all';
    }
    return dyn.filter(function (r) { return filter === 'all' || (r && r.iface === filter); });
  }

  function moveDraftBody(draft) {
    var body = {
      network: draft.network,
      iface: vlanIface(draft.network),
      name: draft.name,
      ip: draft.ip,
      mac: draft.mac,
      update_ip: !!draft.update_ip,
      update_mac: !!draft.update_mac
    };
    if (draft.original) {
      body.original = {
        name: String(draft.original.name || ''),
        ip: String(draft.original.ip || ''),
        mac: String(draft.original.mac || '')
      };
    }
    return body;
  }

  /** Network of a static lease in the last loaded list, the given one first; -1 = not managed here. */
  function leaseNetwork(lease, preferred) {
    var managed = (S.leases.snapshot && S.leases.snapshot.managed) || [];
    var has = function (i) {
      return vlanAvailable(vlans()[i]) && (managed[i] || []).some(function (r) {
        return r.ip === lease.ip && r.mac === lease.mac && String(r.name || '') === String(lease.name || '');
      });
    };
    if (has(preferred)) return preferred;
    for (var i = 0; i < managed.length; i++) { if (has(i)) return i; }
    return -1;
  }

  /** opts.draft restores entered values; opts.back runs after closing (return to a conflict). */
  function openLeaseModal(opts) {
    opts = opts || {};
    var mode = opts.mode === 'edit' ? 'edit' : (opts.mode === 'create' ? 'create' : 'move');
    var network = opts.network;
    var row = opts.lease || {};
    var vl = vlans()[network] || { label: 'VLAN ' + (network + 1) };
    var rowName = row.name !== null && row.name !== undefined ? String(row.name) : '';
    var rowIp = row.ip !== null && row.ip !== undefined ? String(row.ip) : '';
    var rowMac = row.mac !== null && row.mac !== undefined ? String(row.mac) : '';
    var draft = {
      network: network,
      name: mode === 'create' ? '' : rowName,
      ip: mode === 'create' ? '' : rowIp,
      mac: mode === 'create' ? '' : rowMac,
      update_ip: true,
      update_mac: true,
      original: mode === 'edit' ? { name: rowName, ip: rowIp, mac: rowMac } : null
    };
    if (opts.draft) draft = opts.draft;
    var titles = {
      move: 'Dynamisches Lease in statisch umwandeln',
      create: 'Neues statisches Lease anlegen',
      edit: 'Statisches Lease bearbeiten'
    };
    var st = {
      draft: draft, report: null, loadingReview: false, reviewSeq: 0, reviewError: '',
      applying: false, applyAction: null, error: '', debounceTimer: null,
      closed: false, cancelToast: false, modal: null
    };
    var m = openModal({
      title: titles[mode] + ' · ' + vl.label,
      canClose: function () { return !st.applying; },
      onClose: function () {
        st.closed = true;
        if (st.debounceTimer) { clearTimeout(st.debounceTimer); st.debounceTimer = null; }
        st.reviewSeq++;
        if (st.handoff) return;
        if (opts.back) { setTimeout(opts.back, 0); return; }
        if (st.cancelToast) toast((mode === 'move' ? 'Umwandeln' : 'Bearbeiten') + ' abgebrochen.', 'info');
      }
    });
    st.modal = m;

    /** Change the lease in the way, then come back here with everything entered so far. */
    function resolveConflict(open, lease, owner) {
      if (st.applying) return;
      st.handoff = true;
      closeModal(true);
      open(owner, { name: String(lease.name || ''), ip: String(lease.ip), mac: String(lease.mac) }, function () {
        openLeaseModal({ mode: mode, network: network, lease: row, draft: draft, back: opts.back });
      });
    }

    var errorSlot = el('div');
    var nameInput = el('input', { class: 'input full', type: 'text', id: 'move-name', autocomplete: 'off', spellcheck: 'false' });
    nameInput.value = draft.name;
    var ipInput = el('input', { class: 'input full mono', type: 'text', id: 'move-ip', autocomplete: 'off', spellcheck: 'false' });
    ipInput.value = draft.ip;
    var macInput = null;
    var top = el('div', { class: 'move-meta' }, el('strong', { text: vl.label }));
    if (mode === 'move') {
      top.appendChild(el('span', { class: 'mono muted', text: draft.mac }));
    }
    var fields = el('div', { class: 'field-grid' },
      el('div', { class: 'field' }, el('label', { for: 'move-name', text: 'Hostname' }), nameInput),
      el('div', { class: 'field' }, el('label', { for: 'move-ip', text: 'IPv4-Adresse' }), ipInput)
    );
    if (mode !== 'move') {
      macInput = el('input', { class: 'input full mono', type: 'text', id: 'move-mac', autocomplete: 'off', spellcheck: 'false' });
      macInput.value = draft.mac;
      fields.appendChild(el('div', { class: 'field' }, el('label', { for: 'move-mac', text: 'MAC-Adresse' }), macInput));
    }
    var reviewSlot = el('div', { class: 'move-review' });
    m.body.append(errorSlot, top, fields, reviewSlot);

    var footCancel = button('Abbrechen', 'secondary', function () {
      if (st.applying) return;
      st.cancelToast = true;
      closeModal();
    });
    var primaryLabel = mode === 'edit' ? 'Lease aktualisieren' : (mode === 'create' ? 'Lease anlegen' : 'In statisch umwandeln');
    var primaryAction = mode === 'edit' ? 'update' : 'add';
    var footMove = mkButton(primaryLabel, { cls: 'primary' });
    footMove.addEventListener('click', guard(function () { return applyMove(primaryAction); }));
    m.foot.append(footCancel, footMove);

    function triggerReview(immediate) {
      if (st.closed || st.applying) return;
      st.loadingReview = true;
      var seq = ++st.reviewSeq;
      if (st.debounceTimer) { clearTimeout(st.debounceTimer); st.debounceTimer = null; }
      sync();
      if (immediate) {
        fire(doReview(seq));
      } else {
        st.debounceTimer = setTimeout(function () {
          st.debounceTimer = null;
          fire(doReview(seq));
        }, MOVE_REVIEW_DEBOUNCE_MS);
      }
    }

    async function doReview(seq) {
      if (st.closed) return;
      var res = await api('leases/move/review', moveDraftBody(draft));
      if (st.closed || seq !== st.reviewSeq) return;
      st.loadingReview = false;
      if (!res.ok) {
        if (S.connected) {
          st.report = null;
          st.reviewError = res.error || 'Prüfung fehlgeschlagen.';
        }
        sync();
        return;
      }
      st.reviewError = '';
      st.report = res.report || null;
      sync();
    }

    async function applyMove(action) {
      if (st.applying || st.closed) return;
      st.applying = true;
      st.applyAction = action;
      st.error = '';
      sync();
      var body = moveDraftBody(draft);
      body.action = action;
      var res = await api('leases/move/apply', body);
      if (st.closed) { st.applying = false; st.applyAction = null; return; }
      st.applying = false;
      st.applyAction = null;
      if (res.ok) {
        var desc = res.description !== null && res.description !== undefined ? String(res.description) : '';
        toast(desc ? ('OK · ' + desc) : 'OK', 'success');
        closeModal(true);
        fire(refreshLeases());
        return;
      }
      if (!S.connected) return;
      var err = res.error ? String(res.error) : 'Änderung fehlgeschlagen.';
      if (res.uncertain && err.indexOf('Leases aktualisieren') === -1) {
        err += ' Bitte Leases aktualisieren, um das Ergebnis zu prüfen.';
      }
      st.error = err;
      sync();
      fire((async function () {
        await refreshLeases();
        if (!st.closed && !st.applying && S.connected) triggerReview(true);
      })());
    }

    function onDraftInput() {
      if (st.applying) return;
      draft.name = nameInput.value;
      draft.ip = ipInput.value;
      triggerReview(false);
    }
    function onMacInput() {
      if (st.applying || !macInput) return;
      draft.mac = macInput.value;
      triggerReview(false);
    }
    nameInput.addEventListener('input', onDraftInput);
    ipInput.addEventListener('input', onDraftInput);
    if (macInput) macInput.addEventListener('input', onMacInput);

    function sync() {
      if (st.closed) return;
      nameInput.disabled = st.applying;
      ipInput.disabled = st.applying;
      if (macInput) macInput.disabled = st.applying;
      setBanner(errorSlot, st.error, 'danger');
      clear(reviewSlot);
      if (st.reviewError) reviewSlot.appendChild(banner(st.reviewError, 'danger'));
      var r = st.report;
      if (r) {
        [
          ['ip', 'IP vergeben'],
          ['name', 'Name vergeben'],
          ['mac', 'MAC vergeben'],
          ['exists', 'Bereits reserviert']
        ].forEach(function (pair) {
          var lease = r[pair[0]];
          if (lease) {
            var owner = leaseNetwork(lease, network);
            var line = el('div', { class: 'conflict-line' }, el('span', {
              text: pair[1] + ': ' + leaseLabel(lease) + ' · ' + leaseIp(lease) + ' · ' + leaseMac(lease) +
                (owner !== -1 && owner !== network ? ' · ' + vlans()[owner].label : '')
            }));
            if (owner !== -1) {
              var editBtn = button('Bearbeiten', 'secondary small', function () {
                resolveConflict(function (n, l, back) { openLeaseModal({ mode: 'edit', network: n, lease: l, back: back }); }, lease, owner);
              });
              var delBtn = button('Löschen', 'danger small', function () { resolveConflict(openDeleteLeaseModal, lease, owner); });
              editBtn.disabled = delBtn.disabled = st.applying;
              line.append(editBtn, delBtn);
            }
            reviewSlot.appendChild(line);
          }
        });
        if (r.free_ip || r.free_name) {
          var sugg = el('div', { class: 'suggestion-row' });
          if (r.free_ip) {
            var bIp = mkButton('Vorgeschlagene IP ' + r.free_ip + ' verwenden', { cls: 'secondary small' });
            setBtnState(bIp, false, st.applying);
            bIp.disabled = !!st.applying;
            bIp.addEventListener('click', guard(function () {
              if (st.applying) return;
              draft.ip = String(r.free_ip);
              ipInput.value = draft.ip;
              triggerReview(true);
            }));
            sugg.appendChild(bIp);
          }
          if (r.free_name) {
            var bName = mkButton('Vorgeschlagenen Namen ' + r.free_name + ' verwenden', { cls: 'secondary small' });
            setBtnState(bName, false, st.applying);
            bName.disabled = !!st.applying;
            bName.addEventListener('click', guard(function () {
              if (st.applying) return;
              draft.name = String(r.free_name);
              nameInput.value = draft.name;
              triggerReview(true);
            }));
            sugg.appendChild(bName);
          }
          reviewSlot.appendChild(sugg);
        }
        if (mode !== 'edit' && r.target && r.target_on_network) {
          var target = r.target;
          var block = el('div', { class: 'target-block' });
          block.appendChild(el('div', {
            class: 'target-title',
            text: 'Bestehende Reservierung aktualisieren · ' + leaseLabel(target)
          }));
          block.appendChild(el('div', { class: 'mono small', text: leaseIp(target) + '   ' + leaseMac(target) }));
          var cbIp = el('input', { type: 'checkbox' });
          cbIp.checked = !!draft.update_ip;
          cbIp.disabled = st.applying;
          cbIp.addEventListener('change', function () {
            if (st.applying) { cbIp.checked = !!draft.update_ip; return; }
            draft.update_ip = cbIp.checked;
            triggerReview(false);
          });
          var cbMac = el('input', { type: 'checkbox' });
          cbMac.checked = !!draft.update_mac;
          cbMac.disabled = st.applying;
          cbMac.addEventListener('change', function () {
            if (st.applying) { cbMac.checked = !!draft.update_mac; return; }
            draft.update_mac = cbMac.checked;
            triggerReview(false);
          });
          block.appendChild(el('div', { class: 'check-row' },
            el('label', { class: 'check' }, cbIp, el('span', { text: 'IP aktualisieren' })),
            el('label', { class: 'check' }, cbMac, el('span', { text: 'MAC aktualisieren' }))
          ));
          var upd = r.update || {};
          if (upd.ok) {
            block.appendChild(el('div', { class: 'plan-line', text: upd.description || '' }));
          } else {
            block.appendChild(el('div', { class: 'plan-line text-danger', text: upd.error || 'Aktualisierung nicht möglich.' }));
          }
          var updBtn = mkButton('Statischen Eintrag aktualisieren', { cls: 'primary' });
          setBtnState(updBtn, !(upd.ok && !st.loadingReview), st.applying && st.applyAction === 'update');
          updBtn.disabled = !(upd.ok && !st.loadingReview) || st.applying;
          updBtn.addEventListener('click', guard(function () { return applyMove('update'); }));
          block.appendChild(el('div', { class: 'target-actions' }, updBtn));
          reviewSlot.appendChild(block);
        }
        if (mode === 'edit' && r.update) {
          if (r.update.ok) {
            reviewSlot.appendChild(el('div', { class: 'plan-line', text: r.update.description || '' }));
          } else if (!st.loadingReview) {
            reviewSlot.appendChild(el('div', { class: 'plan-line text-danger', text: r.update.error || 'Aktualisierung nicht möglich.' }));
          }
        }
        if (r.lease_error) {
          reviewSlot.appendChild(el('div', { class: 'text-danger lease-error', text: String(r.lease_error) }));
        }
      } else if (st.loadingReview) {
        reviewSlot.appendChild(el('div', { class: 'muted', text: 'Aktuelle statische Reservierungen werden geprüft…' }));
      }
      if (st.loadingReview && r) {
        reviewSlot.appendChild(el('div', { class: 'muted small', text: 'Prüfe…' }));
      }
      footCancel.disabled = st.applying;
      var canPrimary;
      if (mode === 'edit') {
        canPrimary = !!(r && r.update && r.update.ok && !st.loadingReview && !st.applying);
        setBtnState(footMove, !canPrimary, st.applying && st.applyAction === 'update');
      } else {
        canPrimary = !!(r && r.add && r.add.ok && !r.target && !st.loadingReview && !st.applying);
        setBtnState(footMove, !canPrimary, st.applying && st.applyAction === 'add');
      }
      footMove.disabled = !canPrimary || st.applying;
      m.closeBtn.disabled = st.applying;
    }

    sync();
    triggerReview(true);
  }

  function openMoveModal(row, network) {
    openLeaseModal({ mode: 'move', network: network, lease: row });
  }

  function openDeleteLeaseModal(network, lease, back) {
    var vl = vlans()[network] || { label: 'VLAN ' + (network + 1) };
    var st = { applying: false, error: '', closed: false };
    var m = openModal({
      title: 'Statisches Lease löschen · ' + vl.label,
      canClose: function () { return !st.applying; },
      onClose: function () {
        st.closed = true;
        if (back) setTimeout(back, 0);
      }
    });
    var errorSlot = el('div');
    var cancelBtn = button('Abbrechen', 'secondary', function () { if (!st.applying) closeModal(); });
    var delBtn = mkButton('Lease löschen', { cls: 'danger' });
    m.body.append(
      errorSlot,
      el('p', { class: 'hint', text: 'Dieses statische Lease auf dem TFK Router wirklich löschen?' }),
      el('div', { class: 'lease-line' },
        el('strong', { text: leaseLabel(lease) }),
        el('div', { class: 'mono', text: leaseIp(lease) + '   ' + leaseMac(lease) })
      )
    );
    m.foot.append(cancelBtn, delBtn);
    function sync() {
      setBanner(errorSlot, st.error, 'danger');
      setBtnState(cancelBtn, st.applying, false);
      setBtnState(delBtn, st.applying, st.applying);
    }
    delBtn.addEventListener('click', guard(async function () {
      if (st.applying) return;
      st.applying = true;
      st.error = '';
      sync();
      var original = {
        name: lease.name !== null && lease.name !== undefined ? String(lease.name) : '',
        ip: lease.ip !== null && lease.ip !== undefined ? String(lease.ip) : '',
        mac: lease.mac !== null && lease.mac !== undefined ? String(lease.mac) : ''
      };
      var res = await api('leases/move/apply', { network: network, iface: vlanIface(network), name: original.name, ip: original.ip, mac: original.mac, original: original, action: 'delete' });
      if (st.closed) { st.applying = false; return; }
      st.applying = false;
      if (res.ok) {
        toast(res.description ? ('OK · ' + res.description) : 'Lease gelöscht.', 'success');
        closeModal(true);
        fire(refreshLeases());
        return;
      }
      if (!S.connected) return;
      st.error = res.error || 'Löschen fehlgeschlagen.';
      sync();
      fire(refreshLeases());
    }));
    sync();
  }

  // ---------------------------------------------------------------------------
  // Network assignment and router certificate notices
  // ---------------------------------------------------------------------------

  function interfaceText(f) {
    var cidrs = Array.isArray(f.cidrs) ? f.cidrs.slice(0, 2).join(', ') : '';
    return (f.name ? f.name + ' · ' : '') + f.iface + (cidrs ? ' (' + cidrs + ')' : '');
  }

  function openNetworksModal() {
    var m = openModal({ title: 'Netze zuordnen' });
    var errorSlot = el('div');
    var list = S.config.interfaces || [];
    m.body.append(errorSlot, el('p', {
      text: list.some(function (f) { return f.name; })
        ? 'Welche Schnittstelle des TFK Routers gehört zu welchem Netz?'
        : 'Der TFK Router hat die Namen seiner Schnittstellen nicht genannt. Bitte anhand der Adressen zuordnen, z. B. welche Adressen im Grünen Netz vergeben werden.'
    }));
    var selects = vlans().map(function (v, i) {
      var id = 'network-iface-' + i;
      var sel = el('select', { class: 'input', id: id });
      sel.appendChild(el('option', { value: '', text: 'Nicht vorhanden' }));
      if (list.length) list.forEach(function (f) { sel.appendChild(el('option', { value: f.iface, text: interfaceText(f) })); });
      else vlans().forEach(function (d) { if (d.iface) sel.appendChild(el('option', { value: d.iface, text: d.iface })); });
      sel.value = v.iface || '';
      if (sel.selectedIndex < 0) sel.value = '';
      m.body.appendChild(el('div', { class: 'field' }, el('label', { for: id, text: v.label }), sel));
      return sel;
    });
    async function save(ifaces, btn) {
      setBtnState(btn, false, true);
      var res = await api('networks/save', { ifaces: ifaces });
      setBtnState(btn, false, false);
      if (!res.ok) {
        setBanner(errorSlot, res.error || 'Zuordnung konnte nicht gespeichert werden.', 'danger');
        return;
      }
      applyConfig(res.config);
      closeModal(true);
      toast('Netz-Zuordnung gespeichert.', 'success');
      navigate(S.page);
      await refreshLeases();
    }
    var autoBtn = mkButton('Automatisch erkennen', { cls: 'secondary' });
    autoBtn.addEventListener('click', guard(function () { return save(null, autoBtn); }));
    var saveBtn = mkButton('Zuordnung bestätigen', { cls: 'primary' });
    saveBtn.addEventListener('click', guard(function () {
      return save(selects.map(function (sel) { return sel.value; }), saveBtn);
    }));
    m.foot.append(autoBtn, saveBtn);
  }

  function renderRouterNotices(slot, certOnly) {
    clear(slot);
    function notice(text, kind, btn) {
      var b = banner(text, kind);
      if (btn) b.append(' ', btn);
      slot.appendChild(b);
    }
    var cert = S.config.cert_changed;
    if (cert) {
      notice('Das Zertifikat des TFK Routers hat sich geändert. Das ist nach einem Update des Routers normal. Neuer SHA-256-Fingerabdruck: ' + cert.fingerprint, 'warning',
        button('Neues Zertifikat bestätigen', 'secondary small', async function () {
          var res = await api('router/trust', { fingerprint: cert.fingerprint });
          if (res.ok) {
            applyConfig(res.config);
            toast('Zertifikat bestätigt.', 'success');
          } else {
            toast(res.error || 'Bestätigen fehlgeschlagen.', 'error');
          }
          renderRouterNotices(slot, certOnly);
        }));
    }
    if (certOnly || !S.config.networks_auto || !S.leases.loaded) return;
    var assign = function () { return button('Netze zuordnen…', 'secondary small', openNetworksModal); };
    var vl = vlans();
    if (vl.some(function (v) { return v.source === 'default'; })) {
      notice('Die Netze konnten auf dem TFK Router nicht automatisch erkannt werden. Änderungen sind gesperrt, bis die Zuordnung bestätigt ist.', 'warning', assign());
      return;
    }
    var labels = function (list) { return list.map(function (v) { return v.label; }).join(', '); };
    var ambiguous = vl.filter(function (v) { return v.source === 'ambiguous'; });
    if (ambiguous.length) notice('Mehrere Schnittstellen passen zu: ' + labels(ambiguous) + '. Bitte die richtige auswählen.', 'warning', assign());
    var missing = vl.filter(function (v) { return v.source === 'detected' && !vlanAvailable(v); });
    if (missing.length) notice('Auf dem TFK Router nicht gefunden: ' + labels(missing) + '.', 'info', assign());
  }

  function mountLeases(content, headerActions) {
    var refreshBtn = mkButton('Alle Leases aktualisieren', { cls: 'primary' });
    refreshBtn.addEventListener('click', guard(manualRefreshLeases));
    var autoCheck = el('input', { type: 'checkbox', id: 'leases-auto-refresh' });
    autoCheck.checked = !!S.leases.autoRefresh;
    autoCheck.addEventListener('change', function () {
      S.leases.autoRefresh = autoCheck.checked;
      if (autoCheck.checked) startLeaseAutoTimer();
      else stopLeaseAutoTimer();
    });
    var autoLabel = el('label', { class: 'check', for: 'leases-auto-refresh' },
      autoCheck, el('span', { text: 'Leases automatisch aktualisieren' })
    );
    headerActions.append(refreshBtn, autoLabel);

    var noticeSlot = el('div');
    var errorSlot = el('div');
    content.append(noticeSlot, errorSlot);

    var kindTabs = el('div', { class: 'tabs vlan-tabs', role: 'tablist', 'aria-label': 'Lease-Ansicht' });
    var kindRefs = [];
    function addKindTab(value, label) {
      var tb = el('button', { type: 'button', class: 'tab', text: label, role: 'tab' });
      tb.addEventListener('click', guard(function () { S.leases.kindTab = value; sync(); }));
      kindTabs.appendChild(tb);
      kindRefs.push({ value: value, btn: tb });
    }
    addKindTab('static', 'Statische Leases');
    addKindTab('dynamic', 'Dynamische Leases');
    content.appendChild(kindTabs);

    var poolsCard = renderPoolsCard(content);

    // Static reservations
    var staticCard = el('section', { class: 'card' });
    var staticCaption = el('span', { class: 'muted' });
    staticCard.appendChild(el('div', { class: 'card-head' },
      el('h2', { class: 'card-title', text: 'Statische Leases' }),
      staticCaption
    ));
    var staticTabs = el('div', { class: 'tabs vlan-tabs', role: 'tablist', 'aria-label': 'VLAN statische Leases' });
    var staticExportWrap = el('div', { class: 'toolbar wrap' });
    var newLeaseBtn = mkButton('Neues Lease', { cls: 'primary small' });
    newLeaseBtn.addEventListener('click', guard(function () {
      openLeaseModal({ mode: 'create', network: usableNetwork(S.leases.activeVlanTab) });
    }));
    staticExportWrap.appendChild(newLeaseBtn);
    var staticExportBtns = [];
    vlans().forEach(function (v, i) {
      var tb = el('button', { type: 'button', class: 'tab', text: v.label, role: 'tab' });
      tb.addEventListener('click', guard(function () { S.leases.activeVlanTab = i; sync(); }));
      staticTabs.appendChild(tb);
      var eb = button(v.label + ' als CSV exportieren…', 'secondary small', function () { exportStaticCsv(i); });
      staticExportBtns.push(eb);
      staticExportWrap.appendChild(eb);
    });
    staticCard.appendChild(el('div', { class: 'toolbar between wrap' }, staticTabs, staticExportWrap));
    var staticTableSlot = el('div');
    staticCard.appendChild(staticTableSlot);
    content.appendChild(staticCard);

    // Dynamic leases
    var dynCard = el('section', { class: 'card' });
    var dynCaption = el('span', { class: 'muted' });
    dynCard.appendChild(el('div', { class: 'card-head' },
      el('h2', { class: 'card-title', text: 'Dynamische Leases' }),
      dynCaption
    ));
    var dynTabs = el('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Schnittstellenfilter' });
    var dynFilterRefs = [];
    function addDynTab(value, label, index) {
      var tb = el('button', { type: 'button', class: 'tab', text: label, role: 'tab' });
      tb.addEventListener('click', guard(function () { S.leases.dynamicFilter = value; sync(); }));
      dynTabs.appendChild(tb);
      dynFilterRefs.push({ value: value, btn: tb, index: index });
    }
    addDynTab('all', 'Alle Schnittstellen');
    vlans().forEach(function (v, i) { addDynTab(v.label, v.label, i); });
    var dynExportBtn = button('Angezeigte dynamische Leases exportieren…', 'secondary small', exportDynamicCsv);
    dynCard.appendChild(el('div', { class: 'toolbar between wrap' }, dynTabs, dynExportBtn));
    var dynTableSlot = el('div');
    dynCard.appendChild(dynTableSlot);
    content.appendChild(dynCard);

    function sync() {
      setBtnState(refreshBtn, false, S.leases.loading);
      autoCheck.checked = !!S.leases.autoRefresh;
      setBanner(errorSlot, S.leases.error, 'danger');
      renderRouterNotices(noticeSlot);
      dynFilterRefs.forEach(function (ref) {
        if (ref.index !== undefined) ref.btn.hidden = !vlanAvailable(vlans()[ref.index]);
      });
      poolsCard.sync();

      var kind = S.leases.kindTab === 'dynamic' ? 'dynamic' : 'static';
      S.leases.kindTab = kind;
      staticCard.hidden = kind !== 'static';
      dynCard.hidden = kind !== 'dynamic';
      kindRefs.forEach(function (ref) {
        var active = ref.value === kind;
        ref.btn.classList.toggle('active', active);
        ref.btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });

      var vl = vlans();
      var activeTab = usableNetwork(S.leases.activeVlanTab);
      S.leases.activeVlanTab = activeTab;
      var snap = S.leases.snapshot;
      var managed = snap && Array.isArray(snap.managed) ? snap.managed : null;
      var rows = managed && Array.isArray(managed[activeTab]) ? managed[activeTab] : [];
      staticCaption.textContent = rows.length + ' statische Leases';
      Array.prototype.forEach.call(staticTabs.children, function (btn, i) {
        var active = i === activeTab;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
        btn.hidden = !vlanAvailable(vl[i]);
      });
      staticExportBtns.forEach(function (b, i) {
        b.disabled = !snap;
        b.hidden = !vlanAvailable(vl[i]);
      });
      clear(staticTableSlot);
      if (!snap) {
        staticTableSlot.appendChild(el('div', {
          class: 'empty-state',
          text: S.leases.loading ? 'Wird geladen…' : 'Keine statischen Leases geladen.'
        }));
      } else if (!rows.length) {
        staticTableSlot.appendChild(el('div', { class: 'empty-state', text: 'Keine statischen Leases vorhanden.' }));
      } else {
        var stab = el('table', { class: 'data-table' });
        stab.appendChild(el('thead', null, el('tr', null,
          el('th', { text: 'Hostname' }),
          el('th', { text: 'IP-Adresse' }),
          el('th', { text: 'MAC-Adresse' }),
          el('th', { text: 'Aktion' })
        )));
        var stb = el('tbody');
        rows.forEach(function (l) {
          var host = l && (l.lease_label !== null && l.lease_label !== undefined ? l.lease_label : (l.label !== null && l.label !== undefined ? l.label : l.name));
          var hostText = host !== null && host !== undefined && host !== '' ? String(host) : '(kein Hostname)';
          var leaseRow = { name: l && l.name !== null && l.name !== undefined ? String(l.name) : '', ip: l && l.ip !== null && l.ip !== undefined ? String(l.ip) : '', mac: l && l.mac !== null && l.mac !== undefined ? String(l.mac) : '' };
          var rowActions = el('td', { class: 'row-actions' },
            button('Bearbeiten', 'secondary small', function () { openLeaseModal({ mode: 'edit', network: activeTab, lease: leaseRow }); }),
            button('Löschen', 'danger small', function () { openDeleteLeaseModal(activeTab, leaseRow); })
          );
          stb.appendChild(el('tr', null,
            el('td', { text: hostText }),
            el('td', { class: 'mono', text: leaseRow.ip }),
            el('td', { class: 'mono', text: leaseRow.mac }),
            rowActions
          ));
        });
        stab.appendChild(stb);
        staticTableSlot.appendChild(el('div', { class: 'table-wrap' }, stab));
      }

      var dyn = Array.isArray(S.leases.dynamic) ? S.leases.dynamic : null;
      var visibleDyn = dynamicRowsFiltered();
      dynCaption.textContent = visibleDyn.length + ' dynamische Leases';
      dynFilterRefs.forEach(function (ref) {
        var active = ref.value === (S.leases.dynamicFilter || 'all');
        ref.btn.classList.toggle('active', active);
        ref.btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      dynExportBtn.disabled = !dyn || visibleDyn.length === 0;
      clear(dynTableSlot);
      if (!dyn) {
        dynTableSlot.appendChild(el('div', {
          class: 'empty-state',
          text: S.leases.loading ? 'Wird geladen…' : 'Keine dynamischen Leases geladen.'
        }));
      } else if (!visibleDyn.length) {
        dynTableSlot.appendChild(el('div', { class: 'empty-state', text: 'Keine dynamischen Leases geladen.' }));
      } else {
        var dtab = el('table', { class: 'data-table' });
        dtab.appendChild(el('thead', null, el('tr', null,
          ['Status', 'Schnittstelle', 'Hostname', 'IP', 'MAC', 'Beginn', 'Ende', 'Aktion'].map(function (t) {
            return el('th', { text: t });
          })
        )));
        var dtb = el('tbody');
        visibleDyn.forEach(function (r) {
          var online = !!r.online;
          var statusDot = el('span', {
            class: 'dot ' + (online ? 'dot-online' : 'dot-offline'),
            title: online ? 'Online' : 'Offline',
            'aria-hidden': 'true'
          });
          var statusCell = el('span', {
            class: 'online-cell',
            'aria-label': (online ? 'Online' : 'Offline') + ', Status ' + (r.status || '')
          }, statusDot, el('span', { text: r.status !== null && r.status !== undefined && r.status !== '' ? String(r.status) : '—' }));
          var vlanIdx = vlanIndexByLabel(r.iface);
          var actionCell = el('td');
          if (vlanIdx >= 0) {
            var mvBtn = button('Umwandeln…', 'secondary small', function () { openMoveModal(r, vlanIdx); });
            actionCell.appendChild(mvBtn);
          } else {
            actionCell.appendChild(el('span', { class: 'muted', text: '—' }));
          }
          dtb.appendChild(el('tr', null,
            el('td', null, statusCell),
            el('td', { text: r.iface !== null && r.iface !== undefined ? String(r.iface) : '' }),
            el('td', { text: r.name !== null && r.name !== undefined && r.name !== '' ? String(r.name) : '—' }),
            el('td', { class: 'mono', text: r.ip !== null && r.ip !== undefined ? String(r.ip) : '' }),
            el('td', { class: 'mono', text: r.mac !== null && r.mac !== undefined ? String(r.mac) : '' }),
            el('td', { text: r.start !== null && r.start !== undefined ? String(r.start) : '' }),
            el('td', { text: r.end !== null && r.end !== undefined ? String(r.end) : '' }),
            actionCell
          ));
        });
        dtab.appendChild(dtb);
        dynTableSlot.appendChild(el('div', { class: 'table-wrap' }, dtab));
      }
    }

    sync();
    return {
      sync: sync,
      onLeasesUpdated: sync,
      onEnter: function () {
        if (!S.leases.loaded && !S.leases.loading) fire(refreshLeases());
        startLeaseAutoTimer();
      },
      onLeave: function () {
        stopLeaseAutoTimer();
      }
    };
  }

  async function manualRefreshLeases() {
    if (S.leases.pending) return S.leases.pending;
    var res = await refreshLeases();
    if (!S.connected) return res;
    if (res.ok) toast('Aktuelle Leases aktualisiert.', 'success');
    return res;
  }

  function exportStaticCsv(idx) {
    var snap = S.leases.snapshot;
    if (!snap || !Array.isArray(snap.managed)) {
      toast('Keine statischen Leases geladen.', 'error');
      return;
    }
    var rows = Array.isArray(snap.managed[idx]) ? snap.managed[idx] : [];
    var vl = vlans()[idx] || {};
    var filename = idx === 0 ? 'export_static.csv' : 'export_static_' + String(vl.iface || ('vlan' + idx)) + '.csv';
    var out = csvText(['Name', 'MAC', 'IP'], rows.map(function (l) {
      return [
        l && l.name !== null && l.name !== undefined ? l.name : '',
        l && l.mac !== null && l.mac !== undefined ? l.mac : '',
        l && l.ip !== null && l.ip !== undefined ? l.ip : ''
      ];
    }));
    downloadFile(filename, out, 'text/csv;charset=utf-8');
    toast('Statische Leases exportiert.', 'success');
  }

  function exportDynamicCsv() {
    var rows = dynamicRowsFiltered();
    if (!Array.isArray(S.leases.dynamic)) {
      toast('Keine dynamischen Leases geladen.', 'error');
      return;
    }
    var out = csvText(
      ['Interface', 'Name', 'MAC', 'IP', 'Start', 'End', 'Status', 'Online', 'MovableToStatic'],
      rows.map(function (r) {
        var v = vlanByLabel(r.iface);
        var iface = v ? vlanExportAlias(v) : (r.iface !== null && r.iface !== undefined ? String(r.iface) : '');
        return [
          iface,
          r.name !== null && r.name !== undefined ? r.name : '',
          r.mac !== null && r.mac !== undefined ? r.mac : '',
          r.ip !== null && r.ip !== undefined ? r.ip : '',
          r.start !== null && r.start !== undefined ? r.start : '',
          r.end !== null && r.end !== undefined ? r.end : '',
          r.status !== null && r.status !== undefined ? r.status : '',
          r.online ? '1' : '0',
          v ? '1' : '0'
        ];
      })
    );
    downloadFile('export_dynamic.csv', out, 'text/csv;charset=utf-8');
    toast('Dynamische Leases exportiert.', 'success');
  }

  // ---------------------------------------------------------------------------
  // Inventory page view mount
  // ---------------------------------------------------------------------------

  function mountInventory(content, headerActions) {
    var tabsEl = el('div', { class: 'tabs vlan-tabs', role: 'tablist', 'aria-label': 'VLAN' });
    content.appendChild(tabsEl);

    var invCards = el('div', { class: 'grid-2 inv-cards' });

    // Incoming card
    var inCaption = el('span', { class: 'muted source-caption' });
    var fileInput = el('input', { type: 'file', accept: '.csv,.txt', hidden: true, 'aria-label': 'CSV-Datei öffnen' });
    var openBtn = mkButton('CSV öffnen…', { cls: 'secondary' });
    var pasteBtn = mkButton('Einfügen…', { cls: 'secondary' });
    var iservBtn = mkButton('Aus IServ importieren', { cls: 'secondary' });
    fileInput.addEventListener('change', guard(async function () {
      var f = fileInput.files && fileInput.files[0];
      fileInput.value = '';
      if (!f) return;
      var net = S.inv.network;
      await importCsvFile(net, f);
    }));
    openBtn.addEventListener('click', guard(function () {
      var book = bookFor(S.inv.network);
      if (book.loading) return;
      fileInput.click();
    }));
    pasteBtn.addEventListener('click', guard(function () {
      var book = bookFor(S.inv.network);
      if (book.loading) return;
      openPasteModal(S.inv.network);
    }));
    iservBtn.addEventListener('click', guard(function () {
      var book = bookFor(S.inv.network);
      if (book.loading) return;
      return runCompare(S.inv.network, { source: 'iserv', label: 'IServ' }, { resetAck: true, kind: 'iserv' });
    }));
    var inCard = el('section', { class: 'card source-card' },
      el('div', { class: 'card-head' }, el('h2', { class: 'card-title', text: 'Eingehendes Inventar' })),
      inCaption,
      el('div', { class: 'card-actions' }, openBtn, pasteBtn, iservBtn, fileInput)
    );

    // Existing card
    var exCaption = el('span', { class: 'muted source-caption' });
    var refreshBtn = mkButton('Vom TFK Router aktualisieren', { cls: 'secondary' });
    refreshBtn.addEventListener('click', guard(function () {
      return refreshExistingReservations(S.inv.network);
    }));
    var exCard = el('section', { class: 'card source-card' },
      el('div', { class: 'card-head' }, el('h2', { class: 'card-title', text: 'Aktuelle Reservierungen' })),
      exCaption,
      el('div', { class: 'card-actions' }, refreshBtn)
    );
    invCards.append(inCard, exCard);
    content.appendChild(invCards);

    var errorSlot = el('div');
    content.appendChild(errorSlot);

    var ignoredWrap = el('div', { class: 'ignored-wrap' });
    var ignoredDetailsSlot = el('div');
    var ackCheck = el('input', { type: 'checkbox', id: 'inv-ack' });
    var ackLabel = el('label', { class: 'check', for: 'inv-ack' },
      ackCheck, el('span', { text: 'Ich habe die ignorierten Zeilen geprüft. Mit gültigen Leases fortfahren.' })
    );
    ackCheck.addEventListener('change', function () {
      var book = bookFor(S.inv.network);
      book.acknowledged = ackCheck.checked;
      sync();
    });
    ignoredWrap.append(ignoredDetailsSlot, ackLabel);
    content.appendChild(ignoredWrap);

    var summarySlot = el('div', { class: 'summary-chips' });
    var prepareBtn = mkButton('Stapel prüfen…', { cls: 'primary' });
    prepareBtn.addEventListener('click', guard(function () { return prepareBatch(S.inv.network); }));
    var rowCountEl = el('span', { class: 'muted small' });
    var reviewBar = el('div', { class: 'toolbar between wrap inv-review-bar' },
      summarySlot,
      el('div', { class: 'inv-review-actions' }, rowCountEl, prepareBtn)
    );
    content.appendChild(reviewBar);

    var searchInput = el('input', {
      class: 'input search', type: 'search', placeholder: 'Name, IP oder MAC suchen',
      'aria-label': 'Name, IP oder MAC suchen', autocomplete: 'off'
    });
    var statusSelect = el('select', { class: 'input', 'aria-label': 'Status' });
    statusSelect.appendChild(el('option', { value: '', text: 'Alle Status' }));
    STATUS_ORDER.forEach(function (st) {
      statusSelect.appendChild(el('option', { value: st, text: STATUS_META[st].label }));
    });
    var exportBtn = mkButton('Prüfung exportieren…', { cls: 'secondary' });
    var controls = el('div', { class: 'toolbar wrap inv-controls' },
      searchInput, statusSelect, exportBtn
    );
    content.appendChild(controls);

    var tableSlot = el('div');
    content.appendChild(tableSlot);

    searchInput.addEventListener('input', function () {
      S.inv.query = searchInput.value;
      sync();
    });
    statusSelect.addEventListener('change', function () {
      S.inv.filterStatus = statusSelect.value;
      sync();
    });
    exportBtn.addEventListener('click', guard(function () {
      exportInventoryReview(bookFor(S.inv.network));
    }));

    var lastIgnoredKey = null;

    function incomingCaption(book) {
      if (book.loading) return 'Wird geladen…';
      if (book.result && book.result.incoming) {
        var inc = book.result.incoming;
        var label = inc.label || (book.source && book.source.label) || 'CSV';
        var count = inc.count !== null && inc.count !== undefined ? inc.count : 0;
        var filtered = inc.filtered !== null && inc.filtered !== undefined ? Number(inc.filtered) : 0;
        return label + ' · ' + count + ' Leases' + (filtered > 0 ? ' · ' + filtered + ' nicht in diesem Netz' : '');
      }
      return 'Warte auf CSV';
    }

    function existingCaption(book, network) {
      if (book.loading) return 'Wird geladen…';
      if (!book.source && S.leases.loading) return 'Wird geladen…';
      if (book.result && book.result.existing) {
        var ex = book.result.existing;
        return (ex.label || 'OPNsense') + ' · ' + (ex.count !== null && ex.count !== undefined ? ex.count : 0) + ' Leases';
      }
      var snap = S.leases.snapshot;
      if (snap && Array.isArray(snap.managed) && Array.isArray(snap.managed[network])) {
        return 'OPNsense · ' + snap.managed[network].length + ' Leases';
      }
      return 'Warte auf CSV';
    }

    function sync() {
      var vl = vlans();
      S.inv.network = usableNetwork(S.inv.network);
      var network = S.inv.network;
      var book = bookFor(network);

      // Tabs
      clear(tabsEl);
      vl.forEach(function (v, i) {
        if (!vlanAvailable(v)) return;
        var tb = el('button', { type: 'button', class: 'tab' + (i === network ? ' active' : ''), text: v.label, role: 'tab', 'aria-selected': i === network ? 'true' : 'false' });
        tb.addEventListener('click', guard(function () {
          if (S.inv.network === i) return;
          S.inv.network = i;
          S.inv.query = '';
          S.inv.filterStatus = '';
          sync();
        }));
        tabsEl.appendChild(tb);
      });

      // Captions & buttons
      inCaption.textContent = incomingCaption(book);
      exCaption.textContent = existingCaption(book, network);
      var busyLoading = book.loading || book.preparing;
      setBtnState(openBtn, busyLoading, book.loading && book.pendingKind === 'file');
      setBtnState(pasteBtn, busyLoading, book.loading && book.pendingKind === 'paste');
      setBtnState(iservBtn, busyLoading, book.loading && book.pendingKind === 'iserv');
      var refreshBusy = (book.loading && book.pendingKind === 'refresh') || (!book.source && S.leases.loading);
      setBtnState(refreshBtn, busyLoading || refreshBusy, refreshBusy);
      setBanner(errorSlot, book.error, 'danger');

      // Ignored rows
      var ignored = book.result && Array.isArray(book.result.ignored) ? book.result.ignored : [];
      ignoredWrap.hidden = ignored.length === 0;
      if (ignored.length) {
        var key = network + '|' + ignored.length + '|' + ignored.join('\n');
        if (key !== lastIgnoredKey) {
          lastIgnoredKey = key;
          clear(ignoredDetailsSlot);
          var det = el('details', { class: 'ignored-box' });
          if (book.ignoredOpen) det.open = true;
          det.addEventListener('toggle', function () {
            var b2 = bookFor(network);
            b2.ignoredOpen = det.open;
          });
          det.appendChild(el('summary', { text: ignored.length + ' ignorierte CSV-Zeilen' }));
          var list = el('div', { class: 'ignored-list' });
          ignored.forEach(function (line) { list.appendChild(el('div', { class: 'ignored-line', text: String(line) })); });
          det.appendChild(list);
          ignoredDetailsSlot.appendChild(det);
        }
        ackCheck.checked = !!book.acknowledged;
        ackCheck.disabled = book.loading;
      } else {
        lastIgnoredKey = null;
        clear(ignoredDetailsSlot);
        ackCheck.checked = false;
      }

      // Summary chips
      clear(summarySlot);
      var summary = book.result && Array.isArray(book.result.summary) ? book.result.summary : [];
      summary.forEach(function (s) {
        if (!s) return;
        var meta = STATUS_META[s.status] || { label: s.label || s.status || '', cls: 'neutral' };
        var cb = el('button', {
          type: 'button',
          class: 'chip chip-btn ' + meta.cls + (S.inv.filterStatus === s.status ? ' active' : ''),
          'aria-pressed': S.inv.filterStatus === s.status ? 'true' : 'false',
          text: (s.count !== null && s.count !== undefined ? s.count : 0) + ' ' + (s.label || meta.label || s.status || '')
        });
        cb.addEventListener('click', guard(function () {
          S.inv.filterStatus = S.inv.filterStatus === s.status ? '' : s.status;
          sync();
        }));
        summarySlot.appendChild(cb);
      });

      // Toolbar controls
      if (searchInput.value !== S.inv.query) searchInput.value = S.inv.query;
      if (statusSelect.value !== (S.inv.filterStatus || '')) statusSelect.value = S.inv.filterStatus || '';
      var visible = inventoryVisibleRows(book);
      rowCountEl.textContent = visible.length + ' Zeilen';
      var ignoredOk = ignored.length === 0 || !!book.acknowledged;
      var canPrepare = !!(book.source && book.result && !book.loading && !book.preparing && ignoredOk);
      setBtnState(prepareBtn, !canPrepare, book.preparing);
      setBtnState(exportBtn, visible.length === 0, false);

      // Table
      clear(tableSlot);
      var entries = book.result && Array.isArray(book.result.entries) ? book.result.entries : [];
      if (!entries.length) {
        tableSlot.appendChild(el('div', {
          class: 'empty-state',
          text: 'Lease-CSV öffnen oder einfügen oder aus IServ importieren, um die Prüfung zu starten.'
        }));
      } else if (!visible.length) {
        tableSlot.appendChild(el('div', { class: 'empty-state', text: 'Keine Leases entsprechen diesen Filtern.' }));
      } else {
        var table = el('table', { class: 'data-table inv-table' });
        var ipTh = el('th');
        var sortBtnHeader = el('button', {
          type: 'button', class: 'th-sort',
          text: S.inv.descending ? 'IP absteigend' : 'IP aufsteigend',
          title: 'Nach IP sortieren'
        });
        sortBtnHeader.addEventListener('click', guard(function () {
          S.inv.descending = !S.inv.descending;
          sync();
        }));
        ipTh.appendChild(sortBtnHeader);
        table.appendChild(el('thead', null, el('tr', null,
          el('th', { text: 'Gerät' }),
          ipTh,
          el('th', { text: 'MAC-Adresse' }),
          el('th', { text: 'Status' })
        )));
        var tbody = el('tbody');
        visible.forEach(function (row) {
          var entry = row.entry;
          var lease = entry.lease || {};
          var devBtn = el('button', {
            type: 'button', class: 'link-btn',
            text: leaseLabel(lease)
          });
          devBtn.addEventListener('click', guard(function () {
            openLeaseDetailsModal({
              status: entry.status,
              status_label: entry.status_label,
              lease: lease,
              matches: Array.isArray(entry.matches) ? entry.matches.slice() : []
            });
          }));
          tbody.appendChild(el('tr', null,
            el('td', null, devBtn),
            el('td', { class: 'mono', text: leaseIp(lease) }),
            el('td', { class: 'mono', text: leaseMac(lease) }),
            el('td', null, statusBadge(entry.status, entry.status_label))
          ));
        });
        table.appendChild(tbody);
        tableSlot.appendChild(el('div', { class: 'table-wrap' }, table));
      }
    }

    // Don't lose tab switch input clearing in persistent fields: sync handles it.
    sync();
    return {
      sync: sync,
      onLeasesUpdated: sync,
      onEnter: function () {
        var book = bookFor(S.inv.network);
        // If leases never loaded at boot, try once when entering inventory.
        if (!S.leases.loaded && !S.leases.loading && !book.loading) fire(refreshLeases());
      },
      onLeave: function () {}
    };
  }

  // ---------------------------------------------------------------------------
  // Firewall page
  // ---------------------------------------------------------------------------

  function firewallSyncIfActive() {
    if (currentView && currentView.id === 'firewall' && typeof currentView.sync === 'function') currentView.sync();
  }

  function stopFirewall(silent) {
    var fw = S.firewall;
    fw.running = false;
    fw.gen = (fw.gen || 0) + 1;
    if (fw.timer) {
      clearTimeout(fw.timer);
      fw.timer = null;
    }
    if (!silent) firewallSyncIfActive();
  }

  function startFirewall() {
    var fw = S.firewall;
    if (fw.running || !S.connected) return;
    fw.running = true;
    fw.error = '';
    fw.backoff = FIREWALL_POLL_MS;
    fw.gen = (fw.gen || 0) + 1;
    var gen = fw.gen;
    firewallSyncIfActive();
    fire(firewallPoll(gen));
  }

  async function firewallPoll(gen) {
    var fw = S.firewall;
    if (!fw.running || gen !== fw.gen || !S.connected) return;
    if (S.page !== 'firewall') {
      stopFirewall(true);
      return;
    }
    var res = await api('firewall/poll', {});
    if (!fw.running || gen !== fw.gen || S.firewall !== fw) return;
    if (!S.connected) {
      fw.running = false;
      fw.gen++;
      return;
    }
    if (S.page !== 'firewall') {
      stopFirewall(true);
      return;
    }
    var delay = FIREWALL_POLL_MS;
    if (res.ok) {
      fw.error = '';
      fw.backoff = FIREWALL_POLL_MS;
      var evs = Array.isArray(res.events) ? res.events : [];
      if (evs.length) {
        fw.total += evs.length;
        // Events arrive chronological (oldest first); keep newest-first buffer.
        var incoming = evs.slice().reverse();
        fw.events = incoming.concat(fw.events).slice(0, FIREWALL_LIMIT);
      }
      delay = FIREWALL_POLL_MS;
    } else {
      fw.error = res.error || 'TFK-Router-Abfrage fehlgeschlagen.';
      if (fw.backoff && fw.backoff > FIREWALL_POLL_MS) {
        fw.backoff = Math.min(fw.backoff * 2, FIREWALL_BACKOFF_MAX_MS);
      } else {
        fw.backoff = FIREWALL_BACKOFF_MS;
      }
      delay = fw.backoff;
    }
    firewallSyncIfActive();
    if (!fw.running || gen !== fw.gen) return;
    fw.timer = setTimeout(function () {
      fw.timer = null;
      fire(firewallPoll(gen));
    }, delay);
  }

  function firewallVisibleEvents() {
    var fw = S.firewall;
    var needle = String(fw.query || '').trim().toLowerCase();
    var filter = fw.actionFilter || 'all';
    return (fw.events || []).filter(function (ev) {
      var cells = ev && Array.isArray(ev.cells) ? ev.cells : [];
      var action = cells[1] !== null && cells[1] !== undefined ? String(cells[1]) : (ev && ev.action !== null && ev.action !== undefined ? String(ev.action) : '');
      if (filter !== 'all' && action !== filter) return false;
      if (!needle) return true;
      return cells.join(' ').toLowerCase().indexOf(needle) !== -1;
    });
  }

  function mountFirewall(content, headerActions) {
    var toggleBtn = mkButton('Live-Stream starten', { cls: 'primary' });
    toggleBtn.addEventListener('click', guard(function () {
      var fw = S.firewall;
      if (fw.running) {
        stopFirewall();
        fw.error = '';
        firewallSyncIfActive();
      } else {
        startFirewall();
      }
    }));
    headerActions.appendChild(toggleBtn);

    var statusRow = el('div', { class: 'toolbar between wrap' });
    var chipSlot = el('div');
    var counterEl = el('span', { class: 'muted small' });
    statusRow.append(chipSlot, counterEl);
    content.appendChild(statusRow);

    var errorSlot = el('div');
    content.appendChild(errorSlot);

    var actionSelect = el('select', { class: 'input', 'aria-label': 'Aktion filtern' });
    var searchInput = el('input', {
      class: 'input search', type: 'search', placeholder: 'TFK-Router-Ereignisse suchen',
      'aria-label': 'TFK-Router-Ereignisse suchen', autocomplete: 'off'
    });
    var countEl = el('span', { class: 'muted small' });
    content.appendChild(el('div', { class: 'toolbar wrap' }, actionSelect, searchInput, countEl));

    var tableSlot = el('div');
    content.appendChild(tableSlot);

    var lastActionSig = null;
    var pendingActionOpts = false;

    actionSelect.addEventListener('change', function () {
      S.firewall.actionFilter = actionSelect.value || 'all';
      sync();
    });
    actionSelect.addEventListener('blur', function () {
      if (pendingActionOpts) { pendingActionOpts = false; sync(); }
    });
    searchInput.addEventListener('input', function () {
      S.firewall.query = searchInput.value;
      sync();
    });

    function refreshTable() {
      var fw = S.firewall;
      var visible = firewallVisibleEvents();
      countEl.textContent = visible.length + ' von ' + fw.events.length + ' Ereignissen';
      clear(tableSlot);
      if (!fw.events.length) {
        tableSlot.appendChild(el('div', {
          class: 'empty-state',
          text: 'Noch keine TFK-Router-Ereignisse.'
        }));
        return;
      }
      if (!visible.length) {
        tableSlot.appendChild(el('div', { class: 'empty-state', text: 'Keine Ereignisse entsprechen diesen Filtern.' }));
        return;
      }
      var table = el('table', { class: 'data-table firewall-table' });
      table.appendChild(el('thead', null, el('tr', null,
        ['Zeit', 'Aktion', 'Richtung', 'Schnittstelle', 'Protokoll', 'Quelle', 'Ziel', 'Regel', 'Anzahl'].map(function (t) {
          return el('th', { text: t });
        })
      )));
      var tbody = el('tbody');
      visible.forEach(function (ev) {
        var c = [];
        var raw = ev && Array.isArray(ev.cells) ? ev.cells : [];
        for (var i = 0; i < 9; i++) c.push(raw[i] !== null && raw[i] !== undefined ? String(raw[i]) : '');
        tbody.appendChild(el('tr', null,
          el('td', { class: 'mono nowrap', text: c[0] }),
          el('td', null, actionBadge(c[1])),
          el('td', { text: c[2] }),
          el('td', { text: c[3] }),
          el('td', { text: c[4] }),
          el('td', { class: 'mono', text: c[5] }),
          el('td', { class: 'mono', text: c[6] }),
          el('td', { text: c[7] }),
          el('td', { class: 'mono', text: c[8] })
        ));
      });
      table.appendChild(tbody);
      tableSlot.appendChild(el('div', { class: 'table-wrap tall' }, table));
    }

    function sync() {
      var fw = S.firewall;
      setBtnLabel(toggleBtn, fw.running ? 'Stream stoppen' : 'Live-Stream starten');
      toggleBtn.classList.toggle('primary', !fw.running);
      toggleBtn.classList.toggle('secondary', fw.running);
      var visible = firewallVisibleEvents();
      clear(chipSlot);
      var chipCls = fw.running ? (fw.error ? 'warning' : 'success') : 'neutral';
      chipSlot.appendChild(el('span', {
        class: 'chip ' + chipCls,
        text: 'TFK-Router-Stream · ' + (fw.running ? 'Live' : 'Gestoppt') + ' · ' + visible.length
      }));
      counterEl.textContent = 'Insgesamt ' + fw.total + ' Ereignisse empfangen';
      setBanner(errorSlot, fw.error, 'danger');

      // action options from loaded events; don't rebuild while select focused
      var actions = {};
      (fw.events || []).forEach(function (ev) {
        var cells = ev && Array.isArray(ev.cells) ? ev.cells : [];
        var a = cells[1] !== null && cells[1] !== undefined ? String(cells[1]) : (ev && ev.action ? String(ev.action) : '');
        if (a) actions[a] = true;
      });
      var actionList = Object.keys(actions).sort(function (a, b) { return a.localeCompare(b, 'de'); });
      var cur = fw.actionFilter || 'all';
      if (cur !== 'all' && actionList.indexOf(cur) === -1) actionList.push(cur);
      var sig = actionList.join('|') + '#' + cur;
      if (sig !== lastActionSig) {
        if (document.activeElement === actionSelect) {
          pendingActionOpts = true;
        } else {
          lastActionSig = sig;
          clear(actionSelect);
          actionSelect.appendChild(el('option', { value: 'all', text: 'Alle' }));
          actionList.forEach(function (a) {
            actionSelect.appendChild(el('option', { value: a, text: a }));
          });
          actionSelect.value = cur;
        }
      }
      if (searchInput.value !== fw.query) searchInput.value = fw.query;
      refreshTable();
    }

    sync();
    return {
      sync: sync,
      onEnter: function () { sync(); },
      onLeave: function () { stopFirewall(true); }
    };
  }

  // ---------------------------------------------------------------------------
  // Services page
  // ---------------------------------------------------------------------------

  function servicesSyncIfActive() {
    if (currentView && currentView.id === 'services' && typeof currentView.sync === 'function') currentView.sync();
  }

  async function loadServices() {
    var sv = S.services;
    if (sv.loading) return;
    var seq = ++sv.seq;
    sv.loading = true;
    sv.error = '';
    servicesSyncIfActive();
    var res = await api('services/list', {});
    if (seq !== sv.seq || S.services !== sv) return res;
    sv.loading = false;
    if (res.ok) {
      sv.list = Array.isArray(res.services) ? res.services : [];
      sv.error = '';
    } else if (S.connected) {
      sv.error = res.error || 'Dienste konnten nicht geladen werden.';
    }
    servicesSyncIfActive();
    return res;
  }

  function openServiceConfirm(service, action) {
    var label = SERVICE_ACTIONS[action] || action;
    var actionVerb = action === 'restart' ? 'neu starten' : (action === 'stop' ? 'stoppen' : 'starten');
    var serviceId = service.id || service.name || '';
    var serviceName = service.description || service.name || serviceId;
    var st = { pending: false, error: '', closed: false };
    var m = openModal({
      title: 'Dienstaktion bestätigen',
      canClose: function () { return !st.pending; },
      onClose: function () { st.closed = true; }
    });
    m.body.appendChild(el('p', {
      class: 'confirm-question',
      text: 'Dienst ' + serviceId + ' (' + serviceName + ') auf dem TFK Router ' + actionVerb + '?'
    }));
    if (service.description) m.body.appendChild(el('p', { class: 'muted', text: String(service.description) }));
    var errSlot = el('div');
    m.body.appendChild(errSlot);
    var cancelBtn = button('Abbrechen', 'secondary', function () { if (!st.pending) closeModal(); });
    var confirmBtn = mkButton(label, { cls: action === 'stop' ? 'danger' : 'primary' });
    function sync() {
      if (st.closed) return;
      setBanner(errSlot, st.error, 'danger');
      cancelBtn.disabled = st.pending;
      setBtnState(confirmBtn, st.pending, st.pending);
      m.closeBtn.disabled = st.pending;
    }
    confirmBtn.addEventListener('click', guard(async function () {
      if (st.pending) return;
      st.pending = true;
      st.error = '';
      S.services.actionBusy = true;
      sync();
      servicesSyncIfActive();
      var res = await api('services/action', { action: action, id: service.id });
      if (st.closed) {
        st.pending = false;
        S.services.actionBusy = false;
        return;
      }
      st.pending = false;
      S.services.actionBusy = false;
      if (!res.ok) {
        if (Array.isArray(res.services)) S.services.list = res.services;
        if (S.connected) {
          st.error = res.error || (label + ' fehlgeschlagen.');
          sync();
          servicesSyncIfActive();
        }
        return;
      }
      if (Array.isArray(res.services)) S.services.list = res.services;
      closeModal(true);
      toast(res.message ? String(res.message) : (label + ': ' + (service.id || '') + ' ausgeführt.'), 'success');
      servicesSyncIfActive();
      if (!Array.isArray(res.services)) fire(loadServices());
    }));
    m.foot.append(cancelBtn, confirmBtn);
    sync();
  }

  function mountServices(content, headerActions) {
    var refreshBtn = mkButton('Aktualisieren', { cls: 'secondary' });
    refreshBtn.addEventListener('click', guard(function () { return loadServices(); }));
    headerActions.appendChild(refreshBtn);

    var searchInput = el('input', {
      class: 'input search', type: 'search', placeholder: 'Dienste suchen',
      'aria-label': 'Dienste suchen', autocomplete: 'off'
    });
    var countEl = el('span', { class: 'muted small' });
    content.appendChild(el('div', { class: 'toolbar wrap' }, searchInput, countEl));
    var bannerSlot = el('div');
    content.appendChild(bannerSlot);
    var tableSlot = el('div');
    content.appendChild(tableSlot);

    searchInput.addEventListener('input', function () {
      S.services.query = searchInput.value;
      sync();
    });

    function sync() {
      var sv = S.services;
      setBtnState(refreshBtn, false, sv.loading);
      if (searchInput.value !== sv.query) searchInput.value = sv.query;
      setBanner(bannerSlot, sv.error, 'danger');
      clear(tableSlot);
      var list = Array.isArray(sv.list) ? sv.list : null;
      var needle = String(sv.query || '').trim().toLowerCase();
      var visible = list ? list.filter(function (s) {
        if (!s) return false;
        return [s.id || '', s.name || '', s.description || ''].join(' ').toLowerCase().indexOf(needle) !== -1;
      }) : [];
      countEl.textContent = list ? (visible.length + ' Dienste') : '';
      if (!list) {
        tableSlot.appendChild(el('div', {
          class: 'empty-state',
          text: sv.loading ? 'Wird geladen…' : 'Keine Dienste vorhanden.'
        }));
        return;
      }
      if (!visible.length) {
        tableSlot.appendChild(el('div', { class: 'empty-state', text: 'Keine Dienste vorhanden.' }));
        return;
      }
      var busy = sv.loading || sv.actionBusy;
      var table = el('table', { class: 'data-table' });
      table.appendChild(el('thead', null, el('tr', null,
        el('th', { text: 'Dienst' }),
        el('th', { text: 'Status' }),
        el('th', { text: 'Aktionen' })
      )));
      var tbody = el('tbody');
      visible.forEach(function (s) {
        var name = s.name || s.id || '';
        var desc = s.description || '';
        var stateCls = 'badge-neutral';
        var stateLabel = 'unbekannt';
        if (s.running === true) { stateCls = 'badge-success'; stateLabel = 'läuft'; }
        else if (s.running === false) { stateCls = 'badge-danger'; stateLabel = 'gestoppt'; }
        var actions = el('div', { class: 'row-actions' });
        if (!s.running) {
          var startBtn = button('Starten', 'secondary small', function () {
            openServiceConfirm(s, 'start');
          });
          startBtn.disabled = busy;
          actions.appendChild(startBtn);
        }
        var restartBtn = button('Neu starten', 'secondary small', function () {
          openServiceConfirm(s, 'restart');
        });
        restartBtn.disabled = busy;
        actions.appendChild(restartBtn);
        var stopBlocked = !!(s.locked || !s.can_stop);
        var stopBtn = button('Stoppen', 'danger small', function () {
          if (stopBlocked) return;
          openServiceConfirm(s, 'stop');
        }, stopBlocked ? 'Gesperrter oder zentraler Dienst: Stoppen ist gesperrt. Neu starten verwenden.' : null);
        stopBtn.disabled = busy || stopBlocked;
        if (stopBlocked) stopBtn.title = 'Gesperrter oder zentraler Dienst: Stoppen ist gesperrt. Neu starten verwenden.';
        actions.appendChild(stopBtn);
        tbody.appendChild(el('tr', null,
          el('td', null,
            el('div', { class: 'strong', text: name }),
            desc ? el('div', { class: 'small muted', text: desc }) : null
          ),
          el('td', null, el('span', { class: 'badge ' + stateCls, text: stateLabel })),
          el('td', null, actions)
        ));
      });
      table.appendChild(tbody);
      tableSlot.appendChild(el('div', { class: 'table-wrap' }, table));
    }

    sync();
    return {
      sync: sync,
      onEnter: function () {
        if (S.services.list === null && !S.services.loading) fire(loadServices());
        sync();
      },
      onLeave: function () {}
    };
  }

  // ---------------------------------------------------------------------------
  // System log page
  // ---------------------------------------------------------------------------

  function syslogSyncIfActive() {
    if (currentView && currentView.id === 'syslog' && typeof currentView.sync === 'function') currentView.sync();
  }

  function stopSyslogAutoTimer() {
    if (S.syslog && S.syslog.autoTimer) {
      clearInterval(S.syslog.autoTimer);
      S.syslog.autoTimer = null;
    }
  }

  function startSyslogAutoTimer() {
    stopSyslogAutoTimer();
    if (!S.syslog.auto) return;
    S.syslog.autoTimer = setInterval(function () {
      var sl = S.syslog;
      if (!S.connected || S.page !== 'syslog' || !sl.auto) return;
      if (document.hidden) return;
      if (sl.loading || S.activeModal) return;
      fire(loadSyslog(1));
    }, SYSLOG_AUTO_MS);
  }

  function startProbe() {
    var sl = S.syslog;
    if (sl.probing) return;
    sl.probing = true;
    sl.probed = false;
    sl.probe = MON_LOGS.map(function () { return null; });
    var mySl = sl;
    var gen = ++sl.probeGen;
    (async function () {
      for (var i = 0; i < MON_LOGS.length; i++) {
        if (!S.connected || S.screen !== 'app') break;
        if (S.syslog !== mySl || mySl.probeGen !== gen) return;
        var log = MON_LOGS[i];
        var res = await api('syslog/probe', { log: log });
        if (S.syslog !== mySl || mySl.probeGen !== gen) return;
        if (!S.connected || S.screen !== 'app') break;
        if (res.ok) {
          var access = res.access === 'readable' || res.access === 'empty' || res.access === 'unreadable'
            ? res.access : 'unreadable';
          mySl.probe[i] = { log: log, access: access, reason: res.reason ? String(res.reason) : '' };
        } else {
          if (res.needs_login) break;
          mySl.probe[i] = { log: log, access: 'unreadable', reason: res.error ? String(res.error) : '' };
        }
        if (S.syslog === mySl && mySl.probeGen === gen) syslogSyncIfActive();
      }
    })().catch(reportError).then(function () {
      if (S.syslog !== mySl || mySl.probeGen !== gen) return;
      if (mySl.probing) {
        mySl.probing = false;
        mySl.probed = true;
        if (S.connected) syslogSyncIfActive();
      }
    });
  }

  async function loadSyslog(page) {
    var sl = S.syslog;
    if (!S.connected) return;
    page = Math.max(1, Number(page) || 1);
    if (sl.debounceTimer) { clearTimeout(sl.debounceTimer); sl.debounceTimer = null; }
    var seq = ++sl.seq;
    sl.loading = true;
    sl.error = '';
    sl.page = page;
    syslogSyncIfActive();
    var local = scansAll(sl.log);
    var body = {
      log: sl.log,
      page: page,
      count: sl.count,
      severity: sl.severity || '',
      search: local ? '' : String(sl.search || '').trim()
    };
    var res = await api('syslog/read', body);
    if (seq !== sl.seq || S.syslog !== sl) return res;
    sl.loading = false;
    if (!res.ok) {
      if (S.connected) {
        sl.error = res.error || 'Log konnte nicht gelesen werden.';
        if (sl.rowsLog !== sl.log) { sl.rows = []; sl.rowsLog = null; }
      }
      syslogSyncIfActive();
      return res;
    }
    sl.error = '';
    sl.rows = Array.isArray(res.rows) ? res.rows : [];
    sl.rowsLog = sl.log;
    var total = null;
    if (res.total !== null && res.total !== undefined && res.total !== '' && !isNaN(Number(res.total))) {
      total = Number(res.total);
    }
    sl.total = total;
    sl.page = res.page !== null && res.page !== undefined && !isNaN(Number(res.page)) ? Number(res.page) : page;
    var count = res.count !== null && res.count !== undefined && !isNaN(Number(res.count)) ? Number(res.count) : sl.count;
    sl.page_count = res.page_count !== null && res.page_count !== undefined && !isNaN(Number(res.page_count))
      ? Math.max(1, Number(res.page_count))
      : (total !== null ? Math.max(1, Math.ceil(total / Math.max(1, count))) : 1);
    sl.has_next = res.has_next !== null && res.has_next !== undefined
      ? !!res.has_next
      : (total !== null ? (sl.page * count) < total : sl.rows.length >= sl.count);
    sl.loadedOnce = true;
    syslogSyncIfActive();
    return res;
  }

  function syslogVisibleRows() {
    var sl = S.syslog;
    var rows = Array.isArray(sl.rows) ? sl.rows : [];
    if (!scansAll(sl.log)) return rows;
    var needle = String(sl.search || '').trim().toLowerCase();
    if (!needle) return rows;
    return rows.filter(function (row) {
      var c = rowCells(row);
      return c.join(' ').toLowerCase().indexOf(needle) !== -1;
    });
  }

  function exportSyslogCsv() {
    var sl = S.syslog;
    var rows = syslogVisibleRows();
    if (!rows.length) {
      toast('Keine Zeilen zum Exportieren.', 'error');
      return;
    }
    try {
      var out = csvText(['Time', 'Severity', 'Process', 'Message'], rows.map(function (row) {
        var c = rowCells(row);
        return [c[0], c[1], c[2], c[3]];
      }));
      downloadFile(sl.log + '-log.csv', out, 'text/csv;charset=utf-8');
      toast(rows.length + ' Zeilen exportiert.', 'success');
    } catch (e) {
      toast('Log konnte nicht exportiert werden: ' + (e && e.message ? e.message : String(e)), 'error');
    }
  }

  function mountSyslog(content, headerActions) {
    void headerActions;
    var sl0 = S.syslog;
    var logSelect = el('select', { class: 'input', id: 'syslog-log', 'aria-label': 'Log' });
    var severitySelect = el('select', { class: 'input', id: 'syslog-severity', 'aria-label': 'Schweregrad' });
    SEVERITIES.forEach(function (s) {
      severitySelect.appendChild(el('option', { value: s.value, text: s.label }));
    });
    severitySelect.value = sl0.severity || '';
    var searchInput = el('input', {
      class: 'input search', type: 'search', id: 'syslog-search',
      'aria-label': 'Suchbegriff', autocomplete: 'off'
    });
    searchInput.value = sl0.search || '';
    var countSelect = el('select', { class: 'input', id: 'syslog-count', 'aria-label': 'Zeilen' });
    SYSLOG_COUNTS.forEach(function (n) {
      countSelect.appendChild(el('option', { value: String(n), text: String(n) }));
    });
    countSelect.value = String(sl0.count || 100);

    var controlsCard = el('section', { class: 'card filters-card' });
    controlsCard.appendChild(el('div', { class: 'toolbar wrap' },
      el('div', { class: 'control' }, el('label', { for: 'syslog-log', text: 'Log' }), logSelect),
      el('div', { class: 'control' }, el('label', { for: 'syslog-severity', text: 'Schweregrad' }), severitySelect),
      el('div', { class: 'control grow' }, el('label', { for: 'syslog-search', text: 'Suchbegriff' }), searchInput),
      el('div', { class: 'control' }, el('label', { for: 'syslog-count', text: 'Zeilen' }), countSelect)
    ));

    var loadBtn = mkButton('Laden', { cls: 'primary' });
    var refreshBtn = mkButton('Aktualisieren', { cls: 'secondary' });
    var prevBtn = button('◀ Zurück', 'secondary small', function () {
      var sl = S.syslog;
      if (sl.loading || sl.page <= 1) return;
      fire(loadSyslog(sl.page - 1));
    });
    var nextBtn = button('Weiter ▶', 'secondary small', function () {
      var sl = S.syslog;
      if (sl.loading || !sl.has_next) return;
      fire(loadSyslog(sl.page + 1));
    });
    var autoCheck = el('input', { type: 'checkbox', id: 'syslog-auto' });
    autoCheck.checked = !!sl0.auto;
    var autoLabel = el('label', {
      class: 'check', for: 'syslog-auto',
      title: 'Lädt Seite 1 alle 10 Sekunden neu, solange diese Seite offen ist.'
    }, autoCheck, el('span', { text: 'Automatisch aktualisieren' }));
    var statusSpan = el('span', { class: 'muted small' });
    var probeSpan = el('span', { class: 'muted small' });
    controlsCard.appendChild(el('div', { class: 'toolbar wrap controls-row' },
      loadBtn, refreshBtn, prevBtn, nextBtn, autoLabel, statusSpan, probeSpan
    ));

    var errorSlot = el('div');
    content.appendChild(controlsCard);
    content.appendChild(errorSlot);

    var matchInfoEl = el('span', { class: 'muted small' });
    var exportBtn = mkButton('CSV exportieren…', { cls: 'secondary' });
    content.appendChild(el('div', { class: 'toolbar between wrap' }, matchInfoEl, exportBtn));
    var tableSlot = el('div');
    content.appendChild(tableSlot);

    var lastLogSig = null;
    var pendingLogOpts = false;

    function scheduleReload() {
      var sl = S.syslog;
      if (sl.debounceTimer) clearTimeout(sl.debounceTimer);
      sl.debounceTimer = setTimeout(function () {
        sl.debounceTimer = null;
        if (S.page === 'syslog' && S.connected && S.syslog === sl) fire(loadSyslog(1));
      }, SYSLOG_DEBOUNCE_MS);
    }

    logSelect.addEventListener('change', function () {
      var sl = S.syslog;
      if (logSelect.value === sl.log) return;
      sl.log = logSelect.value;
      sl.page = 1;
      sl.total = null;
      sl.page_count = 1;
      sl.has_next = false;
      sl.rows = [];
      sl.rowsLog = null;
      sl.error = '';
      sl.loadedOnce = false;
      sync();
      scheduleReload();
    });
    logSelect.addEventListener('blur', function () {
      if (pendingLogOpts) { pendingLogOpts = false; sync(); }
    });
    severitySelect.addEventListener('change', function () {
      S.syslog.severity = severitySelect.value || '';
      S.syslog.page = 1;
      sync();
      scheduleReload();
    });
    countSelect.addEventListener('change', function () {
      var n = Number(countSelect.value);
      S.syslog.count = SYSLOG_COUNTS.indexOf(n) !== -1 ? n : 100;
      S.syslog.page = 1;
      sync();
      scheduleReload();
    });
    searchInput.addEventListener('input', function () {
      S.syslog.search = searchInput.value;
      if (scansAll(S.syslog.log)) {
        sync();
      } else {
        scheduleReload();
      }
    });
    loadBtn.addEventListener('click', guard(function () {
      if (S.syslog.loading) return;
      return loadSyslog(1);
    }));
    refreshBtn.addEventListener('click', guard(function () {
      if (S.syslog.loading) return;
      return loadSyslog(S.syslog.page || 1);
    }));
    autoCheck.addEventListener('change', function () {
      S.syslog.auto = autoCheck.checked;
      if (autoCheck.checked) startSyslogAutoTimer();
      else stopSyslogAutoTimer();
    });
    exportBtn.addEventListener('click', guard(exportSyslogCsv));

    function logOptionModel() {
      var sl = S.syslog;
      function rank(a) {
        if (!a) return 2;
        if (a.access === 'readable') return 0;
        if (a.access === 'empty') return 1;
        return 3;
      }
      var indices = MON_LOGS.map(function (_, i) { return i; });
      indices.sort(function (a, b) {
        var ra = rank(sl.probe[a]);
        var rb = rank(sl.probe[b]);
        if (ra !== rb) return ra - rb;
        return a - b;
      });
      return indices.map(function (i) {
        var log = MON_LOGS[i];
        var a = sl.probe[i];
        var label = log;
        var disabled = false;
        var title = '';
        if (a && a.access === 'empty') label = log + ' (leer)';
        if (a && a.access === 'unreadable') {
          disabled = true;
          title = 'Nicht lesbar: ' + (a.reason || '');
        }
        return { log: log, label: label, disabled: disabled, title: title };
      });
    }

    function sync() {
      var sl = S.syslog;
      if (S.syslog !== sl) return;
      // log picker (leave open dropdown alone while focused)
      var model = logOptionModel();
      var sig = model.map(function (o) {
        return o.log + ':' + o.label + ':' + (o.disabled ? '1' : '0') + ':' + o.title;
      }).join('|');
      if (sig !== lastLogSig) {
        if (document.activeElement === logSelect) {
          pendingLogOpts = true;
        } else {
          lastLogSig = sig;
          clear(logSelect);
          model.forEach(function (o) {
            var opt = el('option', {
              value: o.log, text: o.label,
              disabled: o.disabled, title: o.title || null
            });
            if (o.log === sl.log) opt.selected = true;
            logSelect.appendChild(opt);
          });
          // Ensure the current log is shown selected even if its option is disabled.
          Array.prototype.forEach.call(logSelect.options, function (opt) {
            if (opt.value === sl.log) opt.selected = true;
          });
        }
      }
      severitySelect.value = sl.severity || '';
      countSelect.value = String(sl.count);
      if (searchInput.value !== sl.search) searchInput.value = sl.search || '';
      var local = scansAll(sl.log);
      var ph = local ? 'Geladene Zeilen filtern' : 'Suchbegriff';
      var tt = local
        ? 'Die Suche in diesem Log auf dem TFK Router dauert zu lange, daher wird nur die geladene Seite gefiltert.'
        : 'Wird beim Laden des Logs auf dem TFK Router gesucht.';
      if (searchInput.placeholder !== ph) searchInput.placeholder = ph;
      if (searchInput.title !== tt) searchInput.title = tt;
      autoCheck.checked = !!sl.auto;
      loadBtn.disabled = !!sl.loading;
      setBtnState(loadBtn, false, sl.loading);
      setBtnState(refreshBtn, false, sl.loading);
      prevBtn.disabled = !!sl.loading || sl.page <= 1;
      nextBtn.disabled = !!sl.loading || !sl.has_next;
      probeSpan.textContent = sl.probing ? 'Zugriff wird geprüft…' : '';
      if (sl.loading) {
        statusSpan.textContent = 'Wird geladen…';
      } else if (sl.total !== null) {
        statusSpan.textContent = 'Seite ' + sl.page + ' von ' + sl.page_count + ' · ' + sl.total + ' Einträge';
      } else {
        statusSpan.textContent = 'Seite ' + sl.page + ' von ' + sl.page_count + ' · ' + (sl.rows || []).length + ' Einträge';
      }
      setBanner(errorSlot, sl.error, 'danger');

      var visible = syslogVisibleRows();
      var needle = String(sl.search || '').trim();
      if (local && needle) {
        matchInfoEl.textContent = visible.length + ' von ' + (sl.rows || []).length + ' geladenen Zeilen passen.';
      } else {
        matchInfoEl.textContent = '';
      }
      setBtnState(exportBtn, visible.length === 0, false);
      clear(tableSlot);
      if (!visible.length) {
        tableSlot.appendChild(el('div', {
          class: 'empty-state',
          text: sl.loading && !(sl.rows || []).length ? 'Wird geladen…' : 'Keine Logeinträge geladen.'
        }));
      } else {
        var table = el('table', { class: 'data-table syslog-table' });
        table.appendChild(el('thead', null, el('tr', null,
          el('th', { text: 'Zeit' }),
          el('th', { text: 'Schweregrad' }),
          el('th', { text: 'Prozess' }),
          el('th', { text: 'Meldung' })
        )));
        var tbody = el('tbody');
        visible.forEach(function (row) {
          var c = rowCells(row);
          tbody.appendChild(el('tr', null,
            el('td', { class: 'mono nowrap', text: c[0] }),
            el('td', { text: c[1] }),
            el('td', { class: 'nowrap', text: c[2] }),
            el('td', { class: 'msg-cell', text: c[3] })
          ));
        });
        table.appendChild(tbody);
        tableSlot.appendChild(el('div', { class: 'table-wrap tall' }, table));
      }
    }

    sync();
    return {
      sync: sync,
      onEnter: function () {
        sync();
        if (!S.syslog.probed && !S.syslog.probing) startProbe();
        if (!S.syslog.loadedOnce && !S.syslog.loading) fire(loadSyslog(1));
        if (S.syslog.auto) startSyslogAutoTimer();
      },
      onLeave: function () {
        stopSyslogAutoTimer();
        if (S.syslog.debounceTimer) {
          clearTimeout(S.syslog.debounceTimer);
          S.syslog.debounceTimer = null;
        }
      }
    };
  }

  // ---------------------------------------------------------------------------
  // Network activity page
  // ---------------------------------------------------------------------------

  function activitySyncIfActive() {
    if (currentView && currentView.id === 'activity' && typeof currentView.sync === 'function') currentView.sync();
  }

  async function loadActivity(forceLeases) {
    var act = S.activity;
    if (act.loading) return;
    var seq = ++act.seq;
    act.loading = true;
    act.error = '';
    act.leaseWarning = '';
    activitySyncIfActive();
    if (forceLeases || !S.leases.loaded) {
      var lr = await refreshLeases();
      if (seq !== act.seq || S.activity !== act || !S.connected) return;
      if (lr && !lr.ok) {
        if (!S.leases.snapshot || !Array.isArray(S.leases.dynamic)) {
          act.loading = false;
          act.error = lr.error || S.leases.error || 'Leases konnten nicht geladen werden.';
          activitySyncIfActive();
          return;
        }
        act.leaseWarning = lr.error || S.leases.error || 'Leases konnten nicht aktualisiert werden.';
      }
    }
    if (!S.connected || seq !== act.seq || S.activity !== act) { act.loading = false; return; }
    var events = (S.firewall.events || []).map(function (ev) {
      var cells = ev && Array.isArray(ev.cells) ? ev.cells : [];
      return {
        action: cells[1] !== null && cells[1] !== undefined ? String(cells[1]) : (ev && ev.action !== null && ev.action !== undefined ? String(ev.action) : ''),
        endpoints: ev && Array.isArray(ev.endpoints) ? ev.endpoints : [],
        time: cells[0] !== null && cells[0] !== undefined ? String(cells[0]) : ''
      };
    });
    var body = {
      snapshot: S.leases.snapshot || { managed: [], other: [] },
      dynamic: Array.isArray(S.leases.dynamic) ? S.leases.dynamic : [],
      events: events
    };
    activitySyncIfActive();
    var res = await api('activity/analyze', body);
    if (seq !== act.seq || S.activity !== act) return;
    act.loading = false;
    if (!res.ok) {
      if (S.connected) act.error = res.error || 'Analyse fehlgeschlagen.';
      activitySyncIfActive();
      return;
    }
    act.data = res;
    act.error = '';
    act.loaded = true;
    activitySyncIfActive();
  }

  function renderAnalysisBody(slot) {
    clear(slot);
    var act = S.activity;
    var d = act.data;
    if (!d) {
      slot.appendChild(el('div', {
        class: 'empty-state',
        text: act.loading ? 'Wird geladen…' : 'Noch keine Analyse geladen.'
      }));
      return;
    }
    if (d.unknown_warning) {
      slot.appendChild(el('p', { class: 'analysis-warning', text: String(d.unknown_warning) }));
    }
    var inactive = d.inactive_static !== null && d.inactive_static !== undefined ? Number(d.inactive_static) : 0;
    slot.appendChild(el('p', {
      class: 'analysis-line',
      text: inactive + ' statische Geräte ohne beobachtete TFK-Router-Aktivität'
    }));

    var segs = Array.isArray(d.segments) ? d.segments : [];
    var segDetails = el('details', { class: 'analysis-details' }, el('summary', { text: 'Zustand der Segmente' }));
    var segBody = el('div', { class: 'details-body' });
    if (!segs.length) {
      segBody.appendChild(el('div', { class: 'muted', text: 'Keine Segmente vorhanden.' }));
    } else {
      segs.forEach(function (seg) {
        segBody.appendChild(el('div', {
          class: 'analysis-line',
          text: (seg.label || '') + ' · ' +
            (seg.active !== null && seg.active !== undefined ? seg.active : 0) + ' von ' +
            (seg.known !== null && seg.known !== undefined ? seg.known : 0) + ' aktiv · ' +
            (seg.blocks !== null && seg.blocks !== undefined ? seg.blocks : 0) + ' Blockierungen · durchschnittliches Risiko ' +
            (seg.avg_risk !== null && seg.avg_risk !== undefined ? seg.avg_risk : 0)
        }));
      });
    }
    segDetails.appendChild(segBody);
    slot.appendChild(segDetails);

    var devices = Array.isArray(d.devices) ? d.devices : [];
    var devDetails = el('details', { class: 'analysis-details' }, el('summary', {
      text: 'Geräte nach Risiko (' + devices.length + ')'
    }));
    var devBody = el('div', { class: 'details-body' });
    if (!devices.length) {
      devBody.appendChild(el('div', { class: 'muted', text: 'Keine aktiven Geräte.' }));
    } else {
      devices.forEach(function (dev) {
        var ip = dev.ip !== null && dev.ip !== undefined ? String(dev.ip) : '';
        var name = dev.name !== null && dev.name !== undefined ? String(dev.name) : '';
        var risk = dev.risk !== null && dev.risk !== undefined ? dev.risk : 0;
        var row = el('details', { class: 'device-row' });
        row.appendChild(el('summary', { class: 'device-summary' },
          el('span', { class: 'mono', text: ip }),
          '  ',
          el('span', { class: 'device-name', text: name }),
          '  ·  Risiko ' + risk
        ));
        var detail = el('div', { class: 'device-detail' });
        var confKey = dev.confidence !== null && dev.confidence !== undefined ? String(dev.confidence) : '';
        var conf = CONFIDENCE_LABELS[confKey] || confKey;
        detail.appendChild(el('div', {
          class: 'analysis-line',
          text: (dev.segment_label || '') + ' · ' + (dev.mac || '') + ' · Identitätssicherheit ' + conf
        }));
        var passN = dev.pass !== null && dev.pass !== undefined ? dev.pass : 0;
        var blockN = dev.block !== null && dev.block !== undefined ? dev.block : 0;
        detail.appendChild(el('div', {
          class: 'analysis-line',
          text: passN + ' erlaubt · ' + blockN + ' blockiert · zuletzt gesehen ' + (dev.last || '—')
        }));
        var dests = Array.isArray(dev.destinations) ? dev.destinations : [];
        var destDetails = el('details', { class: 'analysis-details nested' }, el('summary', { text: 'Blockierte Ziele' }));
        var destBody = el('div', { class: 'details-body' });
        if (!dests.length) {
          destBody.appendChild(el('div', { class: 'muted', text: 'keine' }));
        } else {
          dests.forEach(function (dest) {
            destBody.appendChild(el('div', {
              class: 'analysis-line mono',
              text: (dest.ip !== null && dest.ip !== undefined ? dest.ip : '') + ' · ' +
                (dest.count !== null && dest.count !== undefined ? dest.count : 0) + ' blockiert'
            }));
          });
        }
        destDetails.appendChild(destBody);
        detail.appendChild(destDetails);
        detail.appendChild(el('div', {
          class: 'analysis-line',
          text: 'TFK-Router-Nachweis: ' + blockN + ' Blockierungen × 6 Punkte'
        }));
        row.appendChild(detail);
        devBody.appendChild(row);
      });
    }
    devDetails.appendChild(devBody);
    slot.appendChild(devDetails);

    var unknown = Array.isArray(d.unknown) ? d.unknown : [];
    var unkDetails = el('details', { class: 'analysis-details' }, el('summary', { text: 'Unbekannte private Adressen' }));
    var unkBody = el('div', { class: 'details-body' });
    if (!unknown.length) {
      unkBody.appendChild(el('div', { class: 'muted', text: 'Keine unbekannten privaten Adressen.' }));
    } else {
      unknown.slice(0, 12).forEach(function (u) {
        unkBody.appendChild(el('div', {
          class: 'analysis-line',
          text: (u.ip !== null && u.ip !== undefined ? u.ip : '') + ' · ' +
            (u.pass !== null && u.pass !== undefined ? u.pass : 0) + ' erlaubt · ' +
            (u.block !== null && u.block !== undefined ? u.block : 0) + ' blockiert'
        }));
      });
    }
    unkDetails.appendChild(unkBody);
    slot.appendChild(unkDetails);
  }

  function mountActivity(content, headerActions) {
    var refreshBtn = mkButton('Aktualisieren', { cls: 'primary' });
    refreshBtn.addEventListener('click', guard(function () { return loadActivity(true); }));
    headerActions.appendChild(refreshBtn);

    var errorSlot = el('div');
    var warningSlot = el('div');
    content.append(errorSlot, warningSlot);

    var analysisCard = el('section', { class: 'card' });
    var headExtra = el('span', { class: 'muted small' });
    analysisCard.appendChild(el('div', { class: 'card-head' },
      el('h2', { class: 'card-title', text: 'Netzwerkanalyse' }),
      headExtra
    ));
    var analysisSlot = el('div', { class: 'analysis-body' });
    analysisCard.appendChild(analysisSlot);
    content.appendChild(analysisCard);

    var poolsCard = renderPoolsCard(content);

    function sync() {
      var act = S.activity;
      setBtnState(refreshBtn, false, act.loading);
      setBanner(errorSlot, act.error, 'danger');
      setBanner(warningSlot, act.leaseWarning, 'warning');
      headExtra.textContent = act.loading ? 'Wird geladen…' : '';
      renderAnalysisBody(analysisSlot);
      poolsCard.sync();
    }

    sync();
    return {
      sync: sync,
      onLeasesUpdated: sync,
      onEnter: function () {
        if (!S.activity.loaded && !S.activity.loading) fire(loadActivity(false));
        else sync();
      },
      onLeave: function () {}
    };
  }

  // ---------------------------------------------------------------------------
  // History page
  // ---------------------------------------------------------------------------

  function historySyncIfActive() {
    if (currentView && currentView.id === 'history' && typeof currentView.sync === 'function') currentView.sync();
  }

  async function loadHistory() {
    var h = S.history;
    if (h.loading) return;
    var seq = ++h.seq;
    h.loading = true;
    h.error = '';
    historySyncIfActive();
    var res = await api('history/list', {});
    if (seq !== h.seq || S.history !== h) return res;
    h.loading = false;
    if (res.ok) {
      h.entries = Array.isArray(res.entries) ? res.entries : [];
      h.error = '';
    } else if (S.connected) {
      h.error = res.error || 'Verlauf konnte nicht geladen werden.';
    }
    historySyncIfActive();
    return res;
  }

  function mountHistory(content, headerActions) {
    var reloadBtn = mkButton('Verlauf neu laden', { cls: 'secondary' });
    reloadBtn.addEventListener('click', guard(function () { return loadHistory(); }));
    headerActions.appendChild(reloadBtn);

    var errorSlot = el('div');
    content.appendChild(errorSlot);
    var listSlot = el('div');
    content.appendChild(listSlot);

    function sync() {
      var h = S.history;
      setBtnState(reloadBtn, false, h.loading);
      setBanner(errorSlot, h.error, 'danger');
      clear(listSlot);
      var entries = Array.isArray(h.entries) ? h.entries : null;
      if (entries === null) {
        listSlot.appendChild(el('div', {
          class: 'empty-state',
          text: h.loading ? 'Wird geladen…' : 'Keine aufgezeichneten Durchläufe.'
        }));
        return;
      }
      if (!entries.length) {
        listSlot.appendChild(el('div', { class: 'empty-state', text: 'Keine aufgezeichneten Durchläufe.' }));
        return;
      }
      entries.forEach(function (entry, idx) {
        var det = el('details', { class: 'history-entry' });
        if (idx === 0) det.open = true;
        det.appendChild(el('summary', {
          text: (entry && entry.timestamp !== null && entry.timestamp !== undefined ? String(entry.timestamp) : '') +
            ' · ' + (entry && entry.user !== null && entry.user !== undefined ? String(entry.user) : '')
        }));
        var body = el('div', { class: 'history-body' });
        var expBtn = button('Durchlauf-Log exportieren…', 'secondary small', function () {
          var ts = entry && entry.timestamp !== null && entry.timestamp !== undefined ? String(entry.timestamp) : '';
          var text = entry && entry.text !== null && entry.text !== undefined ? String(entry.text) : '';
          downloadFile('run-log.txt', ts + '\n' + text + '\n', 'text/plain;charset=utf-8');
          toast('Durchlauf-Log exportiert.', 'success');
        });
        body.appendChild(expBtn);
        body.appendChild(el('pre', {
          class: 'history-pre',
          text: entry && entry.text !== null && entry.text !== undefined ? String(entry.text) : ''
        }));
        det.appendChild(body);
        listSlot.appendChild(det);
      });
    }

    sync();
    return {
      sync: sync,
      onEnter: function () {
        sync();
        fire(loadHistory());
      },
      onLeave: function () {}
    };
  }

  // ---------------------------------------------------------------------------
  // Updates page
  // ---------------------------------------------------------------------------

  function updatesSyncIfActive() {
    if (currentView && currentView.id === 'updates' && typeof currentView.sync === 'function') currentView.sync();
  }

  async function loadUpdates() {
    var up = S.updates;
    if (up.loading) return;
    var seq = ++up.seq;
    up.loading = true;
    up.error = '';
    updatesSyncIfActive();
    var res = await api('updates/load', {});
    if (seq !== up.seq || S.updates !== up) return res;
    up.loading = false;
    if (res.ok) {
      up.data = {
        product: Array.isArray(res.product) ? res.product : [],
        changes: Array.isArray(res.changes) ? res.changes : [],
        config: Array.isArray(res.config) ? res.config : [],
        errors: Array.isArray(res.errors) ? res.errors : []
      };
      up.error = '';
      up.loaded = true;
    } else if (S.connected) {
      up.error = res.error || 'Updates konnten nicht geladen werden.';
    }
    updatesSyncIfActive();
    return res;
  }

  function mountUpdates(content, headerActions) {
    var refreshBtn = mkButton('Neu laden', { cls: 'secondary' });
    refreshBtn.addEventListener('click', guard(function () { return loadUpdates(); }));
    headerActions.appendChild(refreshBtn);

    var errorSlot = el('div');
    content.appendChild(errorSlot);
    var summarySlot = el('div');
    content.appendChild(summarySlot);

    var tabPkg = el('button', { type: 'button', class: 'tab', text: 'Pakete', 'aria-pressed': 'true' });
    var tabCfg = el('button', { type: 'button', class: 'tab', text: 'Konfigurationsänderungen', 'aria-pressed': 'false' });
    tabPkg.addEventListener('click', function () { S.updates.tab = 'packages'; sync(); });
    tabCfg.addEventListener('click', function () { S.updates.tab = 'config'; sync(); });
    content.appendChild(el('div', { class: 'tabs' }, tabPkg, tabCfg));

    var tableSlot = el('div');
    content.appendChild(tableSlot);

    function sync() {
      var up = S.updates;
      setBtnState(refreshBtn, false, up.loading);
      setBanner(errorSlot, up.error, 'danger');
      clear(summarySlot);
      clear(tableSlot);
      tabPkg.classList.toggle('active', up.tab !== 'config');
      tabCfg.classList.toggle('active', up.tab === 'config');
      tabPkg.setAttribute('aria-pressed', up.tab !== 'config' ? 'true' : 'false');
      tabCfg.setAttribute('aria-pressed', up.tab === 'config' ? 'true' : 'false');

      if (!up.data) {
        summarySlot.appendChild(el('div', {
          class: 'empty-state',
          text: up.loading ? 'Wird geladen…' : 'Nichts aufgezeichnet.'
        }));
        return;
      }
      var d = up.data;
      if (d.product && d.product.length) {
        var productCard = el('section', { class: 'card product-card' });
        d.product.forEach(function (row) {
          if (!row) return;
          productCard.appendChild(el('div', { class: 'kv-row' },
            el('span', { class: 'kv-label', text: row.label !== null && row.label !== undefined ? String(row.label) : '' }),
            el('span', { class: 'kv-value', text: row.value !== null && row.value !== undefined ? String(row.value) : '' })
          ));
        });
        summarySlot.appendChild(productCard);
      }
      if (d.errors && d.errors.length) {
        var errBox = el('div', { class: 'banner banner-warning', role: 'status' });
        d.errors.forEach(function (line) {
          errBox.appendChild(el('div', { text: String(line) }));
        });
        summarySlot.appendChild(errBox);
      }
      summarySlot.appendChild(el('p', {
        class: 'updates-status',
        text: d.changes.length + ' Paketänderungen · ' + d.config.length + ' Konfigurationsänderungen.'
      }));

      if (up.tab === 'config') {
        var cfgRows = d.config || [];
        if (!cfgRows.length) {
          tableSlot.appendChild(el('div', { class: 'empty-state', text: 'Nichts aufgezeichnet.' }));
        } else {
          var ctab = el('table', { class: 'data-table' });
          ctab.appendChild(el('thead', null, el('tr', null,
            el('th', { text: 'Zeit' }),
            el('th', { text: 'Benutzer' }),
            el('th', { text: 'Beschreibung' })
          )));
          var ctb = el('tbody');
          cfgRows.forEach(function (row) {
            var c = row && Array.isArray(row.cells) ? row.cells : [];
            function cell(i) { return c[i] !== null && c[i] !== undefined ? String(c[i]) : ''; }
            ctb.appendChild(el('tr', null,
              el('td', { class: 'mono nowrap', text: cell(0) }),
              el('td', { text: cell(1) }),
              el('td', { text: cell(2) })
            ));
          });
          ctab.appendChild(ctb);
          tableSlot.appendChild(el('div', { class: 'table-wrap' }, ctab));
        }
      } else {
        var pkgRows = d.changes || [];
        if (!pkgRows.length) {
          tableSlot.appendChild(el('div', { class: 'empty-state', text: 'Nichts aufgezeichnet.' }));
        } else {
          var ptab = el('table', { class: 'data-table' });
          ptab.appendChild(el('thead', null, el('tr', null,
            ['Zeit', 'Paket', 'Änderung', 'Von', 'Auf'].map(function (t) { return el('th', { text: t }); })
          )));
          var ptb = el('tbody');
          pkgRows.forEach(function (row) {
            var c = row && Array.isArray(row.cells) ? row.cells : [];
            function cell(i) { return c[i] !== null && c[i] !== undefined ? String(c[i]) : ''; }
            ptb.appendChild(el('tr', null,
              el('td', { class: 'mono nowrap', text: cell(0) }),
              el('td', { text: cell(1) }),
              el('td', { text: cell(2) }),
              el('td', { class: 'mono', text: cell(3) }),
              el('td', { class: 'mono', text: cell(4) })
            ));
          });
          ptab.appendChild(ptb);
          tableSlot.appendChild(el('div', { class: 'table-wrap' }, ptab));
        }
      }
    }

    sync();
    return {
      sync: sync,
      onEnter: function () {
        sync();
        fire(loadUpdates());
      },
      onLeave: function () {}
    };
  }

  // ---------------------------------------------------------------------------
  // View registry / init
  // ---------------------------------------------------------------------------

  var VIEWS = {
    inventory: { mount: mountInventory },
    leases: { mount: mountLeases },
    firewall: { mount: mountFirewall },
    services: { mount: mountServices },
    syslog: { mount: mountSyslog },
    activity: { mount: mountActivity },
    history: { mount: mountHistory },
    updates: { mount: mountUpdates }
  };

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && S.activeModal) {
      if (S.activeModal.canClose && S.activeModal.canClose()) closeModal();
    }
  });

  function init() {
    appEl = document.getElementById('app');
    if (!appEl) return;
    toastWrap = el('div', { class: 'toast-container', 'aria-live': 'polite', 'aria-atomic': 'false' });
    document.body.appendChild(toastWrap);
    fire(boot());
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
