(function () {
  'use strict';

  const state = {
    servers: [],
    server: 'all',
    paused: false,
    interval: 15000,
    feedFilter: 'all',
    logFilter: 'all',
    search: '',
    events: [],
    overview: null,
    map: null,
    markerLayer: null,
    world: null,
    worldLayer: null,
    timer: null,
    banned: new Set(),
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  async function api(path, options) {
    const response = await fetch(path, Object.assign({ credentials: 'same-origin' }, options || {}));
    if (response.status === 401) { location.href = '/login'; throw new Error('Unauthorized'); }
    if (!response.ok) throw new Error('Request failed: ' + response.status);
    return response.json();
  }

  function toast(message) {
    const el = $('toast');
    el.textContent = message;
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 2400);
  }

  function worldStyle() {
    const light = document.documentElement.dataset.theme === 'light';
    return {
      color: light ? 'rgba(71,85,105,.55)' : 'rgba(148,163,184,.55)',
      weight: 1,
      fillColor: light ? '#D8E0EC' : '#25344B',
      fillOpacity: 1,
    };
  }

  function popupLine(label, value, cls) {
    const row = document.createElement('div');
    row.className = 'pop-row';
    const key = document.createElement('span');
    key.className = 'pop-label';
    key.textContent = label;
    const val = document.createElement('span');
    val.className = 'pop-value' + (cls ? ' ' + cls : '');
    val.textContent = String(value == null ? '-' : value);
    row.appendChild(key);
    row.appendChild(val);
    return row;
  }

  function shortKind(kind) {
    if (!kind) return 'OTHER';
    if (kind.indexOf('ssh') === 0) return 'SSH';
    if (kind === 'sasl_failed') return 'SASL';
    if (kind === 'postfix_relay') return 'RELAY';
    if (kind === 'postfix_ssl') return 'TLS';
    if (kind === 'postfix_lostauth') return 'AUTH';
    return 'OTHER';
  }

  function kindInfo(kind) {
    if (!kind) return { cls: '', label: 'Event' };
    if (kind.indexOf('ssh') === 0) return { cls: 'kind-ssh', label: 'SSH' };
    if (kind === 'sasl_failed') return { cls: 'kind-sasl', label: 'SASL' };
    if (kind.indexOf('postfix') === 0) return { cls: 'kind-relay', label: 'POSTFIX' };
    return { cls: '', label: kind.toUpperCase() };
  }

  function serverName(id) {
    const s = state.servers.find((x) => String(x.id) === String(id));
    return s ? s.name : 'server #' + id;
  }

  /* ---------- navigation ---------- */
  const PAGE_TEXT = {
    overview: ['Live attack overview', 'Live security telemetry from your monitored servers'],
    servers: ['Servers', 'Add and manage the servers connected to this dashboard'],
    setup: ['Agent setup', 'Connect a new server in three steps'],
    about: ['About', 'What WardenCok does, what is next, and who built it'],
  };

  function setView(view) {
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + view));
    document.querySelectorAll('.nav-item[data-view]').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    $('page-title').textContent = PAGE_TEXT[view][0];
    $('page-subtitle').textContent = PAGE_TEXT[view][1];
    $('sidebar').classList.remove('open');
    if (view === 'servers') loadServers();
    if (view === 'setup') updateSetupCommand();
  }

  document.querySelectorAll('.nav-item[data-view]').forEach((btn) =>
    btn.addEventListener('click', () => setView(btn.dataset.view)));
  $('mobile-menu').addEventListener('click', () => $('sidebar').classList.toggle('open'));

  /* ---------- theme / controls ---------- */
  const themeMedia = window.matchMedia('(prefers-color-scheme: dark)');
  function systemTheme() { return themeMedia.matches ? 'dark' : 'light'; }
  function activeTheme() { return localStorage.getItem('wardencok-theme') || systemTheme(); }
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $('theme-btn').innerHTML = '<svg aria-hidden="true"><use href="#i-' + (theme === 'dark' ? 'sun' : 'moon') + '"/></svg>';
    if (state.worldLayer) state.worldLayer.setStyle(worldStyle());
    if (state.map) setTimeout(() => state.map.invalidateSize(), 60);
  }
  applyTheme(activeTheme());
  $('theme-btn').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('wardencok-theme', next);
    applyTheme(next);
  });
  if (themeMedia.addEventListener) {
    themeMedia.addEventListener('change', () => {
      if (!localStorage.getItem('wardencok-theme')) applyTheme(systemTheme());
    });
  }

  $('pause-btn').addEventListener('click', () => {
    state.paused = !state.paused;
    $('pause-btn').classList.toggle('paused', state.paused);
    $('pause-btn').setAttribute('aria-pressed', String(state.paused));
    $('pause-btn').innerHTML = '<svg><use href="#i-' + (state.paused ? 'play' : 'pause') + '"/></svg>';
    $('live-label').textContent = state.paused ? 'PAUSED' : 'LIVE';
    $('live-dot').className = 'dot ' + (state.paused ? 'dot-warn' : 'dot-ok');
  });
  $('refresh-btn').addEventListener('click', () => loadAll());
  $('interval-select').addEventListener('change', (e) => {
    state.interval = Number(e.target.value);
    restartTimer();
  });
  function restartTimer() {
    clearInterval(state.timer);
    state.timer = setInterval(() => { if (!state.paused) loadAll(); }, state.interval);
  }

  $('server-filter').addEventListener('change', (e) => {
    state.server = e.target.value;
    loadAll();
  });
  $('log-search').addEventListener('input', (e) => { state.search = e.target.value.trim(); renderLogs(); });
  document.querySelectorAll('[data-feed-filter]').forEach((chip) => chip.addEventListener('click', () => {
    state.feedFilter = chip.dataset.feedFilter;
    document.querySelectorAll('[data-feed-filter]').forEach((c) => c.classList.toggle('active', c === chip));
    renderFeed();
  }));
  document.querySelectorAll('[data-log-filter]').forEach((chip) => chip.addEventListener('click', () => {
    state.logFilter = chip.dataset.logFilter;
    document.querySelectorAll('[data-log-filter]').forEach((c) => c.classList.toggle('active', c === chip));
    renderLogs();
  }));

  /* ---------- data ---------- */
  async function loadServers() {
    const data = await api('/api/servers');
    state.servers = data.servers;
    const filter = $('server-filter');
    const current = state.server;
    filter.innerHTML = '<option value="all">All servers</option>' +
      state.servers.map((s) => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
    if (current !== 'all' && state.servers.some((s) => String(s.id) === String(current))) filter.value = current;
    else state.server = 'all';

    const tbody = $('servers-body');
    if (!state.servers.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">No servers added yet.</td></tr>';
    } else {
      tbody.innerHTML = state.servers.map((s) => '<tr>' +
        '<td><strong>' + esc(s.name) + '</strong></td>' +
        '<td class="mono">' + esc(s.host || '-') + '</td>' +
        '<td class="mono">' + s.events + '</td>' +
        '<td class="muted">' + esc(s.last_seen || 'never') + '</td>' +
        '<td><div class="row-actions">' +
        '<button class="mini-btn" data-open="' + s.id + '">Open</button>' +
        '<button class="mini-btn" data-token="' + s.id + '">Token</button>' +
        '<button class="mini-btn danger" data-del="' + s.id + '" aria-label="Delete ' + esc(s.name) + '">Delete</button>' +
        '</div></td></tr>').join('');
    }
    tbody.querySelectorAll('[data-open]').forEach((b) => b.addEventListener('click', () => {
      state.server = b.dataset.open;
      $('server-filter').value = state.server;
      setView('overview');
      loadAll();
    }));
    tbody.querySelectorAll('[data-token]').forEach((b) => b.addEventListener('click', () => {
      const s = state.servers.find((x) => String(x.id) === b.dataset.token);
      prompt('Server token (keep it private):', s.token);
    }));
    tbody.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => {
      if (!confirm('Delete this server and all of its events?')) return;
      await api('/api/servers/' + b.dataset.del, { method: 'DELETE' });
      if (state.server === b.dataset.del) state.server = 'all';
      toast('Server deleted');
      loadServers();
      loadAll();
    }));

    const setup = $('setup-server');
    const setupCurrent = setup.value;
    setup.innerHTML = '<option value="">Choose a server...</option>' +
      state.servers.map((s) => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
    if (setupCurrent) setup.value = setupCurrent;
    updateSetupCommand();
  }

  $('server-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('srv-name').value.trim();
    const host = $('srv-host').value.trim();
    if (!name) return;
    const result = await api('/api/servers', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, host }),
    });
    const box = $('server-result');
    box.hidden = false;
    box.innerHTML = '<strong>Server "' + esc(result.name) + '" added.</strong> Copy its token now:' +
      '<code>' + esc(result.token) + '</code>' +
      '<button class="mini-btn" id="copy-token" style="margin-top:8px">Copy token</button>';
    $('copy-token').addEventListener('click', () => copy(result.token));
    $('srv-name').value = '';
    $('srv-host').value = '';
    await loadServers();
    toast('Server added');
  });

  function updateSetupCommand() {
    const id = $('setup-server').value;
    const server = state.servers.find((s) => String(s.id) === id);
    const base = location.protocol + '//' + location.host;
    $('setup-url').textContent = base;
    if (!server) {
      $('setup-command').textContent = '# Add a server first to generate its install command.';
      return;
    }
    $('setup-command').textContent =
      '# Run on ' + server.name + ' as root (or with sudo)\n' +
      'umask 077\n' +
      'curl -fsSL ' + base + '/agent/' + server.token + '.sh -o /tmp/wardencok-agent.sh\n' +
      'sudo bash /tmp/wardencok-agent.sh\n\n' +
      '# Verify\n' +
      'sudo systemctl status wardencok-agent';
  }
  $('setup-server').addEventListener('change', updateSetupCommand);
  $('copy-setup').addEventListener('click', () => copy($('setup-command').textContent));
  function copy(text) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(() => toast('Copied to clipboard'));
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast('Copied to clipboard');
    }
  }

  async function loadAll() {
    try {
      const s = state.server === 'all' ? '' : '?server=' + encodeURIComponent(state.server);
      const [overview, feed] = await Promise.all([
        api('/api/overview' + (s ? s : '')),
        api('/api/events' + (s ? s + '&' : '?') + 'limit=60'),
      ]);
      state.overview = overview;
      state.events = feed.events;
      state.banned = new Set((overview.markers || []).filter((m) => m.banned).map((m) => m.ip));
      renderKPIs();
      renderTimeline();
      renderTop();
      renderFeed();
      renderLogs();
      renderMap();
      $('live-updated').textContent = 'Updated ' + new Date().toLocaleTimeString();
      $('last-event').textContent = overview.kpis.last_event || '-';
      const age = overview.kpis.last_event ? (Date.now() - new Date(overview.kpis.last_event.replace(' ', 'T')).getTime()) / 1000 : 9999;
      const stale = state.paused || age > 300;
      $('live-dot').className = 'dot ' + (stale ? 'dot-warn' : 'dot-ok');
      $('live-label').textContent = state.paused ? 'PAUSED' : (stale ? 'IDLE' : 'LIVE');
      $('sidebar-dot').className = 'dot ' + (stale ? 'dot-warn' : 'dot-ok');
      $('sidebar-status-text').textContent = state.paused ? 'Live updates paused' : (stale ? 'No recent attacks' : 'Streaming live');
    } catch (err) {
      console.warn(err);
      $('live-updated').textContent = 'Connection error - retrying';
    }
  }

  /* ---------- rendering ---------- */
  function renderKPIs() {
    const k = state.overview.kpis;
    const items = [
      { label: 'Attacks (24h)', value: k.attacks_24h, sub: 'events captured', icon: 'activity', color: 'var(--danger)' },
      { label: 'Unique source IPs', value: k.unique_ips_24h, sub: 'last 24 hours', icon: 'globe', color: 'var(--info)' },
      { label: 'Banned IPs', value: k.banned_ips, sub: 'fail2ban status', icon: 'ban', color: 'var(--danger)' },
      { label: 'SSH attempts', value: k.ssh_24h, sub: 'auth failures', icon: 'terminal', color: 'var(--info)' },
      { label: 'SASL logins', value: k.sasl_24h, sub: 'postfix brute force', icon: 'lock', color: 'var(--warn)' },
      { label: 'Total events', value: k.events_total, sub: 'all time', icon: 'server', color: 'var(--accent)' },
    ];
    $('kpi-grid').innerHTML = items.map((i) => '<div class="kpi" style="--kpi-color:' + i.color + '">' +
      '<div class="kpi-label"><svg aria-hidden="true"><use href="#i-' + i.icon + '"/></svg>' + i.label + '</div>' +
      '<div class="kpi-value">' + Number(i.value || 0).toLocaleString() + '</div>' +
      '<div class="kpi-sub">' + i.sub + '</div></div>').join('');
  }

  function renderTimeline() {
    const t = state.overview.timeline || {};
    const values = [];
    for (let h = 0; h < 24; h++) {
      const hour = String((new Date().getHours() - 23 + h + 24) % 24).padStart(2, '0');
      values.push(t[hour] || 0);
    }
    const max = Math.max(1, ...values);
    $('timeline-total').textContent = values.reduce((a, b) => a + b, 0) + ' events';
    $('timeline-bars').innerHTML = values.map((v) =>
      '<span style="height:' + Math.max(3, (v / max) * 100) + '%" title="' + v + ' events"></span>').join('');
  }

  function renderTop() {
    const top = state.overview.top || [];
    $('top-count').textContent = top.length + ' IPs';
    if (!top.length) { $('top-list').innerHTML = '<p class="empty">No attackers detected yet.</p>'; return; }
    const max = Math.max(1, ...top.map((x) => x.count24 || x.count || 0));
    $('top-list').innerHTML = top.map((x, i) => {
      const count = x.count24 || x.count || 0;
      const sh = x.ssh_count || 0;
      const sa = x.sasl_count || 0;
      const pf = x.postfix_count || 0;
      let dominant = 'ssh_failed';
      if (sa > sh && sa >= pf) dominant = 'sasl_failed';
      else if (pf > sh && pf >= sa) dominant = 'postfix_relay';
      const attack = shortKind(dominant);
      const color = x.banned ? 'var(--muted)' : (dominant.indexOf('ssh') === 0 ? 'var(--info)' : 'var(--danger)');
      return '<div class="top-row"><div class="top-rank">' + (i + 1) + '</div><div>' +
        '<div class="top-ip">' + esc(x.ip) + '</div>' +
        '<div class="top-meta"><span class="cc">' + esc(x.code || '??') + '</span>' +
        '<span>' + esc(x.country || 'Unknown') + '</span>' +
        '<span class="badge badge-kind ' + kindInfo(dominant).cls + '" title="SSH ' + sh + ' / SASL ' + sa + ' / Postfix ' + pf + '">' + esc(attack) + '</span></div>' +
        '<div class="top-bar"><i style="width:' + (count / max) * 100 + '%;background:' + color + '"></i></div></div>' +
        '<div class="top-right"><div class="top-count">' + count + '</div>' +
        '<span class="badge ' + (x.banned ? 'badge-banned' : 'badge-active') + '">' +
        (x.banned ? 'BANNED' : 'ACTIVE') + '</span></div></div>';
    }).join('');
  }

  function renderFeed() {
    let events = state.events;
    if (state.feedFilter === 'ssh') events = events.filter((e) => e.kind.indexOf('ssh') === 0);
    if (state.feedFilter === 'sasl') events = events.filter((e) => e.kind === 'sasl_failed');
    if (state.feedFilter === 'relay') events = events.filter((e) => e.kind === 'postfix_relay');
    const body = $('feed-body');
    if (!events.length) { body.innerHTML = '<tr><td colspan="7" class="empty">No matching events.</td></tr>'; return; }
    body.innerHTML = events.slice(0, 10).map((e) => {
      const info = kindInfo(e.kind);
      const banned = state.banned.has(e.ip);
      return '<tr><td class="mono muted">' + esc((e.ts || '').slice(11)) + '</td>' +
        '<td class="mono table-ip">' + esc(e.ip) + '</td>' +
        '<td><span class="country-cell"><span class="cc">' + esc(e.code || '??') + '</span><span>' + esc(e.country || 'Unknown') + '</span></span></td>' +
        '<td><span class="badge badge-kind ' + info.cls + '">' + esc(info.label) + '</span></td>' +
        '<td class="mono">' + esc(e.username || '-') + '</td>' +
        '<td class="muted">' + esc(e.server_name || '-') + '</td>' +
        '<td><span class="badge ' + (banned ? 'badge-banned' : 'badge-active') + '">' + (banned ? 'BANNED' : 'ACTIVE') + '</span></td></tr>';
    }).join('');
  }

  function renderLogs() {
    let events = state.events;
    if (state.logFilter === 'ssh') events = events.filter((e) => e.kind.indexOf('ssh') === 0);
    if (state.logFilter === 'sasl') events = events.filter((e) => e.kind === 'sasl_failed');
    if (state.search) {
      const q = state.search.toLowerCase();
      events = events.filter((e) => [e.ip, e.username, e.raw, e.kind].some((v) => String(v || '').toLowerCase().includes(q)));
    }
    const console = $('log-console');
    if (!events.length) { console.innerHTML = '<div class="console-line muted">&gt; no matching log lines</div>'; return; }
    console.innerHTML = events.slice(0, 120).map((e) => {
      const cls = e.kind.indexOf('ssh') === 0 ? 'ssh' : (e.kind === 'sasl_failed' ? 'sasl' : 'relay');
      return '<div class="console-line ' + cls + '"><span class="ts">' + esc(e.ts) + '</span>' +
        '<span class="tag">[' + esc(serverName(e.server_id)) + ' / ' + esc(kindInfo(e.kind).label) + ']</span>' +
        '<span class="msg">' + esc(e.raw || e.message || '') + '</span></div>';
    }).join('');
  }

  async function renderMap() {
    if (!state.map) {
      state.map = L.map('world-map', {
        zoomControl: true,
        attributionControl: true,
        worldCopyJump: false,
        minZoom: 1,
        maxZoom: 6,
        maxBounds: [[-85, -190], [85, 190]],
        maxBoundsViscosity: 1,
      }).setView([18, 0], 1);
      state.markerLayer = L.layerGroup().addTo(state.map);
      L.control.attribution({ prefix: false }).addTo(state.map);
      if (!state.world) {
        try {
          const response = await fetch('/static/world.geo.json');
          state.world = await response.json();
        } catch (err) { state.world = null; }
      }
      if (state.world) {
        state.worldLayer = L.geoJSON(state.world, { interactive: false, style: worldStyle() }).addTo(state.map);
        document.documentElement.dataset.mapReady = '1';
      }
    }
    state.markerLayer.clearLayers();
    const markers = (state.overview.markers || []).filter((m) => m.lat != null && m.lon != null);
    markers.forEach((m) => {
      const count = m.count24 || m.count || 0;
      const color = m.banned ? '#94A3B8' :
        ((m.last_kind || '').indexOf('ssh') === 0 ? '#38BDF8' : '#EF4444');
      const icon = L.divIcon({
        className: '', iconSize: [30, 30], iconAnchor: [15, 28], popupAnchor: [0, -26],
        html: '<div class="pin' + (m.banned ? ' banned' : '') + '" style="--pin-color:' + color + ';--pin-bg:' + color + '33">' +
          '<div class="pin-shape"></div><div class="pin-count">' + (count > 99 ? '99+' : count) + '</div></div>',
      });
      const marker = L.marker([m.lat, m.lon], { icon }).addTo(state.markerLayer);
      // Build popup content as a DOM node (textContent only). This avoids the
      // Leaflet 1.9.4 bindPopup raw-HTML XSS path (CVE-2025-69993) entirely.
      const popup = document.createElement('div');
      popup.className = 'pop';
      popup.appendChild(popupLine('IP', m.ip, 'pop-ip'));
      popup.appendChild(popupLine('Country', (m.country || 'Unknown') + ' (' + (m.code || '??') + ')'));
      popup.appendChild(popupLine('Attacks', count + ' (all time ' + m.count + ')'));
      popup.appendChild(popupLine('Type', (m.kinds || '').replace(/,/g, ', ')));
      popup.appendChild(popupLine('Status', m.banned ? 'BANNED' : 'ACTIVE', m.banned ? 'pop-banned' : 'pop-active'));
      popup.appendChild(popupLine('Server', m.server_name || ''));
      popup.appendChild(popupLine('Last seen', m.last_seen || ''));
      marker.bindPopup(popup);
      const tip = document.createElement('span');
      tip.textContent = (m.ip || '') + ' - ' + (m.country || 'Unknown');
      marker.bindTooltip(tip, { direction: 'top', offset: [0, -20] });
    });
    setTimeout(() => state.map.invalidateSize(), 40);
  }

  /* ---------- change password ---------- */
  const pwModal = $('pw-modal');
  function openPw() {
    pwModal.hidden = false;
    $('pw-error').hidden = true;
    setTimeout(() => $('pw-current').focus(), 30);
  }
  function closePw() {
    pwModal.hidden = true;
    $('pw-form').reset();
    $('pw-error').hidden = true;
  }
  $('change-password-btn').addEventListener('click', openPw);
  $('pw-close').addEventListener('click', closePw);
  $('pw-cancel').addEventListener('click', closePw);
  pwModal.addEventListener('click', (e) => { if (e.target === pwModal) closePw(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !pwModal.hidden) closePw(); });
  $('pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const current = $('pw-current').value;
    const next = $('pw-new').value;
    const confirm = $('pw-confirm').value;
    const err = $('pw-error');
    err.hidden = true;
    if (next.length < 10) {
      err.querySelector('span').textContent = 'New password must be at least 10 characters.';
      err.hidden = false;
      return;
    }
    if (next !== confirm) {
      err.querySelector('span').textContent = 'New passwords do not match.';
      err.hidden = false;
      return;
    }
    try {
      const response = await fetch('/api/change-password', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: current, new_password: next }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Could not update the password.');
      location.href = '/login?changed=1';
    } catch (ex) {
      err.querySelector('span').textContent = ex.message;
      err.hidden = false;
    }
  });

  /* ---------- boot ---------- */
  loadServers().catch(console.warn);
  loadAll();
  restartTimer();
})();
