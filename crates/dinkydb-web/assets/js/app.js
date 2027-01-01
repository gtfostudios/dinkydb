// DinkyDB Studio Entrypoint: Bootstrap, Auth Overlay, Top Bar, PWA SW, Tab Orchestration & Status Bar
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const {
  api,
  store,
  on,
  emit,
  setState,
  getActiveConnection,
  escapeHtml,
  showToast,
  openSecurityShieldModal,
  initSidebar,
  renderSidebar,
  initGrid,
  renderGrid,
  initSqlEditor,
  renderSqlEditor,
  initDesigner,
  renderDesigner,
  initImportExport,
  renderImportExport,
  initUsers,
  renderUsers,
  initMonitor,
  stopTelemetry,
} = DS;

function registerServiceWorker() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  }

  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    store.installPromptEvent = e;
    document.getElementById('btn-install-pwa')?.classList.remove('hidden');
  });

  window.addEventListener('appinstalled', () => {
    store.installPromptEvent = null;
    document.getElementById('btn-install-pwa')?.classList.add('hidden');
    showToast('DinkyDB Studio installed');
  });

  document.getElementById('btn-install-pwa')?.addEventListener('click', async () => {
    const ev = store.installPromptEvent;
    if (!ev) return;
    ev.prompt();
    try { await ev.userChoice; } catch {}
    store.installPromptEvent = null;
    document.getElementById('btn-install-pwa')?.classList.add('hidden');
  });
}

function updateTopbarAndStatus() {
  const conn = getActiveConnection();
  const connected = Boolean(conn?.connected);

  const modeBadge = document.getElementById('brand-mode-badge');
  if (modeBadge) modeBadge.textContent = store.mode === 'hub' ? 'Hub' : 'Embedded';

  const topDot = document.getElementById('topbar-conn-dot');
  const botDot = document.getElementById('status-conn-dot');
  if (topDot) topDot.className = `status-dot ${connected ? 'connected' : ''}`;
  if (botDot) botDot.className = `status-dot ${connected ? 'connected' : ''}`;

  const connSelect = document.getElementById('topbar-conn-select');
  if (connSelect) {
    const conns = store.connections || [];
    connSelect.innerHTML = conns.length === 0
      ? `<option value="">No connection</option>`
      : conns.map((c) => `<option value="${escapeHtml(c.id)}" ${c.id === store.activeConnId ? 'selected' : ''}>${escapeHtml(c.name || c.id)}</option>`).join('');
  }

  const dbSelect = document.getElementById('topbar-db-select');
  if (dbSelect) {
    const dbs = store.databases || [];
    dbSelect.innerHTML = dbs.length === 0
      ? `<option value="">No database</option>`
      : dbs.map((d) => `<option value="${escapeHtml(d.name)}" ${d.name === store.activeDb ? 'selected' : ''}>${escapeHtml(d.name)}</option>`).join('');
  }

  // Safety segmented control
  document.querySelectorAll('#safety-segmented .seg-btn').forEach((btn) => {
    const active = btn.dataset.safety === store.safetyMode;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
  });

  // Security shield concise label
  const shieldLbl = document.getElementById('shield-label');
  if (shieldLbl) {
    if (conn?.tls && store.authEnabled) shieldLbl.textContent = 'TLS+Auth';
    else if (conn?.tls) shieldLbl.textContent = 'TLS';
    else if (store.authEnabled) shieldLbl.textContent = 'Auth';
    else if (conn?.kind === 'local_file') shieldLbl.textContent = 'Local';
    else shieldLbl.textContent = 'Open';
  }

  // Logout visibility
  const logoutBtn = document.getElementById('btn-logout');
  if (logoutBtn) {
    logoutBtn.classList.toggle('hidden', !(store.authEnabled && store.authenticated));
  }

  // Users / Monitor capability visibility
  document.getElementById('tab-btn-users')?.classList.toggle('hidden', store.capabilities.users === false);

  // Status bar
  const connLbl = document.getElementById('status-conn-label');
  const dbLbl = document.getElementById('status-db-label');
  const safeLbl = document.getElementById('status-safety-label');
  const wsLbl = document.getElementById('status-ws-label');
  const qpsLbl = document.getElementById('status-qps-label');
  const verLbl = document.getElementById('status-version-label');

  const safetyLabels = { readonly: 'Read-Only', safe: 'Safe Write', unrestricted: 'Unrestricted' };
  if (connLbl) connLbl.textContent = conn ? `${conn.name || conn.id}${conn.tls ? ' (TLS)' : ''}` : 'Disconnected';
  if (dbLbl) dbLbl.textContent = store.activeDb ? `DB: ${store.activeDb}` : 'No database';
  if (safeLbl) safeLbl.textContent = safetyLabels[store.safetyMode] || store.safetyMode;
  if (wsLbl) wsLbl.textContent = `Telemetry: ${store.telemetry.mode}`;
  const latestQps = store.telemetry.qpsHistory.length
    ? store.telemetry.qpsHistory[store.telemetry.qpsHistory.length - 1]
    : 0;
  if (qpsLbl) qpsLbl.textContent = `${Number(latestQps || 0).toFixed(1)} QPS`;
  if (verLbl) verLbl.textContent = `DinkyDB ${store.version || ''}`.trim();
}

const VALID_TABS = new Set(['grid', 'sql', 'designer', 'import_export', 'users', 'monitor']);

function readTabFromUrl() {
  try {
    const qTab = new URLSearchParams(window.location.search || '').get('tab');
    if (qTab && VALID_TABS.has(qTab.trim())) return qTab.trim();
  } catch {}
  const raw = String(window.location.hash || '').replace(/^#/, '').trim();
  return VALID_TABS.has(raw) ? raw : null;
}

function switchTab(tabName, updateHash = true) {
  if (!VALID_TABS.has(tabName)) return;
  store.activeTab = tabName;
  document.querySelectorAll('.workbench-tabs .tab-btn').forEach((btn) => {
    const isTarget = btn.dataset.tab === tabName;
    btn.classList.toggle('active', isTarget);
    btn.setAttribute('aria-selected', isTarget ? 'true' : 'false');
  });
  const panelMap = {
    grid: 'panel-grid',
    sql: 'panel-sql',
    designer: 'panel-designer',
    import_export: 'panel-import-export',
    users: 'panel-users',
    monitor: 'panel-monitor',
  };
  for (const [k, id] of Object.entries(panelMap)) {
    document.getElementById(id)?.classList.toggle('active', k === tabName);
  }
  if (updateHash && window.history && typeof window.history.replaceState === 'function') {
    const nextHash = `#${tabName}`;
    if (window.location.hash !== nextHash) {
      try {
        window.history.replaceState(null, '', nextHash);
      } catch {}
    }
  }
  emit('tab:changed', tabName);
}

function toggleSidebar() {
  store.sidebarCollapsed = !store.sidebarCollapsed;
  const sb = document.getElementById('sidebar');
  const btn = document.getElementById('btn-toggle-sidebar');
  sb?.classList.toggle('collapsed', store.sidebarCollapsed);
  btn?.setAttribute('aria-expanded', store.sidebarCollapsed ? 'false' : 'true');
}

function showLoginOverlay(show) {
  const overlay = document.getElementById('login-overlay');
  if (!overlay) return;
  overlay.classList.toggle('hidden', !show);
  if (show) {
    stopTelemetry();
    document.getElementById('login-username')?.focus();
  }
}

async function loadConnectionsAndDatabases(preferredConnId = undefined, preferredDb = undefined) {
  try {
    const res = await api.listConnections();
    store.connections = res.connections || [];
    store.profiles = res.profiles || [];
    if (preferredConnId && store.connections.some((c) => c.id === preferredConnId)) {
      store.activeConnId = preferredConnId;
    } else if (!store.connections.some((c) => c.id === store.activeConnId)) {
      store.activeConnId = store.connections[0]?.id || '';
    }
    emit('connections:updated');
    updateTopbarAndStatus();
    if (store.activeConnId) {
      await loadDatabases(preferredDb);
    } else {
      store.databases = [];
      store.activeDb = '';
      store.selectedTable = '';
      store.schema = { database: '', tables: [], views: [], live_views: [], indexes: [], triggers: [] };
      renderSidebar();
      renderGrid();
      updateTopbarAndStatus();
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function loadDatabases(preferredDb = undefined) {
  if (!store.activeConnId) return;
  try {
    const res = await api.listDatabases(store.activeConnId);
    store.databases = res.databases || [];
    if (preferredDb && store.databases.some((d) => d.name === preferredDb)) {
      store.activeDb = preferredDb;
    } else if (res.active_db && store.databases.some((d) => d.name === res.active_db)) {
      store.activeDb = res.active_db;
    } else if (!store.databases.some((d) => d.name === store.activeDb)) {
      store.activeDb = store.databases[0]?.name || '';
    }
    emit('databases:updated');
    updateTopbarAndStatus();
    await loadSchema();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function loadSchema() {
  if (!store.activeConnId || !store.activeDb) {
    store.schema = { database: '', tables: [], views: [], live_views: [], indexes: [], triggers: [] };
    store.selectedTable = '';
    emit('schema:updated');
    return;
  }
  try {
    const s = await api.getSchema(store.activeConnId, store.activeDb);
    store.schema = s || { database: store.activeDb, tables: [], views: [], live_views: [], indexes: [], triggers: [] };
    const allBrowseable = [
      ...(store.schema.tables || []).map((t) => t.name),
      ...(store.schema.views || []).map((v) => v.name),
      ...(store.schema.live_views || []).map((v) => v.name),
    ];
    if (!allBrowseable.includes(store.selectedTable)) {
      store.selectedTable = allBrowseable[0] || '';
    }
    emit('schema:updated');
    if (store.selectedTable) emit('table:selected', store.selectedTable);
    else renderGrid();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function bootstrap() {
  try {
    const b = await api.bootstrap();
    setState({
      mode: b.mode || 'embedded',
      version: b.version || '0.1.0',
      authenticated: Boolean(b.authenticated),
      authEnabled: Boolean(b.auth_enabled),
      csrfToken: b.csrf_token || '',
      activeConnId: b.active_connection_id || 'local',
      safetyMode: b.safety_mode || 'safe',
      auth: b.auth || null,
      capabilities: { ...store.capabilities, ...(b.capabilities || {}) },
    });

    updateTopbarAndStatus();

    if (!store.authenticated) {
      showLoginOverlay(true);
      return;
    }

    showLoginOverlay(false);
    await loadConnectionsAndDatabases(store.activeConnId);
    emit('bootstrap:ready');
    renderSqlEditor();
    renderDesigner();
    renderImportExport();
    renderUsers();
    const initialTab = readTabFromUrl();
    if (initialTab && initialTab !== store.activeTab) {
      switchTab(initialTab, false);
    }
  } catch (err) {
    showToast(`Failed to connect to DinkyDB Web backend: ${err.message}`, 'error', 6000);
    updateTopbarAndStatus();
  }
}

function wireGlobalEvents() {
  // Login form
  const loginForm = document.getElementById('login-form');
  loginForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = document.getElementById('login-error');
    const userEl = document.getElementById('login-username');
    const passEl = document.getElementById('login-password');
    errEl?.classList.add('hidden');
    try {
      await api.login(userEl.value.trim(), passEl.value);
      passEl.value = '';
      await bootstrap();
    } catch (err) {
      if (errEl) {
        errEl.textContent = err.message || 'Invalid credentials';
        errEl.classList.remove('hidden');
      }
    }
  });

  // Top bar controls
  document.getElementById('btn-toggle-sidebar')?.addEventListener('click', toggleSidebar);
  document.getElementById('btn-security-shield')?.addEventListener('click', openSecurityShieldModal);
  document.getElementById('btn-logout')?.addEventListener('click', async () => {
    try { await api.logout(); } catch {}
    store.authenticated = false;
    updateTopbarAndStatus();
    showLoginOverlay(true);
  });

  document.getElementById('topbar-conn-select')?.addEventListener('change', (e) => {
    if (e.target.value) emit('connection:select', e.target.value);
  });

  document.getElementById('topbar-db-select')?.addEventListener('change', (e) => {
    if (e.target.value) emit('database:select', e.target.value);
  });

  document.querySelectorAll('#safety-segmented .seg-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const nextMode = btn.dataset.safety;
      if (!nextMode || nextMode === store.safetyMode) return;
      try {
        const res = await api.setSafetyMode(nextMode);
        store.safetyMode = res.safety_mode || nextMode;
        updateTopbarAndStatus();
        emit('tab:changed', store.activeTab);
        showToast(`Safety mode: ${store.safetyMode}`);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });

  // Workbench tabs
  document.querySelectorAll('.workbench-tabs .tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  window.addEventListener('hashchange', () => {
    const hashTab = readTabFromUrl();
    if (hashTab && hashTab !== store.activeTab) {
      switchTab(hashTab, false);
    }
  });

  // Keyboard shortcuts
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') {
      e.preventDefault();
      toggleSidebar();
    }
  });

  // Cross-module events
  on('auth:required', () => {
    store.authenticated = false;
    updateTopbarAndStatus();
    showLoginOverlay(true);
  });
  on('tab:switch', (tab) => switchTab(tab));
  on('telemetry:updated', updateTopbarAndStatus);
  on('connections:changed', ({ selectConnId } = {}) => loadConnectionsAndDatabases(selectConnId));
  on('connection:select', async (connId) => {
    store.activeConnId = connId;
    store.selectedTable = '';
    updateTopbarAndStatus();
    renderSidebar();
    await loadDatabases();
    emit('connection:changed', connId);
  });
  on('databases:changed', ({ selectDb } = {}) => loadDatabases(selectDb));
  on('database:select', async (db) => {
    store.activeDb = db;
    store.selectedTable = '';
    updateTopbarAndStatus();
    renderSidebar();
    await loadSchema();
    emit('database:changed', db);
  });
  on('schema:refresh', () => loadSchema());
}

function main() {
  registerServiceWorker();
  initSidebar();
  initGrid();
  initSqlEditor();
  initDesigner();
  initImportExport();
  initUsers();
  initMonitor();
  wireGlobalEvents();
  bootstrap();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', main);
} else {
  main();
}
})();
