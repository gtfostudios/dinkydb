// Live Monitor & PROCESSLIST: WebSocket Telemetry with Reconnect + HTTP Polling Fallback & Pure SVG Sparklines
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const { api, store, on, emit, escapeHtml, formatBytes, formatMs, showToast, confirmDialog } = DS;

const MAX_POINTS = 40;

let ws = null;
let reconnectTimer = null;
let pollTimer = null;
let lastError = '';

function initMonitor() {
  on('bootstrap:ready', () => startTelemetry());
  on('connection:changed', () => {
    resetSeries();
    startTelemetry();
  });
  on('database:changed', () => {
    sendSubscribe();
  });
  on('tab:changed', (tab) => {
    if (tab === 'monitor') renderMonitor();
  });
}

function resetSeries() {
  store.telemetry.qpsHistory = [];
  store.telemetry.hitHistory = [];
  store.telemetry.walHistory = [];
  store.telemetry.serverStatus = null;
  store.telemetry.dbStats = null;
  store.telemetry.sessions = [];
}

function pushSeries(arr, value) {
  const num = Number(value);
  arr.push(Number.isFinite(num) ? num : 0);
  if (arr.length > MAX_POINTS) arr.shift();
}

function sendSubscribe() {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({
      type: 'subscribe',
      interval_ms: 1000,
      db: store.activeDb || undefined,
      include_sessions: true,
    }));
  }
}

function stopTelemetry() {
  if (reconnectTimer) {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  if (ws) {
    try { ws.close(); } catch {}
    ws = null;
  }
  store.telemetry.connected = false;
  store.telemetry.mode = 'idle';
  emit('telemetry:updated');
}

function startTelemetry() {
  stopTelemetry();
  if (!store.authenticated || !store.activeConnId) return;

  // Always seed immediately with HTTP overview so UI has live numbers at t=0
  pollOverviewOnce();

  if (typeof WebSocket === 'undefined') {
    startHttpPollingFallback();
    return;
  }

  try {
    const url = api.telemetryWsUrl(store.activeConnId);
    ws = new WebSocket(url);
    store.telemetry.mode = 'connecting';
    emit('telemetry:updated');

    ws.addEventListener('open', () => {
      store.telemetry.connected = true;
      store.telemetry.mode = 'ws';
      lastError = '';
      if (pollTimer) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
      sendSubscribe();
      emit('telemetry:updated');
      if (store.activeTab === 'monitor') renderMonitor();
    });

    ws.addEventListener('message', (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === 'telemetry') {
        store.telemetry.serverStatus = msg.server_status || store.telemetry.serverStatus;
        store.telemetry.dbStats = msg.db_stats || store.telemetry.dbStats;
        store.telemetry.sessions = msg.sessions || [];
        const d = msg.deltas || {};
        pushSeries(store.telemetry.qpsHistory, d.qps ?? 0);
        pushSeries(store.telemetry.hitHistory, (d.pool_hit_ratio ?? 0) * 100);
        pushSeries(store.telemetry.walHistory, d.wal_bytes_per_sec ?? 0);
        emit('telemetry:updated');
        if (store.activeTab === 'monitor') renderMonitor();
      } else if (msg.type === 'error') {
        lastError = msg.message || 'Telemetry error';
        if (store.activeTab === 'monitor') renderMonitor();
      }
    });

    ws.addEventListener('close', () => {
      store.telemetry.connected = false;
      ws = null;
      startHttpPollingFallback();
      reconnectTimer = window.setTimeout(() => {
        if (store.authenticated && store.activeConnId) startTelemetry();
      }, 4000);
    });

    ws.addEventListener('error', () => {
      store.telemetry.connected = false;
    });
  } catch {
    startHttpPollingFallback();
  }
}

function startHttpPollingFallback() {
  store.telemetry.mode = 'poll';
  emit('telemetry:updated');
  if (pollTimer) return;
  pollTimer = window.setInterval(pollOverviewOnce, 3000);
}

async function pollOverviewOnce() {
  if (!store.authenticated || !store.activeConnId) return;
  try {
    const ov = await api.getOverview(store.activeConnId);
    store.telemetry.serverStatus = ov.server_status || null;
    store.telemetry.dbStats = ov.db_stats || null;
    store.telemetry.sessions = ov.sessions || [];
    const hits = Number(ov.db_stats?.pool_hits ?? 0);
    const misses = Number(ov.db_stats?.pool_misses ?? 0);
    const hitPct = (hits + misses) > 0 ? (hits / (hits + misses)) * 100 : 100;
    pushSeries(store.telemetry.qpsHistory, 0);
    pushSeries(store.telemetry.hitHistory, hitPct);
    pushSeries(store.telemetry.walHistory, ov.db_stats?.wal_bytes_written ?? 0);
    lastError = '';
    emit('telemetry:updated');
    if (store.activeTab === 'monitor') renderMonitor();
  } catch (err) {
    lastError = err.message;
    if (store.activeTab === 'monitor') renderMonitor();
  }
}

function buildSparklineSvg(values, maxFloor = 1, label = 'Series') {
  const pts = values.length > 0 ? values : [0, 0];
  const w = 260;
  const h = 54;
  const pad = 4;
  const maxVal = Math.max(maxFloor, ...pts);
  const minVal = Math.min(0, ...pts);
  const span = Math.max(0.0001, maxVal - minVal);
  const stepX = pts.length > 1 ? (w - pad * 2) / (pts.length - 1) : 0;

  const coords = pts.map((v, i) => {
    const x = pad + i * stepX;
    const y = h - pad - ((v - minVal) / span) * (h - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const linePath = `M ${coords.join(' L ')}`;
  return `
    <svg class="sparkline-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="${escapeHtml(label)}">
      <line x1="0" y1="${h - pad}" x2="${w}" y2="${h - pad}" stroke="#1F1F23" stroke-width="1"/>
      <path d="${linePath}" fill="none" stroke="#3B82F6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  `;
}

function renderMonitor() {
  const panel = document.getElementById('panel-monitor');
  if (!panel) return;

  const t = store.telemetry;
  const ss = t.serverStatus || {};
  const ds = t.dbStats || {};
  const sessions = t.sessions || [];
  const latestQps = t.qpsHistory.length ? t.qpsHistory[t.qpsHistory.length - 1] : 0;
  const latestHit = t.hitHistory.length ? t.hitHistory[t.hitHistory.length - 1] : 0;
  const latestWal = t.walHistory.length ? t.walHistory[t.walHistory.length - 1] : 0;
  const isReadOnly = store.safetyMode === 'readonly';

  panel.innerHTML = `
    <div class="panel-toolbar">
      <div class="toolbar-group">
        <span class="toolbar-title">Live Telemetry &amp; Processlist</span>
        <span class="badge ${t.mode === 'ws' ? 'badge-blue' : ''}">${t.mode === 'ws' ? 'WebSocket Live' : t.mode === 'poll' ? 'HTTP Polling' : 'Idle'}</span>
      </div>
      <div class="toolbar-group">
        <button id="mon-refresh" class="btn btn-sm" type="button">Refresh Now</button>
        <button id="mon-reconnect" class="btn btn-sm" type="button">Reconnect Stream</button>
      </div>
    </div>

    <div class="panel-scroll">
      ${lastError ? `<div class="inline-alert alert-error" role="alert">${escapeHtml(lastError)}</div>` : ''}

      <div class="stats-grid">
        <div class="stat-card">
          <span class="stat-label">Active Connections</span>
          <span class="stat-value">${escapeHtml(ss.active_connections ?? sessions.length ?? 0)}</span>
          <span class="stat-sub">Databases: ${escapeHtml(store.databases.length)}</span>
        </div>
        <div class="stat-card">
          <span class="stat-label">Queries Total</span>
          <span class="stat-value">${escapeHtml(ss.queries_total ?? ss.total_queries ?? 0)}</span>
          <span class="stat-sub tabular">${latestQps.toFixed(1)} QPS</span>
        </div>
        <div class="stat-card">
          <span class="stat-label">Buffer Pool</span>
          <span class="stat-value">${escapeHtml(ss.buffer_pool_mib ?? 0)} MiB</span>
          <span class="stat-sub tabular">Pages: ${escapeHtml(ds.pool_cached_pages ?? ss.cached_pages ?? 0)} / ${escapeHtml(ds.pool_capacity_pages ?? ss.capacity_pages ?? 0)}</span>
        </div>
        <div class="stat-card">
          <span class="stat-label">Buffer Pool Hit</span>
          <span class="stat-value">${latestHit.toFixed(1)}%</span>
          <span class="stat-sub tabular">WAL Written: ${escapeHtml(formatBytes(ds.wal_bytes_written ?? 0))} • Uptime: ${escapeHtml(ss.uptime_secs ?? 0)}s</span>
        </div>
      </div>

      <div class="sparkline-grid">
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Queries / Sec</h3>
            <span class="mono tabular text-accent">${latestQps.toFixed(2)} QPS</span>
          </div>
          ${buildSparklineSvg(t.qpsHistory, 5, 'Queries per second sparkline')}
        </div>
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Buffer Pool Hit Ratio</h3>
            <span class="mono tabular text-accent">${latestHit.toFixed(1)}%</span>
          </div>
          ${buildSparklineSvg(t.hitHistory, 100, 'Buffer pool hit ratio sparkline')}
        </div>
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">WAL Throughput</h3>
            <span class="mono tabular text-accent">${escapeHtml(formatBytes(latestWal))}/s</span>
          </div>
          ${buildSparklineSvg(t.walHistory, 1024, 'WAL throughput sparkline')}
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Live PROCESSLIST</h3>
          <span class="badge tabular">${sessions.length} session(s)</span>
        </div>
        <div class="table-wrap-bordered">
          <table class="data-table">
            <thead>
              <tr>
                <th>Conn ID</th>
                <th>Protocol</th>
                <th>Database</th>
                <th>State</th>
                <th>Elapsed</th>
                <th>Current Query</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${sessions.length === 0 ? `
                <tr><td colspan="7" class="text-muted">No active sessions reported.</td></tr>
              ` : sessions.map((s) => `
                <tr>
                  <td class="mono tabular">${escapeHtml(s.conn_id)}</td>
                  <td class="mono">${escapeHtml(s.protocol || 'DNKY')}</td>
                  <td class="mono">${escapeHtml(s.database || '—')}</td>
                  <td><span class="badge ${s.state === 'running' ? 'badge-blue' : ''}">${escapeHtml(s.state || 'idle')}</span></td>
                  <td class="tabular">${formatMs(s.elapsed_ms ?? 0)}</td>
                  <td class="mono">${escapeHtml(s.current_query || '—')}</td>
                  <td>
                    <button class="btn btn-sm btn-danger" type="button" data-kill-sid="${escapeHtml(s.conn_id)}" ${isReadOnly ? 'disabled' : ''}>KILL</button>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  panel.querySelector('#mon-refresh')?.addEventListener('click', pollOverviewOnce);
  panel.querySelector('#mon-reconnect')?.addEventListener('click', startTelemetry);

  panel.querySelectorAll('[data-kill-sid]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const sid = btn.dataset.killSid;
      const ok = await confirmDialog({
        title: 'Kill Session',
        message: `Terminate active session #${sid}? Any in-flight transaction will be rolled back.`,
        confirmLabel: 'KILL Session',
        danger: true,
      });
      if (!ok) return;
      try {
        await api.killSession(store.activeConnId, sid, true);
        showToast(`Killed session #${sid}`);
        pollOverviewOnce();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

Object.assign(DS, { initMonitor, stopTelemetry, startTelemetry, renderMonitor });
})();
