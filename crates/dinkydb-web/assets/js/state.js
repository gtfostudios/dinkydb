// Centralized reactive state & safe rendering utilities for DinkyDB Studio
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});

function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return '0 B';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let val = n / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}

function formatMs(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n)) return '0 ms';
  if (n < 1) return `${n.toFixed(2)} ms`;
  if (n < 1000) return `${n.toFixed(1)} ms`;
  return `${(n / 1000).toFixed(2)} s`;
}

function formatTimestamp(ts) {
  if (ts === null || ts === undefined || ts === '') return '—';
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return String(ts);
  const ms = n > 1e12 ? n : n * 1000;
  try {
    return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch {
    return String(ts);
  }
}

function formatCellValue(val) {
  if (val === null || val === undefined) return 'NULL';
  if (typeof val === 'object') {
    try {
      return JSON.stringify(val);
    } catch {
      return String(val);
    }
  }
  return String(val);
}

function generateId(prefix = 'id') {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}_${crypto.randomUUID().slice(0, 8)}`;
  }
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

function copyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    return navigator.clipboard.writeText(text).then(() => true).catch(() => fallbackCopy(text));
  }
  return Promise.resolve(fallbackCopy(text));
}

function fallbackCopy(text) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'hidden';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    return true;
  } catch {
    return false;
  }
}

function showToast(message, tone = 'info', durationMs = 3600) {
  const root = document.getElementById('toast-root');
  if (!root) return;
  const el = document.createElement('div');
  el.className = `toast ${tone === 'error' ? 'toast-error' : 'toast-info'}`;
  el.textContent = String(message || '');
  root.appendChild(el);
  window.setTimeout(() => {
    if (el.parentNode) el.parentNode.removeChild(el);
  }, durationMs);
}

const listeners = new Map();

const store = {
  mode: 'embedded',
  version: '0.1.0',
  authenticated: false,
  authEnabled: false,
  csrfToken: '',
  safetyMode: 'safe',
  auth: null,
  capabilities: {
    multi_server: false,
    local_files: false,
    lan_discover: false,
    users: true,
    processlist: true,
  },
  connections: [],
  profiles: [],
  activeConnId: 'local',
  databases: [],
  activeDb: '',
  schema: {
    database: '',
    tables: [],
    views: [],
    live_views: [],
    indexes: [],
    triggers: [],
  },
  selectedTable: '',
  activeTab: 'grid',
  sidebarCollapsed: false,
  sidebarFilter: '',
  treeExpanded: {
    tables: true,
    views: true,
    live_views: true,
    indexes: false,
    triggers: false,
  },
  telemetry: {
    connected: false,
    mode: 'idle',
    serverStatus: null,
    dbStats: null,
    sessions: [],
    qpsHistory: [],
    hitHistory: [],
    walHistory: [],
  },
  installPromptEvent: null,
};

function on(eventName, fn) {
  if (!listeners.has(eventName)) listeners.set(eventName, new Set());
  listeners.get(eventName).add(fn);
  return () => listeners.get(eventName)?.delete(fn);
}

function emit(eventName, payload) {
  const set = listeners.get(eventName);
  if (!set) return;
  for (const fn of set) {
    try {
      fn(payload);
    } catch (err) {
      console.error(`[state:${eventName}]`, err);
    }
  }
}

function getActiveConnection() {
  return store.connections.find((c) => c.id === store.activeConnId) || null;
}

function setState(patch, events = []) {
  Object.assign(store, patch);
  for (const ev of events) {
    emit(ev, store);
  }
}

Object.assign(DS, {
  escapeHtml,
  formatBytes,
  formatMs,
  formatTimestamp,
  formatCellValue,
  generateId,
  copyText,
  showToast,
  store,
  on,
  emit,
  getActiveConnection,
  setState,
});
})();
