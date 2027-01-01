// REST & WebSocket API client strictly aligned with DinkyDB Web API Contract
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const { store, emit } = DS;

class ApiError extends Error {
  constructor(code, message, status = 500, details = null) {
    super(message || code || 'Request failed');
    this.name = 'ApiError';
    this.code = code || 'internal_error';
    this.status = status;
    this.details = details;
  }
}

function enc(segment) {
  return encodeURIComponent(String(segment ?? ''));
}

function buildQuery(params) {
  const usp = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') {
      usp.set(k, String(v));
    }
  }
  const qs = usp.toString();
  return qs ? `?${qs}` : '';
}

async function request(method, path, body = undefined, opts = {}) {
  const headers = new Headers(opts.headers || {});
  const isMutating = !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase());

  if (isMutating && store.csrfToken) {
    headers.set('X-Dinky-CSRF', store.csrfToken);
  }

  let fetchBody = body;
  if (body !== undefined && !opts.rawBody) {
    headers.set('Content-Type', 'application/json');
    fetchBody = JSON.stringify(body);
  }

  let res;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: fetchBody,
      credentials: 'same-origin',
      signal: opts.signal,
    });
  } catch (err) {
    throw new ApiError('network_error', err?.message || 'Network request failed', 0);
  }

  let payload = null;
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    try {
      payload = await res.json();
    } catch {
      payload = null;
    }
  } else {
    const txt = await res.text().catch(() => '');
    try {
      payload = JSON.parse(txt);
    } catch {
      if (!res.ok) {
        throw new ApiError('http_error', txt || `HTTP ${res.status}`, res.status);
      }
      return txt;
    }
  }

  if (!res.ok || (payload && payload.ok === false)) {
    const errObj = payload?.error || {};
    const code = errObj.code || (res.status === 401 ? 'unauthorized' : 'http_error');
    const msg = errObj.message || `Request failed (${res.status})`;
    if (code === 'unauthorized') {
      emit('auth:required');
    }
    throw new ApiError(code, msg, res.status, errObj.details ?? null);
  }

  return payload && Object.prototype.hasOwnProperty.call(payload, 'data') ? payload.data : payload;
}

const api = {
  // 1. Bootstrap & Auth
  bootstrap: () => request('GET', '/api/v1/bootstrap'),
  login: (username, password) => request('POST', '/api/v1/auth/login', { username, password }),
  logout: () => request('POST', '/api/v1/auth/logout', {}),
  setSafetyMode: (safety_mode) => request('PUT', '/api/v1/session/safety-mode', { safety_mode }),

  // 2. Connections, Profiles, LAN Discovery & Local .dinky Files
  listConnections: () => request('GET', '/api/v1/connections'),
  probeConnection: (payload) => request('POST', '/api/v1/connections/probe', payload),
  discoverLan: (payload = {}) => request('POST', '/api/v1/connections/discover', payload),
  connectServer: (payload) => request('POST', '/api/v1/connections/connect', payload),
  openLocalFile: (payload) => request('POST', '/api/v1/connections/open-file', payload),
  disconnectServer: (connId) => request('DELETE', `/api/v1/connections/${enc(connId)}`),
  saveProfile: (payload) => request('POST', '/api/v1/profiles', payload),
  deleteProfile: (profileId) => request('DELETE', `/api/v1/profiles/${enc(profileId)}`),

  // 3. Databases
  listDatabases: (connId) => request('GET', `/api/v1/c/${enc(connId)}/databases`),
  createDatabase: (connId, name, if_not_exists = true) =>
    request('POST', `/api/v1/c/${enc(connId)}/databases`, { name, if_not_exists }),
  cloneDatabase: (connId, db, target) =>
    request('POST', `/api/v1/c/${enc(connId)}/databases/${enc(db)}/clone`, { target }),
  dropDatabase: (connId, db, confirmed = true) =>
    request('DELETE', `/api/v1/c/${enc(connId)}/databases/${enc(db)}`, { confirmed }),
  runMaintenance: (connId, db, action, table = undefined) =>
    request('POST', `/api/v1/c/${enc(connId)}/databases/${enc(db)}/maintenance`, { action, table }),

  // 4. Schema Tree, Describe & Visual DDL Designer
  getSchema: (connId, db) => request('GET', `/api/v1/c/${enc(connId)}/db/${enc(db)}/schema`),
  describeTable: (connId, db, table) =>
    request('GET', `/api/v1/c/${enc(connId)}/db/${enc(db)}/tables/${enc(table)}/describe`),
  previewDdl: (connId, db, payload) =>
    request('POST', `/api/v1/c/${enc(connId)}/db/${enc(db)}/ddl/preview`, payload),
  applyDdl: (connId, db, payload) =>
    request('POST', `/api/v1/c/${enc(connId)}/db/${enc(db)}/ddl/apply`, payload),

  // 5. Data Grid, Inline Edit, Row CRUD & Full Cell Fetch
  getRows: (connId, db, table, params = {}) =>
    request('GET', `/api/v1/c/${enc(connId)}/db/${enc(db)}/tables/${enc(table)}/rows${buildQuery(params)}`),
  getFullCell: (connId, db, table, column, pk) =>
    request('POST', `/api/v1/c/${enc(connId)}/db/${enc(db)}/tables/${enc(table)}/cell`, { column, pk }),
  insertRow: (connId, db, table, values) =>
    request('POST', `/api/v1/c/${enc(connId)}/db/${enc(db)}/tables/${enc(table)}/rows`, { values }),
  updateRow: (connId, db, table, pk, updates, confirmed = false) =>
    request('PATCH', `/api/v1/c/${enc(connId)}/db/${enc(db)}/tables/${enc(table)}/rows`, { pk, updates, confirmed }),
  deleteRows: (connId, db, table, pks, confirmed = true) =>
    request('DELETE', `/api/v1/c/${enc(connId)}/db/${enc(db)}/tables/${enc(table)}/rows`, { pks, confirmed }),

  // 6. SQL Execution, EXPLAIN, Cancellation, Snippets & History
  classifySql: (connId, db, sql) =>
    request('POST', `/api/v1/c/${enc(connId)}/db/${enc(db)}/sql/classify`, { sql }),
  executeSql: (connId, db, payload) =>
    request('POST', `/api/v1/c/${enc(connId)}/db/${enc(db)}/sql/execute`, payload),
  explainSql: (connId, db, sql, params = undefined) =>
    request('POST', `/api/v1/c/${enc(connId)}/db/${enc(db)}/sql/explain`, { sql, params }),
  cancelSql: (connId, queryId) =>
    request('POST', `/api/v1/c/${enc(connId)}/sql/cancel/${enc(queryId)}`, {}),
  listSnippets: () => request('GET', '/api/v1/snippets'),
  saveSnippet: (payload) => request('POST', '/api/v1/snippets', payload),
  deleteSnippet: (id) => request('DELETE', `/api/v1/snippets/${enc(id)}`),
  listHistory: (limit = 100, q = '') => request('GET', `/api/v1/history${buildQuery({ limit, q })}`),
  clearHistory: () => request('DELETE', '/api/v1/history'),

  // 7. Import / Export
  exportUrl: (connId, db, params = {}) =>
    `/api/v1/c/${enc(connId)}/db/${enc(db)}/export${buildQuery(params)}`,
  importData: (connId, db, params, rawPayload, contentType = 'text/plain; charset=utf-8') =>
    request(
      'POST',
      `/api/v1/c/${enc(connId)}/db/${enc(db)}/import${buildQuery(params)}`,
      rawPayload,
      { rawBody: true, headers: { 'Content-Type': contentType } }
    ),

  // 8. Argon2id Users & Grants Matrix
  listUsers: (connId) => request('GET', `/api/v1/c/${enc(connId)}/users`),
  createUser: (connId, payload) => request('POST', `/api/v1/c/${enc(connId)}/users`, payload),
  updateUserGrants: (connId, username, payload) =>
    request('PUT', `/api/v1/c/${enc(connId)}/users/${enc(username)}/grants`, payload),
  updateUserPassword: (connId, username, new_password) =>
    request('PUT', `/api/v1/c/${enc(connId)}/users/${enc(username)}/password`, { new_password }),
  dropUser: (connId, username, confirmed = true) =>
    request('DELETE', `/api/v1/c/${enc(connId)}/users/${enc(username)}`, { confirmed }),
  generatePassword: (length = 20) => request('POST', '/api/v1/utils/generate-password', { length }),

  // 9. Overview, Live PROCESSLIST & KILL
  getOverview: (connId) => request('GET', `/api/v1/c/${enc(connId)}/overview`),
  listSessions: (connId) => request('GET', `/api/v1/c/${enc(connId)}/sessions`),
  killSession: (connId, sessionId, confirmed = true) =>
    request('POST', `/api/v1/c/${enc(connId)}/sessions/${enc(sessionId)}/kill`, { confirmed }),

  // 10. WebSocket URL
  telemetryWsUrl: (connId) => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}/ws/v1/c/${enc(connId)}/telemetry`;
  },
};

DS.ApiError = ApiError;
DS.api = api;
})();
