// Modal framework + Security Shield, Connect Server (TOFU), LAN Scan, Local File, DB Actions & Cell Inspector
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const { api, store, emit, escapeHtml, formatCellValue, copyText, showToast, getActiveConnection } = DS;

let activeKeyHandler = null;

function closeModal() {
  const root = document.getElementById('modal-root');
  if (!root) return;
  root.classList.add('hidden');
  root.innerHTML = '';
  if (activeKeyHandler) {
    document.removeEventListener('keydown', activeKeyHandler);
    activeKeyHandler = null;
  }
}

function openModal({ title, bodyHtml, footerHtml = '', size = '', onMount = null }) {
  const root = document.getElementById('modal-root');
  if (!root) return;
  const sizeClass = size === 'sm' ? 'modal-sm' : size === 'lg' ? 'modal-lg' : '';

  root.innerHTML = `
    <div class="modal ${sizeClass}">
      <div class="modal-header">
        <h2 id="modal-title" class="modal-title">${escapeHtml(title)}</h2>
        <button id="modal-close-x" class="icon-btn-sm" type="button" aria-label="Close dialog">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <div class="modal-body">${bodyHtml}</div>
      ${footerHtml ? `<div class="modal-footer">${footerHtml}</div>` : ''}
    </div>
  `;
  root.classList.remove('hidden');

  const closeBtn = root.querySelector('#modal-close-x');
  if (closeBtn) closeBtn.addEventListener('click', closeModal);
  root.onclick = (e) => {
    if (e.target === root) closeModal();
  };

  if (activeKeyHandler) document.removeEventListener('keydown', activeKeyHandler);
  activeKeyHandler = (e) => {
    if (e.key === 'Escape') closeModal();
  };
  document.addEventListener('keydown', activeKeyHandler);

  if (typeof onMount === 'function') onMount(root);
}

function confirmDialog({ title, message, confirmLabel = 'Confirm', danger = false, codePreview = '' }) {
  return new Promise((resolve) => {
    openModal({
      title,
      size: 'sm',
      bodyHtml: `
        <p>${escapeHtml(message)}</p>
        ${codePreview ? `<pre class="code-block">${escapeHtml(codePreview)}</pre>` : ''}
      `,
      footerHtml: `
        <button id="dlg-cancel" class="btn" type="button">Cancel</button>
        <button id="dlg-confirm" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="button">${escapeHtml(confirmLabel)}</button>
      `,
      onMount(root) {
        root.querySelector('#dlg-cancel')?.addEventListener('click', () => {
          closeModal();
          resolve(false);
        });
        root.querySelector('#dlg-confirm')?.addEventListener('click', () => {
          closeModal();
          resolve(true);
        });
      },
    });
  });
}

function openSecurityShieldModal() {
  const conn = getActiveConnection();
  const isHttps = window.location.protocol === 'https:';
  const authLabel = store.authEnabled
    ? `Argon2id Auth (${store.auth?.username || 'authenticated'} / ${store.auth?.role || 'user'})`
    : 'Open-Trust (Auth Disabled)';
  const tlsLabel = conn?.tls ? 'TLS 1.3 Enabled' : (conn?.kind === 'local_file' ? 'Direct Local File' : 'Local / Plaintext');
  const fp = conn?.tls_cert_sha256 || 'Not pinned / Not applicable';
  const safetyMap = { readonly: 'Read-Only', safe: 'Safe Write', unrestricted: 'Unrestricted' };

  openModal({
    title: 'Security, Transport & Licenses',
    bodyHtml: `
      <div class="kv-list">
        <div class="kv-row">
          <span class="kv-key">Workbench Mode</span>
          <span class="kv-val mono">${escapeHtml(store.mode === 'hub' ? 'Hub (Multi-Server & Local Files)' : 'Embedded Daemon UI')}</span>
        </div>
        <div class="kv-row">
          <span class="kv-key">Browser Transport</span>
          <span class="kv-val mono">${isHttps ? 'HTTPS (TLS 1.3)' : 'HTTP (Loopback / LAN)'}</span>
        </div>
        <div class="kv-row">
          <span class="kv-key">Database Transport</span>
          <span class="kv-val mono">${escapeHtml(tlsLabel)}</span>
        </div>
        <div class="kv-row">
          <span class="kv-key">TLS SHA-256 Pin</span>
          <span class="kv-val mono">${escapeHtml(fp)}</span>
        </div>
        <div class="kv-row">
          <span class="kv-key">Authentication</span>
          <span class="kv-val">${escapeHtml(authLabel)}</span>
        </div>
        <div class="kv-row">
          <span class="kv-key">Execution Safety Mode</span>
          <span class="kv-val">${escapeHtml(safetyMap[store.safetyMode] || store.safetyMode)}</span>
        </div>
        <div class="kv-row">
          <span class="kv-key">Session Protection</span>
          <span class="kv-val">HttpOnly SameSite=Strict cookie + X-Dinky-CSRF + Origin/Host allowlist</span>
        </div>
        <div class="kv-row">
          <span class="kv-key">Bundled Fonts</span>
          <span class="kv-val">Google Sans Flex &amp; Google Sans Code (SIL OFL-1.1, offline local)</span>
        </div>
      </div>
    `,
    footerHtml: `<button id="sec-close" class="btn btn-primary" type="button">Close</button>`,
    onMount(root) {
      root.querySelector('#sec-close')?.addEventListener('click', closeModal);
    },
  });
}

function openConnectServerModal(prefill = {}) {
  openModal({
    title: 'Connect DinkyDB Server',
    bodyHtml: `
      <form id="connect-server-form">
        <div class="form-field">
          <label for="cs-name">Connection Name</label>
          <input id="cs-name" class="input" type="text" value="${escapeHtml(prefill.name || '')}" placeholder="e.g. Production Primary">
        </div>
        <div class="form-row">
          <div class="form-field">
            <label for="cs-host">Host / IP</label>
            <input id="cs-host" class="input mono" type="text" value="${escapeHtml(prefill.host || '127.0.0.1')}" required>
          </div>
          <div class="form-field">
            <label for="cs-port">Port</label>
            <input id="cs-port" class="input mono" type="number" min="1" max="65535" value="${escapeHtml(prefill.port || 7432)}" required>
          </div>
        </div>
        <div class="form-row">
          <div class="form-field">
            <label for="cs-user">Username (optional)</label>
            <input id="cs-user" class="input" type="text" value="${escapeHtml(prefill.username || '')}" autocomplete="username">
          </div>
          <div class="form-field">
            <label for="cs-pass">Password (session only)</label>
            <input id="cs-pass" class="input" type="password" autocomplete="current-password">
          </div>
        </div>
        <div class="form-row">
          <div class="form-field">
            <label for="cs-db">Default Database (optional)</label>
            <input id="cs-db" class="input mono" type="text" value="${escapeHtml(prefill.database || '')}" placeholder="main">
          </div>
          <div class="form-field">
            <label for="cs-pin">Pinned SHA-256 (optional)</label>
            <input id="cs-pin" class="input mono" type="text" value="${escapeHtml(prefill.pinned_sha256 || '')}" placeholder="auto via TOFU">
          </div>
        </div>
        <div class="toolbar-group">
          <label class="checkbox-row">
            <input id="cs-tls" type="checkbox" ${prefill.tls ? 'checked' : ''}>
            <span>Use TLS 1.3</span>
          </label>
          <label class="checkbox-row">
            <input id="cs-save" type="checkbox" checked>
            <span>Save profile (without password)</span>
          </label>
        </div>
        <div id="cs-status" class="inline-alert alert-info hidden"></div>
        <div id="cs-error" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="cs-probe" class="btn" type="button">Probe</button>
      <button id="cs-cancel" class="btn" type="button">Cancel</button>
      <button id="cs-submit" class="btn btn-primary" type="button">Connect</button>
    `,
    onMount(root) {
      const statusBox = root.querySelector('#cs-status');
      const errBox = root.querySelector('#cs-error');
      const readForm = () => ({
        profile_id: prefill.id || undefined,
        name: root.querySelector('#cs-name').value.trim() || undefined,
        host: root.querySelector('#cs-host').value.trim(),
        port: Number(root.querySelector('#cs-port').value) || 7432,
        username: root.querySelector('#cs-user').value.trim() || undefined,
        password: root.querySelector('#cs-pass').value || undefined,
        database: root.querySelector('#cs-db').value.trim() || undefined,
        tls: root.querySelector('#cs-tls').checked,
        pinned_sha256: root.querySelector('#cs-pin').value.trim() || undefined,
        save_profile: root.querySelector('#cs-save').checked,
      });

      root.querySelector('#cs-cancel')?.addEventListener('click', closeModal);

      root.querySelector('#cs-probe')?.addEventListener('click', async () => {
        errBox.classList.add('hidden');
        statusBox.textContent = 'Probing server...';
        statusBox.classList.remove('hidden');
        const f = readForm();
        try {
          const res = await api.probeConnection({ host: f.host, port: f.port, tls: f.tls, timeout_ms: 3000 });
          if (res.reachable) {
            const parts = [`Reachable in ${res.latency_ms} ms`];
            if (res.server_version) parts.push(`v${res.server_version}`);
            if (res.tls) parts.push('TLS 1.3');
            if (res.auth_enabled) parts.push('Auth Required');
            statusBox.textContent = parts.join(' • ');
            if (res.tls_cert_sha256 && !root.querySelector('#cs-pin').value) {
              root.querySelector('#cs-pin').value = res.tls_cert_sha256;
            }
          } else {
            statusBox.classList.add('hidden');
            errBox.textContent = res.error || 'Server unreachable';
            errBox.classList.remove('hidden');
          }
        } catch (err) {
          statusBox.classList.add('hidden');
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      });

      const doConnect = async (trustOnFirstUse = false, overridePin = undefined) => {
        errBox.classList.add('hidden');
        statusBox.textContent = 'Connecting...';
        statusBox.classList.remove('hidden');
        const f = readForm();
        if (overridePin) f.pinned_sha256 = overridePin;
        if (trustOnFirstUse) f.trust_on_first_use = true;
        try {
          const res = await api.connectServer(f);
          closeModal();
          showToast(`Connected to ${res.connection?.name || f.host}`);
          emit('connections:changed', { selectConnId: res.connection?.id });
        } catch (err) {
          statusBox.classList.add('hidden');
          if (err.code === 'tls_tofu_required') {
            const fp = err.details?.fingerprint || 'Unknown fingerprint';
            const ok = await confirmDialog({
              title: 'Trust TLS Certificate (TOFU)',
              message: `Server ${f.host}:${f.port} presented an unpinned TLS certificate. Verify this SHA-256 fingerprint and trust it?`,
              codePreview: fp,
              confirmLabel: 'Trust & Connect',
            });
            if (ok) {
              try {
                const res = await api.connectServer({ ...f, pinned_sha256: fp, trust_on_first_use: true });
                closeModal();
                showToast(`Trusted TLS pin & connected to ${res.connection?.name || f.host}`);
                emit('connections:changed', { selectConnId: res.connection?.id });
              } catch (e2) {
                showToast(e2.message, 'error');
              }
            }
            return;
          }
          if (err.code === 'tls_pin_mismatch') {
            errBox.textContent = `TLS pin mismatch! Expected ${err.details?.expected || '?'} but server presented ${err.details?.actual || '?'}.`;
          } else {
            errBox.textContent = err.message;
          }
          errBox.classList.remove('hidden');
        }
      };

      root.querySelector('#cs-submit')?.addEventListener('click', () => doConnect(false));
      root.querySelector('#connect-server-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        doConnect(false);
      });
    },
  });
}

function openScanLanModal() {
  openModal({
    title: 'Scan Local Network (mDNS + /24 Sweep)',
    size: 'lg',
    bodyHtml: `
      <div class="toolbar-group">
        <div class="form-field">
          <label for="lan-port">Target Port</label>
          <input id="lan-port" class="input input-sm mono" type="number" value="7432" min="1" max="65535">
        </div>
        <button id="lan-run-scan" class="btn btn-primary" type="button">Scan Now</button>
        <span id="lan-meta" class="text-secondary tabular"></span>
      </div>
      <div id="lan-results" class="table-wrap-bordered">
        <div class="empty-state"><p>Click Scan Now to discover DinkyDB instances on your LAN.</p></div>
      </div>
    `,
    footerHtml: `<button id="lan-close" class="btn" type="button">Close</button>`,
    onMount(root) {
      root.querySelector('#lan-close')?.addEventListener('click', closeModal);
      const resultsEl = root.querySelector('#lan-results');
      const metaEl = root.querySelector('#lan-meta');

      const runScan = async () => {
        const port = Number(root.querySelector('#lan-port').value) || 7432;
        metaEl.textContent = 'Scanning...';
        resultsEl.innerHTML = `<div class="empty-state"><p>Discovering servers via mDNS and LAN probe...</p></div>`;
        try {
          const res = await api.discoverLan({ port, mdns_window_ms: 900, sweep_timeout_ms: 1500 });
          const savedKeys = new Set(
            (store.profiles || []).map((p) => `${p.host}:${p.port}`)
          );
          const servers = res.servers || [];
          metaEl.textContent = `${servers.length} found in ${res.elapsed_ms ?? 0} ms${res.local_ip ? ` (Local: ${res.local_ip})` : ''}`;

          if (servers.length === 0) {
            resultsEl.innerHTML = `<div class="empty-state"><p>No DinkyDB servers responded on port ${escapeHtml(port)}.</p></div>`;
            return;
          }

          resultsEl.innerHTML = `
            <table class="data-table">
              <thead>
                <tr>
                  <th>Instance</th>
                  <th>Endpoint</th>
                  <th>Transport</th>
                  <th>Source</th>
                  <th>Latency</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                ${servers.map((s, idx) => {
                  const key = `${s.host}:${s.port}`;
                  const isSaved = savedKeys.has(key);
                  return `
                    <tr>
                      <td>${escapeHtml(s.instance_name || s.host)} ${isSaved ? '<span class="badge badge-blue">Saved</span>' : ''}</td>
                      <td class="mono">${escapeHtml(s.host)}:${escapeHtml(s.port)}</td>
                      <td>${s.tls ? '<span class="badge badge-blue">TLS 1.3</span>' : '<span class="badge">Plain</span>'}${s.auth ? ' <span class="badge">Auth</span>' : ''}</td>
                      <td class="mono">${escapeHtml(s.source || 'lan')}</td>
                      <td class="tabular">${s.latency_ms != null ? `${escapeHtml(s.latency_ms)} ms` : '—'}</td>
                      <td><button class="btn btn-sm btn-primary" type="button" data-lan-idx="${idx}">Connect</button></td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          `;

          resultsEl.querySelectorAll('[data-lan-idx]').forEach((btn) => {
            btn.addEventListener('click', () => {
              const s = servers[Number(btn.dataset.lanIdx)];
              if (!s) return;
              closeModal();
              openConnectServerModal({
                name: s.instance_name || s.host,
                host: s.host,
                port: s.port,
                tls: Boolean(s.tls),
                pinned_sha256: s.fp || '',
              });
            });
          });
        } catch (err) {
          metaEl.textContent = '';
          resultsEl.innerHTML = `<div class="inline-alert alert-error">${escapeHtml(err.message)}</div>`;
        }
      };

      root.querySelector('#lan-run-scan')?.addEventListener('click', runScan);
      runScan();
    },
  });
}

function openLocalFileModal() {
  openModal({
    title: 'Open Local .dinky File',
    bodyHtml: `
      <form id="local-file-form">
        <div class="form-field">
          <label for="lf-path">File Path</label>
          <input id="lf-path" class="input mono" type="text" placeholder="/path/to/database.dinky" required>
        </div>
        <div class="form-field">
          <label for="lf-name">Display Name (optional)</label>
          <input id="lf-name" class="input" type="text" placeholder="Local Archive">
        </div>
        <div class="toolbar-group">
          <label class="checkbox-row">
            <input id="lf-ro" type="checkbox">
            <span>Open read-only</span>
          </label>
          <label class="checkbox-row">
            <input id="lf-save" type="checkbox" checked>
            <span>Save to profiles</span>
          </label>
        </div>
        <div id="lf-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="lf-cancel" class="btn" type="button">Cancel</button>
      <button id="lf-open" class="btn btn-primary" type="button">Open File</button>
    `,
    onMount(root) {
      root.querySelector('#lf-cancel')?.addEventListener('click', closeModal);
      const errBox = root.querySelector('#lf-err');
      const submit = async () => {
        errBox.classList.add('hidden');
        const path = root.querySelector('#lf-path').value.trim();
        if (!path) return;
        try {
          const res = await api.openLocalFile({
            path,
            name: root.querySelector('#lf-name').value.trim() || undefined,
            read_only: root.querySelector('#lf-ro').checked,
            save_profile: root.querySelector('#lf-save').checked,
          });
          closeModal();
          showToast(`Opened ${res.connection?.name || path}`);
          emit('connections:changed', { selectConnId: res.connection?.id });
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };
      root.querySelector('#lf-open')?.addEventListener('click', submit);
      root.querySelector('#local-file-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        submit();
      });
    },
  });
}

function openCreateDatabaseModal() {
  openModal({
    title: 'Create Database',
    size: 'sm',
    bodyHtml: `
      <form id="create-db-form">
        <div class="form-field">
          <label for="cdb-name">Database Name</label>
          <input id="cdb-name" class="input mono" type="text" placeholder="analytics" required>
        </div>
        <label class="checkbox-row">
          <input id="cdb-ine" type="checkbox" checked>
          <span>IF NOT EXISTS</span>
        </label>
        <div id="cdb-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="cdb-cancel" class="btn" type="button">Cancel</button>
      <button id="cdb-submit" class="btn btn-primary" type="button">Create</button>
    `,
    onMount(root) {
      root.querySelector('#cdb-cancel')?.addEventListener('click', closeModal);
      const errBox = root.querySelector('#cdb-err');
      const submit = async () => {
        errBox.classList.add('hidden');
        const name = root.querySelector('#cdb-name').value.trim();
        if (!name) return;
        try {
          await api.createDatabase(store.activeConnId, name, root.querySelector('#cdb-ine').checked);
          closeModal();
          showToast(`Created database "${name}"`);
          emit('databases:changed', { selectDb: name });
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };
      root.querySelector('#cdb-submit')?.addEventListener('click', submit);
      root.querySelector('#create-db-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        submit();
      });
    },
  });
}

function openDatabaseActionsModal() {
  const db = store.activeDb;
  if (!db) {
    showToast('Select a database first', 'error');
    return;
  }

  openModal({
    title: `Database Actions — ${db}`,
    bodyHtml: `
      <div class="form-field">
        <label>Maintenance Operations</label>
        <div class="toolbar-group">
          <button id="dba-checkpoint" class="btn" type="button">CHECKPOINT</button>
          <button id="dba-vacuum" class="btn" type="button">VACUUM</button>
          <button id="dba-analyze" class="btn" type="button">ANALYZE</button>
        </div>
      </div>
      <div class="form-field">
        <label for="dba-clone-target">Clone Database To</label>
        <div class="toolbar-group">
          <input id="dba-clone-target" class="input mono" type="text" placeholder="${escapeHtml(db)}_copy">
          <button id="dba-clone-btn" class="btn btn-primary" type="button">Clone</button>
        </div>
      </div>
      <div id="dba-output" class="inline-alert alert-info hidden"></div>
      <div id="dba-error" class="inline-alert alert-error hidden" role="alert"></div>
      <div class="form-field">
        <label class="text-danger">Destructive Zone</label>
        <button id="dba-drop" class="btn btn-danger" type="button">Drop Database "${escapeHtml(db)}"</button>
      </div>
    `,
    footerHtml: `<button id="dba-close" class="btn" type="button">Close</button>`,
    onMount(root) {
      root.querySelector('#dba-close')?.addEventListener('click', closeModal);
      const outBox = root.querySelector('#dba-output');
      const errBox = root.querySelector('#dba-error');

      const runMaint = async (action) => {
        errBox.classList.add('hidden');
        outBox.textContent = `Running ${action.toUpperCase()}...`;
        outBox.classList.remove('hidden');
        try {
          const res = await api.runMaintenance(store.activeConnId, db, action);
          outBox.textContent = `${action.toUpperCase()} complete (${res.elapsed_ms ?? 0} ms): ${res.detail || 'OK'}`;
          emit('databases:changed', { selectDb: db });
        } catch (err) {
          outBox.classList.add('hidden');
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };

      root.querySelector('#dba-checkpoint')?.addEventListener('click', () => runMaint('checkpoint'));
      root.querySelector('#dba-vacuum')?.addEventListener('click', () => runMaint('vacuum'));
      root.querySelector('#dba-analyze')?.addEventListener('click', () => runMaint('analyze'));

      root.querySelector('#dba-clone-btn')?.addEventListener('click', async () => {
        errBox.classList.add('hidden');
        const target = root.querySelector('#dba-clone-target').value.trim();
        if (!target) {
          errBox.textContent = 'Enter a target database name.';
          errBox.classList.remove('hidden');
          return;
        }
        try {
          await api.cloneDatabase(store.activeConnId, db, target);
          showToast(`Cloned "${db}" to "${target}"`);
          closeModal();
          emit('databases:changed', { selectDb: target });
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      });

      root.querySelector('#dba-drop')?.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: 'Drop Database',
          message: `Permanently drop database "${db}" and all of its tables? This action cannot be undone.`,
          confirmLabel: 'Drop Database',
          danger: true,
        });
        if (!ok) return;
        try {
          await api.dropDatabase(store.activeConnId, db, true);
          showToast(`Dropped database "${db}"`);
          emit('databases:changed', {});
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    },
  });
}

async function openCellInspectorModal({ table, column, pk, initialValue, dataType }) {
  let fullValue = initialValue;
  let length = formatCellValue(initialValue).length;
  let typeLabel = dataType || '';

  if (table && column && pk && Object.keys(pk).length > 0 && store.activeDb) {
    try {
      const res = await api.getFullCell(store.activeConnId, store.activeDb, table, column, pk);
      fullValue = res.value;
      length = res.length ?? formatCellValue(res.value).length;
      typeLabel = res.data_type || typeLabel;
    } catch (err) {
      showToast(`Showing preview value (${err.message})`, 'error');
    }
  }

  const rawText = fullValue === null || fullValue === undefined ? 'NULL' : formatCellValue(fullValue);
  let prettyJson = rawText;
  try {
    const parsed = typeof fullValue === 'string' ? JSON.parse(fullValue) : fullValue;
    if (parsed !== null && typeof parsed === 'object') {
      prettyJson = JSON.stringify(parsed, null, 2);
    }
  } catch {
    // Plain text value
  }

  openModal({
    title: `Cell Inspector — ${column}`,
    size: 'lg',
    bodyHtml: `
      <div class="toolbar-group">
        ${typeLabel ? `<span class="badge mono">${escapeHtml(typeLabel)}</span>` : ''}
        <span class="badge tabular">${escapeHtml(length)} chars</span>
      </div>
      <div class="form-field">
        <pre id="cell-inspect-pre" class="code-block">${escapeHtml(prettyJson)}</pre>
      </div>
    `,
    footerHtml: `
      <button id="ci-copy-text" class="btn" type="button">Copy Text</button>
      <button id="ci-copy-json" class="btn" type="button">Copy JSON</button>
      <button id="ci-copy-csv" class="btn" type="button">Copy CSV</button>
      <button id="ci-close" class="btn btn-primary" type="button">Close</button>
    `,
    onMount(root) {
      root.querySelector('#ci-close')?.addEventListener('click', closeModal);
      root.querySelector('#ci-copy-text')?.addEventListener('click', async () => {
        await copyText(rawText);
        showToast('Copied text to clipboard');
      });
      root.querySelector('#ci-copy-json')?.addEventListener('click', async () => {
        await copyText(JSON.stringify(fullValue, null, 2));
        showToast('Copied JSON to clipboard');
      });
      root.querySelector('#ci-copy-csv')?.addEventListener('click', async () => {
        const csvCell = `"${rawText.replace(/"/g, '""')}"`;
        await copyText(csvCell);
        showToast('Copied CSV cell to clipboard');
      });
    },
  });
}

Object.assign(DS, {
  closeModal,
  openModal,
  confirmDialog,
  openSecurityShieldModal,
  openConnectServerModal,
  openScanLanModal,
  openLocalFileModal,
  openCreateDatabaseModal,
  openDatabaseActionsModal,
  openCellInspectorModal,
});
})();
