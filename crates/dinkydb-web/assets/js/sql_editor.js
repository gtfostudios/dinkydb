// Multi-Tab SQL Worksheets: Autocomplete, {{param}} Binding, EXPLAIN, Cancellation, Snippets & History
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const {
  api,
  store,
  on,
  emit,
  escapeHtml,
  formatCellValue,
  formatMs,
  generateId,
  showToast,
  openModal,
  closeModal,
  confirmDialog,
  openCellInspectorModal,
} = DS;

const SQL_KEYWORDS = [
  'SELECT', 'FROM', 'WHERE', 'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET', 'DELETE',
  'CREATE', 'TABLE', 'INDEX', 'VIEW', 'LIVE VIEW', 'DROP', 'ALTER', 'ADD', 'COLUMN',
  'JOIN', 'LEFT JOIN', 'INNER JOIN', 'GROUP BY', 'ORDER BY', 'LIMIT', 'OFFSET',
  'HAVING', 'DISTINCT', 'AS', 'AND', 'OR', 'NOT', 'NULL', 'IS NULL', 'IS NOT NULL',
  'PRIMARY KEY', 'AUTO_INCREMENT', 'FOREIGN KEY', 'REFERENCES', 'EXPLAIN', 'SHOW TABLES',
  'DESCRIBE', 'CHECKPOINT', 'VACUUM', 'ANALYZE',
];

const sqlState = {
  worksheets: [
    {
      id: generateId('ws'),
      title: 'Worksheet 1',
      sql: 'SHOW TABLES;',
      running: false,
      activeQueryId: null,
      resultTab: 'results', // 'results' | 'explain'
      result: null,
      explain: null,
      error: '',
      applyLimitGuard: true,
    },
  ],
  activeId: null,
  drawerOpen: false,
  drawerTab: 'snippets', // 'snippets' | 'history'
  snippets: [],
  history: [],
  historySearch: '',
  acItems: [],
  acIndex: 0,
  acVisible: false,
  columnCache: new Map(), // tableName -> [colName]
};
sqlState.activeId = sqlState.worksheets[0].id;

function initSqlEditor() {
  on('tab:changed', (tab) => {
    if (tab === 'sql') {
      renderSqlEditor();
      if (sqlState.drawerOpen) loadDrawerData();
    }
  });
  on('schema:updated', () => {
    sqlState.columnCache.clear();
  });
  on('sql:open-query', (sql) => {
    const ws = getActiveWorksheet();
    if (ws && typeof sql === 'string') {
      ws.sql = sql;
      emit('tab:switch', 'sql');
      renderSqlEditor();
    }
  });
}

function getActiveWorksheet() {
  return sqlState.worksheets.find((w) => w.id === sqlState.activeId) || sqlState.worksheets[0];
}

function addWorksheet(initialSql = '') {
  const num = sqlState.worksheets.length + 1;
  const ws = {
    id: generateId('ws'),
    title: `Worksheet ${num}`,
    sql: initialSql,
    running: false,
    activeQueryId: null,
    resultTab: 'results',
    result: null,
    explain: null,
    error: '',
    applyLimitGuard: true,
  };
  sqlState.worksheets.push(ws);
  sqlState.activeId = ws.id;
  renderSqlEditor();
}

function closeWorksheet(id) {
  if (sqlState.worksheets.length <= 1) return;
  const idx = sqlState.worksheets.findIndex((w) => w.id === id);
  if (idx < 0) return;
  sqlState.worksheets.splice(idx, 1);
  if (sqlState.activeId === id) {
    sqlState.activeId = sqlState.worksheets[Math.max(0, idx - 1)].id;
  }
  renderSqlEditor();
}

function promptParamBindings(paramNames) {
  return new Promise((resolve) => {
    openModal({
      title: 'Bind Query Parameters',
      size: 'sm',
      bodyHtml: `
        <form id="sql-params-form">
          <p class="text-secondary">Provide values for template placeholders before executing.</p>
          ${paramNames.map((name, i) => `
            <div class="form-field">
              <label for="sp-${i}" class="mono">{{${escapeHtml(name)}}}</label>
              <input id="sp-${i}" class="input mono" data-param-key="${escapeHtml(name)}" type="text" required>
            </div>
          `).join('')}
        </form>
      `,
      footerHtml: `
        <button id="sp-cancel" class="btn" type="button">Cancel</button>
        <button id="sp-run" class="btn btn-primary" type="button">Run with Values</button>
      `,
      onMount(root) {
        root.querySelector('#sp-cancel')?.addEventListener('click', () => {
          closeModal();
          resolve(null);
        });
        const submit = () => {
          const out = {};
          root.querySelectorAll('[data-param-key]').forEach((inp) => {
            const raw = inp.value;
            if (/^-?\d+$/.test(raw) && Number.isSafeInteger(Number(raw))) out[inp.dataset.paramKey] = Number(raw);
            else if (/^-?\d+\.\d+$/.test(raw)) out[inp.dataset.paramKey] = Number(raw);
            else if (raw === 'true') out[inp.dataset.paramKey] = true;
            else if (raw === 'false') out[inp.dataset.paramKey] = false;
            else if (raw === 'NULL' || raw === 'null') out[inp.dataset.paramKey] = null;
            else out[inp.dataset.paramKey] = raw;
          });
          closeModal();
          resolve(out);
        };
        root.querySelector('#sp-run')?.addEventListener('click', submit);
        root.querySelector('#sql-params-form')?.addEventListener('submit', (e) => {
          e.preventDefault();
          submit();
        });
      },
    });
  });
}

async function runWorksheet(ws, mode = 'execute') {
  if (!store.activeConnId || !store.activeDb) {
    showToast('Select a database before executing SQL.', 'error');
    return;
  }
  const sql = (ws.sql || '').trim();
  if (!sql) return;

  ws.error = '';
  let params = undefined;
  let confirmed = false;

  try {
    const cls = await api.classifySql(store.activeConnId, store.activeDb, sql);
    if (cls.params && cls.params.length > 0) {
      params = await promptParamBindings(cls.params);
      if (!params) return;
    }
    if (mode === 'execute' && cls.safety_class === 'destructive' && store.safetyMode !== 'unrestricted') {
      const ok = await confirmDialog({
        title: 'Confirm Destructive SQL',
        message: (cls.reasons || []).join(' ') || 'This statement modifies or removes schema or bulk data.',
        codePreview: sql,
        confirmLabel: 'Execute SQL',
        danger: true,
      });
      if (!ok) return;
      confirmed = true;
    }
  } catch (err) {
    ws.error = err.message;
    renderSqlEditor();
    return;
  }

  ws.running = true;
  ws.activeQueryId = generateId('q');
  renderSqlEditor();

  try {
    if (mode === 'explain') {
      const res = await api.explainSql(store.activeConnId, store.activeDb, sql, params);
      ws.explain = res;
      ws.resultTab = 'explain';
    } else {
      const res = await api.executeSql(store.activeConnId, store.activeDb, {
        query_id: ws.activeQueryId,
        sql,
        params,
        confirmed,
        apply_limit_guard: ws.applyLimitGuard,
        default_limit: 500,
        max_cell_chars: 256,
      });
      ws.result = res;
      ws.resultTab = 'results';
      if (res.safety_class && res.safety_class !== 'readonly') {
        emit('schema:refresh');
      }
      if (sqlState.drawerOpen && sqlState.drawerTab === 'history') {
        loadDrawerData();
      }
    }
  } catch (err) {
    if (err.code === 'confirm_required') {
      const ok = await confirmDialog({
        title: 'Confirmation Required',
        message: err.message,
        codePreview: sql,
        confirmLabel: 'Execute Anyway',
        danger: true,
      });
      if (ok) {
        ws.running = false;
        const res = await api.executeSql(store.activeConnId, store.activeDb, {
          query_id: generateId('q'),
          sql,
          params,
          confirmed: true,
          apply_limit_guard: ws.applyLimitGuard,
          default_limit: 500,
          max_cell_chars: 256,
        }).catch((e2) => { ws.error = e2.message; return null; });
        if (res) {
          ws.result = res;
          ws.resultTab = 'results';
          emit('schema:refresh');
        }
        renderSqlEditor();
        return;
      }
    } else {
      ws.error = err.message;
    }
  } finally {
    ws.running = false;
    ws.activeQueryId = null;
    renderSqlEditor();
  }
}

async function cancelRunningQuery(ws) {
  if (!ws.running || !ws.activeQueryId) return;
  try {
    await api.cancelSql(store.activeConnId, ws.activeQueryId);
    showToast('Cancellation requested');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function loadDrawerData() {
  try {
    if (sqlState.drawerTab === 'snippets') {
      const res = await api.listSnippets();
      sqlState.snippets = res.snippets || [];
    } else {
      const res = await api.listHistory(100, sqlState.historySearch);
      sqlState.history = res.items || [];
    }
    renderSqlDrawer();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function openSaveSnippetModal(ws) {
  openModal({
    title: 'Save SQL Snippet',
    size: 'sm',
    bodyHtml: `
      <form id="save-snippet-form">
        <div class="form-field">
          <label for="snip-title">Snippet Title</label>
          <input id="snip-title" class="input" type="text" placeholder="Active user counts" required>
        </div>
        <div class="form-field">
          <label for="snip-sql">SQL</label>
          <textarea id="snip-sql" class="textarea mono" required>${escapeHtml(ws.sql || '')}</textarea>
        </div>
      </form>
    `,
    footerHtml: `
      <button id="snip-cancel" class="btn" type="button">Cancel</button>
      <button id="snip-save" class="btn btn-primary" type="button">Save Snippet</button>
    `,
    onMount(root) {
      root.querySelector('#snip-cancel')?.addEventListener('click', closeModal);
      const save = async () => {
        const title = root.querySelector('#snip-title').value.trim();
        const sql = root.querySelector('#snip-sql').value.trim();
        if (!title || !sql) return;
        try {
          await api.saveSnippet({ title, sql, database: store.activeDb || undefined });
          closeModal();
          showToast(`Saved snippet "${title}"`);
          if (sqlState.drawerOpen && sqlState.drawerTab === 'snippets') loadDrawerData();
        } catch (err) {
          showToast(err.message, 'error');
        }
      };
      root.querySelector('#snip-save')?.addEventListener('click', save);
      root.querySelector('#save-snippet-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        save();
      });
    },
  });
}

async function computeAutocomplete(textarea) {
  const pos = textarea.selectionStart || 0;
  const before = textarea.value.slice(0, pos);
  const dotMatch = before.match(/([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z0-9_]*)$/);
  const items = [];

  if (dotMatch) {
    const tbl = dotMatch[1];
    const prefix = dotMatch[2].toLowerCase();
    let cols = sqlState.columnCache.get(tbl);
    if (!cols && store.activeConnId && store.activeDb) {
      try {
        const desc = await api.describeTable(store.activeConnId, store.activeDb, tbl);
        cols = (desc.columns || []).map((c) => c.name);
        sqlState.columnCache.set(tbl, cols);
      } catch {
        cols = [];
      }
    }
    for (const c of cols || []) {
      if (!prefix || c.toLowerCase().startsWith(prefix)) {
        items.push({ label: c, kind: 'column', replaceLen: prefix.length });
      }
    }
  } else {
    const wordMatch = before.match(/([A-Za-z_][A-Za-z0-9_]*)$/);
    const prefix = wordMatch ? wordMatch[1].toLowerCase() : '';
    const tables = (store.schema?.tables || []).map((t) => ({ label: t.name, kind: 'table' }));
    const views = (store.schema?.views || []).map((v) => ({ label: v.name, kind: 'view' }));
    const kws = SQL_KEYWORDS.map((k) => ({ label: k, kind: 'keyword' }));
    for (const cand of [...tables, ...views, ...kws]) {
      if (!prefix || cand.label.toLowerCase().startsWith(prefix)) {
        items.push({ ...cand, replaceLen: prefix.length });
      }
    }
  }

  sqlState.acItems = items.slice(0, 14);
  sqlState.acIndex = 0;
  sqlState.acVisible = sqlState.acItems.length > 0;
  renderAutocompleteMenu();
}

function applyAutocomplete(textarea, item) {
  const pos = textarea.selectionStart || 0;
  const start = pos - (item.replaceLen || 0);
  const nextVal = textarea.value.slice(0, start) + item.label + textarea.value.slice(pos);
  textarea.value = nextVal;
  const newPos = start + item.label.length;
  textarea.setSelectionRange(newPos, newPos);
  const ws = getActiveWorksheet();
  if (ws) ws.sql = nextVal;
  sqlState.acVisible = false;
  renderAutocompleteMenu();
  textarea.focus();
}

function renderAutocompleteMenu() {
  const menu = document.getElementById('sql-ac-menu');
  const ta = document.getElementById('sql-editor-textarea');
  if (!menu || !ta) return;
  if (!sqlState.acVisible || sqlState.acItems.length === 0) {
    menu.classList.add('hidden');
    menu.innerHTML = '';
    return;
  }
  menu.classList.remove('hidden');
  menu.innerHTML = sqlState.acItems.map((item, idx) => `
    <button type="button" class="ac-item ${idx === sqlState.acIndex ? 'selected' : ''}" data-ac-idx="${idx}">
      <span>${escapeHtml(item.label)}</span>
      <span class="text-muted">${escapeHtml(item.kind)}</span>
    </button>
  `).join('');

  menu.querySelectorAll('[data-ac-idx]').forEach((btn) => {
    btn.addEventListener('mousedown', (e) => {
      e.preventDefault();
      const item = sqlState.acItems[Number(btn.dataset.acIdx)];
      if (item) applyAutocomplete(ta, item);
    });
  });
}

function renderSqlDrawer() {
  const drawer = document.getElementById('sql-drawer-content');
  if (!drawer) return;

  if (sqlState.drawerTab === 'snippets') {
    if (sqlState.snippets.length === 0) {
      drawer.innerHTML = `<div class="empty-state"><p>No saved snippets yet.</p></div>`;
      return;
    }
    drawer.innerHTML = sqlState.snippets.map((s) => `
      <div class="drawer-item">
        <div class="drawer-item-head">
          <strong>${escapeHtml(s.title)}</strong>
          <div class="cell-actions">
            <button class="btn btn-sm btn-ghost" type="button" data-snip-load="${escapeHtml(s.id)}">Load</button>
            <button class="btn btn-sm btn-ghost text-danger" type="button" data-snip-del="${escapeHtml(s.id)}">Del</button>
          </div>
        </div>
        <div class="drawer-item-sql">${escapeHtml(s.sql)}</div>
      </div>
    `).join('');

    drawer.querySelectorAll('[data-snip-load]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = sqlState.snippets.find((item) => item.id === btn.dataset.snipLoad);
        const ws = getActiveWorksheet();
        if (s && ws) {
          ws.sql = s.sql;
          renderSqlEditor();
        }
      });
    });
    drawer.querySelectorAll('[data-snip-del]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api.deleteSnippet(btn.dataset.snipDel);
          loadDrawerData();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } else {
    if (sqlState.history.length === 0) {
      drawer.innerHTML = `<div class="empty-state"><p>No query history recorded.</p></div>`;
      return;
    }
    drawer.innerHTML = sqlState.history.map((h, idx) => `
      <div class="drawer-item">
        <div class="drawer-item-head">
          <span class="badge ${h.ok ? 'badge-blue' : 'badge-danger'}">${h.ok ? `${escapeHtml(h.rows_or_affected ?? 0)} rows` : 'Error'}</span>
          <span class="text-muted tabular">${formatMs(h.elapsed_ms ?? 0)}</span>
          <button class="btn btn-sm btn-ghost" type="button" data-hist-load="${idx}">Use</button>
        </div>
        <div class="drawer-item-sql">${escapeHtml(h.sql)}</div>
        ${h.error ? `<div class="text-danger">${escapeHtml(h.error)}</div>` : ''}
      </div>
    `).join('');

    drawer.querySelectorAll('[data-hist-load]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const h = sqlState.history[Number(btn.dataset.histLoad)];
        const ws = getActiveWorksheet();
        if (h && ws) {
          ws.sql = h.sql;
          renderSqlEditor();
        }
      });
    });
  }
}

function renderSqlEditor() {
  const panel = document.getElementById('panel-sql');
  if (!panel) return;
  const ws = getActiveWorksheet();

  const res = ws.result;
  const cols = res?.columns || [];
  const rows = res?.rows || [];

  panel.innerHTML = `
    <div class="sql-layout">
      <div class="sql-main">
        <div class="worksheet-bar">
          ${sqlState.worksheets.map((w) => `
            <div class="worksheet-tab ${w.id === ws.id ? 'active' : ''}" data-ws-select="${escapeHtml(w.id)}" role="button" tabindex="0">
              <span>${escapeHtml(w.title)}</span>
              ${sqlState.worksheets.length > 1 ? `<button class="worksheet-close" type="button" data-ws-close="${escapeHtml(w.id)}" aria-label="Close ${escapeHtml(w.title)}">&times;</button>` : ''}
            </div>
          `).join('')}
          <button id="sql-add-ws" class="icon-btn-sm" type="button" aria-label="New SQL worksheet" title="New Worksheet">+</button>
        </div>

        <div class="panel-toolbar">
          <div class="toolbar-group">
            <button id="sql-run" class="btn btn-sm btn-primary" type="button" ${ws.running ? 'disabled' : ''}>Run (Ctrl+Enter)</button>
            <button id="sql-explain" class="btn btn-sm" type="button" ${ws.running ? 'disabled' : ''}>EXPLAIN</button>
            ${ws.running ? `<button id="sql-cancel" class="btn btn-sm btn-danger" type="button">Cancel (Esc)</button>` : ''}
            <label class="checkbox-row">
              <input id="sql-limit-guard" type="checkbox" ${ws.applyLimitGuard ? 'checked' : ''}>
              <span>Auto-LIMIT 500</span>
            </label>
          </div>
          <div class="toolbar-group">
            <button id="sql-save-snippet" class="btn btn-sm" type="button">Save Snippet</button>
            <button id="sql-toggle-drawer" class="btn btn-sm ${sqlState.drawerOpen ? 'btn-primary' : ''}" type="button">Snippets &amp; History</button>
          </div>
        </div>

        <div class="sql-editor-wrap">
          <textarea id="sql-editor-textarea" class="sql-textarea" spellcheck="false" aria-label="SQL query editor" placeholder="Write SQL here... Use {{param}} for interactive bindings, Ctrl+Space for autocomplete, Ctrl+Enter to execute.">${escapeHtml(ws.sql)}</textarea>
          <div id="sql-ac-menu" class="sql-autocomplete hidden" role="listbox" aria-label="SQL completions"></div>
        </div>

        <div class="sql-results-header">
          <div class="toolbar-group">
            <button id="sql-res-tab-data" class="btn btn-sm ${ws.resultTab === 'results' ? 'btn-primary' : 'btn-ghost'}" type="button">Results</button>
            <button id="sql-res-tab-explain" class="btn btn-sm ${ws.resultTab === 'explain' ? 'btn-primary' : 'btn-ghost'}" type="button">EXPLAIN Plan</button>
          </div>
          <div class="toolbar-group text-secondary tabular">
            ${ws.running ? 'Running query...' : res ? `
              <span>${res.kind === 'rows' ? `${rows.length} rows` : `${res.affected_rows ?? 0} affected`}</span>
              <span>• ${formatMs(res.elapsed_ms ?? 0)}</span>
              ${res.limit_applied ? '<span class="badge badge-blue">LIMIT guard</span>' : ''}
            ` : 'Ready'}
          </div>
        </div>

        <div class="sql-results-body">
          ${ws.error ? `<div class="panel-scroll"><div class="inline-alert alert-error" role="alert">${escapeHtml(ws.error)}</div></div>` : ''}

          ${ws.resultTab === 'explain' ? `
            <div class="panel-scroll">
              ${ws.explain ? `<pre class="code-block">${escapeHtml(ws.explain.plan_text || (ws.explain.lines || []).join('\n'))}</pre>` : `<div class="empty-state"><p>Click EXPLAIN to inspect the query execution plan.</p></div>`}
            </div>
          ` : `
            ${!res ? `<div class="empty-state"><p>Run a SQL statement with Ctrl+Enter to view results here.</p></div>` : res.kind === 'rows' ? `
              <div class="table-wrap">
                <table class="data-table">
                  <thead>
                    <tr>${cols.map((c) => `<th class="mono">${escapeHtml(typeof c === 'string' ? c : c.name)}</th>`).join('')}</tr>
                  </thead>
                  <tbody>
                    ${rows.length === 0 ? `<tr><td colspan="${Math.max(1, cols.length)}" class="text-muted">Empty result set.</td></tr>` : rows.map((row, rIdx) => `
                      <tr>
                        ${row.map((val, cIdx) => {
                          const isNull = val === null || val === undefined;
                          const rawText = isNull ? 'NULL' : formatCellValue(val);
                          const clipped = rawText.length > 44 ? `${rawText.slice(0, 43)}…` : rawText;
                          return `<td class="mono ${isNull ? 'cell-null' : ''}" data-sql-cell-r="${rIdx}" data-sql-cell-c="${cIdx}" title="${escapeHtml(rawText)}"><div class="cell-inner"><span class="cell-text">${escapeHtml(clipped)}</span></div></td>`;
                        }).join('')}
                      </tr>
                    `).join('')}
                  </tbody>
                </table>
              </div>
            ` : `
              <div class="panel-scroll">
                <div class="inline-alert alert-info">
                  Statement succeeded: <strong>${escapeHtml(res.affected_rows ?? 0)}</strong> row(s) affected${res.last_auto_id ? `, last auto ID ${escapeHtml(res.last_auto_id)}` : ''} (${formatMs(res.elapsed_ms ?? 0)}).
                </div>
              </div>
            `}
          `}
        </div>
      </div>

      ${sqlState.drawerOpen ? `
        <aside class="sql-drawer" aria-label="Snippets and query history">
          <div class="panel-toolbar">
            <div class="toolbar-group">
              <button id="drawer-tab-snippets" class="btn btn-sm ${sqlState.drawerTab === 'snippets' ? 'btn-primary' : ''}" type="button">Snippets</button>
              <button id="drawer-tab-history" class="btn btn-sm ${sqlState.drawerTab === 'history' ? 'btn-primary' : ''}" type="button">History</button>
            </div>
            ${sqlState.drawerTab === 'history' ? `<button id="drawer-clear-history" class="btn btn-sm btn-ghost text-danger" type="button">Clear</button>` : ''}
          </div>
          ${sqlState.drawerTab === 'history' ? `
            <div class="sidebar-filter-wrap">
              <input id="drawer-history-search" class="input input-sm" type="search" value="${escapeHtml(sqlState.historySearch)}" placeholder="Search history...">
            </div>
          ` : ''}
          <div id="sql-drawer-content" class="sql-drawer-list"></div>
        </aside>
      ` : ''}
    </div>
  `;

  // Worksheet tabs
  panel.querySelectorAll('[data-ws-select]').forEach((el) => {
    el.addEventListener('click', (e) => {
      if (e.target.closest('[data-ws-close]')) return;
      sqlState.activeId = el.dataset.wsSelect;
      renderSqlEditor();
    });
  });
  panel.querySelectorAll('[data-ws-close]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      closeWorksheet(btn.dataset.wsClose);
    });
  });
  panel.querySelector('#sql-add-ws')?.addEventListener('click', () => addWorksheet(''));

  // Toolbar actions
  panel.querySelector('#sql-run')?.addEventListener('click', () => runWorksheet(ws, 'execute'));
  panel.querySelector('#sql-explain')?.addEventListener('click', () => runWorksheet(ws, 'explain'));
  panel.querySelector('#sql-cancel')?.addEventListener('click', () => cancelRunningQuery(ws));
  panel.querySelector('#sql-limit-guard')?.addEventListener('change', (e) => {
    ws.applyLimitGuard = e.target.checked;
  });
  panel.querySelector('#sql-save-snippet')?.addEventListener('click', () => openSaveSnippetModal(ws));
  panel.querySelector('#sql-toggle-drawer')?.addEventListener('click', () => {
    sqlState.drawerOpen = !sqlState.drawerOpen;
    renderSqlEditor();
    if (sqlState.drawerOpen) loadDrawerData();
  });

  // Results tabs
  panel.querySelector('#sql-res-tab-data')?.addEventListener('click', () => {
    ws.resultTab = 'results';
    renderSqlEditor();
  });
  panel.querySelector('#sql-res-tab-explain')?.addEventListener('click', () => {
    ws.resultTab = 'explain';
    renderSqlEditor();
  });

  // Textarea bindings: Ctrl/Cmd+Enter, Esc, Ctrl+Space, '.' autocomplete
  const ta = panel.querySelector('#sql-editor-textarea');
  if (ta) {
    ta.addEventListener('input', () => {
      ws.sql = ta.value;
      const before = ta.value.slice(0, ta.selectionStart || 0);
      if (before.endsWith('.')) {
        computeAutocomplete(ta);
      } else if (sqlState.acVisible) {
        computeAutocomplete(ta);
      }
    });
    ta.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        sqlState.acVisible = false;
        runWorksheet(ws, 'execute');
        return;
      }
      if (e.ctrlKey && e.code === 'Space') {
        e.preventDefault();
        computeAutocomplete(ta);
        return;
      }
      if (sqlState.acVisible) {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          sqlState.acIndex = (sqlState.acIndex + 1) % sqlState.acItems.length;
          renderAutocompleteMenu();
          return;
        }
        if (e.key === 'ArrowUp') {
          e.preventDefault();
          sqlState.acIndex = (sqlState.acIndex - 1 + sqlState.acItems.length) % sqlState.acItems.length;
          renderAutocompleteMenu();
          return;
        }
        if (e.key === 'Enter' || e.key === 'Tab') {
          e.preventDefault();
          const item = sqlState.acItems[sqlState.acIndex];
          if (item) applyAutocomplete(ta, item);
          return;
        }
        if (e.key === 'Escape') {
          e.preventDefault();
          sqlState.acVisible = false;
          renderAutocompleteMenu();
          return;
        }
      } else if (e.key === 'Escape' && ws.running) {
        e.preventDefault();
        cancelRunningQuery(ws);
      }
    });
  }

  // Cell double-click inspect in SQL results
  panel.querySelectorAll('[data-sql-cell-r]').forEach((td) => {
    td.addEventListener('dblclick', () => {
      const r = Number(td.dataset.sqlCellR);
      const c = Number(td.dataset.sqlCellC);
      const colName = typeof cols[c] === 'string' ? cols[c] : (cols[c]?.name || `col_${c}`);
      openCellInspectorModal({
        table: null,
        column: colName,
        pk: null,
        initialValue: rows[r]?.[c],
      });
    });
  });

  // Drawer wiring
  if (sqlState.drawerOpen) {
    panel.querySelector('#drawer-tab-snippets')?.addEventListener('click', () => {
      sqlState.drawerTab = 'snippets';
      renderSqlEditor();
      loadDrawerData();
    });
    panel.querySelector('#drawer-tab-history')?.addEventListener('click', () => {
      sqlState.drawerTab = 'history';
      renderSqlEditor();
      loadDrawerData();
    });
    panel.querySelector('#drawer-clear-history')?.addEventListener('click', async () => {
      try {
        await api.clearHistory();
        sqlState.history = [];
        renderSqlDrawer();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    panel.querySelector('#drawer-history-search')?.addEventListener('input', (e) => {
      sqlState.historySearch = e.target.value;
      loadDrawerData();
    });
    renderSqlDrawer();
  }
}

Object.assign(DS, { initSqlEditor, renderSqlEditor });
})();
