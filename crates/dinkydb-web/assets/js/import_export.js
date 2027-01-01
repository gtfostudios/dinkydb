// Streaming Import / Export Workbench: CSV, JSON, NDJSON, SQL
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const { api, store, on, emit, escapeHtml, formatMs, showToast } = DS;

const ioState = {
  exportFormat: 'csv',
  exportSource: 'table', // 'table' | 'sql'
  exportTable: '',
  exportSql: '',
  importFormat: 'csv',
  importTable: '',
  importHasHeader: true,
  importDelimiter: ',',
  importBatchSize: 500,
  importText: '',
  importFile: null,
  importing: false,
  importResult: null,
  importError: '',
};

function initImportExport() {
  on('tab:changed', (tab) => {
    if (tab === 'import_export') {
      if (!ioState.exportTable && store.selectedTable) ioState.exportTable = store.selectedTable;
      if (!ioState.importTable && store.selectedTable) ioState.importTable = store.selectedTable;
      renderImportExport();
    }
  });
  on('schema:updated', () => {
    if (store.activeTab === 'import_export') renderImportExport();
  });
}

async function runImport() {
  if (!store.activeConnId || !store.activeDb) {
    showToast('Select a database first.', 'error');
    return;
  }
  if (ioState.importFormat !== 'sql' && !ioState.importTable) {
    ioState.importError = 'Select a target table for CSV, JSON, or NDJSON imports.';
    renderImportExport();
    return;
  }

  let payload = ioState.importFile || ioState.importText;
  if (!payload || (typeof payload === 'string' && !payload.trim())) {
    ioState.importError = 'Choose a file or paste data to import.';
    renderImportExport();
    return;
  }

  ioState.importing = true;
  ioState.importError = '';
  ioState.importResult = null;
  renderImportExport();

  try {
    const contentType = ioState.importFormat === 'json'
      ? 'application/json'
      : ioState.importFormat === 'ndjson'
        ? 'application/x-ndjson'
        : ioState.importFormat === 'csv'
          ? 'text/csv; charset=utf-8'
          : 'text/plain; charset=utf-8';

    const res = await api.importData(
      store.activeConnId,
      store.activeDb,
      {
        format: ioState.importFormat,
        table: ioState.importFormat === 'sql' ? '' : ioState.importTable,
        has_header: ioState.importHasHeader ? 'true' : 'false',
        delimiter: ioState.importDelimiter || ',',
        batch_size: ioState.importBatchSize || 500,
        confirmed: 'true',
      },
      payload,
      contentType
    );
    ioState.importResult = res;
    showToast(`Import complete: ${res.rows_imported ?? 0} rows / ${res.statements_executed ?? 0} statements`);
    emit('schema:refresh');
  } catch (err) {
    ioState.importError = err.message;
  } finally {
    ioState.importing = false;
    renderImportExport();
  }
}

function renderImportExport() {
  const panel = document.getElementById('panel-import-export');
  if (!panel) return;

  const tables = (store.schema?.tables || []).map((t) => t.name);
  const isReadOnly = store.safetyMode === 'readonly';

  panel.innerHTML = `
    <div class="panel-scroll">
      <div class="split-grid">
        <!-- Export Card -->
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Export Data</h3>
            <span class="badge mono">${escapeHtml(store.activeDb || 'No DB')}</span>
          </div>

          <div class="form-row">
            <div class="form-field">
              <label for="exp-format">Format</label>
              <select id="exp-format" class="select">
                ${['csv', 'json', 'ndjson', 'sql'].map((f) => `<option value="${f}" ${ioState.exportFormat === f ? 'selected' : ''}>${f.toUpperCase()}</option>`).join('')}
              </select>
            </div>
            <div class="form-field">
              <label for="exp-source">Source</label>
              <select id="exp-source" class="select">
                <option value="table" ${ioState.exportSource === 'table' ? 'selected' : ''}>Table</option>
                <option value="sql" ${ioState.exportSource === 'sql' ? 'selected' : ''}>Custom SQL Query</option>
              </select>
            </div>
          </div>

          ${ioState.exportSource === 'table' ? `
            <div class="form-field">
              <label for="exp-table">Table</label>
              <select id="exp-table" class="select mono">
                <option value="">Entire Database (SQL only) / Select Table</option>
                ${tables.map((t) => `<option value="${escapeHtml(t)}" ${ioState.exportTable === t ? 'selected' : ''}>${escapeHtml(t)}</option>`).join('')}
              </select>
            </div>
          ` : `
            <div class="form-field">
              <label for="exp-sql">SELECT Query</label>
              <textarea id="exp-sql" class="textarea mono" placeholder="SELECT * FROM items LIMIT 1000">${escapeHtml(ioState.exportSql)}</textarea>
            </div>
          `}

          <button id="exp-download" class="btn btn-primary" type="button" ${store.activeDb ? '' : 'disabled'}>Download Export</button>
        </div>

        <!-- Import Card -->
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Import Data (Max 64 MiB)</h3>
            ${isReadOnly ? '<span class="badge badge-danger">Read-Only</span>' : '<span class="badge badge-blue">Streaming</span>'}
          </div>

          <div class="form-row">
            <div class="form-field">
              <label for="imp-format">Format</label>
              <select id="imp-format" class="select">
                ${['csv', 'json', 'ndjson', 'sql'].map((f) => `<option value="${f}" ${ioState.importFormat === f ? 'selected' : ''}>${f.toUpperCase()}</option>`).join('')}
              </select>
            </div>
            <div class="form-field">
              <label for="imp-table">Target Table ${ioState.importFormat === 'sql' ? '(optional for SQL)' : ''}</label>
              <select id="imp-table" class="select mono" ${ioState.importFormat === 'sql' ? 'disabled' : ''}>
                <option value="">Select table...</option>
                ${tables.map((t) => `<option value="${escapeHtml(t)}" ${ioState.importTable === t ? 'selected' : ''}>${escapeHtml(t)}</option>`).join('')}
              </select>
            </div>
          </div>

          ${ioState.importFormat === 'csv' ? `
            <div class="form-row">
              <div class="form-field">
                <label for="imp-delim">Delimiter</label>
                <input id="imp-delim" class="input mono" type="text" maxlength="2" value="${escapeHtml(ioState.importDelimiter)}">
              </div>
              <div class="form-field">
                <label for="imp-batch">Batch Size</label>
                <input id="imp-batch" class="input mono" type="number" min="1" max="5000" value="${escapeHtml(ioState.importBatchSize)}">
              </div>
            </div>
            <div class="form-field">
              <label class="checkbox-row">
                <input id="imp-header" type="checkbox" ${ioState.importHasHeader ? 'checked' : ''}>
                <span>First row contains column headers</span>
              </label>
            </div>
          ` : `
            <div class="form-field">
              <label for="imp-batch">Batch Size</label>
              <input id="imp-batch" class="input mono" type="number" min="1" max="5000" value="${escapeHtml(ioState.importBatchSize)}">
            </div>
          `}

          <div class="form-field">
            <label for="imp-file">Upload File</label>
            <input id="imp-file" class="input" type="file" accept=".csv,.json,.ndjson,.jsonl,.sql,.txt">
            ${ioState.importFile ? `<span class="text-secondary mono">Selected: ${escapeHtml(ioState.importFile.name)} (${ioState.importFile.size} bytes)</span>` : ''}
          </div>

          <div class="form-field">
            <label for="imp-text">Or Paste Content</label>
            <textarea id="imp-text" class="textarea mono" placeholder="Paste CSV, JSON, NDJSON, or SQL statements here...">${escapeHtml(ioState.importText)}</textarea>
          </div>

          <button id="imp-run" class="btn btn-primary" type="button" ${isReadOnly || ioState.importing || !store.activeDb ? 'disabled' : ''}>
            ${ioState.importing ? 'Importing...' : 'Run Import'}
          </button>

          ${ioState.importError ? `<div class="inline-alert alert-error" role="alert">${escapeHtml(ioState.importError)}</div>` : ''}

          ${ioState.importResult ? `
            <div class="inline-alert alert-info tabular">
              Imported <strong>${escapeHtml(ioState.importResult.rows_imported ?? 0)}</strong> rows,
              executed <strong>${escapeHtml(ioState.importResult.statements_executed ?? 0)}</strong> statements
              in ${formatMs(ioState.importResult.elapsed_ms ?? 0)}.
            </div>
            ${(ioState.importResult.errors || []).length > 0 ? `
              <div class="table-wrap-bordered">
                <table class="data-table">
                  <thead><tr><th>Line</th><th>Error Message</th></tr></thead>
                  <tbody>
                    ${ioState.importResult.errors.map((e) => `
                      <tr><td class="tabular mono">${escapeHtml(e.line)}</td><td class="text-danger">${escapeHtml(e.message)}</td></tr>
                    `).join('')}
                  </tbody>
                </table>
              </div>
            ` : ''}
          ` : ''}
        </div>
      </div>
    </div>
  `;

  panel.querySelector('#exp-format')?.addEventListener('change', (e) => { ioState.exportFormat = e.target.value; });
  panel.querySelector('#exp-source')?.addEventListener('change', (e) => { ioState.exportSource = e.target.value; renderImportExport(); });
  panel.querySelector('#exp-table')?.addEventListener('change', (e) => { ioState.exportTable = e.target.value; });
  panel.querySelector('#exp-sql')?.addEventListener('input', (e) => { ioState.exportSql = e.target.value; });

  panel.querySelector('#exp-download')?.addEventListener('click', () => {
    if (!store.activeConnId || !store.activeDb) return;
    const params = { format: ioState.exportFormat };
    if (ioState.exportSource === 'table') {
      if (ioState.exportTable) params.table = ioState.exportTable;
    } else {
      if (!ioState.exportSql.trim()) {
        showToast('Enter a SQL query to export.', 'error');
        return;
      }
      params.sql = ioState.exportSql.trim();
    }
    const url = api.exportUrl(store.activeConnId, store.activeDb, params);
    const a = document.createElement('a');
    a.href = url;
    a.download = '';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    showToast('Started export download');
  });

  panel.querySelector('#imp-format')?.addEventListener('change', (e) => { ioState.importFormat = e.target.value; renderImportExport(); });
  panel.querySelector('#imp-table')?.addEventListener('change', (e) => { ioState.importTable = e.target.value; });
  panel.querySelector('#imp-delim')?.addEventListener('input', (e) => { ioState.importDelimiter = e.target.value; });
  panel.querySelector('#imp-batch')?.addEventListener('input', (e) => { ioState.importBatchSize = Number(e.target.value) || 500; });
  panel.querySelector('#imp-header')?.addEventListener('change', (e) => { ioState.importHasHeader = e.target.checked; });
  panel.querySelector('#imp-file')?.addEventListener('change', (e) => {
    ioState.importFile = e.target.files?.[0] || null;
    renderImportExport();
  });
  panel.querySelector('#imp-text')?.addEventListener('input', (e) => { ioState.importText = e.target.value; });
  panel.querySelector('#imp-run')?.addEventListener('click', runImport);
}

Object.assign(DS, { initImportExport, renderImportExport });
})();
