// Visual DDL Designer: Inspect & Design Tables, Columns, Indexes (B-Tree/Vamana/BM25), Foreign Keys, Preview & Apply
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const { api, store, on, emit, escapeHtml, formatMs, showToast, confirmDialog } = DS;

const DATA_TYPES = [
  'INTEGER', 'BIGINT', 'TEXT', 'DOUBLE', 'FLOAT', 'BOOLEAN', 'BLOB', 'JSONB', 'JSON', 'TIMESTAMP', 'UUID', 'IP', 'DECIMAL(10,2)', 'VECTOR(1536)',
];
const INDEX_METHODS = ['BTREE', 'VAMANA', 'BM25'];
const FK_ACTIONS = ['NO ACTION', 'RESTRICT', 'CASCADE', 'SET NULL'];

const designerState = {
  mode: 'inspect', // 'inspect' | 'create'
  tableName: '',
  describe: null,
  columns: [],
  indexes: [],
  foreignKeys: [],
  previewSql: [],
  previewWarnings: [],
  previewSafety: '',
  loading: false,
  error: '',
};

function initDesigner() {
  on('table:selected', () => {
    if (store.activeTab === 'designer') {
      designerState.mode = 'inspect';
      loadTableDescribe();
    }
  });
  on('tab:changed', (tab) => {
    if (tab === 'designer') {
      if (designerState.mode === 'inspect' && store.selectedTable) {
        loadTableDescribe();
      } else {
        renderDesigner();
      }
    }
  });
  on('designer:new-table', () => {
    startNewTableDraft();
    renderDesigner();
  });
}

function startNewTableDraft() {
  designerState.mode = 'create';
  designerState.tableName = 'new_table';
  designerState.describe = null;
  designerState.columns = [
    { name: 'id', data_type: 'INTEGER', primary_key: true, auto_increment: true, nullable: false, unique: false, default_value: '', collation: '' },
    { name: 'name', data_type: 'TEXT', primary_key: false, auto_increment: false, nullable: false, unique: false, default_value: '', collation: '' },
  ];
  designerState.indexes = [];
  designerState.foreignKeys = [];
  designerState.previewSql = [];
  designerState.previewWarnings = [];
  designerState.error = '';
}

async function loadTableDescribe() {
  const table = store.selectedTable;
  if (!store.activeConnId || !store.activeDb || !table) {
    designerState.describe = null;
    renderDesigner();
    return;
  }

  designerState.loading = true;
  designerState.error = '';
  designerState.previewSql = [];
  designerState.previewWarnings = [];
  renderDesigner();

  try {
    const desc = await api.describeTable(store.activeConnId, store.activeDb, table);
    designerState.describe = desc;
    designerState.tableName = desc.table || table;
    designerState.columns = (desc.columns || []).map((c) => ({
      name: c.name || '',
      originalName: c.name || '',
      originalDefault: c.default_value ?? '',
      data_type: c.data_type || 'TEXT',
      primary_key: Boolean(c.primary_key),
      auto_increment: Boolean(c.auto_increment),
      nullable: c.nullable !== false,
      unique: Boolean(c.unique),
      default_value: c.default_value ?? '',
      collation: c.collation ?? '',
      isNew: false,
      dropped: false,
    }));
    designerState.indexes = (desc.indexes || []).map((idx) => ({
      name: idx.name || '',
      columns: Array.isArray(idx.columns) ? idx.columns.join(', ') : String(idx.columns || ''),
      unique: Boolean(idx.unique),
      method: (idx.method || 'BTREE').toUpperCase(),
      isNew: false,
    }));
    designerState.foreignKeys = (desc.foreign_keys || []).map((fk) => ({
      name: fk.name || '',
      column: fk.column || '',
      ref_table: fk.ref_table || '',
      ref_column: fk.ref_column || '',
      on_delete: fk.on_delete || 'NO ACTION',
      on_update: fk.on_update || 'NO ACTION',
    }));
  } catch (err) {
    designerState.error = err.message;
  } finally {
    designerState.loading = false;
    renderDesigner();
  }
}

function buildDdlPayload() {
  const isCreate = designerState.mode === 'create';
  const activeCols = designerState.columns
    .filter((c) => !c.dropped && c.name.trim())
    .map((c) => ({
      name: c.name.trim(),
      data_type: c.data_type.trim() || 'TEXT',
      nullable: Boolean(c.nullable),
      primary_key: Boolean(c.primary_key),
      auto_increment: Boolean(c.auto_increment),
      unique: Boolean(c.unique),
      default_value: c.default_value.trim() || null,
      collation: c.collation.trim() || null,
    }));

  const fks = designerState.foreignKeys
    .filter((fk) => fk.column.trim() && fk.ref_table.trim() && fk.ref_column.trim())
    .map((fk) => ({
      name: fk.name.trim() || null,
      column: fk.column.trim(),
      ref_table: fk.ref_table.trim(),
      ref_column: fk.ref_column.trim(),
      on_delete: fk.on_delete || 'NO ACTION',
      on_update: fk.on_update || 'NO ACTION',
    }));

  const newIndexes = designerState.indexes
    .filter((i) => (isCreate || i.isNew) && i.name.trim() && i.columns.trim())
    .map((i) => ({
      name: i.name.trim(),
      columns: i.columns.split(',').map((s) => s.trim()).filter(Boolean),
      unique: Boolean(i.unique),
      method: i.method || 'BTREE',
    }));

  if (isCreate) {
    return {
      op: 'create_table',
      table: designerState.tableName.trim(),
      spec: {
        if_not_exists: false,
        columns: activeCols,
        foreign_keys: fks,
      },
      extraIndexes: newIndexes,
    };
  }

  const actions = [];
  for (const c of designerState.columns) {
    if (c.isNew && !c.dropped && c.name.trim()) {
      actions.push({
        kind: 'add_column',
        column: {
          name: c.name.trim(),
          data_type: c.data_type.trim() || 'TEXT',
          nullable: Boolean(c.nullable),
          primary_key: Boolean(c.primary_key),
          auto_increment: Boolean(c.auto_increment),
          unique: Boolean(c.unique),
          default_value: c.default_value.trim() || null,
          collation: c.collation.trim() || null,
        },
      });
    } else if (!c.isNew && c.dropped && c.originalName) {
      actions.push({
        kind: 'drop_column',
        column: c.originalName,
        if_exists: true,
      });
    } else if (!c.isNew && !c.dropped && c.modified && c.name.trim()) {
      if (c.name.trim() !== c.originalName) {
        actions.push({
          kind: 'rename_column',
          old_name: c.originalName,
          new_name: c.name.trim(),
        });
      }
      if ((c.default_value ?? '') !== (c.originalDefault ?? '')) {
        actions.push({
          kind: 'alter_column_default',
          column: c.name.trim(),
          default_value: c.default_value.trim() || null,
        });
      }
    }
  }
  for (const ix of newIndexes) {
    actions.push({
      kind: 'add_index',
      name: ix.name,
      columns: ix.columns,
      unique: ix.unique,
      method: ix.method.toLowerCase(),
      if_not_exists: true,
    });
  }

  return {
    op: 'alter_table',
    table: designerState.tableName.trim(),
    spec: { actions },
    extraIndexes: [],
  };
}

async function runPreview() {
  if (!store.activeConnId || !store.activeDb) return;
  designerState.error = '';
  const payload = buildDdlPayload();
  if (!payload.table) {
    designerState.error = 'Table name is required.';
    renderDesigner();
    return;
  }
  try {
    const res = await api.previewDdl(store.activeConnId, store.activeDb, {
      op: payload.op,
      table: payload.table,
      spec: payload.spec,
    });
    const allSql = [...(res.sql || [])];
    const allWarnings = [...(res.warnings || [])];
    for (const ix of payload.extraIndexes || []) {
      const ixRes = await api.previewDdl(store.activeConnId, store.activeDb, {
        op: 'create_index',
        table: payload.table,
        spec: {
          name: ix.name,
          columns: ix.columns,
          unique: ix.unique,
          method: ix.method.toLowerCase(),
          if_not_exists: true,
        },
      });
      allSql.push(...(ixRes.sql || []));
      allWarnings.push(...(ixRes.warnings || []));
    }
    designerState.previewSql = allSql;
    designerState.previewWarnings = allWarnings;
    designerState.previewSafety = res.safety_class || '';
  } catch (err) {
    designerState.error = err.message;
  }
  renderDesigner();
}

async function applyDesignerDdl() {
  if (!store.activeConnId || !store.activeDb) return;
  const payload = buildDdlPayload();
  if (!payload.table) {
    showToast('Table name is required', 'error');
    return;
  }
  if (designerState.previewSql.length === 0) {
    await runPreview();
    if (designerState.error) return;
  }

  const ok = await confirmDialog({
    title: designerState.mode === 'create' ? `Create Table "${payload.table}"` : `Alter Table "${payload.table}"`,
    message: 'Apply the generated DDL statements to this database?',
    codePreview: designerState.previewSql.join(';\n'),
    confirmLabel: 'Apply DDL',
    danger: designerState.previewSafety === 'destructive',
  });
  if (!ok) return;

  try {
    const res = await api.applyDdl(store.activeConnId, store.activeDb, {
      op: payload.op,
      table: payload.table,
      spec: payload.spec,
      confirmed: true,
    });
    let appliedCount = (res.applied_sql || []).length;
    for (const ix of payload.extraIndexes || []) {
      const ixRes = await api.applyDdl(store.activeConnId, store.activeDb, {
        op: 'create_index',
        table: payload.table,
        spec: {
          name: ix.name,
          columns: ix.columns,
          unique: ix.unique,
          method: ix.method.toLowerCase(),
          if_not_exists: true,
        },
        confirmed: true,
      });
      appliedCount += (ixRes.applied_sql || []).length;
    }
    showToast(`Applied ${appliedCount} DDL statement(s) (${formatMs(res.elapsed_ms ?? 0)})`);
    store.selectedTable = payload.table;
    designerState.mode = 'inspect';
    emit('schema:refresh');
    loadTableDescribe();
  } catch (err) {
    designerState.error = err.message;
    renderDesigner();
  }
}

async function applyQuickTableOp(op, title, msg) {
  const table = designerState.tableName;
  if (!table) return;
  const ok = await confirmDialog({ title, message: msg, confirmLabel: title, danger: true });
  if (!ok) return;
  try {
    await api.applyDdl(store.activeConnId, store.activeDb, { op, table, spec: {}, confirmed: true });
    showToast(`${title} succeeded`);
    if (op === 'drop_table') {
      store.selectedTable = '';
      designerState.describe = null;
    }
    emit('schema:refresh');
    renderDesigner();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function dropIndex(indexName) {
  const ok = await confirmDialog({
    title: 'Drop Index',
    message: `Drop index "${indexName}" from "${designerState.tableName}"?`,
    confirmLabel: 'Drop Index',
    danger: true,
  });
  if (!ok) return;
  try {
    await api.applyDdl(store.activeConnId, store.activeDb, {
      op: 'drop_index',
      table: designerState.tableName,
      spec: { name: indexName },
      confirmed: true,
    });
    showToast(`Dropped index "${indexName}"`);
    emit('schema:refresh');
    loadTableDescribe();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderDesigner() {
  const panel = document.getElementById('panel-designer');
  if (!panel) return;

  const isCreate = designerState.mode === 'create';
  const isReadOnly = store.safetyMode === 'readonly';

  if (!isCreate && !store.selectedTable) {
    panel.innerHTML = `
      <div class="empty-state">
        <h3>Visual Structure &amp; DDL Designer</h3>
        <p>Select a table in the Schema Explorer to inspect or alter its columns, indexes, and foreign keys, or create a brand new table visually.</p>
        <button id="des-start-create" class="btn btn-primary" type="button" ${isReadOnly ? 'disabled' : ''}>New Table</button>
      </div>
    `;
    panel.querySelector('#des-start-create')?.addEventListener('click', () => {
      startNewTableDraft();
      renderDesigner();
    });
    return;
  }

  panel.innerHTML = `
    <div class="panel-toolbar">
      <div class="toolbar-group">
        <span class="badge badge-blue">${isCreate ? 'CREATE TABLE' : 'ALTER TABLE'}</span>
        <input id="des-table-name" class="input input-sm mono" type="text" value="${escapeHtml(designerState.tableName)}" ${isCreate ? '' : 'readonly'} aria-label="Table name">
        <button id="des-new-table" class="btn btn-sm" type="button" ${isReadOnly ? 'disabled' : ''}>New Table</button>
      </div>
      <div class="toolbar-group">
        <button id="des-preview" class="btn btn-sm" type="button">Preview DDL</button>
        <button id="des-apply" class="btn btn-sm btn-primary" type="button" ${isReadOnly ? 'disabled' : ''}>Apply DDL</button>
        ${!isCreate ? `
          <button id="des-truncate" class="btn btn-sm" type="button" ${isReadOnly ? 'disabled' : ''}>Truncate</button>
          <button id="des-drop" class="btn btn-sm btn-danger" type="button" ${isReadOnly ? 'disabled' : ''}>Drop Table</button>
        ` : ''}
      </div>
    </div>

    <div class="panel-scroll">
      ${designerState.error ? `<div class="inline-alert alert-error" role="alert">${escapeHtml(designerState.error)}</div>` : ''}
      ${designerState.loading ? `<div class="empty-state"><p>Loading table structure...</p></div>` : `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Columns</h3>
            <button id="des-add-col" class="btn btn-sm" type="button" ${isReadOnly ? 'disabled' : ''}>+ Add Column</button>
          </div>
          <div class="table-wrap-bordered">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Data Type</th>
                  <th>PK</th>
                  <th>Auto Inc</th>
                  <th>Nullable</th>
                  <th>Unique</th>
                  <th>Default</th>
                  <th>Collation</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                ${designerState.columns.map((c, idx) => `
                  <tr class="${c.dropped ? 'text-muted' : ''}">
                    <td><input class="input input-sm mono" data-col-idx="${idx}" data-col-field="name" value="${escapeHtml(c.name)}" ${c.dropped ? 'disabled' : ''}></td>
                    <td>
                      <select class="select-compact mono" data-col-idx="${idx}" data-col-field="data_type" ${c.dropped ? 'disabled' : ''}>
                        ${DATA_TYPES.includes(c.data_type) ? '' : `<option value="${escapeHtml(c.data_type)}" selected>${escapeHtml(c.data_type)}</option>`}
                        ${DATA_TYPES.map((t) => `<option value="${t}" ${c.data_type === t ? 'selected' : ''}>${t}</option>`).join('')}
                      </select>
                    </td>
                    <td><input type="checkbox" data-col-idx="${idx}" data-col-field="primary_key" ${c.primary_key ? 'checked' : ''} ${c.dropped ? 'disabled' : ''}></td>
                    <td><input type="checkbox" data-col-idx="${idx}" data-col-field="auto_increment" ${c.auto_increment ? 'checked' : ''} ${c.dropped ? 'disabled' : ''}></td>
                    <td><input type="checkbox" data-col-idx="${idx}" data-col-field="nullable" ${c.nullable ? 'checked' : ''} ${c.dropped ? 'disabled' : ''}></td>
                    <td><input type="checkbox" data-col-idx="${idx}" data-col-field="unique" ${c.unique ? 'checked' : ''} ${c.dropped ? 'disabled' : ''}></td>
                    <td><input class="input input-sm mono" data-col-idx="${idx}" data-col-field="default_value" value="${escapeHtml(c.default_value)}" placeholder="NULL" ${c.dropped ? 'disabled' : ''}></td>
                    <td><input class="input input-sm mono" data-col-idx="${idx}" data-col-field="collation" value="${escapeHtml(c.collation)}" placeholder="BINARY" ${c.dropped ? 'disabled' : ''}></td>
                    <td>
                      <button class="btn btn-sm btn-ghost text-danger" type="button" data-col-remove="${idx}">${c.dropped ? 'Restore' : 'Drop'}</button>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Indexes (B-Tree / Vamana / BM25)</h3>
            <button id="des-add-idx" class="btn btn-sm" type="button" ${isReadOnly ? 'disabled' : ''}>+ Add Index</button>
          </div>
          <div class="table-wrap-bordered">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Index Name</th>
                  <th>Columns (comma-separated)</th>
                  <th>Method</th>
                  <th>Unique</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                ${designerState.indexes.length === 0 ? `<tr><td colspan="5" class="text-muted">No secondary indexes defined.</td></tr>` : designerState.indexes.map((ix, i) => `
                  <tr>
                    <td><input class="input input-sm mono" data-ix-idx="${i}" data-ix-field="name" value="${escapeHtml(ix.name)}" ${!isCreate && !ix.isNew ? 'readonly' : ''}></td>
                    <td><input class="input input-sm mono" data-ix-idx="${i}" data-ix-field="columns" value="${escapeHtml(ix.columns)}" ${!isCreate && !ix.isNew ? 'readonly' : ''}></td>
                    <td>
                      <select class="select-compact mono" data-ix-idx="${i}" data-ix-field="method" ${!isCreate && !ix.isNew ? 'disabled' : ''}>
                        ${INDEX_METHODS.map((m) => `<option value="${m}" ${ix.method === m ? 'selected' : ''}>${m}</option>`).join('')}
                      </select>
                    </td>
                    <td><input type="checkbox" data-ix-idx="${i}" data-ix-field="unique" ${ix.unique ? 'checked' : ''} ${!isCreate && !ix.isNew ? 'disabled' : ''}></td>
                    <td>
                      ${!isCreate && !ix.isNew
                        ? `<button class="btn btn-sm btn-ghost text-danger" type="button" data-ix-drop-live="${escapeHtml(ix.name)}" ${isReadOnly ? 'disabled' : ''}>Drop</button>`
                        : `<button class="btn btn-sm btn-ghost text-danger" type="button" data-ix-remove="${i}">Remove</button>`}
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Foreign Keys</h3>
            <button id="des-add-fk" class="btn btn-sm" type="button" ${isReadOnly ? 'disabled' : ''}>+ Add Foreign Key</button>
          </div>
          <div class="table-wrap-bordered">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Column</th>
                  <th>Referenced Table</th>
                  <th>Referenced Column</th>
                  <th>ON DELETE</th>
                  <th>ON UPDATE</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                ${designerState.foreignKeys.length === 0 ? `<tr><td colspan="6" class="text-muted">No foreign keys defined.</td></tr>` : designerState.foreignKeys.map((fk, i) => `
                  <tr>
                    <td><input class="input input-sm mono" data-fk-idx="${i}" data-fk-field="column" value="${escapeHtml(fk.column)}"></td>
                    <td><input class="input input-sm mono" data-fk-idx="${i}" data-fk-field="ref_table" value="${escapeHtml(fk.ref_table)}"></td>
                    <td><input class="input input-sm mono" data-fk-idx="${i}" data-fk-field="ref_column" value="${escapeHtml(fk.ref_column)}"></td>
                    <td>
                      <select class="select-compact mono" data-fk-idx="${i}" data-fk-field="on_delete">
                        ${FK_ACTIONS.map((a) => `<option value="${a}" ${fk.on_delete === a ? 'selected' : ''}>${a}</option>`).join('')}
                      </select>
                    </td>
                    <td>
                      <select class="select-compact mono" data-fk-idx="${i}" data-fk-field="on_update">
                        ${FK_ACTIONS.map((a) => `<option value="${a}" ${fk.on_update === a ? 'selected' : ''}>${a}</option>`).join('')}
                      </select>
                    </td>
                    <td><button class="btn btn-sm btn-ghost text-danger" type="button" data-fk-remove="${i}">Remove</button></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>

        ${designerState.previewSql.length > 0 ? `
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Live DDL Preview</h3>
              ${designerState.previewSafety ? `<span class="badge ${designerState.previewSafety === 'destructive' ? 'badge-danger' : 'badge-blue'}">${escapeHtml(designerState.previewSafety)}</span>` : ''}
            </div>
            ${designerState.previewWarnings.map((w) => `<div class="inline-alert alert-info">${escapeHtml(w)}</div>`).join('')}
            <pre class="code-block">${escapeHtml(designerState.previewSql.join(';\n') + ';')}</pre>
          </div>
        ` : ''}

        ${designerState.describe?.create_sql ? `
          <div class="card">
            <div class="card-header"><h3 class="card-title">Current CREATE TABLE SQL</h3></div>
            <pre class="code-block">${escapeHtml(designerState.describe.create_sql)}</pre>
          </div>
        ` : ''}
      `}
    </div>
  `;

  panel.querySelector('#des-table-name')?.addEventListener('input', (e) => {
    designerState.tableName = e.target.value;
  });
  panel.querySelector('#des-new-table')?.addEventListener('click', () => {
    startNewTableDraft();
    renderDesigner();
  });
  panel.querySelector('#des-preview')?.addEventListener('click', runPreview);
  panel.querySelector('#des-apply')?.addEventListener('click', applyDesignerDdl);
  panel.querySelector('#des-truncate')?.addEventListener('click', () =>
    applyQuickTableOp('truncate_table', 'Truncate Table', `Remove all rows from "${designerState.tableName}"?`)
  );
  panel.querySelector('#des-drop')?.addEventListener('click', () =>
    applyQuickTableOp('drop_table', 'Drop Table', `Permanently drop table "${designerState.tableName}"?`)
  );

  panel.querySelector('#des-add-col')?.addEventListener('click', () => {
    designerState.columns.push({
      name: `col_${designerState.columns.length + 1}`,
      data_type: 'TEXT',
      primary_key: false,
      auto_increment: false,
      nullable: true,
      unique: false,
      default_value: '',
      collation: '',
      isNew: true,
      dropped: false,
    });
    renderDesigner();
  });

  panel.querySelectorAll('[data-col-idx]').forEach((el) => {
    const ev = el.type === 'checkbox' || el.tagName === 'SELECT' ? 'change' : 'input';
    el.addEventListener(ev, () => {
      const col = designerState.columns[Number(el.dataset.colIdx)];
      if (!col) return;
      col[el.dataset.colField] = el.type === 'checkbox' ? el.checked : el.value;
      if (!col.isNew) col.modified = true;
    });
  });

  panel.querySelectorAll('[data-col-remove]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.colRemove);
      const col = designerState.columns[idx];
      if (!col) return;
      if (isCreate || col.isNew) designerState.columns.splice(idx, 1);
      else col.dropped = !col.dropped;
      renderDesigner();
    });
  });

  panel.querySelector('#des-add-idx')?.addEventListener('click', () => {
    designerState.indexes.push({
      name: `idx_${designerState.tableName || 'tbl'}_${designerState.indexes.length + 1}`,
      columns: designerState.columns[0]?.name || '',
      unique: false,
      method: 'BTREE',
      isNew: true,
    });
    renderDesigner();
  });

  panel.querySelectorAll('[data-ix-idx]').forEach((el) => {
    const ev = el.type === 'checkbox' || el.tagName === 'SELECT' ? 'change' : 'input';
    el.addEventListener(ev, () => {
      const ix = designerState.indexes[Number(el.dataset.ixIdx)];
      if (!ix) return;
      ix[el.dataset.ixField] = el.type === 'checkbox' ? el.checked : el.value;
    });
  });

  panel.querySelectorAll('[data-ix-remove]').forEach((btn) => {
    btn.addEventListener('click', () => {
      designerState.indexes.splice(Number(btn.dataset.ixRemove), 1);
      renderDesigner();
    });
  });

  panel.querySelectorAll('[data-ix-drop-live]').forEach((btn) => {
    btn.addEventListener('click', () => dropIndex(btn.dataset.ixDropLive));
  });

  panel.querySelector('#des-add-fk')?.addEventListener('click', () => {
    designerState.foreignKeys.push({
      name: '',
      column: '',
      ref_table: '',
      ref_column: 'id',
      on_delete: 'NO ACTION',
      on_update: 'NO ACTION',
    });
    renderDesigner();
  });

  panel.querySelectorAll('[data-fk-idx]').forEach((el) => {
    const ev = el.tagName === 'SELECT' ? 'change' : 'input';
    el.addEventListener(ev, () => {
      const fk = designerState.foreignKeys[Number(el.dataset.fkIdx)];
      if (fk) fk[el.dataset.fkField] = el.value;
    });
  });

  panel.querySelectorAll('[data-fk-remove]').forEach((btn) => {
    btn.addEventListener('click', () => {
      designerState.foreignKeys.splice(Number(btn.dataset.fkRemove), 1);
      renderDesigner();
    });
  });
}

Object.assign(DS, { initDesigner, renderDesigner });
})();
