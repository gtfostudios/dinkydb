// Paginated Data Grid: Sort, Typed Filter, Inline Edit, Insert Row, Multi-Row Delete & Full Cell Inspector
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const {
  api,
  store,
  on,
  emit,
  getActiveConnection,
  escapeHtml,
  formatCellValue,
  formatMs,
  showToast,
  openModal,
  closeModal,
  confirmDialog,
  openCellInspectorModal,
  openConnectServerModal,
  openScanLanModal,
  openLocalFileModal,
} = DS;

const gridState = {
  limit: 50,
  offset: 0,
  sortCol: '',
  sortDir: 'ASC',
  filterCol: '',
  filterOp: 'contains',
  filterVal: '',
  data: null,
  loading: false,
  error: '',
  selectedRows: new Set(),
};

const FILTER_OPS = [
  { val: 'contains', label: 'contains' },
  { val: 'eq', label: '=' },
  { val: 'neq', label: '!=' },
  { val: 'gt', label: '>' },
  { val: 'lt', label: '<' },
  { val: 'gte', label: '>=' },
  { val: 'lte', label: '<=' },
  { val: 'is_null', label: 'IS NULL' },
  { val: 'not_null', label: 'IS NOT NULL' },
];

function initGrid() {
  on('table:selected', () => {
    gridState.offset = 0;
    gridState.sortCol = '';
    gridState.sortDir = 'ASC';
    gridState.filterCol = '';
    gridState.filterVal = '';
    gridState.selectedRows.clear();
    if (store.activeTab === 'grid') loadGrid();
  });
  on('database:changed', () => {
    gridState.data = null;
    gridState.offset = 0;
    gridState.selectedRows.clear();
    renderGrid();
  });
  on('tab:changed', (tab) => {
    if (tab === 'grid' && store.selectedTable) loadGrid();
    else if (tab === 'grid') renderGrid();
  });
}

async function loadGrid() {
  const table = store.selectedTable;
  if (!store.activeConnId || !store.activeDb || !table) {
    gridState.data = null;
    gridState.error = '';
    renderGrid();
    return;
  }

  gridState.loading = true;
  gridState.error = '';
  gridState.selectedRows.clear();
  renderGrid();

  try {
    const res = await api.getRows(store.activeConnId, store.activeDb, table, {
      limit: gridState.limit,
      offset: gridState.offset,
      sort_col: gridState.sortCol,
      sort_dir: gridState.sortDir,
      filter_col: gridState.filterCol,
      filter_op: gridState.filterCol ? gridState.filterOp : '',
      filter_val: gridState.filterCol && !['is_null', 'not_null'].includes(gridState.filterOp) ? gridState.filterVal : '',
      max_cell_chars: 256,
    });
    gridState.data = res;
  } catch (err) {
    gridState.error = err.message;
    gridState.data = null;
  } finally {
    gridState.loading = false;
    renderGrid();
  }
}

function buildRowPk(data, row) {
  const pkCols = data?.primary_key_cols || [];
  if (pkCols.length === 0) return null;
  const cols = data.columns || [];
  const pk = {};
  for (const pkName of pkCols) {
    const idx = cols.findIndex((c) => c.name === pkName);
    if (idx < 0) return null;
    pk[pkName] = row[idx];
  }
  return pk;
}

function parseTypedInput(raw, isNull) {
  if (isNull) return null;
  const trimmed = raw.trim();
  if (trimmed === '') return '';
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (/^-?\d+$/.test(trimmed) && Number.isSafeInteger(Number(trimmed))) {
    return Number(trimmed);
  }
  if (/^-?\d+\.\d+$/.test(trimmed)) {
    const n = Number(trimmed);
    if (Number.isFinite(n)) return n;
  }
  return raw;
}

function openInsertRowModal() {
  const data = gridState.data;
  const table = store.selectedTable;
  if (!data || !table) return;
  const cols = data.columns || [];

  openModal({
    title: `Insert Row — ${table}`,
    bodyHtml: `
      <form id="insert-row-form">
        ${cols.map((col, idx) => `
          <div class="form-field">
            <label for="ir-col-${idx}">
              <span class="mono">${escapeHtml(col.name)}</span>
              <span class="th-type">${escapeHtml(col.data_type || '')}${col.primary_key ? ' PK' : ''}${col.nullable ? '' : ' NOT NULL'}</span>
            </label>
            <div class="toolbar-group">
              <input id="ir-col-${idx}" class="input mono" data-col-name="${escapeHtml(col.name)}" type="text" placeholder="${col.nullable ? 'Leave blank or check NULL' : 'Value'}">
              ${col.nullable ? `<label class="checkbox-row"><input type="checkbox" data-col-null="${escapeHtml(col.name)}"><span>NULL</span></label>` : ''}
            </div>
          </div>
        `).join('')}
        <div id="ir-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="ir-cancel" class="btn" type="button">Cancel</button>
      <button id="ir-submit" class="btn btn-primary" type="button">Insert Row</button>
    `,
    onMount(root) {
      root.querySelector('#ir-cancel')?.addEventListener('click', closeModal);
      const errBox = root.querySelector('#ir-err');
      const submit = async () => {
        errBox.classList.add('hidden');
        const values = {};
        const colInputs = Array.from(root.querySelectorAll('[data-col-name]'));
        const nullChecks = Array.from(root.querySelectorAll('[data-col-null]'));
        for (const col of cols) {
          const input = colInputs.find((el) => el.dataset.colName === col.name);
          const nullBox = nullChecks.find((el) => el.dataset.colNull === col.name);
          if (nullBox?.checked) {
            values[col.name] = null;
          } else if (input && input.value !== '') {
            values[col.name] = parseTypedInput(input.value, false);
          }
        }
        try {
          const res = await api.insertRow(store.activeConnId, store.activeDb, table, values);
          closeModal();
          showToast(`Inserted ${res.affected_rows ?? 1} row (${formatMs(res.elapsed_ms ?? 0)})`);
          loadGrid();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };
      root.querySelector('#ir-submit')?.addEventListener('click', submit);
      root.querySelector('#insert-row-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        submit();
      });
    },
  });
}

function openEditRowModal(rowIndex) {
  const data = gridState.data;
  const table = store.selectedTable;
  if (!data || !table) return;
  const row = data.rows[rowIndex];
  const cols = data.columns || [];
  const pk = buildRowPk(data, row);
  if (!pk) {
    showToast('Editing requires a primary key on this table.', 'error');
    return;
  }

  openModal({
    title: `Edit Row — ${table}`,
    bodyHtml: `
      <form id="edit-row-form">
        ${cols.map((col, idx) => {
          const val = row[idx];
          const isNull = val === null || val === undefined;
          return `
            <div class="form-field">
              <label for="er-col-${idx}">
                <span class="mono">${escapeHtml(col.name)}</span>
                <span class="th-type">${escapeHtml(col.data_type || '')}${col.primary_key ? ' PK' : ''}</span>
              </label>
              <div class="toolbar-group">
                <input id="er-col-${idx}" class="input mono" data-er-col="${escapeHtml(col.name)}" type="text" value="${isNull ? '' : escapeHtml(formatCellValue(val))}">
                ${col.nullable ? `<label class="checkbox-row"><input type="checkbox" data-er-null="${escapeHtml(col.name)}" ${isNull ? 'checked' : ''}><span>NULL</span></label>` : ''}
              </div>
            </div>
          `;
        }).join('')}
        <div id="er-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="er-cancel" class="btn" type="button">Cancel</button>
      <button id="er-save" class="btn btn-primary" type="button">Save Changes</button>
    `,
    onMount(root) {
      root.querySelector('#er-cancel')?.addEventListener('click', closeModal);
      const errBox = root.querySelector('#er-err');
      const save = async (confirmed = false) => {
        errBox.classList.add('hidden');
        const inputs = Array.from(root.querySelectorAll('[data-er-col]'));
        const nulls = Array.from(root.querySelectorAll('[data-er-null]'));
        const updates = {};
        cols.forEach((col, idx) => {
          const origVal = row[idx];
          const origIsNull = origVal === null || origVal === undefined;
          const inp = inputs.find((el) => el.dataset.erCol === col.name);
          const nullBox = nulls.find((el) => el.dataset.erNull === col.name);
          const nextVal = parseTypedInput(inp ? inp.value : '', Boolean(nullBox?.checked));
          const origStr = origIsNull ? null : formatCellValue(origVal);
          const nextStr = nextVal === null ? null : formatCellValue(nextVal);
          if (origStr !== nextStr) {
            updates[col.name] = nextVal;
          }
        });
        if (Object.keys(updates).length === 0) {
          closeModal();
          return;
        }
        try {
          await api.updateRow(store.activeConnId, store.activeDb, table, pk, updates, confirmed);
          closeModal();
          showToast(`Updated ${Object.keys(updates).length} field(s)`);
          loadGrid();
        } catch (err) {
          if (err.code === 'confirm_required' && !confirmed) {
            const ok = await confirmDialog({
              title: 'Confirm Row Update',
              message: err.message || `Apply changes to "${table}"?`,
              confirmLabel: 'Apply Update',
            });
            if (ok) save(true);
            return;
          }
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };
      root.querySelector('#er-save')?.addEventListener('click', () => save(false));
      root.querySelector('#edit-row-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        save(false);
      });
    },
  });
}

function openEditCellModal(rowIndex, colIndex) {
  const data = gridState.data;
  const table = store.selectedTable;
  if (!data || !table) return;
  const row = data.rows[rowIndex];
  const col = data.columns[colIndex];
  const pk = buildRowPk(data, row);
  if (!pk) {
    showToast('Inline editing requires a primary key on this table.', 'error');
    return;
  }

  const currentVal = row[colIndex];
  const isCurrentlyNull = currentVal === null || currentVal === undefined;

  openModal({
    title: `Edit ${table}.${col.name}`,
    size: 'sm',
    bodyHtml: `
      <form id="edit-cell-form">
        <div class="form-field">
          <label for="ec-val">Value (<span class="mono">${escapeHtml(col.data_type || 'TEXT')}</span>)</label>
          <textarea id="ec-val" class="textarea mono">${isCurrentlyNull ? '' : escapeHtml(formatCellValue(currentVal))}</textarea>
        </div>
        ${col.nullable ? `
          <label class="checkbox-row">
            <input id="ec-null" type="checkbox" ${isCurrentlyNull ? 'checked' : ''}>
            <span>Set to NULL</span>
          </label>
        ` : ''}
        <div id="ec-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="ec-cancel" class="btn" type="button">Cancel</button>
      <button id="ec-save" class="btn btn-primary" type="button">Save</button>
    `,
    onMount(root) {
      root.querySelector('#ec-cancel')?.addEventListener('click', closeModal);
      const errBox = root.querySelector('#ec-err');
      const save = async (confirmed = false) => {
        errBox.classList.add('hidden');
        const isNull = Boolean(root.querySelector('#ec-null')?.checked);
        const raw = root.querySelector('#ec-val').value;
        const val = parseTypedInput(raw, isNull);
        try {
          await api.updateRow(store.activeConnId, store.activeDb, table, pk, { [col.name]: val }, confirmed);
          closeModal();
          showToast(`Updated ${col.name}`);
          loadGrid();
        } catch (err) {
          if (err.code === 'confirm_required' && !confirmed) {
            const ok = await confirmDialog({
              title: 'Confirm Row Update',
              message: err.message || `Update ${table}.${col.name}?`,
              confirmLabel: 'Apply Update',
            });
            if (ok) save(true);
            return;
          }
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };
      root.querySelector('#ec-save')?.addEventListener('click', () => save(false));
    },
  });
}

async function deleteSelectedRows() {
  const data = gridState.data;
  const table = store.selectedTable;
  if (!data || !table || gridState.selectedRows.size === 0) return;

  const pks = [];
  for (const rIdx of gridState.selectedRows) {
    const pk = buildRowPk(data, data.rows[rIdx]);
    if (pk) pks.push(pk);
  }
  if (pks.length === 0) {
    showToast('Selected rows do not have a primary key.', 'error');
    return;
  }

  const ok = await confirmDialog({
    title: 'Delete Selected Rows',
    message: `Delete ${pks.length} row(s) from "${table}"? This cannot be undone.`,
    confirmLabel: `Delete ${pks.length} Row(s)`,
    danger: true,
  });
  if (!ok) return;

  try {
    const res = await api.deleteRows(store.activeConnId, store.activeDb, table, pks, true);
    showToast(`Deleted ${res.affected_rows ?? pks.length} row(s)`);
    loadGrid();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderGrid() {
  const panel = document.getElementById('panel-grid');
  if (!panel) return;

  const table = store.selectedTable;
  if (!table) {
    if (store.mode === 'hub' && (!store.activeConnId || !getActiveConnection())) {
      panel.innerHTML = `
        <div class="empty-state">
          <h3>Connect to a DinkyDB Server or Local File</h3>
          <p>Connect to a remote DinkyDB server over TLS 1.3, scan your local network via mDNS, or open a local .dinky database file.</p>
          <div class="toolbar-group">
            <button id="grid-hub-connect" class="btn btn-primary" type="button">Connect Server</button>
            <button id="grid-hub-scan" class="btn" type="button">Scan LAN</button>
            <button id="grid-hub-file" class="btn" type="button">Open Local .dinky</button>
          </div>
        </div>
      `;
      panel.querySelector('#grid-hub-connect')?.addEventListener('click', () => openConnectServerModal());
      panel.querySelector('#grid-hub-scan')?.addEventListener('click', () => openScanLanModal());
      panel.querySelector('#grid-hub-file')?.addEventListener('click', () => openLocalFileModal());
      return;
    }

    panel.innerHTML = `
      <div class="empty-state">
        <h3>Select a Table or View</h3>
        <p>Choose an object from the Schema Explorer on the left to browse paginated rows, filter values, edit cells inline, or inspect structure.</p>
        <div class="toolbar-group">
          <button id="grid-empty-sql" class="btn btn-primary" type="button">Open SQL Editor</button>
          <button id="grid-empty-new-table" class="btn" type="button">Create New Table</button>
        </div>
      </div>
    `;
    panel.querySelector('#grid-empty-sql')?.addEventListener('click', () => emit('tab:switch', 'sql'));
    panel.querySelector('#grid-empty-new-table')?.addEventListener('click', () => {
      emit('tab:switch', 'designer');
      emit('designer:new-table');
    });
    return;
  }

  const data = gridState.data;
  const cols = data?.columns || [];
  const rows = data?.rows || [];
  const hasPk = (data?.primary_key_cols || []).length > 0;
  const truncMap = new Map();
  for (const t of data?.truncated_cells || []) {
    truncMap.set(`${t.row}:${t.col}`, t.full_len);
  }

  const totalRows = data?.total_rows ?? 0;
  const fromRow = totalRows === 0 ? 0 : gridState.offset + 1;
  const toRow = Math.min(gridState.offset + rows.length, totalRows);
  const canPrev = gridState.offset > 0;
  const canNext = gridState.offset + gridState.limit < totalRows;
  const isReadOnly = store.safetyMode === 'readonly';

  panel.innerHTML = `
    <div class="panel-toolbar">
      <div class="toolbar-group">
        <span class="mono"><strong>${escapeHtml(table)}</strong></span>
        <select id="grid-filter-col" class="select-compact" aria-label="Filter column">
          <option value="">All columns</option>
          ${cols.map((c) => `<option value="${escapeHtml(c.name)}" ${gridState.filterCol === c.name ? 'selected' : ''}>${escapeHtml(c.name)}</option>`).join('')}
        </select>
        <select id="grid-filter-op" class="select-compact" aria-label="Filter operator">
          ${FILTER_OPS.map((op) => `<option value="${op.val}" ${gridState.filterOp === op.val ? 'selected' : ''}>${escapeHtml(op.label)}</option>`).join('')}
        </select>
        <input id="grid-filter-val" class="input input-sm mono" type="text" value="${escapeHtml(gridState.filterVal)}" placeholder="Filter value..." aria-label="Filter value">
        <button id="grid-filter-apply" class="btn btn-sm btn-primary" type="button">Filter</button>
        ${gridState.filterCol ? `<button id="grid-filter-clear" class="btn btn-sm" type="button">Clear</button>` : ''}
      </div>
      <div class="toolbar-group">
        <button id="grid-refresh" class="btn btn-sm" type="button">Refresh</button>
        <button id="grid-insert" class="btn btn-sm btn-primary" type="button" ${isReadOnly ? 'disabled' : ''}>Insert Row</button>
        <button id="grid-delete" class="btn btn-sm btn-danger" type="button" ${isReadOnly || !hasPk || gridState.selectedRows.size === 0 ? 'disabled' : ''}>Delete (${gridState.selectedRows.size})</button>
        <button id="grid-structure" class="btn btn-sm" type="button">Structure</button>
      </div>
    </div>

    ${gridState.error ? `<div class="panel-scroll"><div class="inline-alert alert-error" role="alert">${escapeHtml(gridState.error)}</div></div>` : `
      <div class="table-wrap">
        ${gridState.loading ? `<div class="empty-state"><p>Loading rows...</p></div>` : `
          <table class="data-table">
            <thead>
              <tr>
                ${hasPk ? `<th class="col-check"><input id="grid-select-all" type="checkbox" aria-label="Select all rows" ${rows.length > 0 && gridState.selectedRows.size === rows.length ? 'checked' : ''}></th>` : ''}
                ${cols.map((col) => {
                  const isSorted = gridState.sortCol === col.name;
                  const arrow = isSorted ? (gridState.sortDir === 'ASC' ? ' &#9650;' : ' &#9660;') : '';
                  return `
                    <th>
                      <button class="th-sort" type="button" data-sort-col="${escapeHtml(col.name)}">
                        <span class="mono">${escapeHtml(col.name)}</span>
                        ${col.primary_key ? '<span class="badge badge-blue">PK</span>' : ''}
                        <span class="th-type">${escapeHtml(col.data_type || '')}</span>
                        <span aria-hidden="true">${arrow}</span>
                      </button>
                    </th>
                  `;
                }).join('')}
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              ${rows.length === 0 ? `
                <tr><td colspan="${cols.length + (hasPk ? 2 : 1)}" class="text-muted">No rows match the current filter.</td></tr>
              ` : rows.map((row, rIdx) => {
                const selected = gridState.selectedRows.has(rIdx);
                return `
                  <tr class="${selected ? 'row-selected' : ''}">
                    ${hasPk ? `<td class="col-check"><input type="checkbox" data-row-check="${rIdx}" aria-label="Select row ${rIdx + 1}" ${selected ? 'checked' : ''}></td>` : ''}
                    ${row.map((val, cIdx) => {
                      const isNull = val === null || val === undefined;
                      const truncLen = truncMap.get(`${rIdx}:${cIdx}`);
                      const rawText = isNull ? 'NULL' : formatCellValue(val);
                      const maxChars = truncLen ? 30 : 38;
                      const clipped = rawText.length > maxChars ? `${rawText.slice(0, maxChars - 1)}…` : rawText;
                      const cls = `mono ${isNull ? 'cell-null' : ''} ${hasPk && !isReadOnly ? 'cell-editable' : ''} ${truncLen ? 'cell-truncated' : ''}`;
                      return `<td class="${cls}" data-cell-r="${rIdx}" data-cell-c="${cIdx}" title="${hasPk && !isReadOnly ? 'Double-click to edit' : escapeHtml(rawText)}"><div class="cell-inner"><span class="cell-text">${escapeHtml(clipped)}</span>${truncLen ? `<span class="badge cell-trunc-badge">${escapeHtml(truncLen)}B</span>` : ''}</div></td>`;
                    }).join('')}
                    <td>
                      <div class="cell-actions">
                        ${hasPk && !isReadOnly ? `<button class="btn btn-sm btn-ghost" type="button" data-edit-row="${rIdx}">Edit</button>` : ''}
                        <button class="btn btn-sm btn-ghost" type="button" data-inspect-row="${rIdx}">View</button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        `}
      </div>
    `}

    <div class="panel-footer">
      <div class="toolbar-group">
        <span class="text-secondary tabular">Showing ${fromRow}–${toRow} of ${totalRows} rows${data?.elapsed_ms != null ? ` (${formatMs(data.elapsed_ms)})` : ''}</span>
      </div>
      <div class="toolbar-group">
        <label class="text-secondary" for="grid-page-size">Rows:</label>
        <select id="grid-page-size" class="select-compact" aria-label="Rows per page">
          ${[50, 100, 250].map((n) => `<option value="${n}" ${gridState.limit === n ? 'selected' : ''}>${n}</option>`).join('')}
        </select>
        <button id="grid-prev" class="btn btn-sm" type="button" ${canPrev ? '' : 'disabled'}>Prev</button>
        <button id="grid-next" class="btn btn-sm" type="button" ${canNext ? '' : 'disabled'}>Next</button>
      </div>
    </div>
  `;

  // Wire toolbar controls
  panel.querySelector('#grid-refresh')?.addEventListener('click', loadGrid);
  panel.querySelector('#grid-insert')?.addEventListener('click', openInsertRowModal);
  panel.querySelector('#grid-delete')?.addEventListener('click', deleteSelectedRows);
  panel.querySelector('#grid-structure')?.addEventListener('click', () => emit('tab:switch', 'designer'));

  const applyFilter = () => {
    gridState.filterCol = panel.querySelector('#grid-filter-col')?.value || '';
    gridState.filterOp = panel.querySelector('#grid-filter-op')?.value || 'contains';
    gridState.filterVal = panel.querySelector('#grid-filter-val')?.value || '';
    gridState.offset = 0;
    loadGrid();
  };
  panel.querySelector('#grid-filter-apply')?.addEventListener('click', applyFilter);
  panel.querySelector('#grid-filter-val')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') applyFilter();
  });
  panel.querySelector('#grid-filter-clear')?.addEventListener('click', () => {
    gridState.filterCol = '';
    gridState.filterVal = '';
    gridState.offset = 0;
    loadGrid();
  });

  // Sort headers
  panel.querySelectorAll('[data-sort-col]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const col = btn.dataset.sortCol;
      if (gridState.sortCol === col) {
        gridState.sortDir = gridState.sortDir === 'ASC' ? 'DESC' : 'ASC';
      } else {
        gridState.sortCol = col;
        gridState.sortDir = 'ASC';
      }
      gridState.offset = 0;
      loadGrid();
    });
  });

  // Row selection
  panel.querySelector('#grid-select-all')?.addEventListener('change', (e) => {
    gridState.selectedRows.clear();
    if (e.target.checked) {
      rows.forEach((_, idx) => gridState.selectedRows.add(idx));
    }
    renderGrid();
  });
  panel.querySelectorAll('[data-row-check]').forEach((cb) => {
    cb.addEventListener('change', () => {
      const idx = Number(cb.dataset.rowCheck);
      if (cb.checked) gridState.selectedRows.add(idx);
      else gridState.selectedRows.delete(idx);
      renderGrid();
    });
  });

  // Double-click inline edit or full cell inspection
  panel.querySelectorAll('[data-cell-r]').forEach((td) => {
    td.addEventListener('dblclick', () => {
      const rIdx = Number(td.dataset.cellR);
      const cIdx = Number(td.dataset.cellC);
      if (hasPk && !isReadOnly) {
        openEditCellModal(rIdx, cIdx);
      } else {
        const col = cols[cIdx];
        openCellInspectorModal({
          table,
          column: col?.name,
          pk: buildRowPk(data, rows[rIdx]),
          initialValue: rows[rIdx][cIdx],
          dataType: col?.data_type,
        });
      }
    });
  });

  panel.querySelectorAll('[data-edit-row]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const rIdx = Number(btn.dataset.editRow);
      openEditRowModal(rIdx);
    });
  });

  panel.querySelectorAll('[data-inspect-row]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const rIdx = Number(btn.dataset.inspectRow);
      const row = rows[rIdx];
      const obj = {};
      cols.forEach((c, i) => { obj[c.name] = row[i]; });
      openCellInspectorModal({
        table,
        column: `Row #${gridState.offset + rIdx + 1}`,
        pk: null,
        initialValue: obj,
        dataType: 'ROW JSON',
      });
    });
  });

  // Pagination
  panel.querySelector('#grid-page-size')?.addEventListener('change', (e) => {
    gridState.limit = Number(e.target.value) || 50;
    gridState.offset = 0;
    loadGrid();
  });
  panel.querySelector('#grid-prev')?.addEventListener('click', () => {
    gridState.offset = Math.max(0, gridState.offset - gridState.limit);
    loadGrid();
  });
  panel.querySelector('#grid-next')?.addEventListener('click', () => {
    gridState.offset += gridState.limit;
    loadGrid();
  });
}

Object.assign(DS, { initGrid, loadGrid, renderGrid });
})();
