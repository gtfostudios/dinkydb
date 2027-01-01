// Persistent Sidebar: Hub Connections, Databases, and Filterable Schema Tree
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const {
  api,
  store,
  on,
  emit,
  escapeHtml,
  formatBytes,
  showToast,
  openConnectServerModal,
  openScanLanModal,
  openLocalFileModal,
  openCreateDatabaseModal,
  openDatabaseActionsModal,
  confirmDialog,
} = DS;

function initSidebar() {
  const filterInput = document.getElementById('sidebar-filter-input');
  if (filterInput) {
    filterInput.addEventListener('input', () => {
      store.sidebarFilter = filterInput.value.trim().toLowerCase();
      renderSchemaTree();
    });
  }

  document.getElementById('btn-connect-server')?.addEventListener('click', () => openConnectServerModal());
  document.getElementById('btn-scan-lan')?.addEventListener('click', () => openScanLanModal());
  document.getElementById('btn-open-local-file')?.addEventListener('click', () => openLocalFileModal());
  document.getElementById('btn-create-db')?.addEventListener('click', () => openCreateDatabaseModal());
  document.getElementById('btn-db-actions')?.addEventListener('click', () => openDatabaseActionsModal());
  document.getElementById('btn-refresh-schema')?.addEventListener('click', () => emit('schema:refresh'));
  document.getElementById('btn-new-table-sidebar')?.addEventListener('click', () => {
    emit('tab:switch', 'designer');
    emit('designer:new-table');
  });

  on('bootstrap:ready', renderSidebar);
  on('connections:updated', renderSidebar);
  on('databases:updated', renderSidebar);
  on('schema:updated', renderSchemaTree);
  on('table:selected', renderSchemaTree);
}

function renderSidebar() {
  const hubSection = document.getElementById('sidebar-hub-section');
  if (hubSection) {
    hubSection.classList.toggle('hidden', store.mode !== 'hub');
  }
  if (store.mode === 'hub') {
    renderConnectionsList();
  }
  renderDatabasesList();
  renderSchemaTree();
}

function renderConnectionsList() {
  const el = document.getElementById('sidebar-connections-list');
  if (!el) return;

  const conns = store.connections || [];
  const profiles = store.profiles || [];
  const activeProfileIds = new Set(conns.map((c) => c.id));

  let html = '';
  for (const c of conns) {
    const active = c.id === store.activeConnId;
    const dotClass = c.connected ? 'status-dot connected' : 'status-dot';
    const sub = c.kind === 'local_file' ? 'local' : `${c.host || ''}:${c.port || ''}`;
    html += `
      <div class="sidebar-item ${active ? 'active' : ''}" data-conn-select="${escapeHtml(c.id)}" role="button" tabindex="0">
        <div class="sidebar-item-main">
          <span class="${dotClass}" aria-hidden="true"></span>
          <span class="sidebar-item-label">${escapeHtml(c.name || c.id)}</span>
        </div>
        <span class="sidebar-item-meta mono">${escapeHtml(sub)}</span>
      </div>
    `;
  }

  for (const p of profiles) {
    if (activeProfileIds.has(p.id)) continue;
    html += `
      <div class="sidebar-item" data-profile-connect="${escapeHtml(p.id)}" role="button" tabindex="0" title="Saved profile — click to connect">
        <div class="sidebar-item-main">
          <span class="status-dot" aria-hidden="true"></span>
          <span class="sidebar-item-label">${escapeHtml(p.name || p.host || p.path)}</span>
        </div>
        <button class="icon-btn-sm" type="button" data-profile-delete="${escapeHtml(p.id)}" aria-label="Delete saved profile" title="Delete profile">&times;</button>
      </div>
    `;
  }

  if (!html) {
    html = `<div class="text-muted">No connections yet.</div>`;
  }

  el.innerHTML = html;

  el.querySelectorAll('[data-conn-select]').forEach((row) => {
    const select = () => emit('connection:select', row.dataset.connSelect);
    row.addEventListener('click', select);
    row.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        select();
      }
    });
  });

  el.querySelectorAll('[data-profile-connect]').forEach((row) => {
    row.addEventListener('click', (e) => {
      if (e.target.closest('[data-profile-delete]')) return;
      const p = profiles.find((item) => item.id === row.dataset.profileConnect);
      if (!p) return;
      if (p.kind === 'local_file') {
        api.openLocalFile({ path: p.path, read_only: Boolean(p.read_only), name: p.name, save_profile: false })
          .then((res) => {
            showToast(`Opened ${p.name || p.path}`);
            emit('connections:changed', { selectConnId: res.connection?.id });
          })
          .catch((err) => showToast(err.message, 'error'));
      } else {
        openConnectServerModal(p);
      }
    });
  });

  el.querySelectorAll('[data-profile-delete]').forEach((btn) => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      const id = btn.dataset.profileDelete;
      const ok = await confirmDialog({
        title: 'Delete Saved Profile',
        message: 'Remove this saved connection profile?',
        confirmLabel: 'Delete',
        danger: true,
      });
      if (!ok) return;
      try {
        await api.deleteProfile(id);
        emit('connections:changed', {});
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

function renderDatabasesList() {
  const el = document.getElementById('sidebar-db-list');
  if (!el) return;
  const dbs = store.databases || [];
  if (dbs.length === 0) {
    el.innerHTML = `<div class="text-muted">No databases loaded.</div>`;
    return;
  }

  el.innerHTML = dbs.map((db) => {
    const active = db.name === store.activeDb;
    const sizeText = db.file_bytes != null ? formatBytes(db.file_bytes) : `${db.table_count ?? 0} tbl`;
    return `
      <button class="sidebar-item ${active ? 'active' : ''}" type="button" data-db-select="${escapeHtml(db.name)}">
        <span class="sidebar-item-main">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
          <span class="sidebar-item-label mono">${escapeHtml(db.name)}</span>
        </span>
        <span class="sidebar-item-meta tabular">${escapeHtml(sizeText)}</span>
      </button>
    `;
  }).join('');

  el.querySelectorAll('[data-db-select]').forEach((btn) => {
    btn.addEventListener('click', () => emit('database:select', btn.dataset.dbSelect));
  });
}

function renderSchemaTree() {
  const el = document.getElementById('sidebar-schema-tree');
  if (!el) return;

  const s = store.schema || {};
  const q = store.sidebarFilter || '';
  const match = (name) => !q || String(name || '').toLowerCase().includes(q);

  const groups = [
    { key: 'tables', label: 'Tables', items: (s.tables || []).filter((t) => match(t.name)) },
    { key: 'views', label: 'Views', items: (s.views || []).filter((v) => match(v.name)) },
    { key: 'live_views', label: 'Live Views', items: (s.live_views || []).filter((v) => match(v.name)) },
    { key: 'indexes', label: 'Indexes', items: (s.indexes || []).filter((i) => match(i.name) || match(i.table)) },
    { key: 'triggers', label: 'Triggers', items: (s.triggers || []).filter((t) => match(t.name) || match(t.table)) },
  ];

  el.innerHTML = groups.map((g) => {
    const expanded = Boolean(store.treeExpanded[g.key]) || Boolean(q);
    const chevron = expanded ? '&#9662;' : '&#9656;';
    return `
      <div class="tree-group" role="treeitem" aria-expanded="${expanded}">
        <button class="tree-group-header" type="button" data-group-toggle="${g.key}">
          <span class="tree-group-title">
            <span aria-hidden="true">${chevron}</span>
            <span>${escapeHtml(g.label)}</span>
          </span>
          <span class="badge tabular">${g.items.length}</span>
        </button>
        ${expanded ? `
          <div class="tree-group-items" role="group">
            ${g.items.length === 0 ? `<div class="text-muted">None</div>` : g.items.map((item) => {
              const isSelected = (g.key === 'tables' || g.key === 'views' || g.key === 'live_views') && item.name === store.selectedTable;
              const meta = g.key === 'indexes'
                ? (item.method || (item.unique ? 'UNIQUE' : ''))
                : g.key === 'triggers'
                  ? `${item.timing || ''} ${item.event || ''}`.trim()
                  : '';
              return `
                <button class="tree-item ${isSelected ? 'active' : ''}" type="button" data-tree-kind="${g.key}" data-tree-name="${escapeHtml(item.name)}" data-tree-table="${escapeHtml(item.table || item.source_table || '')}">
                  <span class="tree-item-name mono">${escapeHtml(item.name)}</span>
                  ${meta ? `<span class="sidebar-item-meta mono">${escapeHtml(meta)}</span>` : ''}
                </button>
              `;
            }).join('')}
          </div>
        ` : ''}
      </div>
    `;
  }).join('');

  el.querySelectorAll('[data-group-toggle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const k = btn.dataset.groupToggle;
      store.treeExpanded[k] = !store.treeExpanded[k];
      renderSchemaTree();
    });
  });

  el.querySelectorAll('[data-tree-kind]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const kind = btn.dataset.treeKind;
      const name = btn.dataset.treeName;
      const targetTable = btn.dataset.treeTable;
      if (kind === 'tables' || kind === 'views' || kind === 'live_views') {
        store.selectedTable = name;
        emit('table:selected', name);
        if (store.activeTab !== 'grid' && store.activeTab !== 'designer') {
          emit('tab:switch', 'grid');
        }
      } else if ((kind === 'indexes' || kind === 'triggers') && targetTable) {
        store.selectedTable = targetTable;
        emit('table:selected', targetTable);
        emit('tab:switch', 'designer');
      }
    });
  });
}

Object.assign(DS, { initSidebar, renderSidebar, renderSchemaTree });
})();
