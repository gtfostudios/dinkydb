// Argon2id Users & Grants Matrix Management
(() => {
'use strict';
const DS = (window.DinkyStudio = window.DinkyStudio || {});
const {
  api,
  store,
  on,
  escapeHtml,
  formatTimestamp,
  copyText,
  showToast,
  openModal,
  closeModal,
  confirmDialog,
} = DS;

const ROLES = ['admin', 'readwrite', 'readonly'];

const usersState = {
  users: [],
  loading: false,
  error: '',
};

function initUsers() {
  on('tab:changed', (tab) => {
    if (tab === 'users') loadUsers();
  });
  on('connection:changed', () => {
    if (store.activeTab === 'users') loadUsers();
  });
}

async function loadUsers() {
  if (!store.activeConnId) {
    usersState.users = [];
    renderUsers();
    return;
  }
  usersState.loading = true;
  usersState.error = '';
  renderUsers();
  try {
    const res = await api.listUsers(store.activeConnId);
    usersState.users = res.users || [];
  } catch (err) {
    usersState.error = err.message;
    usersState.users = [];
  } finally {
    usersState.loading = false;
    renderUsers();
  }
}

function dbCheckboxesHtml(selectedDbs = []) {
  const sel = new Set(selectedDbs);
  const allDbs = (store.databases || []).map((d) => d.name);
  const list = Array.from(new Set(['*', ...allDbs, ...selectedDbs]));
  return `
    <div class="pill-list">
      ${list.map((db) => `
        <label class="checkbox-row badge">
          <input type="checkbox" data-grant-db="${escapeHtml(db)}" ${sel.has(db) ? 'checked' : ''}>
          <span class="mono">${escapeHtml(db === '*' ? '* (All)' : db)}</span>
        </label>
      `).join('')}
    </div>
  `;
}

function collectGrantDbs(root) {
  const out = [];
  root.querySelectorAll('[data-grant-db]').forEach((cb) => {
    if (cb.checked) out.push(cb.dataset.grantDb);
  });
  return out;
}

function openCreateUserModal() {
  openModal({
    title: 'Create Argon2id User',
    bodyHtml: `
      <form id="create-user-form">
        <div class="form-row">
          <div class="form-field">
            <label for="cu-name">Username</label>
            <input id="cu-name" class="input mono" type="text" required placeholder="analyst">
          </div>
          <div class="form-field">
            <label for="cu-role">Role</label>
            <select id="cu-role" class="select">
              ${ROLES.map((r) => `<option value="${r}" ${r === 'readwrite' ? 'selected' : ''}>${r}</option>`).join('')}
            </select>
          </div>
        </div>
        <div class="form-field">
          <label for="cu-pass">Password</label>
          <div class="toolbar-group">
            <input id="cu-pass" class="input mono" type="text" required placeholder="Strong password">
            <button id="cu-gen" class="btn btn-sm" type="button">Generate</button>
            <button id="cu-copy" class="btn btn-sm" type="button">Copy</button>
          </div>
        </div>
        <div class="form-field">
          <label>Database Grants</label>
          ${dbCheckboxesHtml(store.activeDb ? [store.activeDb] : ['*'])}
        </div>
        <div id="cu-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="cu-cancel" class="btn" type="button">Cancel</button>
      <button id="cu-submit" class="btn btn-primary" type="button">Create User</button>
    `,
    onMount(root) {
      root.querySelector('#cu-cancel')?.addEventListener('click', closeModal);
      const errBox = root.querySelector('#cu-err');
      const passInp = root.querySelector('#cu-pass');

      root.querySelector('#cu-gen')?.addEventListener('click', async () => {
        try {
          const res = await api.generatePassword(20);
          passInp.value = res.password || '';
        } catch (err) {
          showToast(err.message, 'error');
        }
      });

      root.querySelector('#cu-copy')?.addEventListener('click', async () => {
        if (!passInp.value) return;
        await copyText(passInp.value);
        showToast('Password copied to clipboard');
      });

      const submit = async () => {
        errBox.classList.add('hidden');
        const username = root.querySelector('#cu-name').value.trim();
        const password = passInp.value;
        const role = root.querySelector('#cu-role').value;
        const databases = collectGrantDbs(root);
        if (!username || !password) {
          errBox.textContent = 'Username and password are required.';
          errBox.classList.remove('hidden');
          return;
        }
        try {
          await api.createUser(store.activeConnId, { username, password, role, databases });
          closeModal();
          showToast(`Created user "${username}"`);
          loadUsers();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };

      root.querySelector('#cu-submit')?.addEventListener('click', submit);
      root.querySelector('#create-user-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        submit();
      });
    },
  });
}

function openEditGrantsModal(user) {
  openModal({
    title: `Edit Grants — ${user.username}`,
    bodyHtml: `
      <form id="edit-grants-form">
        <div class="form-field">
          <label for="eg-role">Role</label>
          <select id="eg-role" class="select">
            ${ROLES.map((r) => `<option value="${r}" ${user.role === r ? 'selected' : ''}>${r}</option>`).join('')}
          </select>
        </div>
        <div class="form-field">
          <label>Database Grants</label>
          ${dbCheckboxesHtml(user.databases || [])}
        </div>
        <div id="eg-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="eg-cancel" class="btn" type="button">Cancel</button>
      <button id="eg-save" class="btn btn-primary" type="button">Save Grants</button>
    `,
    onMount(root) {
      root.querySelector('#eg-cancel')?.addEventListener('click', closeModal);
      const errBox = root.querySelector('#eg-err');
      root.querySelector('#eg-save')?.addEventListener('click', async () => {
        errBox.classList.add('hidden');
        const role = root.querySelector('#eg-role').value;
        const databases = collectGrantDbs(root);
        try {
          await api.updateUserGrants(store.activeConnId, user.username, { role, databases });
          closeModal();
          showToast(`Updated grants for "${user.username}"`);
          loadUsers();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      });
    },
  });
}

function openChangePasswordModal(user) {
  openModal({
    title: `Change Password — ${user.username}`,
    size: 'sm',
    bodyHtml: `
      <form id="chg-pass-form">
        <div class="form-field">
          <label for="cp-new">New Password</label>
          <div class="toolbar-group">
            <input id="cp-new" class="input mono" type="text" required>
            <button id="cp-gen" class="btn btn-sm" type="button">Generate</button>
          </div>
        </div>
        <div id="cp-err" class="inline-alert alert-error hidden" role="alert"></div>
      </form>
    `,
    footerHtml: `
      <button id="cp-cancel" class="btn" type="button">Cancel</button>
      <button id="cp-save" class="btn btn-primary" type="button">Update Password</button>
    `,
    onMount(root) {
      root.querySelector('#cp-cancel')?.addEventListener('click', closeModal);
      const inp = root.querySelector('#cp-new');
      const errBox = root.querySelector('#cp-err');
      root.querySelector('#cp-gen')?.addEventListener('click', async () => {
        try {
          const res = await api.generatePassword(20);
          inp.value = res.password || '';
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
      const submit = async () => {
        errBox.classList.add('hidden');
        if (!inp.value) return;
        try {
          await api.updateUserPassword(store.activeConnId, user.username, inp.value);
          closeModal();
          showToast(`Updated password for "${user.username}"`);
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      };
      root.querySelector('#cp-save')?.addEventListener('click', submit);
      root.querySelector('#chg-pass-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        submit();
      });
    },
  });
}

function renderUsers() {
  const panel = document.getElementById('panel-users');
  if (!panel) return;

  const isReadOnly = store.safetyMode === 'readonly';

  panel.innerHTML = `
    <div class="panel-toolbar">
      <div class="toolbar-group">
        <strong>Argon2id Users &amp; Grants Matrix</strong>
        <span class="badge tabular">${usersState.users.length} users</span>
      </div>
      <div class="toolbar-group">
        <button id="usr-refresh" class="btn btn-sm" type="button">Refresh</button>
        <button id="usr-create" class="btn btn-sm btn-primary" type="button" ${isReadOnly ? 'disabled' : ''}>Create User</button>
      </div>
    </div>

    <div class="panel-scroll">
      ${usersState.error ? `<div class="inline-alert alert-error" role="alert">${escapeHtml(usersState.error)}</div>` : ''}
      ${usersState.loading ? `<div class="empty-state"><p>Loading users...</p></div>` : `
        <div class="table-wrap-bordered">
          <table class="data-table">
            <thead>
              <tr>
                <th>Username</th>
                <th>Role</th>
                <th>Database Grants</th>
                <th>Updated</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${usersState.users.length === 0 ? `
                <tr><td colspan="5" class="text-muted">No users returned (or open-trust / local file mode).</td></tr>
              ` : usersState.users.map((u, idx) => {
                const roleBadge = u.role === 'admin' ? 'badge-blue' : '';
                const dbs = u.databases || [];
                return `
                  <tr>
                    <td class="mono"><strong>${escapeHtml(u.username)}</strong></td>
                    <td><span class="badge ${roleBadge}">${escapeHtml(u.role || 'readonly')}</span></td>
                    <td>
                      <div class="pill-list">
                        ${dbs.length === 0 ? '<span class="text-muted">None</span>' : dbs.map((db) => `<span class="badge mono">${escapeHtml(db)}</span>`).join('')}
                      </div>
                    </td>
                    <td class="text-secondary tabular mono">${escapeHtml(formatTimestamp(u.updated_at || u.created_at))}</td>
                    <td>
                      <div class="cell-actions">
                        <button class="btn btn-sm" type="button" data-usr-grants="${idx}" ${isReadOnly ? 'disabled' : ''}>Grants</button>
                        <button class="btn btn-sm" type="button" data-usr-pass="${idx}" ${isReadOnly ? 'disabled' : ''}>Password</button>
                        <button class="btn btn-sm btn-ghost text-danger" type="button" data-usr-drop="${idx}" ${isReadOnly ? 'disabled' : ''}>Drop</button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      `}
    </div>
  `;

  panel.querySelector('#usr-refresh')?.addEventListener('click', loadUsers);
  panel.querySelector('#usr-create')?.addEventListener('click', openCreateUserModal);

  panel.querySelectorAll('[data-usr-grants]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const u = usersState.users[Number(btn.dataset.usrGrants)];
      if (u) openEditGrantsModal(u);
    });
  });

  panel.querySelectorAll('[data-usr-pass]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const u = usersState.users[Number(btn.dataset.usrPass)];
      if (u) openChangePasswordModal(u);
    });
  });

  panel.querySelectorAll('[data-usr-drop]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const u = usersState.users[Number(btn.dataset.usrDrop)];
      if (!u) return;
      const ok = await confirmDialog({
        title: 'Drop User',
        message: `Permanently drop user "${u.username}" and revoke all grants?`,
        confirmLabel: 'Drop User',
        danger: true,
      });
      if (!ok) return;
      try {
        await api.dropUser(store.activeConnId, u.username, true);
        showToast(`Dropped user "${u.username}"`);
        loadUsers();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

Object.assign(DS, { initUsers, loadUsers, renderUsers });
})();
