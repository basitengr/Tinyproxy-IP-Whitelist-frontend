// ---------------------------------------------------------------------------
// Secure Proxy Dashboard — vanilla JS, session-cookie based.
// ---------------------------------------------------------------------------
const CSRF_HEADER = { 'X-Requested-With': 'dashboard' };

let currentUser = null; // {username, is_admin}

const $ = (id) => document.getElementById(id);

function showStatus(el, message, isError) {
  el.className = 'status ' + (isError ? 'error' : 'success');
  el.textContent = message;
}

function clearStatus(el) {
  el.className = 'status';
  el.textContent = '';
}

function fmt(dtString) {
  return new Date(dtString).toLocaleString();
}

// ---------------------------------------------------------------------------
// View switching
// ---------------------------------------------------------------------------
function showLogin() {
  $('dashboardView').style.display = 'none';
  $('loginView').style.display = 'flex';
}

function showDashboard() {
  $('loginView').style.display = 'none';
  $('dashboardView').style.display = 'block';
  $('whoUsername').textContent = currentUser.username;
  $('adminBadge').style.display = currentUser.is_admin ? 'inline-block' : 'none';
  $('adminAddRow').style.display = currentUser.is_admin ? 'flex' : 'none';
  loadEntries();
}

// ---------------------------------------------------------------------------
// Session bootstrap
// ---------------------------------------------------------------------------
async function checkSession() {
  try {
    const resp = await fetch('/api/session');
    if (resp.ok) {
      currentUser = await resp.json();
      showDashboard();
      return;
    }
  } catch (e) { /* fall through to login */ }
  showLogin();
}

// ---------------------------------------------------------------------------
// Login / logout
// ---------------------------------------------------------------------------
async function login() {
  const btn = $('loginBtn');
  const statusEl = $('loginStatus');
  const username = $('username').value.trim();
  const password = $('password').value;

  clearStatus(statusEl);
  if (!username || !password) {
    showStatus(statusEl, 'Please enter both username and password.', true);
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Signing in…';
  try {
    const resp = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const data = await safeJson(resp);
    if (resp.ok) {
      currentUser = { username: data.username, is_admin: data.is_admin };
      $('password').value = '';
      showDashboard();
    } else {
      showStatus(statusEl, data.detail || 'Sign in failed.', true);
    }
  } catch (e) {
    showStatus(statusEl, 'Something went wrong — please try again.', true);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Sign In';
  }
}

async function logout() {
  try {
    await fetch('/api/logout', { method: 'POST', headers: CSRF_HEADER });
  } catch (e) { /* ignore */ }
  currentUser = null;
  showLogin();
}

// ---------------------------------------------------------------------------
// Entries: list / add / revoke
// ---------------------------------------------------------------------------
async function safeJson(resp) {
  try {
    return await resp.json();
  } catch (e) {
    return { detail: `Unexpected response from server (HTTP ${resp.status}).` };
  }
}

async function loadEntries() {
  const statusEl = $('dashStatus');
  clearStatus(statusEl);
  try {
    const resp = await fetch('/api/entries');
    if (resp.status === 401) { showLogin(); return; }
    if (!resp.ok) {
      const data = await safeJson(resp);
      showStatus(statusEl, data.detail || `Could not load entries (HTTP ${resp.status}).`, true);
      return;
    }
    const entries = await resp.json();
    renderEntries(entries);
  } catch (e) {
    showStatus(statusEl, 'Network error while loading entries — please retry.', true);
  }
}

function renderEntries(entries) {
  const body = $('entriesBody');
  const empty = $('emptyState');
  body.innerHTML = '';

  if (!entries.length) {
    empty.style.display = 'block';
    return;
  }
  empty.style.display = 'none';

  for (const entry of entries) {
    const tr = document.createElement('tr');

    const canRevoke = currentUser.is_admin || entry.username === currentUser.username;

    tr.innerHTML = `
      <td data-label="ID">${entry.id}</td>
      <td data-label="IP" class="ip">${escapeHtml(entry.ip)}</td>
      <td data-label="Owner">${escapeHtml(entry.username)}</td>
      <td data-label="Added">${fmt(entry.whitelisted_at)}</td>
      <td data-label="Expires">${fmt(entry.expires_at)}</td>
      <td data-label="" class="actions"></td>
    `;

    if (canRevoke) {
      const btn = document.createElement('button');
      btn.className = 'danger';
      btn.textContent = 'Revoke';
      btn.addEventListener('click', () => revokeEntry(entry.id));
      tr.querySelector('.actions').appendChild(btn);
    }

    body.appendChild(tr);
  }
}

function escapeHtml(s) {
  const div = document.createElement('div');
  div.textContent = s;
  return div.innerHTML;
}

async function addMyIp() {
  const statusEl = $('dashStatus');
  const btn = $('addMyIpBtn');
  clearStatus(statusEl);
  btn.disabled = true;
  try {
    const resp = await fetch('/api/entries', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...CSRF_HEADER },
      body: JSON.stringify({}),
    });
    const data = await safeJson(resp);
    if (resp.ok) {
      showStatus(statusEl, `Added ${data.ip}. Expires ${fmt(data.expires_at)}.`, false);
      loadEntries();
    } else {
      showStatus(statusEl, data.detail || 'Could not add your IP.', true);
    }
  } catch (e) {
    showStatus(statusEl, 'Something went wrong — please try again.', true);
  } finally {
    btn.disabled = false;
  }
}

async function addAnyIp() {
  const statusEl = $('dashStatus');
  const input = $('anyIpInput');
  const ip = input.value.trim();
  clearStatus(statusEl);
  if (!ip) {
    showStatus(statusEl, 'Enter an IP address first.', true);
    return;
  }
  try {
    const resp = await fetch('/api/entries', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...CSRF_HEADER },
      body: JSON.stringify({ ip }),
    });
    const data = await safeJson(resp);
    if (resp.ok) {
      showStatus(statusEl, `Added ${data.ip}. Expires ${fmt(data.expires_at)}.`, false);
      input.value = '';
      loadEntries();
    } else {
      showStatus(statusEl, data.detail || 'Could not add that IP.', true);
    }
  } catch (e) {
    showStatus(statusEl, 'Something went wrong — please try again.', true);
  }
}

async function revokeEntry(id) {
  const statusEl = $('dashStatus');
  clearStatus(statusEl);
  try {
    const resp = await fetch(`/api/entries/${id}`, {
      method: 'DELETE',
      headers: CSRF_HEADER,
    });
    const data = await safeJson(resp);
    if (resp.ok) {
      showStatus(statusEl, `Revoked ${data.ip}.`, false);
      loadEntries();
    } else {
      showStatus(statusEl, data.detail || 'Could not revoke that entry.', true);
    }
  } catch (e) {
    showStatus(statusEl, 'Something went wrong — please try again.', true);
  }
}

// ---------------------------------------------------------------------------
// Wire up events
// ---------------------------------------------------------------------------
$('loginBtn').addEventListener('click', login);
$('password').addEventListener('keydown', (e) => { if (e.key === 'Enter') login(); });
$('username').addEventListener('keydown', (e) => { if (e.key === 'Enter') login(); });

$('logoutBtn').addEventListener('click', logout);
$('addMyIpBtn').addEventListener('click', addMyIp);
$('addAnyIpBtn').addEventListener('click', addAnyIp);
$('anyIpInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') addAnyIp(); });

checkSession();
