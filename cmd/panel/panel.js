async function request(path, data, id) {
  const options = data === undefined ? {} : {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  };
  if (id) options.headers['X-Panel-Operation'] = id;
  const response = await fetch('./' + path, options);
  if (!response.ok) {
    if (response.status === 401) showSession(false);
    const error = new Error((await response.text()).trim() || response.statusText);
    error.status = response.status;
    throw error;
  }
  if (response.status !== 204 && response.status !== 202) return response.json();
}

async function change(path, data) {
  const id = crypto.randomUUID();
  try {
    await request(path, data, id);
  } catch (error) {
    if (error.status && error.status < 500) throw error;
  }

  const deadline = Date.now() + 240000;
  const start = Date.now();
  while (Date.now() < deadline) {
    let result;
    try {
      result = await request('operations/' + id);
    } catch (error) {
      const waitingForStart = error.status === 404 && Date.now() - start < 12000;
      if (error.status && error.status < 500 && !waitingForStart) throw error;
    }
    if (result?.done) {
      if (result.error) throw new Error(result.error);
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  throw new Error('No confirmation yet. Refresh the user list to check the result.');
}

const userPath = name => 'users/' + encodeURIComponent(name);
const api = {
  list: () => request('details'),
  setup: () => request('setup'),
  create: name => change('users', { name }),
  rename: (name, to) => change(userPath(name) + '/rename', { name: to }),
  setEnabled: (name, enabled) => change(userPath(name) + '/access/' + (enabled ? 'enable' : 'disable'), {}),
  revoke: name => change(userPath(name) + '/revoke', {}),
  link: (name, route) => request(userPath(name) + '/link/' + route, {}),
  subscription: (name, action) => request(userPath(name) + '/subscription/' + action, {}),
  session: () => request('session'),
  signIn: () => request('session', {}),
  logout: () => request('logout', {}),
};

const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const P = {
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
  more: '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  trash: '<path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  device: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/>',
  server: '<rect x="4" y="3" width="16" height="7" rx="2"/><rect x="4" y="14" width="16" height="7" rx="2"/><path d="M8 7h.01M8 18h.01m4-11h4m-4 11h4"/>',
  relay: '<path d="M3 7h17m-4-4 4 4-4 4M21 17H4m4-4-4 4 4 4"/>',
  internet: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><ellipse cx="12" cy="12" rx="4" ry="9"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  power: '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.8 0"/>',
};
const icon = n => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${P[n]}</svg>`;

let users = [], query = '', filter = 'all', relay = false, busy = false;
let signedIn = false;
let setupRequest = 0;

function showSession(active) {
  signedIn = active;
  $('#workspace').hidden = !active;
  $('#logout').hidden = !active;
  $('#signed-out').hidden = active;
  if (!active) {
    closeMenu();
    showView('users');
    $('#topology').replaceChildren();
    $('#setup-status').textContent = '';
    users = [];
    relay = false;
    query = '';
    filter = 'all';
    $('#q').value = '';
    for (const button of document.querySelectorAll('#filter button')) {
      button.setAttribute('aria-pressed', button.dataset.f === filter);
    }
    $('#toast').classList.remove('show');
    $('#toast').textContent = '';
    for (const id of ['#dlg', '#link-dialog']) {
      const dialog = $(id);
      if (dialog.open) {
        if (id === '#dlg') $('#dlgCancel').click();
        else dialog.close();
      }
    }
    $('#link-value').value = '';
    render();
  }
}

async function showView(view) {
  const request = ++setupRequest;
  $('#users-view').hidden = view !== 'users';
  $('#setup-view').hidden = view !== 'setup';
  for (const button of document.querySelectorAll('[data-view]')) {
    button.setAttribute('aria-pressed', button.dataset.view === view);
  }
  if (view !== 'setup') return;

  const status = $('#setup-status');
  $('#topology').replaceChildren();
  status.textContent = 'Reading configuration…';
  try {
    const config = await api.setup();
    if (request !== setupRequest || !signedIn) return;
    renderTopology(config);
    status.textContent = '';
  } catch {
    if (request === setupRequest && signedIn) status.textContent = 'Setup could not be loaded. Open this view again to retry.';
  }
}

function renderTopology({ exit, relay, ingress }) {
  const node = (glyph, name, address = '', detail = '') => `
    <li class="map-node" data-node="${glyph}">
      <span class="map-icon">${icon(glyph)}</span>
      <div class="map-node-content">
        <strong>${name}</strong>
        ${address ? `<span class="map-address">${esc(address)}</span>` : ''}
        ${detail ? `<span class="map-detail">${detail}</span>` : ''}
      </div>
    </li>`;
  const edge = (label = '') => `<li class="map-edge" aria-hidden="true">${label ? `<span>${label}</span>` : ''}</li>`;
  const device = node('device', 'Device');
  const ingressName = ingress === 'bundled' ? 'Bundled Traefik' : 'External Traefik';
  const exitNode = node('server', 'Exit', exit + ':443', ingressName);
  const relayNode = node('relay', 'Relay', relay + ':443', `TLS SNI <span class="map-address">${esc(exit)}</span>`);
  const internet = node('internet', 'Internet');
  const path = (title, nodes) => `
    <section class="panel map-panel">
      <div class="map-heading"><h2>${title}</h2><span class="map-state">Configured</span></div>
      <ol class="map-route" aria-label="${title} route">${nodes.join('')}</ol>
    </section>`;
  const direct = path('Direct', [device, edge('TCP 443'), exitNode, edge(), internet]);
  const twoHop = relay ? path('Two-hop', [
    device, edge('TCP 443'), relayNode, edge('TCP 443'), exitNode, edge(), internet
  ]) : '';
  $('#topology').innerHTML = direct + twoHop;
}

function setTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('np-theme', t); } catch (e) {}
  $('#theme').innerHTML = icon(t === 'dark' ? 'sun' : 'moon');
}

let toastTimer;
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('show'), 1800);
}

function render() {
  const active = users.filter(u => u.enabled).length;
  $('#stats').innerHTML = [
    ['Total users', users.length], ['Active', active], ['Disabled', users.length - active],
  ].map(([k, v]) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('');
  $('#add').disabled = busy;

  const q = query.trim().toLowerCase();
  const list = users.filter(u =>
    (filter === 'all' || (filter === 'active') === u.enabled) && u.name.toLowerCase().includes(q));

  $('#rows').innerHTML = list.map(u => `
    <tr class="${u.enabled ? '' : 'off'}" data-name="${esc(u.name)}">
      <td><div class="who"><span class="av">${esc(u.name[0])}</span><span class="nm">${esc(u.name)}</span></div></td>
      <td><span class="state">
        <button class="sw" role="switch" aria-checked="${u.enabled}" aria-label="${u.enabled ? 'Disable' : 'Enable'} ${esc(u.name)}" data-act="toggle" ${busy || (u.enabled && active === 1) ? 'disabled' : ''}></button>
        <span class="badge">${u.enabled ? 'Active' : 'Disabled'}</span></span></td>
      <td class="col-created mono">${esc(u.created || '—')}</td>
      <td class="r"><span class="acts ${relay ? '' : 'direct-only'}">
        <button class="btn sm subscription-btn" data-act="subscription" aria-label="Copy subscription URL for ${esc(u.name)}" ${u.enabled && !busy ? '' : 'disabled'}>${icon('copy')}<span>Subscription</span></button>
        <button class="btn sm" data-act="copy" data-kind="direct" aria-label="Copy direct profile link for ${esc(u.name)}" ${u.enabled && !busy ? '' : 'disabled'}>${icon('copy')}<span class="lbl">Direct</span></button>
        ${relay ? `<button class="btn sm" data-act="copy" data-kind="relay" aria-label="Copy two-hop profile link for ${esc(u.name)}" ${u.enabled && !busy ? '' : 'disabled'}>${icon('copy')}<span class="lbl">Two-hop</span></button>` : ''}
        <button class="icon-btn" data-act="menu" aria-label="More actions for ${esc(u.name)}" aria-haspopup="menu" ${busy ? 'disabled' : ''}>${icon('more')}</button>
      </span></td>
    </tr>`).join('');

  const empty = $('#empty');
  empty.hidden = list.length > 0;
  if (!list.length) empty.textContent = users.length ? 'No users match your search or filter.' : 'No users yet. Add the first one to get started.';
  $('#foot').innerHTML = icon('lock') + '<span>Direct and Two-hop copy individual profiles. Subscription copies a URL for all configured profiles. Share these links privately.</span>';
}

/* ---------- Dialog (one reusable instance) ---------- */
function ask({ title, desc = '', field, value = '', ok, danger, validate }) {
  const dlg = $('#dlg'), input = $('#dlgInput'), err = $('#dlgErr'), okBtn = $('#dlgOk');
  $('#dlgTitle').textContent = title; $('#dlgDesc').textContent = desc;
  $('#dlgField').hidden = !field; $('#dlgLabel').textContent = field || '';
  input.value = value; err.textContent = '';
  okBtn.textContent = ok; okBtn.className = 'btn ' + (danger ? 'danger' : 'primary');
  return new Promise(resolve => {
    const done = v => { dlg.close(); cleanup(); resolve(v); };
    const onSubmit = e => {
      e.preventDefault();
      const v = input.value.trim();
      const msg = field && validate ? validate(v) : '';
      if (msg) { err.textContent = msg; input.focus(); return; }
      done(field ? v : true);
    };
    const onCancel = () => done(null);
    const onNativeCancel = e => { e.preventDefault(); done(null); };
    const cleanup = () => {
      $('#dlgForm').removeEventListener('submit', onSubmit);
      $('#dlgCancel').removeEventListener('click', onCancel);
      dlg.removeEventListener('cancel', onNativeCancel);
    };
    $('#dlgForm').addEventListener('submit', onSubmit);
    $('#dlgCancel').addEventListener('click', onCancel);
    dlg.addEventListener('cancel', onNativeCancel);
    dlg.showModal();
    (field ? input : $('#dlgCancel')).focus();
    if (field) input.select();
  });
}

const NAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const validName = (current) => v => {
  if (!NAME_RE.test(v)) return 'Use 1-32 lowercase letters, digits, underscores or hyphens. Start with a letter.';
  if (v !== current && users.some(u => u.name.toLowerCase() === v.toLowerCase())) return 'That name is already taken.';
  return '';
};

/* ---------- Actions ---------- */
async function reload() {
  const data = await api.list();
  if (!signedIn) return;
  users = data.users;
  relay = data.relay;
  render();
}
async function run(fn, okMsg) {
  if (busy) return;
  busy = true;
  render();
  toast('Applying change...');
  try {
    await fn();
    await reload();
    if (signedIn) toast(okMsg);
  } catch (error) {
    toast(error.message);
    if (signedIn) await reload().catch(() => {});
  } finally {
    busy = false;
    render();
  }
}

async function addUser() {
  const name = await ask({ title: 'Add user', desc: 'Creates credentials and share links for this user.', field: 'Username', ok: 'Add user', validate: validName('') });
  if (name) run(() => api.create(name), `Added ${name}`);
}
async function renameUser(u) {
  const name = await ask({ title: 'Rename user', desc: 'Existing links keep working. New exports use the new name.', field: 'New username', value: u.name, ok: 'Save', validate: validName(u.name) });
  if (name && name !== u.name) run(() => api.rename(u.name, name), `Renamed to ${name}`);
}
async function revokeUser(u) {
  const yes = await ask({ title: `Revoke ${u.name}?`, desc: 'Deletes this account and invalidates its links. Existing connections may reconnect.', ok: 'Revoke', danger: true });
  if (yes) run(() => api.revoke(u.name), `Revoked ${u.name}`);
}
function toggleUser(u) {
  const next = !u.enabled;
  run(() => api.setEnabled(u.name, next), `${u.name} ${next ? 'enabled' : 'disabled'}`);
}
async function copyLink(u, kind) {
  await copyPrivateLink(api.link(u.name, kind), `Copied ${kind === 'relay' ? 'two-hop' : kind} profile link`);
}

async function copyPrivateLink(pending, message) {
  try {
    if (!navigator.clipboard || !window.ClipboardItem) throw new Error();
    const text = pending.then(({ link }) => {
      if (!signedIn) throw new Error('Panel session ended.');
      return new Blob([link], { type: 'text/plain' });
    });
    text.catch(() => {});
    await navigator.clipboard.write([new ClipboardItem({ 'text/plain': text })]);
    toast(message);
  } catch {
    try {
      const { link } = await pending;
      if (!signedIn) return;
      $('#link-value').value = link;
      $('#link-dialog').showModal();
      $('#link-value').select();
    } catch (error) {
      toast(error.message);
    }
  }
}

function copySubscription(u) {
  return copyPrivateLink(api.subscription(u.name, 'copy'), 'Copied subscription URL');
}

async function rotateSubscription(u) {
  const yes = await ask({ title: 'Replace subscription URL?', desc: 'The old subscription URL will stop working. Downloaded profiles keep their credentials.', ok: 'Replace' });
  if (yes) await copyPrivateLink(api.subscription(u.name, 'rotate'), 'Copied replacement subscription URL');
}

async function revokeSubscription(u) {
  const yes = await ask({ title: 'Revoke subscription URL?', desc: 'The URL will stop working. Downloaded profiles keep their credentials.', ok: 'Revoke', danger: true });
  if (yes) run(() => api.subscription(u.name, 'revoke'), 'Subscription URL revoked');
}

/* ---------- Row menu ---------- */
let menuEl = null;
function closeMenu() { if (menuEl) { menuEl.remove(); menuEl = null; } }
function openMenu(btn, u) {
  closeMenu();
  menuEl = document.createElement('div'); menuEl.className = 'menu'; menuEl.setAttribute('role', 'menu');
  const canDisable = !u.enabled || users.filter(user => user.enabled).length > 1;
  menuEl.innerHTML = `
    <button role="menuitem" data-m="rename">${icon('edit')}Rename</button>
    <button role="menuitem" data-m="toggle" ${canDisable ? '' : 'disabled'}>${icon('power')}${u.enabled ? 'Disable' : 'Enable'}</button>
    <hr>
    <button role="menuitem" data-m="rotateSubscription" ${u.enabled ? '' : 'disabled'}>${icon('edit')}Replace subscription URL</button>
    <button role="menuitem" data-m="revokeSubscription">${icon('trash')}Revoke subscription URL</button>
    <hr><button role="menuitem" class="dng" data-m="revoke" ${canDisable ? '' : 'disabled'}>${icon('trash')}Revoke</button>`;
  document.body.appendChild(menuEl);
  const r = btn.getBoundingClientRect(), w = menuEl.offsetWidth, h = menuEl.offsetHeight;
  menuEl.style.left = Math.max(8, Math.min(r.right - w, innerWidth - w - 8)) + 'px';
  menuEl.style.top = (r.bottom + h + 12 > innerHeight ? r.top - h - 4 : r.bottom + 4) + 'px';
  menuEl.addEventListener('click', e => {
    const m = e.target.closest('[data-m]'); if (!m) return;
    closeMenu(); btn.focus();
    ({ rename: renameUser, toggle: toggleUser, revoke: revokeUser, rotateSubscription, revokeSubscription })[m.dataset.m](u);
  });
  menuEl.querySelector('button').focus();
}

/* ---------- Wiring ---------- */
$('#rows').addEventListener('click', e => {
  const b = e.target.closest('[data-act]'); if (!b) return;
  const u = users.find(x => x.name === b.closest('tr').dataset.name); if (!u) return;
  if (b.dataset.act === 'toggle') toggleUser(u);
  else if (b.dataset.act === 'subscription') copySubscription(u);
  else if (b.dataset.act === 'copy') copyLink(u, b.dataset.kind);
  else if (b.dataset.act === 'menu') openMenu(b, u);
});
document.addEventListener('click', e => { if (menuEl && !menuEl.contains(e.target) && !e.target.closest('[data-act="menu"]')) closeMenu(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeMenu(); });
window.addEventListener('resize', closeMenu);
for (const button of document.querySelectorAll('[data-view]')) {
  button.addEventListener('click', () => showView(button.dataset.view));
}
$('#q').addEventListener('input', e => { query = e.target.value; render(); });
$('#filter').addEventListener('click', e => {
  const b = e.target.closest('[data-f]'); if (!b) return;
  filter = b.dataset.f;
  document.querySelectorAll('#filter button').forEach(x => x.setAttribute('aria-pressed', x === b));
  render();
});
$('#add').addEventListener('click', addUser);
$('#theme').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

$('#add').innerHTML = icon('plus') + 'Add user';
$('#logout').innerHTML = icon('logout') + '<span class="lbl">Log out</span>';
$('#logout').setAttribute('aria-label', 'Log out');
$('#logout').addEventListener('click', async () => {
  try { await api.logout(); showSession(false); $('#sign-in').focus(); } catch (error) { toast(error.message); }
});
document.querySelector('.search .i-slot').outerHTML = icon('search');
let theme;
try { theme = localStorage.getItem('np-theme'); } catch {}
setTheme(theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
$('#link-dialog').addEventListener('close', () => { $('#link-value').value = ''; });
$('#sign-in').addEventListener('click', async () => {
  const button = $('#sign-in');
  button.disabled = true;
  try {
    await api.signIn();
    showSession(true);
    await reload();
    $('#q').focus();
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
  }
});
api.session().then(async ({ signedIn: active }) => {
  showSession(active);
  if (active) await reload();
}).catch(error => { showSession(false); toast(error.message); });
