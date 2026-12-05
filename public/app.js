// All crypto happens in the browser. The server never receives the master password or any plaintext.
const $ = s => document.querySelector(s);
const h = (t, a = {}, ...c) => { const e = document.createElement(t);
  for (const [k, v] of Object.entries(a)) k.startsWith('on') ? e.addEventListener(k.slice(2), v) : k === 'class' ? e.className = v : e.setAttribute(k, v);
  e.append(...c); return e; };
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u => { let s = ''; for (const x of u) s += String.fromCharCode(x); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u => [...u].map(x => x.toString(16).padStart(2, '0')).join('');
const ITER = 600000, IDLE_MS = 5 * 60e3, CLIP_MS = 20e3;
const hue = str => { let x = 0; for (const c of str || '') x = (x * 31 + c.charCodeAt(0)) % 360; return x; };
const setHue = (el, str) => { el.style.setProperty('--h', hue(str)); return el; };
function toast(msg) { const t = h('div', { class: 'toast', role: 'status' }, msg); document.body.append(t); setTimeout(() => t.remove(), 2300); }
let S = null, idle, editing = null, meta = null;

async function derive(pw, salt, iter) {
  const km = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, km, 512));
  const key = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { key, auth: hex(bits.slice(32)) }; // first half encrypts, second half authenticates
}
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj))));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return b64(out);
}
async function open(key, blob) {
  const u = unb64(blob);
  return JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, key, u.slice(12))));
}
const api = (p, o = {}) => fetch(p, { ...o, headers: { 'content-type': 'application/json', ...(S?.auth ? { authorization: 'Bearer ' + S.auth } : {}), ...o.headers } });

async function boot() {
  const r = await (await fetch('/api/status')).json(); meta = r;
  const setup = !r.initialized;
  $('#pw2').hidden = $('#tok').hidden = !setup; $('#pw2').required = $('#tok').required = setup;
  $('#authBtn').textContent = setup ? 'Create vault' : 'Unlock';
  $('#authMsg').textContent = setup ? 'First run: choose a strong master password (12+ chars). It cannot be recovered.' : 'Enter your master password.';
}
$('#authForm').addEventListener('submit', async e => {
  e.preventDefault(); $('#err').textContent = ''; $('#authBtn').disabled = true;
  try {
    const pw = $('#pw').value;
    if (!meta.initialized) {
      if (pw !== $('#pw2').value) throw new Error('Passwords do not match');
      const salt = crypto.getRandomValues(new Uint8Array(16)), d = await derive(pw, salt, ITER);
      const r = await fetch('/api/setup', { method: 'POST', headers: { 'content-type': 'application/json', 'x-setup-token': $('#tok').value },
        body: JSON.stringify({ salt: b64(salt), iter: ITER, authKey: d.auth, blob: await seal(d.key, { entries: [] }) }) });
      if (!r.ok) throw new Error((await r.json()).error || 'Setup failed');
      meta = { initialized: true, salt: b64(salt), iter: ITER };
    }
    const d = await derive(pw, unb64(meta.salt), meta.iter);
    S = { key: d.key, auth: d.auth, rev: 0, vault: { entries: [] }, cat: 'All', q: '' };
    const r = await api('/api/vault');
    if (!r.ok) { S = null; throw new Error({ 401: 'Invalid master password', 429: 'Too many attempts. Try again in 15 minutes.' }[r.status] || `Server error (${r.status}) - this is not a password problem.`); }
    const j = await r.json(); S.rev = j.rev;
    try { S.vault = await open(S.key, j.blob); } catch { S = null; throw new Error('Vault could not be decrypted'); }
    ['#pw', '#pw2', '#tok'].forEach(s => $(s).value = '');
    $('#auth').hidden = true; $('#app').hidden = false; render(); touch();
  } catch (x) { $('#err').textContent = x.message; } finally { $('#authBtn').disabled = false; }
});

function lock() { S = null; editing = null; clearTimeout(idle); $('#dlg').open && $('#dlg').close();
  $('#list').replaceChildren(); $('#app').hidden = true; $('#auth').hidden = false; boot(); }
function touch() { clearTimeout(idle); if (S) idle = setTimeout(lock, IDLE_MS); }
['click', 'keydown', 'mousemove', 'touchstart'].forEach(ev => addEventListener(ev, touch, { passive: true }));
$('#lock').onclick = lock;
const sw = $('#themeSw'); sw.checked = document.documentElement.dataset.theme === 'dark';
sw.onchange = () => { const t = sw.checked ? 'dark' : 'light'; document.documentElement.dataset.theme = t; try { localStorage.setItem('theme', t); } catch {} };

async function save() {
  const r = await api('/api/vault', { method: 'PUT', body: JSON.stringify({ rev: S.rev, blob: await seal(S.key, S.vault) }) });
  if (r.status === 409) { alert('Vault changed elsewhere. Please unlock again.'); lock(); return false; }
  if (!r.ok) { alert('Save failed'); return false; }
  S.rev = (await r.json()).rev; return true;
}
async function copy(t) { await navigator.clipboard.writeText(t); setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), CLIP_MS); }

function render() {
  const E = S.vault.entries, cats = {};
  E.forEach(e => { const c = e.category || 'Uncategorized'; cats[c] = (cats[c] || 0) + 1; });
  const nav = $('#cats'); nav.replaceChildren(...['All', ...Object.keys(cats).sort()].map(c =>
    h('button', { class: S.cat === c ? 'on' : '', onclick: () => { S.cat = c; render(); } },
      setHue(h('span', { class: 'dot' }), c), h('span', { class: 'name' }, c), h('span', { class: 'count' }, String(c === 'All' ? E.length : cats[c])))));
  const q = S.q.toLowerCase();
  const rows = E.filter(e => (S.cat === 'All' || (e.category || 'Uncategorized') === S.cat) &&
    (!q || [e.title, e.username, e.notes, e.category, ...(e.fields || []).map(f => f.name)].some(v => (v || '').toLowerCase().includes(q)))).sort((a, b) => a.title.localeCompare(b.title));
  $('#list').replaceChildren(...(rows.length ? rows.map(item) : [h('div', { class: 'empty' }, E.length ? 'No matches found.' : 'Your vault is empty. Add your first entry.')]));
}
const MASK = '\u2022'.repeat(10);
function item(e, i) {
  const card = setHue(h('div', { class: 'item', role: 'button', tabindex: '0', 'aria-label': 'Open ' + e.title, onclick: () => view(e),
    onkeydown: ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); view(e); } } }), e.title);
  card.style.setProperty('--i', Math.min(i, 12));
  card.append(h('div', { class: 'avatar' }, (e.title || '?').trim().charAt(0).toUpperCase()),
    h('div', {}, h('b', {}, e.title), e.category ? setHue(h('span', { class: 'tag' }, e.category), e.category) : ''),
    h('div', { class: 'sub' }, e.username || '\u2014'), h('span', { class: 'chev', 'aria-hidden': 'true' }, '\u203a'));
  return card;
}
// Read-only modal with all details; secrets are masked until revealed.
function vrow(label, value, secret) {
  const val = h('span', {}, secret && value ? MASK : value || '\u2014'); let shown = false;
  const right = [val];
  if (secret && value) {
    right.push(h('span', { class: 'row' },
      h('button', { type: 'button', class: 'ghost sm', onclick: ev => { shown = !shown; val.textContent = shown ? value : MASK; ev.target.textContent = shown ? 'Hide' : 'Show'; } }, 'Show'),
      h('button', { type: 'button', class: 'ghost sm', onclick: ev => { copy(value); toast('Copied \u2014 clipboard clears in 20s'); ev.target.textContent = 'Copied'; setTimeout(() => ev.target.textContent = 'Copy', 1500); } }, 'Copy')));
  }
  return h('div', { class: 'vrow' }, h('span', { class: 'k' }, label), h('div', { class: 'val' }, ...right));
}
function view(e) {
  $('#vtitle').textContent = e.title;
  // Order: username, password, custom fields, category, notes. Empty fields are skipped.
  const rows = [['Username / email', e.username], ['Password', e.password, true], ...(e.fields || []).map(f => [f.name, f.value, true]), ['Category', e.category], ['Notes', e.notes]]
    .filter(([, v]) => v && String(v).trim()).map(([l, v, sec]) => vrow(l, v, sec));
  $('#vbody').replaceChildren(...(rows.length ? rows : [h('p', { class: 'muted' }, 'No additional details saved.')]));
  $('#vedit').onclick = () => { $('#vdlg').close(); edit(e); };
  $('#vdlg').showModal();
}
$('#vclose').onclick = () => $('#vdlg').close();
$('#q').oninput = ev => { S.q = ev.target.value; render(); };
$('#add').onclick = () => edit(null);
function edit(e) {
  editing = e; $('#dtitle').textContent = e ? 'Edit entry' : 'New entry'; $('#del').hidden = !e;
  [['title', 'title'], ['user', 'username'], ['pass', 'password'], ['notes', 'notes']].forEach(([f, k]) => $('#f_' + f).value = e?.[k] || '');
  fillCats(e?.category || ''); renderFields(e?.fields || []); $('#f_pass').type = 'password'; $('#eye').textContent = 'Show'; $('#dlg').showModal();
}
// Category dropdown: existing categories, "None", or create a new one.
function fillCats(cur) {
  const names = [...new Set(S.vault.entries.map(x => x.category).filter(Boolean))].sort(), sel = $('#f_catsel');
  const opts = [h('option', { value: '' }, 'No category'), ...names.map(c => h('option', { value: c }, c)), h('option', { value: NEWCAT }, '+ New category\u2026')];
  sel.replaceChildren(...opts);
  sel.value = names.includes(cur) ? cur : ''; // category is optional: defaults to none
  $('#f_cat').value = ''; syncCat();
}
const NEWCAT = '__new__';
// Custom secret fields (e.g. PIN): user names the field and enters the value.
function fieldRow(f = { name: '', value: '' }) {
  const v = h('input', { class: 'cfv', type: 'password', placeholder: 'Value', maxlength: '500', value: f.value });
  const row = h('div', { class: 'row cf' }, h('input', { class: 'cfn', placeholder: 'Field name (e.g. PIN)', maxlength: '40', value: f.name }), v,
    h('button', { type: 'button', class: 'ghost sm', onclick: ev => { v.type = v.type === 'password' ? 'text' : 'password'; ev.target.textContent = v.type === 'password' ? 'Show' : 'Hide'; } }, 'Show'),
    h('button', { type: 'button', class: 'ghost sm', 'aria-label': 'Remove field', onclick: () => row.remove() }, '\u2715'));
  return row;
}
const renderFields = arr => $('#cf').replaceChildren(...arr.map(fieldRow));
$('#addcf').onclick = () => { const r = fieldRow(); $('#cf').append(r); r.querySelector('.cfn').focus(); };
const syncCat = () => { $('#f_cat').hidden = $('#f_catsel').value !== NEWCAT; };
$('#f_catsel').onchange = () => { syncCat(); if (!$('#f_cat').hidden) $('#f_cat').focus(); };
$('#eye').onclick = () => { const p = $('#f_pass'); p.type = p.type === 'password' ? 'text' : 'password'; $('#eye').textContent = p.type === 'password' ? 'Show' : 'Hide'; };
$('#cancel').onclick = () => $('#dlg').close();
$('#gen').onclick = () => { const cs = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+', lim = 256 - 256 % cs.length; let o = '';
  while (o.length < 24) for (const x of crypto.getRandomValues(new Uint8Array(32))) if (x < lim && o.length < 24) o += cs[x % cs.length];
  $('#f_pass').value = o; $('#f_pass').type = 'text'; $('#eye').textContent = 'Hide'; };
$('#form').addEventListener('submit', async ev => {
  ev.preventDefault(); const v = f => $('#f_' + f).value.trim();
  const rec = { id: editing?.id || crypto.randomUUID(), title: v('title'), username: v('user'), password: $('#f_pass').value, fields: [...$('#cf').children].map(r => ({ name: r.querySelector('.cfn').value.trim(), value: r.querySelector('.cfv').value })).filter(f => f.name || f.value).map(f => ({ ...f, name: f.name || 'Custom' })),
    category: $('#f_catsel').value === NEWCAT ? v('cat') : $('#f_catsel').value, notes: $('#f_notes').value, updated: Date.now() };
  const prev = structuredClone(S.vault);
  editing ? Object.assign(editing, rec) : S.vault.entries.push(rec);
  const ok = await save(); if (!ok && S) S.vault = prev; if (ok) toast('Saved \u2713'); $('#dlg').close(); if (S) render();
});
$('#del').onclick = async () => { if (!confirm('Delete this entry permanently?')) return; const prev = structuredClone(S.vault);
  S.vault.entries = S.vault.entries.filter(e => e.id !== editing.id); const ok = await save(); if (!ok && S) S.vault = prev; if (ok) toast('Entry deleted'); $('#dlg').close(); if (S) render(); };
boot();
