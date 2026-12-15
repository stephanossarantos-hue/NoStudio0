'use strict';
// The admin token lives only in this variable. API keys are never read back from the server.
let TOKEN = '';
const $ = (id) => document.getElementById(id);
const say = (el, text, kind) => { el.textContent = text; el.className = 'msg' + (kind ? ' ' + kind : ''); };

async function api(method, url, body) {
  const r = await fetch(url, { method, headers: { Authorization: 'Bearer ' + TOKEN, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({ ok: false, message: 'Unexpected response from server.' }));
  if (r.status === 401 && j.code === 'UNAUTHORIZED') { TOKEN = ''; $('app').hidden = true; $('unlock').hidden = false; }
  return j;
}
const busy = (btn, on) => { btn.disabled = on; };

async function load() {
  const s = await api('GET', '/api/connections');
  if (!s.storage) { say($('unlockMsg'), s.message || 'Could not unlock.', 'err'); return false; }
  $('unlock').hidden = true; $('app').hidden = false;
  const b = $('storageBanner');
  b.hidden = s.storage.available;
  if (!s.storage.available) b.textContent = 'Secure key storage is unavailable, so keys cannot be saved. ' + s.storage.problem;
  $('keyStatus').textContent = s.apiKey.unreadable ? 'Saved key cannot be decrypted (wrong APP_ENCRYPTION_KEY?). Replace it.'
    : s.apiKey.configured ? `Configured ${s.apiKey.masked}` : 'Not configured';
  $('removeKey').hidden = !s.apiKey.configured;
  if (!s.apiKey.configured) $('tutorial').open = true; // new users see the how-to straight away
  $('saveKey').disabled = !s.storage.available;
  const tb = document.querySelector('#perms tbody'); tb.replaceChildren();
  for (const p of s.permissions) {
    const tr = tb.insertRow(); tr.insertCell().textContent = p.feature;
    const c = tr.insertCell(); const code = document.createElement('code'); code.textContent = p.scopes.join(', '); c.append(code);
  }
  const ul = $('unavail'); ul.replaceChildren();
  for (const t of s.unavailable) { const li = document.createElement('li'); li.textContent = t; ul.append(li); }
  $('oauthStatus').textContent = s.oauth.connected ? `Connected${s.oauth.displayName ? ' as ' + s.oauth.displayName : ''}` : 'Not connected';
  $('oauthConnect').disabled = !s.oauth.configurable;
  if (!s.oauth.configurable) say($('oauthMsg'), 'Not set up on the server. Register an OAuth app with Roblox and set the ROBLOX_OAUTH_* variables.');
  $('oauthRemove').hidden = !s.oauth.connected;
  return true;
}

$('unlockBtn').onclick = async () => { TOKEN = $('token').value; $('token').value = ''; if (await load()) { const q = new URLSearchParams(location.search).get('oauth'); if (q) say($('oauthMsg'), q === 'connected' ? 'Roblox account authorized.' : 'Authorization failed or was cancelled.', q === 'connected' ? 'ok' : 'err'); } };

$('saveKey').onclick = async () => {
  const input = $('apiKey'); busy($('saveKey'), true);
  const r = await api('PUT', '/api/connections/api-key', { apiKey: input.value });
  input.value = ''; busy($('saveKey'), false);
  say($('keyMsg'), r.message, r.ok ? 'ok' : 'err'); await load();
};
$('removeKey').onclick = async () => {
  if (!confirm('Remove the saved API key from this app?')) return;
  const r = await api('DELETE', '/api/connections/api-key'); say($('keyMsg'), r.message, r.ok ? 'ok' : 'err'); $('testSteps').replaceChildren(); await load();
};
$('testBtn').onclick = async () => {
  busy($('testBtn'), true); say($('keyMsg'), 'Testing…');
  const r = await api('POST', '/api/connections/api-key/test', { universeId: $('testUniverse').value.trim() });
  busy($('testBtn'), false);
  const ol = $('testSteps'); ol.replaceChildren();
  for (const s of r.steps || []) { const li = document.createElement('li'); li.className = s.ok ? (s.warn ? 'warn' : '') : 'bad'; li.textContent = `${s.step}: ${s.detail}`; ol.append(li); }
  say($('keyMsg'), r.ok ? 'Connection works.' : (r.message || 'Connection failed. See the failing step above.'), r.ok ? 'ok' : 'err');
};

const base = () => `/api/roblox/universes/${encodeURIComponent($('uid').value.trim())}`;
const acts = {
  universe: () => api('GET', base()),
  place: () => api('GET', `${base()}/places/${encodeURIComponent($('pid').value.trim())}`),
  stores: () => api('GET', `${base()}/data-stores`),
  entries: () => api('GET', `${base()}/data-stores/${encodeURIComponent($('ds').value.trim())}/entries`),
  read: () => api('GET', `${base()}/data-stores/${encodeURIComponent($('ds').value.trim())}/entries/${encodeURIComponent($('entry').value.trim())}`),
  publish: () => api('POST', `${base()}/messages`, { topic: $('topic').value, message: $('msg').value }),
};
document.querySelectorAll('[data-act]').forEach((b) => b.onclick = async () => {
  busy(b, true); $('out').textContent = 'Working…';
  const r = await acts[b.dataset.act]();
  busy(b, false);
  $('out').textContent = r.ok ? JSON.stringify(r.data ?? { message: r.message }, null, 2) : `${r.code || 'ERROR'}: ${r.message}${r.robloxDetail ? '\nRoblox said: ' + r.robloxDetail : ''}`;
});

$('oauthConnect').onclick = async () => { const r = await api('POST', '/api/connections/oauth/start'); if (r.ok) location.href = r.url; else say($('oauthMsg'), r.message, 'err'); };
$('oauthRemove').onclick = async () => { const r = await api('DELETE', '/api/connections/oauth'); say($('oauthMsg'), r.message, r.ok ? 'ok' : 'err'); await load(); };
