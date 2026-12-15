'use strict';
// Roblox connections backend. API keys and OAuth tokens never leave this process:
// they are AES-256-GCM encrypted at rest, never sent to the browser, never logged.
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const ADMIN_TOKEN = process.env.APP_ADMIN_TOKEN || '';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data', 'connections.enc.json');
const ROBLOX = 'https://apis.roblox.com';
const OAUTH = {
  id: process.env.ROBLOX_OAUTH_CLIENT_ID || '',
  secret: process.env.ROBLOX_OAUTH_CLIENT_SECRET || '',
  redirect: process.env.ROBLOX_OAUTH_REDIRECT_URI || '',
};

// ---------- secure storage ----------
let MASTER_KEY = null;
let storageProblem = null;
try {
  const k = Buffer.from(process.env.APP_ENCRYPTION_KEY || '', 'base64');
  if (k.length !== 32) throw new Error('APP_ENCRYPTION_KEY must be 32 random bytes, base64-encoded (run: npm run keygen).');
  MASTER_KEY = k;
} catch (e) { storageProblem = e.message; }

function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, iv);
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return { iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64') };
}
function decrypt(o) {
  const d = crypto.createDecipheriv('aes-256-gcm', MASTER_KEY, Buffer.from(o.iv, 'base64'));
  d.setAuthTag(Buffer.from(o.tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(o.ct, 'base64')), d.final()]).toString('utf8');
}
function readStore() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch { return {}; }
}
function writeStore(obj) {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true, mode: 0o700 });
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}
function requireStorage() {
  if (!MASTER_KEY) throw httpErr(503, 'STORAGE_UNAVAILABLE', `Secure storage is unavailable: ${storageProblem} Keys will not be saved until this is fixed.`);
}
function getApiKey() {
  if (!MASTER_KEY) return null;
  const rec = readStore().apiKey;
  if (!rec) return null;
  try { return decrypt(rec.enc); } catch { return null; } // wrong master key / tampered file
}

// ---------- helpers ----------
function httpErr(status, code, message, extra) { return Object.assign(new Error(message), { status, code, extra }); }
const mask = (k) => '••••••••' + k.slice(-4);
const logSafe = (s) => String(s).replace(/[A-Za-z0-9+/=_-]{24,}/g, '[redacted]');
const idOk = (s) => /^\d{1,20}$/.test(s);
const wrap = (fn) => (req, res) => fn(req, res).catch((e) => {
  const status = e.status || 500;
  if (status >= 500) console.error('error:', logSafe(e.message));
  res.status(status).json({ ok: false, code: e.code || 'INTERNAL', message: status >= 500 && !e.code ? 'Unexpected server error.' : e.message, ...(e.extra || {}) });
});

// What each feature needs, per Roblox Open Cloud docs (https://create.roblox.com/docs/cloud).
const NEEDS = {
  universe:    ['universe:read'],
  place:       ['universe.place:read'],
  dsList:      ['universe-datastores.control:list'],
  dsEntries:   ['universe-datastores.objects:list'],
  dsRead:      ['universe-datastores.objects:read'],
  publishMsg:  ['universe-messaging-service:publish'],
};
const PERMISSIONS = [
  { feature: 'Experience (universe) info', endpoint: 'GET /cloud/v2/universes/{id}', scopes: NEEDS.universe },
  { feature: 'Place info', endpoint: 'GET /cloud/v2/universes/{id}/places/{placeId}', scopes: NEEDS.place },
  { feature: 'List data stores', endpoint: 'GET /cloud/v2/universes/{id}/data-stores', scopes: NEEDS.dsList },
  { feature: 'List data store entries', endpoint: 'GET …/data-stores/{store}/entries', scopes: NEEDS.dsEntries },
  { feature: 'Read a data store entry', endpoint: 'GET …/data-stores/{store}/entries/{entry}', scopes: NEEDS.dsRead },
  { feature: 'Publish a MessagingService message', endpoint: 'POST /cloud/v2/universes/{id}:publishMessage', scopes: NEEDS.publishMsg },
];
const UNAVAILABLE = [
  'Roblox Studio engine access or editing a live place from outside Roblox',
  'Voice chat',
  'Arbitrary account features (friends, purchases, settings, messages)',
  'Unrestricted publishing: an API key can only do what its scopes and chosen experiences allow',
  'Acting as a logged-in user: that needs Roblox Account Authorization (OAuth), not an API key',
];

// ---------- Roblox calls (backend only) ----------
async function rawFetch(url, opts = {}) {
  let res;
  try { res = await fetch(url, { ...opts, signal: AbortSignal.timeout(15000) }); }
  catch { throw httpErr(502, 'NETWORK', 'Could not reach Roblox (network error or timeout). Check this server\'s internet access.'); }
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { /* non-JSON body */ }
  return { res, json, text };
}
function mapRobloxError(res, json, text) {
  const detail = (json && (json.message || json.error || json.code)) || text.slice(0, 200);
  const s = res.status;
  if (s === 401) return httpErr(401, 'INVALID_CREDENTIALS', 'Roblox rejected the key: it is invalid, expired, disabled, or not allowed from this server\'s IP address.', { robloxStatus: s, robloxDetail: detail });
  if (s === 403) return httpErr(403, 'PERMISSION_DENIED', 'The key is valid but is not permitted to do this (missing scope, or the experience is not selected for this key).', { robloxStatus: s, robloxDetail: detail });
  if (s === 404) return httpErr(404, 'NOT_FOUND', 'Roblox could not find that resource. Check the universe/place/data store ID.', { robloxStatus: s, robloxDetail: detail });
  if (s === 429) return httpErr(429, 'RATE_LIMITED', 'Roblox rate limit hit. Wait and try again.', { robloxStatus: s });
  return httpErr(502, 'ROBLOX_ERROR', `Roblox returned HTTP ${s}.`, { robloxStatus: s, robloxDetail: detail });
}

let introCache = null; // { at, info } — cleared whenever the key changes
async function introspect(key, { fresh = false } = {}) {
  if (!fresh && introCache && Date.now() - introCache.at < 60000) return introCache.info;
  const { res, json, text } = await rawFetch(`${ROBLOX}/api-keys/v1/introspect`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ apiKey: key }),
  });
  if (!res.ok) throw mapRobloxError(res, json, text);
  introCache = { at: Date.now(), info: json || {} };
  return introCache.info;
}
async function requireScopes(required) {
  const key = getApiKey();
  if (!key) throw httpErr(400, 'NO_KEY', 'No Open Cloud API key is configured.');
  const info = await introspect(key);
  const granted = new Set();
  for (const s of info.scopes || []) for (const op of s.operations || []) granted.add(`${s.name}:${op}`);
  const missing = required.filter((r) => !granted.has(r));
  if (missing.length) throw httpErr(403, 'MISSING_SCOPES', `This key is missing required permission(s): ${missing.join(', ')}. Add them in the Creator Dashboard.`, { missing });
}
async function cloud(method, p, body) {
  const key = getApiKey();
  if (!key) throw httpErr(400, 'NO_KEY', 'No Open Cloud API key is configured.');
  const { res, json, text } = await rawFetch(ROBLOX + p, {
    method, headers: { 'x-api-key': key, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw mapRobloxError(res, json, text);
  return json || {};
}

// ---------- app ----------
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '16kb' }));
app.use((req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
  });
  if (req.path.startsWith('/api/')) res.set('Cache-Control', 'no-store');
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

function auth(req, res, next) {
  const given = Buffer.from((req.get('authorization') || '').replace(/^Bearer /, ''));
  const want = Buffer.from(ADMIN_TOKEN);
  if (given.length === want.length && crypto.timingSafeEqual(given, want)) return next();
  res.status(401).json({ ok: false, code: 'UNAUTHORIZED', message: 'Admin token missing or wrong.' });
}
app.use('/api', auth);

app.get('/api/connections', wrap(async (req, res) => {
  const store = readStore();
  const key = getApiKey();
  res.json({
    storage: { available: !!MASTER_KEY, problem: storageProblem },
    apiKey: { configured: !!key, masked: key ? mask(key) : null, savedAt: store.apiKey?.savedAt || null,
      unreadable: !!store.apiKey && !key },
    oauth: { configurable: !!(OAUTH.id && OAUTH.secret && OAUTH.redirect), connected: !!store.oauth,
      displayName: store.oauth?.displayName || null, connectedAt: store.oauth?.connectedAt || null },
    permissions: PERMISSIONS, unavailable: UNAVAILABLE,
  });
}));

app.put('/api/connections/api-key', wrap(async (req, res) => {
  requireStorage();
  const k = typeof req.body.apiKey === 'string' ? req.body.apiKey.trim() : '';
  if (k.length < 20 || k.length > 4096 || /\s/.test(k)) throw httpErr(400, 'BAD_KEY', 'That does not look like an Open Cloud API key (no spaces, 20+ characters).');
  const store = readStore();
  store.apiKey = { enc: encrypt(k), savedAt: new Date().toISOString() };
  writeStore(store);
  introCache = null;
  res.json({ ok: true, masked: mask(k), message: 'Key saved (encrypted). Run Test connection to confirm it works.' });
}));

app.delete('/api/connections/api-key', wrap(async (req, res) => {
  const store = readStore(); delete store.apiKey; writeStore(store); introCache = null;
  res.json({ ok: true, message: 'Key removed from this app. It still works at Roblox until you delete or rotate it in the Creator Dashboard.' });
}));

app.post('/api/connections/api-key/test', wrap(async (req, res) => {
  const key = getApiKey();
  if (!key) throw httpErr(400, 'NO_KEY', 'No Open Cloud API key is configured.');
  const steps = [];
  const universeId = String(req.body.universeId || '');
  try {
    const info = await introspect(key, { fresh: true });
    steps.push({ step: 'Check key with Roblox', ok: true, detail: `Key "${info.name || 'unnamed'}" accepted.` });
    const scopes = (info.scopes || []).map((s) => `${s.name}: ${(s.operations || []).join(', ')}`);
    const missing = PERMISSIONS.filter((p) => p.scopes.some((sc) => {
      const [n, op] = [sc.slice(0, sc.lastIndexOf(':')), sc.slice(sc.lastIndexOf(':') + 1)];
      return !(info.scopes || []).some((s) => s.name === n && (s.operations || []).includes(op));
    })).map((p) => p.feature);
    steps.push({ step: 'Permissions on this key', ok: true, detail: scopes.length ? scopes.join(' · ') : 'No scopes reported.' });
    if (missing.length) steps.push({ step: 'Features not covered by this key', ok: true, warn: true, detail: missing.join(', ') + ' (only matters if you use them).' });
    if (universeId) {
      if (!idOk(universeId)) throw httpErr(400, 'BAD_ID', 'Universe ID must be a number.');
      await requireScopes(NEEDS.universe);
      const u = await cloud('GET', `/cloud/v2/universes/${universeId}`);
      steps.push({ step: `Read experience ${universeId}`, ok: true, detail: u.displayName || u.path || 'OK' });
    }
    return res.json({ ok: true, steps });
  } catch (e) {
    steps.push({ step: 'Failed', ok: false, detail: e.message, code: e.code });
    return res.status(200).json({ ok: false, steps });
  }
}));

const U = (req) => { if (!idOk(req.params.uid)) throw httpErr(400, 'BAD_ID', 'Universe ID must be a number.'); return req.params.uid; };
const enc = encodeURIComponent;

app.get('/api/roblox/universes/:uid', wrap(async (req, res) => {
  const u = U(req); await requireScopes(NEEDS.universe);
  res.json({ ok: true, data: await cloud('GET', `/cloud/v2/universes/${u}`) });
}));
app.get('/api/roblox/universes/:uid/places/:pid', wrap(async (req, res) => {
  const u = U(req); if (!idOk(req.params.pid)) throw httpErr(400, 'BAD_ID', 'Place ID must be a number.');
  await requireScopes(NEEDS.place);
  res.json({ ok: true, data: await cloud('GET', `/cloud/v2/universes/${u}/places/${req.params.pid}`) });
}));
app.get('/api/roblox/universes/:uid/data-stores', wrap(async (req, res) => {
  const u = U(req); await requireScopes(NEEDS.dsList);
  res.json({ ok: true, data: await cloud('GET', `/cloud/v2/universes/${u}/data-stores?maxPageSize=50`) });
}));
app.get('/api/roblox/universes/:uid/data-stores/:ds/entries', wrap(async (req, res) => {
  const u = U(req); await requireScopes(NEEDS.dsEntries);
  res.json({ ok: true, data: await cloud('GET', `/cloud/v2/universes/${u}/data-stores/${enc(req.params.ds)}/entries?maxPageSize=50`) });
}));
app.get('/api/roblox/universes/:uid/data-stores/:ds/entries/:entry', wrap(async (req, res) => {
  const u = U(req); await requireScopes(NEEDS.dsRead);
  res.json({ ok: true, data: await cloud('GET', `/cloud/v2/universes/${u}/data-stores/${enc(req.params.ds)}/entries/${enc(req.params.entry)}`) });
}));
app.post('/api/roblox/universes/:uid/messages', wrap(async (req, res) => {
  const u = U(req);
  const { topic, message } = req.body || {};
  if (typeof topic !== 'string' || !topic || topic.length > 80) throw httpErr(400, 'BAD_INPUT', 'Topic is required (max 80 characters).');
  if (typeof message !== 'string' || !message || Buffer.byteLength(message) > 1024) throw httpErr(400, 'BAD_INPUT', 'Message is required and must be 1 KB or less.');
  await requireScopes(NEEDS.publishMsg);
  await cloud('POST', `/cloud/v2/universes/${u}:publishMessage`, { topic, message });
  res.json({ ok: true, message: 'Message published. Live servers must be subscribed to this topic to receive it.' });
}));

// ---------- optional: Roblox Account Authorization (OAuth 2.0, PKCE) ----------
// Separate from API keys. Tokens are stored encrypted under "oauth" and are never used as API keys.
const pending = new Map(); // state -> { verifier, at }
app.post('/api/connections/oauth/start', wrap(async (req, res) => {
  requireStorage();
  if (!(OAUTH.id && OAUTH.secret && OAUTH.redirect)) throw httpErr(400, 'OAUTH_NOT_CONFIGURED', 'Set ROBLOX_OAUTH_CLIENT_ID, ROBLOX_OAUTH_CLIENT_SECRET and ROBLOX_OAUTH_REDIRECT_URI first.');
  const state = crypto.randomBytes(16).toString('hex');
  const verifier = crypto.randomBytes(32).toString('base64url');
  pending.set(state, { verifier, at: Date.now() });
  const q = new URLSearchParams({
    client_id: OAUTH.id, redirect_uri: OAUTH.redirect, scope: 'openid profile', response_type: 'code', state,
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
  });
  res.json({ ok: true, url: `${ROBLOX}/oauth/v1/authorize?${q}` });
}));
app.get('/oauth/callback', async (req, res) => { // reached by browser redirect; protected by one-time `state`
  try {
    requireStorage();
    const p = pending.get(String(req.query.state)); pending.delete(String(req.query.state));
    if (!p || Date.now() - p.at > 600000 || !req.query.code) throw new Error('Invalid or expired authorization attempt.');
    const { res: r, json, text } = await rawFetch(`${ROBLOX}/oauth/v1/token`, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'authorization_code', code: String(req.query.code), client_id: OAUTH.id,
        client_secret: OAUTH.secret, redirect_uri: OAUTH.redirect, code_verifier: p.verifier }),
    });
    if (!r.ok || !json?.access_token) throw mapRobloxError(r, json, text);
    let displayName = null;
    try {
      const ui = await rawFetch(`${ROBLOX}/oauth/v1/userinfo`, { headers: { Authorization: `Bearer ${json.access_token}` } });
      displayName = ui.json?.preferred_username || ui.json?.name || null;
    } catch { /* optional */ }
    const store = readStore();
    store.oauth = { enc: encrypt(JSON.stringify({ access_token: json.access_token, refresh_token: json.refresh_token || null })),
      displayName, connectedAt: new Date().toISOString() };
    writeStore(store);
    res.redirect('/?oauth=connected');
  } catch (e) { console.error('oauth error:', logSafe(e.message)); res.redirect('/?oauth=failed'); }
});
app.delete('/api/connections/oauth', wrap(async (req, res) => {
  const store = readStore(); delete store.oauth; writeStore(store);
  res.json({ ok: true, message: 'Removed from this app. To revoke at Roblox, remove the app under your Roblox account\'s authorized apps.' });
}));

// ---------- start ----------
if (ADMIN_TOKEN.length < 16) { console.error('Set APP_ADMIN_TOKEN (16+ characters) before starting.'); process.exit(1); }
if (storageProblem) console.warn('WARNING:', storageProblem, '\nKeys cannot be saved until this is fixed.');
app.listen(PORT, HOST, () => console.log(`Listening on http://${HOST}:${PORT}`));
