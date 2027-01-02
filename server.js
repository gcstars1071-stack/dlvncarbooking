// ─────────────────────────────────────────────────────────────────────────
// DLHI VINA Vehicle Reservation — backend
//
// Serves the static app (public/index.html) and adds three concerns that
// cannot live safely in the browser:
//   1. SSO consume — verify a short-lived RS256 ticket minted by Task
//      (flowgantt) against its public JWKS, then start a real Car session.
//   2. Session    — an HttpOnly signed cookie, so identity is server-owned.
//   3. Telegram   — proxy sendMessage / getUpdates so the bot token stays in
//      a server env var and never ships to the browser.
//
// Data itself still lives in Firebase Firestore accessed from the browser
// (unchanged in this phase). Env vars are documented in .env.example.
// ─────────────────────────────────────────────────────────────────────────
import express from 'express';
import cookieParser from 'cookie-parser';
import { createRemoteJWKSet, jwtVerify, SignJWT } from 'jose';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import fs from 'node:fs';
import { changes, makeOutbox } from './portal.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
app.set('trust proxy', true);        // Railway sits behind a proxy (x-forwarded-*)
app.use(express.json({ limit: '5mb' }));   // PUT /api/data carries the whole dataset (already ~180 kB)
app.use(cookieParser());

const PORT = process.env.PORT || 8080;

// ── SSO config (from Task's provisional contract) ─────────────────────────
const SSO = {
  jwksUrl:  process.env.SSO_JWKS_URL  || 'https://task.dlhienergy.com.vn/.well-known/jwks.json',
  issuer:   process.env.SSO_ISSUER    || 'flowgantt',
  audience: process.env.SSO_AUDIENCE  || 'car',
};
const SSO_ENABLED = !!SSO.jwksUrl && !SSO.jwksUrl.startsWith('PASTE');
const jwks = SSO_ENABLED ? createRemoteJWKSet(new URL(SSO.jwksUrl)) : null;

// ── session config ────────────────────────────────────────────────────────
const SESSION_SECRET = new TextEncoder().encode(
  process.env.SESSION_SECRET || 'dev-only-insecure-session-secret-change-me'
);
const SESSION_COOKIE = 'car_session';
const SESSION_TTL_SEC = 12 * 60 * 60;   // 12h
const PROD = process.env.NODE_ENV === 'production';
// where the login button goes; the issuer signs the user in and comes back to /api/sso/consume
const LOGIN_URL = process.env.LOGIN_URL || 'https://task.dlhienergy.com.vn/sso/authorize?service=car';

// ── telegram config ───────────────────────────────────────────────────────
const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const TG_GROUP = process.env.TELEGRAM_CHAT_ID || '';   // group id(s), comma separated
const TG_ENABLED = !!TG_TOKEN;
// second bot for truck bookings (separate token + group)
const TG = {
  car:   { token: TG_TOKEN, group: TG_GROUP },
  truck: { token: process.env.TELEGRAM_TRUCK_BOT_TOKEN || '', group: process.env.TELEGRAM_TRUCK_CHAT_ID || '' },
};
const tgBot = (name) => TG[name === 'truck' ? 'truck' : 'car'];
// public app URL for deep links in server-sent Telegram messages (env overrides)
const APP_URL = (process.env.APP_URL || 'https://car.dlhienergy.com.vn').replace(/\/+$/, '');

// ── data store (server-owned JSON on a persistent volume) ──────────────────
// Replaces the old client-writes-Firestore model. The whole app dataset lives
// in one JSON file; every write first snapshots the previous file into backups/
// so no bad/stale write can lose data. Point DATA_DIR at a Railway Volume
// (e.g. /data) so it survives redeploys.
const DATA_DIR = process.env.DATA_DIR || join(__dirname, 'data');
const DATA_FILE = join(DATA_DIR, 'app.json');
const BACKUP_DIR = join(DATA_DIR, 'backups');
const MAX_BACKUPS = 300;

function hashPw(s){ let h=5381; s=String(s); for(let i=0;i<s.length;i++){ h=(((h<<5)+h)^s.charCodeAt(i))>>>0; } return 'h'+h.toString(16); }
function initialData(){
  return { vehicles:[], reservations:[],
    accounts:[{ id:'admin', password:hashPw('admin'), name:'Administrator', isAdmin:true, perms:{} }],
    departments:['AD','PM','PD','QM','others'], telegramRecipients:[] };
}
function ensureDirs(){ fs.mkdirSync(BACKUP_DIR, { recursive:true }); }
function readStore(){
  try { const s = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); if (s && s.data) return { version: s.version||1, data: s.data }; } catch {}
  const init = { version:1, data: initialData() };
  try { ensureDirs(); fs.writeFileSync(DATA_FILE, JSON.stringify(init)); } catch(e){ console.warn('[store] init failed', e.message); }
  return init;
}
function pruneBackups(){ try { const f = fs.readdirSync(BACKUP_DIR).filter(n=>n.startsWith('app-')).sort(); while (f.length > MAX_BACKUPS) fs.unlinkSync(join(BACKUP_DIR, f.shift())); } catch {} }
function writeStore(data){
  ensureDirs();
  const cur = readStore();
  try { fs.writeFileSync(join(BACKUP_DIR, `app-${new Date().toISOString().replace(/[:.]/g,'-')}.json`), JSON.stringify(cur)); pruneBackups(); }
  catch(e){ console.warn('[store] backup failed', e.message); }
  const next = { version: cur.version + 1, data };
  fs.writeFileSync(DATA_FILE, JSON.stringify(next));
  return next.version;
}

// ── booking changes → portal → Zalo (wording and recipients are set on the portal) ──
const outbox = makeOutbox({ file: join(DATA_DIR, 'outbox.json'), url: process.env.PORTAL_URL, key: process.env.NOTIFY_KEY });
function announce(before, after, version, actor) {
  try { outbox.add(changes(before, after, { version, actor, appUrl: APP_URL })); }
  catch (e) { console.warn('[portal]', e.message); }          // the booking is already saved
}

// ── jti replay guard (single instance, 60s tickets → in-memory is enough) ──
const usedJti = new Set();
function rememberJti(jti, expSec) {
  usedJti.add(jti);
  const ttl = Math.max(0, expSec * 1000 - Date.now()) + 5000;
  const h = setTimeout(() => usedJti.delete(jti), ttl);
  h.unref?.();
}

// origin as the public sees it (Railway proxy rewrites host to internal addr)
function publicOrigin(req) {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const host  = req.headers['x-forwarded-host']  || req.headers['host'];
  return `${proto}://${host}`;
}

async function makeSessionCookie(identity) {
  const claims = { name: identity.name || '', username: identity.username || '' };
  // only carry adm when Task sent an explicit boolean — absent stays absent
  if (typeof identity.isAdmin === 'boolean') claims.adm = identity.isAdmin;
  const token = await new SignJWT(claims)
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(identity.sub)
    .setIssuedAt()
    .setExpirationTime(`${SESSION_TTL_SEC}s`)
    .sign(SESSION_SECRET);
  return token;
}

function setSession(res, token) {
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: PROD,
    sameSite: 'lax',
    maxAge: SESSION_TTL_SEC * 1000,
    path: '/',
  });
}

// ── SSO consume: verify ticket → session → redirect home ──────────────────
app.get('/api/sso/consume', async (req, res) => {
  const origin = publicOrigin(req);
  const fail = (why) => {
    console.warn('[sso/consume] failed:', why);
    return res.redirect(`${origin}/?sso=failed`);
  };
  if (!SSO_ENABLED) return fail('SSO not configured');
  const ticket = req.query.ticket;
  if (!ticket || typeof ticket !== 'string') return fail('missing ticket');

  try {
    const { payload } = await jwtVerify(ticket, jwks, {
      issuer: SSO.issuer,
      audience: SSO.audience,
      algorithms: ['RS256'],      // pin — never let the lib auto-detect (alg confusion)
      clockTolerance: 30,         // ±30s skew
    });
    const sub = payload.sub;
    const jti = payload.jti;
    if (!sub || !jti) return fail('missing sub/jti');
    if (usedJti.has(jti)) return fail('ticket already used');
    rememberJti(jti, typeof payload.exp === 'number' ? payload.exp : Date.now() / 1000 + 60);

    const identity = {
      sub: String(sub),
      name: typeof payload.name === 'string' ? payload.name : '',
      username: typeof payload.preferred_username === 'string' ? payload.preferred_username : '',
      // true / false / undefined — undefined means "no change downstream"
      isAdmin: typeof payload.is_admin === 'boolean' ? payload.is_admin : undefined,
    };
    const token = await makeSessionCookie(identity);
    setSession(res, token);
    return res.redirect(`${origin}/`);
  } catch (err) {
    return fail(err.message);
  }
});

// ── login required ────────────────────────────────────────────────────────
// Only an SSO session gets in. The matching Car account is created / synced here
// (not in the browser), so permissions come from the server's copy of the data.
const PERMS = ['seeDetails','calCreate','resvEdit','apprView','apprEdit','truckAppr','vehView','vehEdit','repView'];
const fullPerms = () => Object.fromEntries(PERMS.map((k) => [k, true]));
const minPerms  = () => Object.fromEntries(PERMS.map((k) => [k, k === 'calCreate']));

function accountFor(claims) {   // synchronous: no await between readStore and writeStore
  const { data } = readStore();
  const ssoSubject = `flowgantt:${claims.sub}`;
  let acc = data.accounts.find((a) => a.ssoSubject === ssoSubject);
  // the issuer sends admin as an explicit boolean; anything else means "leave as is"
  const admin = typeof claims.adm === 'boolean' ? claims.adm : undefined;
  if (!acc) {
    acc = { id: 'fg_' + claims.sub, name: claims.name || claims.username || String(claims.sub), department: '', ssoSubject,
      isAdmin: admin === true, perms: admin === true ? fullPerms() : minPerms() };
    data.accounts.push(acc);
    writeStore(data);
  } else if (admin !== undefined && admin !== !!acc.isAdmin) {
    Object.assign(acc, { isAdmin: admin, perms: admin ? fullPerms() : minPerms() });
    writeStore(data);
  }
  return acc;
}
async function requireLogin(req, res, next) {
  res.set('Cache-Control', 'no-store');
  let claims;
  try { claims = (await jwtVerify(req.cookies[SESSION_COOKIE] || '', SESSION_SECRET, { algorithms: ['HS256'] })).payload; }
  catch { return res.status(401).json({ error: 'login required', loginUrl: LOGIN_URL }); }
  try { req.account = accountFor(claims); }
  catch (e) { console.error('[login]', e.message); return res.status(500).json({ error: 'server error' }); }
  next();
}
const requireAdmin = (req, res, next) => (req.account.isAdmin ? next() : res.status(403).json({ error: 'admin only' }));

// what this person may see: no password hashes, and other people's accounts only for admins
function view(s, acc) {
  const accounts = s.data.accounts.filter((a) => acc.isAdmin || a.id === acc.id).map(({ password, ...a }) => a);
  return { version: s.version, me: acc.id, data: { ...s.data, accounts } };
}
// what this person may change. Everything else keeps the stored value, whatever the browser sent.
function accept(cur, sent, acc) {
  if (acc.isAdmin) {
    const old = new Map(cur.accounts.map((a) => [a.id, a]));
    return { ...sent, accounts: sent.accounts.map(({ password, ...a }) =>
      (old.get(a.id)?.password === undefined ? a : { ...a, password: old.get(a.id).password })) };
  }
  return { ...cur, reservations: sent.reservations, ...(acc.perms?.vehEdit && { vehicles: sent.vehicles }) };
}

// ── who am I (client reads this to bridge the cookie into its app state) ──
app.get('/api/me', async (req, res) => {
  const token = req.cookies[SESSION_COOKIE];
  if (!token) return res.json({ user: null });
  try {
    const { payload } = await jwtVerify(token, SESSION_SECRET, { algorithms: ['HS256'] });
    return res.json({
      user: {
        ssoSubject: `flowgantt:${payload.sub}`,
        sub: payload.sub,
        name: payload.name || '',
        username: payload.username || '',
        // true / false / omitted (omitted when Task didn't send the claim)
        isAdmin: typeof payload.adm === 'boolean' ? payload.adm : undefined,
      },
    });
  } catch {
    return res.json({ user: null });
  }
});

app.post('/api/logout', (req, res) => {
  res.clearCookie(SESSION_COOKIE, { path: '/' });
  res.json({ ok: true });
});

// ── telegram proxy: send ──────────────────────────────────────────────────
// body: { text, recipients?: string[], replyTo?: { [chatId]: message_id } }
// returns { [chatId]: message_id } for the chats that accepted the message.
app.post('/api/notify', requireLogin, async (req, res) => {
  const { text, recipients = [], replyTo = {}, bot, approveId } = req.body || {};
  const cfg = tgBot(bot);
  if (!cfg.token) return res.json({}); // that bot isn't configured yet → no-op
  if (!text || typeof text !== 'string') return res.status(400).json({ error: 'text required' });

  const ids = new Set();
  cfg.group.split(',').map((s) => s.trim()).filter(Boolean).forEach((x) => ids.add(x));
  (Array.isArray(recipients) ? recipients : []).forEach((x) => { if (x) ids.add(String(x).trim()); });

  // bookings get inline Approve/Reject buttons so authorised approvers can act in Telegram
  const markup = (approveId)
    ? JSON.stringify({ inline_keyboard: [[
        { text: '✅ Approve', callback_data: 'a:' + approveId },
        { text: '❌ Reject',  callback_data: 'r:' + approveId },
      ]] })
    : '';

  const out = {};
  await Promise.all([...ids].map(async (id) => {
    try {
      const body = new URLSearchParams({ chat_id: id, text, disable_web_page_preview: 'true' });
      if (markup) body.set('reply_markup', markup);
      if (replyTo && replyTo[id]) {
        body.set('reply_to_message_id', String(replyTo[id]));
        body.set('allow_sending_without_reply', 'true');
      }
      const r = await fetch(`https://api.telegram.org/bot${cfg.token}/sendMessage`, { method: 'POST', body });
      const j = await r.json();
      if (j && j.ok && j.result) out[id] = j.result.message_id;
    } catch (e) {
      console.warn('[notify] send failed', id, e.message);
    }
  }));
  res.json(out);
});

// ── telegram proxy: recent senders (for the Alerts tab id discovery) ───────
// Both bots' updates are consumed by their approval pollers, so a getUpdates
// here would return nothing — serve each poller's seen-buffer instead.
app.get('/api/tg-updates', requireLogin, requireAdmin, (req, res) => {
  const kind = req.query.bot === 'truck' ? 'truck' : 'car';
  if (!TG[kind].token) return res.json({ result: [], groups: [] });
  res.json({ result: [...seen[kind].people.values()], groups: [...seen[kind].groups.values()] });
});

// ── app data: read / write the whole dataset ───────────────────────────────
app.get('/api/data', requireLogin, (req, res) => res.json(view(readStore(), req.account)));
app.put('/api/data', requireLogin, (req, res) => {
  const { data, baseVersion } = req.body || {};
  // guard: never persist an empty/uninitialised dataset (would wipe real data)
  if (!data || !Array.isArray(data.accounts) || !data.accounts.length) {
    return res.status(400).json({ error: 'invalid data (no accounts)' });
  }
  if (!Array.isArray(data.reservations) || !Array.isArray(data.vehicles) || typeof baseVersion !== 'number') {
    return res.status(400).json({ error: 'invalid data' });
  }
  const cur = readStore();
  // optimistic concurrency: reject a write built on a stale version
  if (baseVersion !== cur.version) {
    return res.status(409).json({ error: 'stale', ...view(cur, req.account) });
  }
  const next = accept(cur.data, data, req.account);
  const version = writeStore(next);
  announce(cur.data, next, version, req.account.name);
  res.json({ ok: true, version });
});

app.get('/healthz', (req, res) => {
  let reservations = null, storeVersion = null;
  try { const s = readStore(); reservations = (s.data.reservations||[]).length; storeVersion = s.version; } catch {}
  res.json({ ok: true, sso: SSO_ENABLED, telegram: TG_ENABLED, store: true, reservations, storeVersion, dataDir: DATA_DIR });
});

// ── booking approvals via Telegram (both bots) ─────────────────────────────
// A background long-poll per configured bot consumes its updates and handles
// Approve/Reject button taps. Authorised Telegram ids: car → telegramRecipients,
// truck → truckApprovers. Each loop records recently-seen chats so the Alerts
// tab can discover ids (getUpdates allows only one consumer per bot).
const APPROVERS = { car: 'telegramRecipients', truck: 'truckApprovers' };
const seen = { car: { people: new Map(), groups: new Map() }, truck: { people: new Map(), groups: new Map() } };
const offset = { car: 0, truck: 0 };
const kindOf = (r) => (r && r.kind === 'truck' ? 'truck' : 'car');

function tgApi(cfg, method, params) {
  return fetch(`https://api.telegram.org/bot${cfg.token}/${method}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(params),
  }).then((r) => r.json()).catch((e) => { console.warn('[tg]', method, e.message); return null; });
}
function cap(map, max = 30) { while (map.size > max) map.delete(map.keys().next().value); }

async function handleCallback(kind, cfg, cq) {
  const ack = (text, alert) => tgApi(cfg, 'answerCallbackQuery', { callback_query_id: cq.id, text: text || '', show_alert: !!alert });
  const m = /^([ar]):(.+)$/.exec(cq.data || '');
  if (!m) return ack();
  const fromId = String((cq.from && cq.from.id) || '');

  // read → validate → mutate → write must stay synchronous (no await between
  // readStore and writeStore) so it can't race the /api/data PUT handler.
  const store = readStore();
  const who = (store.data[APPROVERS[kind]] || []).find((x) => String(x.id) === fromId);
  if (!who) return ack('권한 없음 / not authorized', true);
  const rsv = (store.data.reservations || []).find((x) => x.id === m[2]);
  const was = { reservations: [{ ...rsv }] };
  if (!rsv) return ack('예약을 찾을 수 없음 / not found', true);
  if (kindOf(rsv) !== kind) return ack('이 봇의 예약이 아님 / wrong bot', true);
  if (rsv.status !== 'pending') return ack(`이미 처리됨 / already ${rsv.status}`, true);
  if (m[1] === 'a' && rsv.transportMode === 'own' && (!rsv.vehicleId || rsv.vehicleId === 'REQUEST'))
    return ack('먼저 웹에서 차량 배정 필요 / assign a vehicle in the web app first', true);

  rsv.approvals = rsv.approvals || {};
  rsv.decidedAt = Date.now();
  if (m[1] === 'a') { rsv.approvals.fleet = true; rsv.status = 'confirmed'; rsv.confirmedBy = who.name || ''; }
  else { rsv.approvals.fleet = false; rsv.status = 'rejected'; rsv.rejectedBy = who.name || ''; }
  const version = writeStore(store.data);
  announce(was, { ...store.data, reservations: [rsv] }, version, who.name);

  await ack(m[1] === 'a' ? '✅ Confirmed' : '❌ Rejected');
  const msg = cq.message;
  if (msg) {
    const tail = rsv.status === 'confirmed' ? `\n\n✅ Confirmed by ${who.name || ''}` : `\n\n❌ Rejected by ${who.name || ''}`;
    // editMessageText with no reply_markup also clears the inline buttons (no re-taps)
    await tgApi(cfg, 'editMessageText', { chat_id: msg.chat.id, message_id: msg.message_id, text: (msg.text || '') + tail, disable_web_page_preview: true });
    // also post the familiar confirm/reject notice as a reply, like the web flow
    await tgApi(cfg, 'sendMessage', {
      chat_id: msg.chat.id, reply_to_message_id: msg.message_id, allow_sending_without_reply: true,
      text: decisionText(msg.text || '', who, rsv), disable_web_page_preview: true,
    });
  }
}
// rebuild a confirm/reject notice from the original booking text
function decisionText(origText, who, rsv) {
  const ok = rsv.status === 'confirmed';
  const lines = String(origText).split('\n').filter((l) => l && !/^•\s*Status:/i.test(l));
  const no = /\[(.*?)\]\s*$/.exec(lines[0] || '');
  lines[0] = (ok ? '✅ Confirmed schedule / 배차 확정' : '❌ Rejected / 배차 거절') + (no ? ' [' + no[1] + ']' : '');
  lines.push('• Status: ' + (ok ? 'Confirmed' : 'Rejected') + (who.name ? ' - ' + who.name : ''));
  if (APP_URL) lines.push('• Open: ' + APP_URL + '/#d=' + rsv.date);
  return lines.join('\n');
}

async function pollOnce(kind) {
  const cfg = TG[kind];
  const r = await fetch(`https://api.telegram.org/bot${cfg.token}/getUpdates?timeout=50&offset=${offset[kind]}`);
  const j = await r.json();
  const S = seen[kind];
  for (const u of (j.result || [])) {
    offset[kind] = u.update_id + 1;
    const msg = u.message || u.channel_post;
    if (msg && msg.chat) {
      const c = msg.chat;
      if (c.type === 'private') { S.people.set(String(c.id), { id: String(c.id), first_name: c.first_name || '', last_name: c.last_name || '', username: c.username || '' }); cap(S.people); }
      else { S.groups.set(String(c.id), { id: String(c.id), title: c.title || '', type: c.type }); cap(S.groups); }
    }
    if (u.callback_query) {
      const f = u.callback_query.from; // record the tapper so an admin can register them even from a group tap
      if (f) { S.people.set(String(f.id), { id: String(f.id), first_name: f.first_name || '', last_name: f.last_name || '', username: f.username || '' }); cap(S.people); }
      try { await handleCallback(kind, cfg, u.callback_query); } catch (e) { console.warn('[cb]', kind, e.message); }
    }
  }
}
async function pollLoop(kind) {
  if (!TG[kind].token) return; // not configured → nothing to poll
  for (;;) {
    try { await pollOnce(kind); }
    catch (e) { console.warn('[poll]', kind, e.message); await new Promise((r) => setTimeout(r, 3000)); }
  }
}

// ── periodic reminder: pending approvals (both bots) ───────────────────────
// Every even hour, post a "Need to approval" list to the bot's group. Each line
// replies to that booking's original request message, so tapping it jumps there
// (the original still carries its live Approve/Reject buttons).
function pendingReminder(kind) {
  const cfg = TG[kind];
  if (!cfg.token || !cfg.group) return;
  const groups = cfg.group.split(',').map((s) => s.trim()).filter(Boolean);
  let data;
  try { data = readStore().data; } catch { return; }
  const pend = (data.reservations || []).filter((r) => kindOf(r) === kind && r.status === 'pending');
  if (!pend.length) return;
  for (const gid of groups) {
    tgApi(cfg, 'sendMessage', { chat_id: gid, text: `⏳ Need to approval / 승인 대기 — ${pend.length}`, disable_web_page_preview: true });
    for (const r of pend) {
      tgApi(cfg, 'sendMessage', {
        chat_id: gid,
        text: `• [${r.no || '?'}] ${r.date} ${r.startTime || ''}–${r.endTime || ''}`,
        reply_to_message_id: (r.tgMsgIds && r.tgMsgIds[gid]) || undefined,
        allow_sending_without_reply: true, disable_web_page_preview: true,
      });
    }
  }
}
// fire once per even hour, 08:00–18:00 Vietnam time (UTC+7, no DST)
let lastReminderSlot = '';
function reminderTick() {
  const vn = new Date(Date.now() + 7 * 3600 * 1000);
  const h = vn.getUTCHours();
  if (h % 2 !== 0 || h < 8 || h > 18) return;
  const slot = vn.toISOString().slice(0, 13); // YYYY-MM-DDTHH → one fire per hour
  if (slot === lastReminderSlot) return;
  lastReminderSlot = slot;
  pendingReminder('car'); pendingReminder('truck');
}
setInterval(reminderTick, 60 * 1000); // no-op if neither bot is configured

// ── static app ────────────────────────────────────────────────────────────
app.use(express.static(join(__dirname, 'public'), { extensions: ['html'] }));
app.get('*', (req, res) => res.sendFile(join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => {
  console.log(`car-booking listening on :${PORT}  (sso=${SSO_ENABLED}, telegram=${TG_ENABLED}, truckBot=${!!TG.truck.token})`);
  outbox.flush(); setInterval(outbox.flush, 30_000).unref();
  pollLoop('car'); pollLoop('truck'); // each no-op if that bot isn't configured
});
