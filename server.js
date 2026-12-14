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

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
app.set('trust proxy', true);        // Railway sits behind a proxy (x-forwarded-*)
app.use(express.json({ limit: '256kb' }));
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
app.post('/api/notify', async (req, res) => {
  const { text, recipients = [], replyTo = {}, bot, approveId } = req.body || {};
  const cfg = tgBot(bot);
  if (!cfg.token) return res.json({}); // that bot isn't configured yet → no-op
  if (!text || typeof text !== 'string') return res.status(400).json({ error: 'text required' });

  const ids = new Set();
  cfg.group.split(',').map((s) => s.trim()).filter(Boolean).forEach((x) => ids.add(x));
  (Array.isArray(recipients) ? recipients : []).forEach((x) => { if (x) ids.add(String(x).trim()); });

  // truck bookings get inline Approve/Reject buttons so authorised approvers can act in Telegram
  const markup = (bot === 'truck' && approveId)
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

// ── telegram proxy: recent private senders (for the Alerts tab) ───────────
app.get('/api/tg-updates', async (req, res) => {
  // the truck bot's updates are consumed by the approval poller (below), so
  // getUpdates here would return nothing — serve the poller's seen-buffer instead.
  if (req.query.bot === 'truck') {
    if (!TG.truck.token) return res.json({ result: [], groups: [] });
    return res.json({ result: [...truckSeen.people.values()], groups: [...truckSeen.groups.values()] });
  }
  const cfg = tgBot(req.query.bot);
  if (!cfg.token) return res.json({ result: [], groups: [] });
  try {
    const r = await fetch(`https://api.telegram.org/bot${cfg.token}/getUpdates?_=${Date.now()}`);
    const j = await r.json();
    // only surface chat identities the client needs; never leak the token
    const people = [], groups = [];
    (j.result || []).forEach((u) => {
      const c = (u.message || u.channel_post || {}).chat;
      if (!c) return;
      if (c.type === 'private') people.push({ id: String(c.id), first_name: c.first_name || '', last_name: c.last_name || '', username: c.username || '' });
      else groups.push({ id: String(c.id), title: c.title || '', type: c.type }); // helps find a group/supergroup chat id for setup
    });
    res.json({ result: people, groups });
  } catch (e) {
    res.status(502).json({ error: e.message });
  }
});

// ── app data: read / write the whole dataset ───────────────────────────────
app.get('/api/data', (req, res) => {
  const s = readStore();
  res.json({ version: s.version, data: s.data });
});
app.put('/api/data', (req, res) => {
  const { data, baseVersion } = req.body || {};
  // guard: never persist an empty/uninitialised dataset (would wipe real data)
  if (!data || !Array.isArray(data.accounts) || !data.accounts.length) {
    return res.status(400).json({ error: 'invalid data (no accounts)' });
  }
  const cur = readStore();
  // optimistic concurrency: reject a write built on a stale version
  if (typeof baseVersion === 'number' && baseVersion !== cur.version) {
    return res.status(409).json({ error: 'stale', version: cur.version, data: cur.data });
  }
  const version = writeStore(data);
  res.json({ ok: true, version });
});

app.get('/healthz', (req, res) => {
  let reservations = null, storeVersion = null;
  try { const s = readStore(); reservations = (s.data.reservations||[]).length; storeVersion = s.version; } catch {}
  res.json({ ok: true, sso: SSO_ENABLED, telegram: TG_ENABLED, store: true, reservations, storeVersion, dataDir: DATA_DIR });
});

// ── truck approvals via Telegram ───────────────────────────────────────────
// A single background long-poll consumes the truck bot's updates and handles
// Approve/Reject button taps. Only Telegram user ids registered by an admin
// in data.truckApprovers may act. The same loop records recently-seen chats so
// the Alerts tab can still discover ids (getUpdates can have only one consumer).
const truckSeen = { people: new Map(), groups: new Map() }; // id-discovery buffer (capped)
let truckOffset = 0;

function tgApi(cfg, method, params) {
  return fetch(`https://api.telegram.org/bot${cfg.token}/${method}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(params),
  }).then((r) => r.json()).catch((e) => { console.warn('[tg]', method, e.message); return null; });
}
function cap(map, max = 30) { while (map.size > max) map.delete(map.keys().next().value); }

async function handleTruckCallback(cfg, cq) {
  const ack = (text, alert) => tgApi(cfg, 'answerCallbackQuery', { callback_query_id: cq.id, text: text || '', show_alert: !!alert });
  const m = /^([ar]):(.+)$/.exec(cq.data || '');
  if (!m) return ack();
  const fromId = String((cq.from && cq.from.id) || '');

  // read → validate → mutate → write must stay synchronous (no await between
  // readStore and writeStore) so it can't race the /api/data PUT handler.
  const store = readStore();
  const who = (store.data.truckApprovers || []).find((x) => String(x.id) === fromId);
  if (!who) return ack('권한 없음 / not authorized to approve trucks', true);
  const rsv = (store.data.reservations || []).find((x) => x.id === m[2]);
  if (!rsv) return ack('예약을 찾을 수 없음 / not found', true);
  if (rsv.kind !== 'truck') return ack('트럭 예약이 아님 / not a truck booking', true);
  if (rsv.status !== 'pending') return ack(`이미 처리됨 / already ${rsv.status}`, true);
  if (m[1] === 'a' && rsv.transportMode === 'own' && (!rsv.vehicleId || rsv.vehicleId === 'REQUEST'))
    return ack('먼저 웹에서 차량 배정 필요 / assign a vehicle in the web app first', true);

  rsv.approvals = rsv.approvals || {};
  rsv.decidedAt = Date.now();
  if (m[1] === 'a') { rsv.approvals.fleet = true; rsv.status = 'confirmed'; rsv.confirmedBy = who.name || ''; }
  else { rsv.approvals.fleet = false; rsv.status = 'rejected'; rsv.rejectedBy = who.name || ''; }
  writeStore(store.data);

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

async function pollTruckOnce() {
  const cfg = TG.truck;
  const r = await fetch(`https://api.telegram.org/bot${cfg.token}/getUpdates?timeout=50&offset=${truckOffset}`);
  const j = await r.json();
  for (const u of (j.result || [])) {
    truckOffset = u.update_id + 1;
    const msg = u.message || u.channel_post;
    if (msg && msg.chat) {
      const c = msg.chat;
      if (c.type === 'private') { truckSeen.people.set(String(c.id), { id: String(c.id), first_name: c.first_name || '', last_name: c.last_name || '', username: c.username || '' }); cap(truckSeen.people); }
      else { truckSeen.groups.set(String(c.id), { id: String(c.id), title: c.title || '', type: c.type }); cap(truckSeen.groups); }
    }
    if (u.callback_query) {
      const f = u.callback_query.from; // record the tapper so an admin can register them even from a group tap
      if (f) { truckSeen.people.set(String(f.id), { id: String(f.id), first_name: f.first_name || '', last_name: f.last_name || '', username: f.username || '' }); cap(truckSeen.people); }
      try { await handleTruckCallback(cfg, u.callback_query); } catch (e) { console.warn('[truck cb]', e.message); }
    }
  }
}
async function truckPollLoop() {
  if (!TG.truck.token) return; // not configured → nothing to poll
  for (;;) {
    try { await pollTruckOnce(); }
    catch (e) { console.warn('[truck poll]', e.message); await new Promise((r) => setTimeout(r, 3000)); }
  }
}

// ── periodic reminder: pending truck approvals ────────────────────────────
// Every 2h, post a "Need to approval" list to the truck group. Each line is a
// reply to that booking's original request message, so tapping it jumps there
// (the original still carries its live Approve/Reject buttons).
function pendingTruckReminder() {
  const cfg = TG.truck;
  if (!cfg.token || !cfg.group) return;
  const groups = cfg.group.split(',').map((s) => s.trim()).filter(Boolean);
  let data;
  try { data = readStore().data; } catch { return; }
  const pend = (data.reservations || []).filter((r) => r.kind === 'truck' && r.status === 'pending');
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
  pendingTruckReminder();
}
setInterval(reminderTick, 60 * 1000); // no-op if truck bot unconfigured

// ── static app ────────────────────────────────────────────────────────────
app.use(express.static(join(__dirname, 'public'), { extensions: ['html'] }));
app.get('*', (req, res) => res.sendFile(join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => {
  console.log(`car-booking listening on :${PORT}  (sso=${SSO_ENABLED}, telegram=${TG_ENABLED}, truckBot=${!!TG.truck.token})`);
  truckPollLoop(); // no-op if the truck bot isn't configured
});
