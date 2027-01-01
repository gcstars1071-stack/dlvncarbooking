// Booking changes → portal → Zalo. Telegram is untouched.
// This app only says what happened and the values; the portal owns the wording and who receives it.
//
// env: PORTAL_URL  https://port.dlhienergy.com.vn
//      NOTIFY_KEY  same value as NOTIFY_KEY_CAR on the portal (32+ characters). Either one missing → off.
import fs from 'node:fs';

const STALE_MS = 24 * 3600_000;
const TOPIC = { pending: 'new', confirmed: 'confirmed', rejected: 'rejected', cancelled: 'cancelled' };
const BY = { confirmed: 'confirmedBy', rejected: 'rejectedBy', cancelled: 'cancelledBy' };

const same = (s) => ({ ko: s, vi: s, en: s });
const list = (v) => (Array.isArray(v) ? v : []);
// same wording as legPlain() in public/index.html
const leg = (d) => {
  const stops = [d.from, d.to, ...list(d.extraTos).map((x) => x?.to)].filter(Boolean);
  const note = stops.length ? d.detail : d.note;
  return (stops.length ? stops.join(' → ') : d.place || '') + (note ? ` (${note})` : '');
};
function vehicle(r, vehicles) {
  if (r.transportMode === 'xanh') return same('Xanh SM');
  if (r.transportMode === 'rent') return { ko: '렌트 차량', vi: 'Xe thuê', en: 'Rented' };
  const v = r.vehicleId && r.vehicleId !== 'REQUEST' && list(vehicles).find((x) => x.id === r.vehicleId);
  return v ? same(v.name) : { ko: '배정 전', vi: 'Chưa phân xe', en: 'Not assigned yet' };
}

/** What changed between two datasets, as portal messages. actor is used when the record does not say who did it. */
export function changes(before, after, { version, actor = '', appUrl, now = Date.now() }) {
  const old = new Map(list(before.reservations).map((r) => [r.id, r.status]));
  const today = new Date(now + 7 * 3600_000).toISOString().slice(0, 10);   // Vietnam
  return list(after.reservations).filter((r) => r && Object.hasOwn(TOPIC, String(r.status)) && r.status !== old.get(r.id)
    && !(r.status === 'pending' && old.has(r.id))                          // put back to pending is not a new booking
    && /^\d{4}-\d{2}-\d{2}$/.test(r.date) && r.date >= today)              // tidying up past days is not news
    .map((r) => {
      const [y, m, d] = r.date.split('-');
      return { id: `${version}-${r.id}`.slice(0, 100), topic: `car.${r.kind === 'truck' ? 'truck_' : ''}${TOPIC[r.status]}`, data: {
        no: r.no || '?', date: { ko: r.date, vi: `${d}/${m}/${y}`, en: `${d}/${m}/${y}` },
        time: [r.startTime, r.endTime].filter(Boolean).join('–'), user: r.userName, dept: r.department,
        vehicle: vehicle(r, after.vehicles), trip: list(r.destinations).map(leg).filter(Boolean).join(', '),
        passengers: list(r.passengers).filter(Boolean).join(', '), project: r.projectNo, delivery: r.deliveryNote,
        by: BY[r.status] && (r[BY[r.status]] || actor), link: `${appUrl}/#d=${r.date}` } };
    });
}

/** Keeps unsent messages in a file so a portal restart or our own redeploy loses nothing. */
export function makeOutbox({ file, url, key, send = fetch }) {
  if (!url || !key) { console.log('[portal] notifications off (PORTAL_URL / NOTIFY_KEY not set)'); return { add() {}, flush: async () => {} }; }
  let box = [];
  try { box = list(JSON.parse(fs.readFileSync(file, 'utf8'))); } catch {}
  const save = () => { fs.writeFileSync(file + '.tmp', JSON.stringify(box)); fs.renameSync(file + '.tmp', file); };
  let busy = false;
  async function flush() {
    if (busy || !box.length) return;
    busy = true;
    try {
      while (box.length) {
        const m = box[0];
        if (Date.now() - m.at < STALE_MS) {
          const r = await send(new URL('/api/notify', url), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` }, body: JSON.stringify(m.body) });
          if (!r.ok && r.status !== 400) throw new Error(`portal ${r.status}`);
          if (!r.ok) console.error('[portal] rejected, dropping', m.body.topic, (await r.json().catch(() => ({}))).error);
        }
        box.shift(); save();
      }
    } catch (e) { console.warn('[portal]', e.message); }      // stays in the box for the next round
    finally { busy = false; }
  }
  console.log('[portal] notifications on');
  return {
    /** never throws: a booking must be saved even when notifying fails */
    add(bodies) {
      if (!bodies.length) return;
      try { box.push(...bodies.map((body) => ({ at: Date.now(), body }))); save(); } catch (e) { console.warn('[portal]', e.message); }
      flush();
    },
    flush,
  };
}
