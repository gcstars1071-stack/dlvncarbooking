// run: node portal.selftest.js
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { changes, makeOutbox } from './portal.js';

const now = Date.parse('2027-01-14T20:00:00Z');               // already the 15th in Vietnam
const R = (id, status, x) => ({ id, status, no: 'N' + id, date: '2027-01-15', startTime: '08:00', endTime: '09:00', userName: 'Lan', transportMode: 'own', vehicleId: 'v1', ...x });
const run = (a, b, x) => changes({ reservations: a }, { reservations: b, vehicles: [{ id: 'v1', name: 'Kia' }] }, { version: 7, actor: 'Boss', appUrl: 'https://car', now, ...x });

// every status change is one message; nothing for edits, deletes, old days or records put back to pending
assert.deepEqual(run([R('1', 'pending')], [R('1', 'pending', { startTime: '10:00' })]), []);
assert.deepEqual(run([R('1', 'pending')], []), []);
assert.deepEqual(run([R('1', 'confirmed')], [R('1', 'pending')]), []);
assert.deepEqual(run([], [R('1', 'pending', { date: '2027-01-14' }), { id: 'x', status: 'pending' }, R('y', 'constructor'), null].filter((x) => x !== null)), []);
assert.deepEqual(run([R('2', 'pending'), R('3', 'pending'), R('4', 'confirmed')],
  [R('1', 'pending'), R('2', 'confirmed', { kind: 'truck' }), R('3', 'rejected'), R('4', 'cancelled')]).map((m) => m.topic),
['car.new', 'car.truck_confirmed', 'car.rejected', 'car.cancelled']);

// values, in each language where they differ; the record's own name wins over the actor
const [c] = run([R('1', 'pending')], [R('1', 'confirmed', { confirmedBy: 'Minh', passengers: ['A', ''], destinations: [{ from: 'X', to: 'Y', extraTos: [{ to: 'Z' }], detail: 'gate 2' }, { place: 'Old', note: 'n' }] })]);
assert.equal(c.id, '7-1');
assert.deepEqual([c.data.no, c.data.date.vi, c.data.time, c.data.vehicle.ko, c.data.trip, c.data.passengers, c.data.by, c.data.link],
  ['N1', '15/01/2027', '08:00–09:00', 'Kia', 'X → Y → Z (gate 2), Old (n)', 'A', 'Minh', 'https://car/#d=2027-01-15']);
assert.equal(run([R('1', 'pending')], [R('1', 'rejected')])[0].data.by, 'Boss');
assert.equal(run([], [R('1', 'pending')])[0].data.by, undefined);
assert.equal(run([], [R('1', 'pending', { vehicleId: 'REQUEST' })])[0].data.vehicle.vi, 'Chưa phân xe');

// outbox: keeps what the portal did not take, across restarts; drops what it refuses or what is a day old
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'outbox-')), file = path.join(dir, 'outbox.json');
const sent = []; let status = 503;
const open = () => makeOutbox({ file, url: 'https://portal', key: 'k', send: async (u, o) => { sent.push([String(u), o.headers.Authorization, JSON.parse(o.body).id]); return { ok: status === 200, status, json: async () => ({}) }; } });
const left = () => JSON.parse(fs.readFileSync(file, 'utf8')).length;
let box = open();
box.add([{ id: 'a' }, { id: 'b' }]); await box.flush(); await new Promise((r) => setTimeout(r, 20));
assert.deepEqual([sent.length, left()], [1, 2], 'stops at the first failure');
status = 200; box = open(); await box.flush();
assert.deepEqual([sent.slice(1), left()], [[['https://portal/api/notify', 'Bearer k', 'a'], ['https://portal/api/notify', 'Bearer k', 'b']], 0]);
status = 400; box.add([{ id: 'c' }]); await new Promise((r) => setTimeout(r, 20));
assert.equal(left(), 0);
fs.writeFileSync(file, JSON.stringify([{ at: Date.now() - 25 * 3600_000, body: { id: 'old' } }])); sent.length = 0;
await open().flush();
assert.deepEqual([sent.length, left()], [0, 0]);
makeOutbox({ file, url: '', key: 'k' }).add([{ id: 'z' }]);
assert.equal(left(), 0);
fs.rmSync(dir, { recursive: true, force: true });
console.log('portal selftest OK');
