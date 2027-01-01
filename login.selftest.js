// run: node login.selftest.js — starts the real server.js on a temp folder with a fake SSO issuer
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';

const here = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3800 + Math.floor(Math.random() * 90), BASE = `http://127.0.0.1:${PORT}`;
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'car-'));
const file = path.join(dir, 'app.json');
const stored = () => JSON.parse(fs.readFileSync(file, 'utf8')).data;
fs.writeFileSync(file, JSON.stringify({ version: 5, data: {
  vehicles: [{ id: 'v1', name: 'Van', blocks: [] }], reservations: [{ id: 'r1', status: 'pending' }],
  accounts: [{ id: 'admin', password: 'h1', name: 'Old', isAdmin: true, perms: {} },
    { id: 'fg_2', name: 'Binh', ssoSubject: 'flowgantt:2', isAdmin: false, perms: { calCreate: true } }],
  departments: ['AD'], telegramRecipients: [{ id: '77' }], truckApprovers: [{ id: '88' }], note: 'keep' } }));

const { publicKey, privateKey } = await generateKeyPair('RS256');
const jwk = { ...(await exportJWK(publicKey)), kid: 'k', alg: 'RS256', use: 'sig' };
const issuer = http.createServer((q, r) => { r.setHeader('Content-Type', 'application/json'); r.end(JSON.stringify({ keys: [jwk] })); });
await new Promise((r) => issuer.listen(0, '127.0.0.1', r));
const srv = spawn(process.execPath, ['server.js'], { cwd: here, stdio: ['ignore', 'pipe', 'inherit'], env: { ...process.env, PORT, DATA_DIR: dir,
  NODE_ENV: 'test', SESSION_SECRET: randomUUID(), SSO_JWKS_URL: `http://127.0.0.1:${issuer.address().port}/jwks`, TELEGRAM_BOT_TOKEN: '', TELEGRAM_TRUCK_BOT_TOKEN: '' } });
await new Promise((ok, no) => { srv.stdout.on('data', (d) => String(d).includes('listening') && ok()); srv.on('exit', () => no(Error('server exited'))); });

const call = async (cookie, method, url, body) => {
  const r = await fetch(BASE + url, { method, redirect: 'manual', headers: { cookie, ...(body && { 'Content-Type': 'application/json' }) }, body: body && JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() => null), cookie: (r.headers.get('set-cookie') || '').split(';')[0] };
};
const signIn = async (sub, is_admin) => {
  const ticket = await new SignJWT({ name: 'N' + sub, ...(is_admin !== undefined && { is_admin }) }).setProtectedHeader({ alg: 'RS256', kid: 'k' })
    .setIssuer('flowgantt').setAudience('car').setSubject(sub).setJti(randomUUID()).setIssuedAt().setExpirationTime('60s').sign(privateKey);
  return (await call('', 'GET', '/api/sso/consume?ticket=' + ticket)).cookie;
};

try {
  // without login: nothing readable, nothing writable
  const before = fs.readFileSync(file, 'utf8');
  for (const c of ['', 'car_session=forged']) {
    const r = await call(c, 'GET', '/api/data');
    assert.equal(r.status, 401); assert.ok(r.body.loginUrl.startsWith('https://')); assert.equal(r.body.data, undefined);
    assert.equal((await call(c, 'PUT', '/api/data', { baseVersion: 5, data: JSON.parse(before).data })).status, 401);
    assert.equal((await call(c, 'POST', '/api/notify', { text: 'spam' })).status, 401);
    assert.equal((await call(c, 'GET', '/api/tg-updates')).status, 401);
  }
  assert.equal(fs.readFileSync(file, 'utf8'), before);

  // employee: own account only, no hashes; can book, cannot touch settings or raise own rights
  const binh = await signIn('2', false);
  let s = (await call(binh, 'GET', '/api/data')).body;
  assert.equal(s.me, 'fg_2'); assert.deepEqual(s.data.accounts.map((a) => a.id), ['fg_2']);
  const evil = structuredClone(s.data);
  evil.reservations.push({ id: 'r2', status: 'pending' });
  Object.assign(evil.accounts[0], { isAdmin: true, perms: { vehEdit: true } });
  evil.telegramRecipients = []; evil.truckApprovers = [{ id: 'me' }]; evil.vehicles = []; evil.departments = []; delete evil.note;
  assert.equal((await call(binh, 'PUT', '/api/data', { baseVersion: s.version, data: evil })).status, 200);
  const d = stored(), was = JSON.parse(before).data;
  assert.equal(d.reservations.length, 2);
  for (const k of ['accounts', 'vehicles', 'departments', 'telegramRecipients', 'truckApprovers', 'note']) assert.deepEqual(d[k], was[k], k);
  assert.equal((await call(binh, 'GET', '/api/tg-updates')).status, 403);

  // stale or malformed writes are refused; the 409 answer leaks nothing either
  const stale = await call(binh, 'PUT', '/api/data', { baseVersion: 1, data: evil });
  assert.equal(stale.status, 409); assert.equal(stale.body.data.accounts.length, 1);
  assert.equal((await call(binh, 'PUT', '/api/data', { data: evil })).status, 400);

  // new employee gets an account on first login; admin follows the issuer both ways
  const chi = await signIn('3');
  assert.equal((await call(chi, 'GET', '/api/data')).body.me, 'fg_3');
  assert.deepEqual([stored().accounts[2].isAdmin, stored().accounts[2].perms.calCreate, stored().accounts[2].perms.vehEdit], [false, true, false]);
  const boss = await signIn('3', true);
  s = (await call(boss, 'GET', '/api/data')).body;
  assert.equal(s.data.accounts.length, 3); assert.ok(!JSON.stringify(s).includes('"password"'));

  // admin grants vehicle rights; old hashes stay on disk, and the grant works
  s.data.accounts.find((a) => a.id === 'fg_2').perms.vehEdit = true;
  s.data.accounts.find((a) => a.id === 'admin').password = 'planted';
  assert.equal((await call(boss, 'PUT', '/api/data', { baseVersion: s.version, data: s.data })).status, 200);
  assert.equal(stored().accounts[0].password, 'h1');
  s = (await call(binh, 'GET', '/api/data')).body;
  s.data.vehicles.push({ id: 'v2', name: 'Bus', blocks: [] });
  await call(binh, 'PUT', '/api/data', { baseVersion: s.version, data: s.data });
  assert.equal(stored().vehicles.length, 2);
  await call(await signIn('3', false), 'GET', '/api/data');
  assert.equal(stored().accounts.find((a) => a.id === 'fg_3').isAdmin, false);

  // the dataset is bigger than the old 256 kB body limit
  s = (await call(binh, 'GET', '/api/data')).body;
  s.data.reservations.push({ id: 'big', status: 'pending', note: 'x'.repeat(400_000) });
  assert.equal((await call(binh, 'PUT', '/api/data', { baseVersion: s.version, data: s.data })).status, 200);
  console.log('login selftest OK');
} finally { srv.removeAllListeners('exit'); srv.kill(); issuer.close(); fs.rmSync(dir, { recursive: true, force: true }); }
