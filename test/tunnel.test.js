'use strict';
// Отмена подключения: после отключения не должно остаться ни ядра, ни kill switch,
// на каком бы этапе подключение ни прервали. Брандмауэр и сеть подменяются.
const assert = require('assert');
const path = require('path');
const os = require('os');
const fs = require('fs');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

let ks = false;
const slow = async (v) => { await wait(20); return v; };
const stub = (f, o) => { const id = require.resolve(f); require.cache[id] = { id, filename: id, loaded: true, exports: { ...o } }; };
stub('../src/firewall', { isActive: () => slow(ks), enable: async () => { await wait(60); ks = true; return 'ok: правила'; }, disable: async () => { await wait(10); ks = false; }, cleanupTunAddresses: () => slow(), killOldConnections: async () => 0, resetConnections: async () => 0 });
stub('../src/leakcheck', { publicIPv4: () => slow('9.9.9.9'), publicIPv6: async () => { throw new Error('нет'); }, runAll: async () => [] });
const { Tunnel } = require('../src/tunnel');

async function scenario(cancelAt) {
  ks = false;
  const t = new Tunnel({ corePath: __filename, workDir: fs.mkdtempSync(path.join(os.tmpdir(), 'st-')) });
  let core = false;
  t.on('log', () => {});
  t.spawnCore = async () => { await wait(40); core = true; };
  t.killCore = () => { core = false; };
  t.resetOldConnections = () => slow();
  const states = [], phases = [];
  t.on('state', (s) => states.push(s.state)); t.on('phase', (n) => phases.push(n));
  const c = t.connect({ host: '203.0.113.5', port: 1080, protocol: 'socks5', fastStack: false });
  if (cancelAt === null) {
    await c;
    assert.strictEqual(t.state, 'on'); assert.deepStrictEqual(phases, [0, 1, 2]); assert.ok(ks && core);
    await t.disconnect();
  } else { await wait(cancelAt); await t.disconnect(); }
  await c; await wait(200);
  assert.strictEqual(t.state, 'off', `отмена через ${cancelAt} мс: состояние ${t.state}`);
  assert.ok(!ks, `отмена через ${cancelAt} мс: kill switch остался включён`);
  assert.ok(!core, `отмена через ${cancelAt} мс: ядро осталось работать`);
  if (cancelAt !== null) assert.ok(!states.includes('error'), 'отмена — не ошибка');
}
(async () => {
  for (const at of [null, 5, 30, 60, 90, 120, 150, 170]) await scenario(at);
  console.log('отмена подключения: OK');
  process.exit(0);
})().catch((e) => { console.error(e.message); process.exit(1); });
