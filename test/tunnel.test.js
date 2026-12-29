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
stub('../src/firewall', { isActive: () => slow(ks), killSwitchStatus: () => slow({ ok: ks, closed: ks }), enable: async () => { await wait(60); ks = true; return 'ok: правила'; }, disable: async () => { await wait(10); ks = false; }, cleanupTunAddresses: () => slow(), killOldConnections: async () => 0, resetConnections: async () => 0 });
stub('../src/leakcheck', { ownIPv4: () => slow('9.9.9.9'), ownIPv6: () => [], runAll: async () => [] });
let locks = 0; stub('../src/wfp', { NetLock: class { async on() { locks++; this.held = true; return true; } async off() { this.held = false; } } });
const { Tunnel } = require('../src/tunnel');

async function scenario(cancelAt) {
  ks = false;
  const t = new Tunnel({ corePath: __filename, workDir: fs.mkdtempSync(path.join(os.tmpdir(), 'st-')) });
  let core = false;
  t.on('log', () => {});
  t.spawnCore = async () => { await wait(40); core = true; };
  t.killCore = () => { core = false; };
  t.resetOldConnections = () => slow(); t.reach = () => slow(true); t.proxyAnswers = () => slow(true);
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
// Прокси недоступен: быстрый и понятный отказ, интернет закрыт, повтор сам; после отключения повторов нет
async function dead({ reach, answers, left = false, stack = false, text, retry }) {
  ks = left;
  const t = new Tunnel({ corePath: __filename, workDir: fs.mkdtempSync(path.join(os.tmpdir(), 'st-')) });
  let core = 0, retried = 0;
  t.on('log', () => {}); t.on('retry', () => retried++);
  let crashed = 0; t.onCrash = () => { crashed++; }; // остановка ядра видна так же, как в spawnCore
  t.spawnCore = async () => { core++; t.proc = { g: t.gen }; }; t.killCore = () => { const p = t.proc; t.proc = null; if (p) setImmediate(() => { if (!t.stopping && p.g === t.gen) t.onCrash(); }); }; t.resetOldConnections = () => slow();
  t.reach = () => slow(reach); t.proxyAnswers = () => slow(answers); t.probe = () => slow(false);
  const real = setTimeout; const delays = [];
  global.setTimeout = (f, ms, ...a) => { if (ms >= 10000) { delays.push(ms); return real(f, 30, ...a); } return real(f, ms, ...a); };
  await t.connect({ host: '203.0.113.5', port: 1080, protocol: 'socks5', fastStack: stack });
  assert.strictEqual(t.state, 'error'); assert.match(t.lastError, text); assert.ok(ks, 'интернет должен остаться закрытым'); assert.strictEqual(t.snapshot().closed, true);
  if (reach === false && !left) assert.strictEqual(core, 0, 'ядро запускать незачем');
  await wait(80); assert.strictEqual(crashed, 0, 'остановку ядра приняли за сбой'); assert.strictEqual(retried, retry ? 1 : 0); if (retry) assert.deepStrictEqual(delays, [10000]);
  if (retry) { await t.connect({ host: '203.0.113.5', port: 1080, protocol: 'socks5', fastStack: stack }); await t.disconnect(); await wait(80); assert.strictEqual(retried, 1, 'после отключения повторов нет'); assert.strictEqual(t.state, 'off'); assert.ok(!ks); assert.ok(locks && !t.lock.held, 'второй замок снят'); }
  global.setTimeout = real;
}
(async () => {
  await dead({ reach: false, answers: false, text: /не отвечает/, retry: true });
  await dead({ reach: true, answers: false, text: /логин и пароль/, retry: false });
  await dead({ reach: true, answers: false, stack: true, text: /логин и пароль/, retry: false });
  await dead({ left: true, answers: false, stack: true, text: /не отвечает/, retry: true });
  console.log('недоступный прокси: OK');
  for (const at of [null, 5, 30, 60, 90, 120, 150, 170]) await scenario(at);
  console.log('отмена подключения: OK');
  process.exit(0);
})().catch((e) => { console.error(e.message); process.exit(1); });
