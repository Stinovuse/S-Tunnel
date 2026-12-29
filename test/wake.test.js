'use strict';
// Пробуждение после сна: сеть и туннель подменяются.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { WakeGuard } = require('../src/wake');
const { savedZone } = require('../src/timezone');

function make({ state = 'on', net = 0, alive = true, okAt = 1 }) {
  const c = { probe: 0, reconnect: 0, verify: 0, net: 0 };
  const tunnel = { state, log() {} };
  const g = new WakeGuard({ tunnel, step: 1, hasNetwork: () => ++c.net > net,
    probe: async () => { c.probe++; if (!alive) throw new Error('нет ответа'); },
    reconnect: async () => { c.reconnect++; tunnel.state = c.reconnect >= okAt ? 'on' : 'error'; if (tunnel.state !== 'on') throw new Error('прокси не отвечает'); },
    verify: () => { c.verify++; } });
  return { c, tunnel, g };
}
(async () => {
  let x = make({ net: 5 }); assert.strictEqual(await x.g.wake(), 'alive'); assert.deepStrictEqual([x.c.probe, x.c.reconnect, x.c.verify, x.c.net], [1, 0, 1, 6]);
  x = make({ alive: false }); assert.strictEqual(await x.g.wake(), 'reconnected'); assert.deepStrictEqual([x.c.probe, x.c.reconnect], [2, 1]);
  x = make({ state: 'broken', okAt: 3 }); assert.strictEqual(await x.g.wake(), 'reconnected'); assert.deepStrictEqual([x.c.probe, x.c.reconnect], [0, 3]);
  x = make({ state: 'error', okAt: 99 }); assert.strictEqual(await x.g.wake(), 'failed'); assert.strictEqual(x.c.reconnect, 5);
  // выключенный туннель сам не включается, а отключение посреди восстановления его останавливает
  x = make({ state: 'off' }); assert.strictEqual(await x.g.wake(), 'skip'); assert.strictEqual(x.c.reconnect, 0);
  x = make({ net: 1e9 }); let p = x.g.wake(); setTimeout(() => { x.tunnel.state = 'off'; }, 5); assert.strictEqual(await p, 'skip'); assert.strictEqual(x.c.reconnect, 0);
  x = make({ net: 1e9 }); p = x.g.wake(); setTimeout(() => x.g.sleep(), 5); assert.strictEqual(await p, 'skip');
  // пояс, сохранённый до подключения
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'st-')), 'timezone.json');
  assert.strictEqual(savedZone(f), '');
  const zone = (w) => { fs.writeFileSync(f, `\uFEFF${JSON.stringify({ original: w, tzauto: 3 })}`); return savedZone(f); };
  assert.strictEqual(zone('Russian Standard Time'), 'Europe/Moscow'); assert.strictEqual(zone('Ekaterinburg Standard Time'), 'Asia/Yekaterinburg'); assert.strictEqual(zone('Нет такого'), '');
  console.log('пробуждение после сна и ваш пояс: OK');
})().catch((e) => { console.error(e); process.exit(1); });
