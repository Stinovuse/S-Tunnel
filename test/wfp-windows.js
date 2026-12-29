'use strict';
// Настоящая Windows: второй замок закрывает адрес для всех, кроме «ядра», и снимается сам. Запрещаем один адрес, чтобы не отрезать сборку.
const assert = require('assert');
const { spawnSync } = require('child_process');
const { NetLock } = require('../src/wfp');
const PS = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', URL = 'http://1.1.1.1/cdn-cgi/trace';
const curl = (u, ...a) => spawnSync('curl.exe', ['-s', '-o', 'NUL', '-m', '8', '-w', '%{http_code}', ...a, u], { encoding: 'utf8' }).stdout;
const ps = () => spawnSync(PS, ['-NoProfile', '-Command', `$c = New-Object Net.Sockets.TcpClient; try { $c.Connect('1.1.1.1', 80); 'ok' } catch { 'no' }`], { encoding: 'utf8' }).stdout.trim();
(async () => {
  assert.notStrictEqual(curl(URL), '000', 'без замка адрес должен открываться');
  const lock = new NetLock((l) => console.log('    ', l));
  const t = Date.now(); assert.strictEqual(await lock.on({ corePath: PS, allowLan: false, only: '1.1.1.1' }), true);
  console.log(`     замок встал за ${Date.now() - t} мс`);
  assert.strictEqual(curl(URL), '000', 'замок не держит'); assert.strictEqual(ps(), 'ok', 'ядро не пропущено'); assert.notStrictEqual(curl('http://example.com'), '000');
  // брандмауэр Windows выключен — второй замок держит
  spawnSync('netsh.exe', ['advfirewall', 'set', 'allprofiles', 'state', 'off']); assert.strictEqual(curl(URL), '000', 'без брандмауэра не держит'); spawnSync('netsh.exe', ['advfirewall', 'set', 'allprofiles', 'state', 'on']);
  // помощника убили — встаёт заново
  lock.proc.kill(); await new Promise((r) => setTimeout(r, 12000)); assert.ok(lock.ready, 'помощник не вернулся'); assert.strictEqual(curl(URL), '000');
  // смена настроек: старый помощник уходит, замок остаётся
  assert.strictEqual(await lock.on({ corePath: PS, allowLan: true, only: '1.1.1.1' }), true); assert.strictEqual(curl(URL), '000');
  await lock.off(); assert.notStrictEqual(curl(URL), '000', 'замок не снялся');
  // полный замок, как в программе: только проверяем, что Windows принимает все фильтры, и сразу снимаем
  assert.strictEqual(await lock.on({ corePath: PS, allowLan: true }), true); const all = curl(URL); await lock.off(); assert.strictEqual(all, '000'); assert.notStrictEqual(curl(URL), '000');
  console.log(' ok  второй замок держит, пропускает ядро и снимается');
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
