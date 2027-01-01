'use strict';
// Завис ли прокси: замерший — тревога, медленный, простаивающий и оборванный — нет, ожил — тревога снята.
// --net: настоящие сайты, с которых идёт проверка, отдают нужный объём.
const assert = require('assert');
const http = require('http');
const { EventEmitter } = require('events');
const session = require('../src/session');
const { StallWatch, download, URLS } = require('../src/stall');
const { HealthMonitor } = require('../src/health');
const { readStatus } = (() => { const m = {}; new Function('m', `${require('fs').readFileSync(require.resolve('../renderer/status.js'), 'utf8')}; m.readStatus = readStatus;`)(m); return m; })();

const KB = 1024;
async function net() {
  for (const u of URLS) { const r = await download(u); console.log(new URL(u).host, r); assert.strictEqual(r, 'ok'); }
}

/** Настоящая загрузка с сервера, который ведёт себя как прокси. */
async function downloads() {
  const srv = http.createServer((q, r) => {
    const how = q.url.slice(1);
    if (how === 'mute') return;
    if (how === 'error') { r.statusCode = 503; r.end('нет'); return; }
    if (how === 'short') { r.end(Buffer.alloc(KB)); return; }
    if (how === 'ok') { r.end(Buffer.alloc(500 * KB)); return; }
    r.write(Buffer.alloc(40 * KB));
    if (how === 'cut') setTimeout(() => r.destroy(), 30);
    if (how === 'slow') { let n = 0; const t = setInterval(() => { r.write(Buffer.alloc(8 * KB)); if (++n > 14) { clearInterval(t); r.end(); } }, 60); }
  });
  await new Promise((y) => srv.listen(0, '127.0.0.1', y));
  const get = (how, o) => download(`http://127.0.0.1:${srv.address().port}/${how}`, { idleMs: 300, ...o });
  assert.strictEqual(await get('ok'), 'ok');
  assert.strictEqual(await get('stall'), 'stalled');
  assert.strictEqual(await get('slow'), 'ok', 'медленный — не зависший');
  assert.strictEqual(await get('slow', { maxMs: 100 }), 'ok', 'очень медленный — тоже');
  for (const how of ['cut', 'mute', 'error', 'short']) assert.strictEqual(await get(how), 'unknown', how);
  const c = new AbortController(); setTimeout(() => c.abort(), 50);
  assert.strictEqual(await get('stall', { signal: c.signal }), 'unknown', 'отключили туннель — не зависание');
  srv.closeAllConnections(); srv.close();
}

function make(answers) {
  session.begin();
  const tunnel = Object.assign(new EventEmitter(), { state: 'on', list: [], flows: async () => tunnel.list, log() {} });
  const x = { t: 0, asked: 0, changes: [], tunnel, answers };
  x.w = new StallWatch({ tunnel, now: () => x.t, probe: async () => { const a = x.answers; x.asked++; return typeof a === 'function' ? a() : Array.isArray(a) ? a[(x.asked - 1) % a.length] : a; } });
  x.w.on('change', (s) => x.changes.push(s));
  x.run = async (sec, list) => { for (let i = 0; i < sec; i += 5) { x.t += 5000; if (list) tunnel.list = list(x.t / 1000); await x.w.tick(); } };
  return x;
}
const frozen = () => [{ id: 'a', down: 40 * KB }];

async function watch() {
  let x = make('stalled'); await x.run(10, frozen); assert.strictEqual(x.asked, 0, 'рано');
  await x.run(5); assert.strictEqual(x.asked, 2); assert.deepStrictEqual(x.changes, [true]);
  // пока завис — раз в минуту, даже если соединения уже закрыты; ожил — снимаем
  await x.run(50, () => []); assert.strictEqual(x.asked, 2); await x.run(10); assert.strictEqual(x.asked, 4); assert.deepStrictEqual(x.changes, [true]);
  x.answers = 'unknown'; await x.run(60); assert.deepStrictEqual(x.changes, [true], 'неясный ответ тревогу не снимает');
  x.answers = 'ok'; await x.run(60); assert.deepStrictEqual(x.changes, [true, false]);

  // замер один сайт, а второй отдал или не ответил — прокси ни при чём или неясно
  x = make(['stalled', 'ok']); await x.run(60, frozen); assert.deepStrictEqual(x.changes, []);
  x = make(['stalled', 'unknown']); await x.run(60, frozen); assert.deepStrictEqual(x.changes, []);
  // обычные соединения то и дело затихают: проверка не чаще раза в 5 минут
  x = make('ok'); await x.run(900, (s) => [{ id: Math.floor(s / 30), down: 40 * KB }]); assert.ok(x.asked >= 2 && x.asked <= 3, `проверок: ${x.asked}`); assert.deepStrictEqual(x.changes, []);
  // давний простой, мелкий обмен и идущая рядом большая загрузка — не повод
  x = make('stalled'); await x.run(120, () => [{ id: 'p', down: 2 * KB }]); assert.strictEqual(x.asked, 0);
  await x.run(300, (s) => [...frozen(), { id: 'big', down: s * 20 * KB }]); assert.strictEqual(x.asked, 0, 'прокси качает');
  await x.run(60, frozen); assert.strictEqual(x.asked, 0, 'замерло давно — просто простой');
  // медленная, но живая загрузка
  x = make('stalled'); await x.run(300, (s) => [{ id: 's', down: 10 * KB + s * 100 }]); assert.strictEqual(x.asked, 0);

  // отключение снимает тревогу, а ответ начатой до него проверки не считается
  x = make('stalled'); await x.run(15, frozen); x.tunnel.state = 'off'; x.tunnel.emit('state', { state: 'off' }); assert.deepStrictEqual(x.changes, [true, false]);
  let free; x = make(() => new Promise((y) => { free = y; })); const p = x.run(15, frozen); while (!free) await new Promise(setImmediate);
  x.tunnel.emit('state', { state: 'connecting' }); let f = free; free = null; f('stalled'); while (!free) await new Promise(setImmediate); free('stalled'); await p; assert.deepStrictEqual(x.changes, []);

  // отключение началось, а состояние ещё «on»: новая загрузка ушла бы уже мимо туннеля
  x = make('stalled'); await x.run(10, frozen); session.end(); await x.run(60, frozen); assert.strictEqual(x.asked, 0, 'подключения уже нет');
  // то же, но отключение пришлось на чтение счётчиков: проверка получает уже прерванный сигнал
  x = make('stalled'); await x.run(10, frozen); const seen = [];
  x.w.probe = async (url, signal) => { seen.push(signal); return 'unknown'; };
  x.tunnel.flows = async () => { session.end(); return frozen(); };
  await x.run(5); assert.ok(seen.every((g) => g && g.aborted), 'загрузка без сигнала отключения');
}

function shown() {
  const tunnel = Object.assign(new EventEmitter(), { state: 'on' });
  const h = new HealthMonitor({ tunnel }); h.problems = []; h.stalled = true;
  assert.strictEqual(h.snapshot().ok, true, 'зависание — не утечка: защищённые программы работают');
  const st = (o) => readStatus({ tunnel: 'on', health: { ...h.snapshot(), ...o } }).st;
  assert.strictEqual(st({}), 'stuck'); assert.strictEqual(st({ stalled: false }), 'on');
  assert.strictEqual(st({ ok: false }), 'warn', 'настоящая проблема важнее');
  assert.strictEqual(st({ pending: true }), 'connecting');
}
(async () => {
  if (process.argv.includes('--net')) { await net(); return; }
  shown(); await watch(); await downloads();
  console.log('зависший прокси: OK');
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
