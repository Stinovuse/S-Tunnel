'use strict';
// Завис ли прокси: маленькие запросы (все проверки утечек) проходят, а загрузки замирают.
// 1. Раз в 5 секунд смотрим счётчики ядра: соединение открыто, но данные перестали приходить. В сеть ничего не уходит.
// 2. Такое же затишье бывает и у обычного простоя, поэтому при подозрении скачиваем через туннель 128 КБ,
//    не чаще раза в 5 минут. Замерло — повторяем с другого сайта. Тревога, только если замерли оба.
// 3. Пока прокси завис, проверяем раз в минуту и снимаем тревогу, как только данные дошли.
// Это не утечка: в health.json не пишется, программы «Только с прокси» не отключаются, мимо прокси ничего не открывается.
const { EventEmitter } = require('events');
const session = require('./session');

const SIZE = 128 * 1024;
const URLS = [
  `https://speed.cloudflare.com/__down?bytes=${SIZE}`,
  'https://ajax.googleapis.com/ajax/libs/threejs/r84/three.min.js', // 500 КБ, читаем только начало
];
const POLL_MS = 5000;
const QUIET_MS = 10 * 1000;       // столько нет данных — соединение похоже на замершее
const FRESH_MS = 60 * 1000;       // замерло давно — это просто простой
const MIN_BYTES = 8 * 1024;       // меньше — обмен служебными сообщениями, а не загрузка
const IDLE_MS = 10 * 1000;        // проверка: сколько ждать следующую порцию данных
const MAX_MS = 60 * 1000;         // данные идут, но медленно: это не зависание
const EVERY_MS = 5 * 60 * 1000;
const RETRY_MS = 60 * 1000;

/**
 * ok — данные дошли или идут медленно; stalled — ответ начался и замер;
 * unknown — сайт не ответил или соединение оборвалось: о зависании это не говорит.
 */
async function download(url, { size = SIZE, idleMs = IDLE_MS, maxMs = MAX_MS, signal } = {}) {
  const ctl = new AbortController();
  const stop = () => ctl.abort();
  if (signal) { if (signal.aborted) return 'unknown'; signal.addEventListener('abort', stop, { once: true }); }
  let timer = null, silent = false, started = false, got = 0;
  const arm = () => { clearTimeout(timer); timer = setTimeout(() => { silent = true; stop(); }, idleMs); };
  const t0 = Date.now();
  try {
    arm();
    const r = await fetch(url, { signal: ctl.signal, cache: 'no-store', headers: { 'Accept-Encoding': 'identity' } });
    if (!r.ok || !r.body) return 'unknown';
    started = true;
    arm();
    for await (const part of r.body) {
      got += part.length;
      if (got >= size || Date.now() - t0 > maxMs) return 'ok';
      arm();
    }
    return 'unknown'; // файл короче, чем ждали: вместо него пришло что-то другое
  } catch {
    return silent && started && !(signal && signal.aborted) ? 'stalled' : 'unknown';
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', stop);
    stop(); // остаток файла не докачиваем
  }
}

class StallWatch extends EventEmitter {
  /** @param {{tunnel: import('./tunnel').Tunnel, now?: () => number, probe?: (url:string, signal:AbortSignal|null) => Promise<string>}} o */
  constructor({ tunnel, now = Date.now, probe = (url, signal) => download(url, { signal }) }) {
    super();
    Object.assign(this, { tunnel, now, probe });
    this.stalled = false;
    this.busy = false;
    this.epoch = 0;      // другое подключение: начатая проверка уже ничего не значит
    this.reset();
    tunnel.on('state', (st) => { if (st.state !== 'on') { this.epoch += 1; this.reset(); this.set(false); } });
  }

  reset() {
    this.flows = new Map(); // id соединения -> { down, movedAt, marks }
    this.probedAt = -Infinity;
  }

  start() { this.timer = setInterval(() => this.tick().catch(() => {}), POLL_MS); }

  /** Похоже ли на зависание по счётчикам соединений. */
  suspicious(list) {
    const now = this.now(), next = new Map();
    let quiet = false, flowing = false;
    for (const c of list) {
      const old = this.flows.get(c.id), moved = !old || c.down > old.down;
      const marks = [...(old ? old.marks : []).filter((m) => now - m.at <= FRESH_MS), { at: now, down: c.down }];
      const f = { down: c.down, movedAt: moved ? now : old.movedAt, marks };
      next.set(c.id, f);
      const still = now - f.movedAt;
      if (c.down >= MIN_BYTES && still >= QUIET_MS && still <= FRESH_MS) quiet = true;
      if (still < QUIET_MS && c.down - marks[0].down >= SIZE) flowing = true; // большая загрузка идёт: прокси работает
    }
    this.flows = next;
    return quiet && !flowing;
  }

  async tick() {
    // Сигнал берём до первого ожидания. При отключении он прерывается раньше, чем состояние станет «off»:
    // без него загрузка могла бы доработать уже мимо выключенного туннеля
    const signal = session.current();
    if (this.busy || this.tunnel.state !== 'on' || !signal) return;
    this.busy = true;
    const epoch = this.epoch;
    try {
      const doubt = this.suspicious(await this.tunnel.flows());
      if (epoch !== this.epoch) return;
      if (!(this.stalled || doubt) || this.now() - this.probedAt < (this.stalled ? RETRY_MS : EVERY_MS)) return;
      const verdict = await this.verify(signal);
      if (epoch !== this.epoch) return;
      this.probedAt = this.now();
      if (verdict !== 'unknown') this.set(verdict === 'stalled');
    } finally { this.busy = false; }
  }

  async verify(signal) {
    let bad = 0;
    for (const url of URLS) {
      const r = await this.probe(url, signal);
      if (r === 'ok') return 'ok';
      if (r === 'stalled') bad += 1;
    }
    return bad === URLS.length ? 'stalled' : 'unknown';
  }

  set(stalled) {
    if (this.stalled === stalled) return;
    this.stalled = stalled;
    this.emit('change', stalled);
  }
}

module.exports = { StallWatch, download, URLS };
