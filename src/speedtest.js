'use strict';
// Проверка скорости через speed.cloudflare.com (тот же сервис, что speed.cloudflare.com в браузере).
// Если туннель включён — меряется скорость через прокси, если выключен — обычного подключения.
// Пинг: медиана 8 коротких запросов. Загрузка/отдача: 4 параллельных потока, ~8 секунд каждая.

const BASE = 'https://speed.cloudflare.com';
const STREAMS = 4;
const PHASE_MS = 8000;
const UP_CHUNK = 2 * 1024 * 1024;

const mbps = (bytes, ms) => (ms > 0 ? (bytes * 8) / (ms / 1000) / 1e6 : 0);
const median = (a) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.floor(s.length / 2)] : 0; };

async function ping(signal) {
  const times = [];
  for (let i = 0; i < 8; i++) {
    const t = performance.now();
    const r = await fetch(`${BASE}/__down?bytes=0&r=${Math.random()}`, { cache: 'no-store', signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]) });
    await r.arrayBuffer();
    if (i > 0) times.push(performance.now() - t); // первый запрос — с установкой соединения
  }
  return Math.round(median(times));
}

async function download(signal, onProgress) {
  const stop = new AbortController();
  const all = AbortSignal.any([signal, stop.signal]);
  let bytes = 0;
  const t0 = performance.now();
  const timer = setInterval(() => onProgress(mbps(bytes, performance.now() - t0), (performance.now() - t0) / PHASE_MS), 250);
  const deadline = setTimeout(() => stop.abort(), PHASE_MS);
  const stream = async () => {
    while (!all.aborted) {
      try {
        const r = await fetch(`${BASE}/__down?bytes=50000000&r=${Math.random()}`, { cache: 'no-store', signal: all });
        const reader = r.body.getReader();
        for (;;) { const { done, value } = await reader.read(); if (done) break; bytes += value.byteLength; }
      } catch (e) { if (!all.aborted) throw e; }
    }
  };
  try { await Promise.all(Array.from({ length: STREAMS }, stream)); }
  finally { clearInterval(timer); clearTimeout(deadline); }
  if (signal.aborted) throw new Error('отменено');
  return mbps(bytes, performance.now() - t0);
}

async function upload(signal, onProgress) {
  const stop = new AbortController();
  const all = AbortSignal.any([signal, stop.signal]);
  const chunk = new Uint8Array(UP_CHUNK);
  let bytes = 0;
  const t0 = performance.now();
  const timer = setInterval(() => onProgress(mbps(bytes, performance.now() - t0), (performance.now() - t0) / PHASE_MS), 250);
  const deadline = setTimeout(() => stop.abort(), PHASE_MS);
  const stream = async () => {
    while (!all.aborted) {
      try {
        const r = await fetch(`${BASE}/__up?r=${Math.random()}`, { method: 'POST', body: chunk, cache: 'no-store', signal: all });
        await r.arrayBuffer();
        bytes += UP_CHUNK; // учитываем только полностью отправленные куски — оценка снизу
      } catch (e) { if (!all.aborted) throw e; }
    }
  };
  try { await Promise.all(Array.from({ length: STREAMS }, stream)); }
  finally { clearInterval(timer); clearTimeout(deadline); }
  if (signal.aborted) throw new Error('отменено');
  return mbps(bytes, performance.now() - t0);
}

/**
 * @param {(p:{phase:'ping'|'download'|'upload', value?:number, progress?:number}) => void} onProgress
 * @param {AbortSignal} signal
 * @returns {Promise<{ping:number, download:number, upload:number}>}
 */
async function run(onProgress, signal) {
  onProgress({ phase: 'ping' });
  const p = await ping(signal);
  onProgress({ phase: 'download', ping: p });
  const d = await download(signal, (v, pr) => onProgress({ phase: 'download', ping: p, value: v, progress: Math.min(pr, 1) }));
  onProgress({ phase: 'upload', ping: p, download: d });
  const u = await upload(signal, (v, pr) => onProgress({ phase: 'upload', ping: p, download: d, value: v, progress: Math.min(pr, 1) }));
  return { ping: p, download: d, upload: u };
}

module.exports = { run };
