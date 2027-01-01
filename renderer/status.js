'use strict';
// Общее для окна и виджета: что сейчас происходит, словами и цветом.
/** Состояние для экрана: off | connecting | on | warn | stuck (прокси завис, утечки нет) | fail | lost; step — этап подключения. */
function readStatus({ tunnel, health, phase, left }) {
  if (left && tunnel === 'off') return { st: 'fail', step: 0 };
  if (tunnel === 'connecting') return { st: 'connecting', step: phase };
  if (tunnel === 'broken') return { st: 'lost', step: 0 };
  if (tunnel === 'error') return { st: 'fail', step: 0 };
  if (tunnel === 'on') {
    if (!health || health.pending) return { st: 'connecting', step: 2 }; // «Защищено» — только когда проверка пройдена
    return { st: !health.ok ? 'warn' : health.stalled ? 'stuck' : 'on', step: 0 };
  }
  return { st: 'off', step: 0 };
}
const LIT = { off: [110, 140, 255], connecting: [238, 134, 220], on: [86, 214, 128], warn: [255, 178, 98], stuck: [255, 178, 98], fail: [255, 178, 98], lost: [255, 178, 98], bypassOn: [96, 150, 255], bypassOff: [110, 134, 214] };
/** Створки кнопки «Затвор»: по две на каждый этап. */
function shutter({ st, step }, only, byp) {
  const lit = only ? byp : st === 'on', bad = !only && ['warn', 'stuck', 'fail', 'lost'].includes(st);
  return Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`c${i}`, lit ? 'is-lit' : bad ? 'is-lost' : !only && st === 'connecting' ? (i < step * 2 ? 'is-lit' : i < step * 2 + 2 ? 'is-now' : '') : '']));
}
/** Номера сот «Вы» и прокси. Нет места по IP — берём часовой пояс компьютера; нет места прокси — точка на другом берегу. */
const cellCache = {};
function readPlaces(p) {
  const key = JSON.stringify(p); if (cellCache.key === key) return cellCache.val;
  const ai = p.own ? cellAt(p.own) : cellOfZone(p.zone); let bi = p.proxy ? cellAt(p.proxy) : cellAt({ lon: 8.7, lat: 50.1 });
  if (bi === ai) { let m = -2; DOTS.forEach((d, i) => { if (i === ai) return; const k = dot3(d, DOTS[ai]); if (k > m) { m = k; bi = i; } }); } // один и тот же город: соседняя сота, иначе линии не будет
  cellCache.key = key; return (cellCache.val = { ai, bi, city: p.proxy ? (p.proxy.place || '').split(',')[0].trim() || TITLE[bi] : 'Прокси' });
}
