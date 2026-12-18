'use strict';
// Сигнал текущего подключения. При отключении (или новом подключении) он прерывается,
// и все сетевые запросы проверок и определения пояса этого подключения обрываются сразу —
// иначе они могли бы доработать уже мимо выключенного туннеля и показать реальный IP.
let ctl = null;

function begin() { end(); ctl = new AbortController(); return ctl.signal; }
function end() { if (ctl) { ctl.abort(new Error('туннель отключён')); ctl = null; } }
/** Таймаут + сигнал подключения (если подключение есть). */
function signal(ms) {
  const t = AbortSignal.timeout(ms);
  return ctl ? AbortSignal.any([t, ctl.signal]) : t;
}
function current() { return ctl ? ctl.signal : null; }

module.exports = { begin, end, signal, current };
