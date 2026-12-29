'use strict';
// Проверка скорости — только по кнопке
const speedtest = require('../speedtest');

module.exports = function createSpeed(ctx) {
  const { tunnel } = ctx;
  let running = null;
  return {
    cancel: () => { running?.abort(); },
    async run() {
      if (running) return { error: 'Проверка уже идёт' };
      if (['connecting', 'broken', 'error'].includes(tunnel.state)) return { error: 'Сейчас нет интернета: туннель подключается или заблокирован' };
      const { signal } = running = new AbortController();
      const via = tunnel.state === 'on' ? 'proxy' : 'direct';
      // если туннель упадёт во время замера — прерываем, чтобы не мерить мусор
      const onState = (st) => { if (st.state !== (via === 'proxy' ? 'on' : 'off')) running?.abort(); };
      tunnel.on('state', onState);
      try {
        const r = await speedtest.run((p) => ctx.send('speed', { ...p, via }), signal);
        tunnel.log(`Скорость (${via === 'proxy' ? 'через прокси' : 'напрямую'}): ↓ ${r.download.toFixed(1)} Мбит/с, ↑ ${r.upload.toFixed(1)} Мбит/с, пинг ${r.ping} мс`);
        return { ...r, via, at: Date.now() };
      } catch (e) {
        return { error: signal.aborted ? 'Проверка прервана' : `Не удалось измерить скорость: ${e.message}` };
      } finally {
        tunnel.off('state', onState);
        running = null;
      }
    },
  };
};
