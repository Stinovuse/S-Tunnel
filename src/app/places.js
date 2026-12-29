'use strict';
// Точки на планете: «Вы» и прокси
const path = require('path');
const firewall = require('../firewall');
const tz = require('../timezone');
const { FAKEIP_DB } = require('../tunnel');
const { loadSettings, proxyKey } = require('./settings');

const STALE = 10 * 60 * 1000; // за это время могли сменить сеть

module.exports = function createPlaces(ctx) {
  const { tunnel } = ctx;
  let own = null; // {lat, lon} — только в памяти
  let ownAt = 0;
  let asking = null;
  let proxy = null; // {proxy, lat, lon, place}
  // запасной вариант, пока место по IP не известно
  const bootZone = tz.savedZone(path.join(path.dirname(FAKEIP_DB), 'timezone.json')) || Intl.DateTimeFormat().resolvedOptions().timeZone;

  function current() {
    const s = loadSettings(), c = s.tzCache;
    const p = proxy && proxy.proxy === proxyKey(s) ? proxy : (c && c.proxy === proxyKey(s) && c.lat !== undefined ? c : null);
    return { own, zone: bootZone, proxy: p && { lat: p.lat, lon: p.lon, place: p.place || '' } };
  }
  const send = () => ctx.send('places', current());
  const abort = () => { asking?.abort(); asking = null; };

  // Прямой запрос — только пока сеть открыта: при выключенном туннеле или в начале подключения,
  // до kill switch. Перед закрытием сети запрос обрывается.
  async function findOwn(ms, open) {
    if (asking || !loadSettings().askPlace) return;
    const ask = asking = new AbortController();
    try {
      if (!open && await firewall.isActive().catch(() => true)) return;
      if (ask.signal.aborted) return;
      const place = await tz.detectOwnPlace(ask.signal, ms);
      if (ask.signal.aborted) return; // пока ждали ответ, запрос места выключили
      own = place;
      ownAt = Date.now();
      send();
    } catch (e) { if (!ask.signal.aborted) tunnel.log(`Место на планете: ${e.message}`); } finally { if (asking === ask) asking = null; }
  }

  // Место прокси, когда часовой пояс не меняем (иначе оно приходит вместе с поясом)
  async function findProxy() {
    const s = loadSettings();
    if (current().proxy && (proxy || s.syncTimezone)) return;
    const gen = tunnel.gen;
    const info = await tz.detectProxyTimezone().catch(() => null);
    if (!info || gen !== tunnel.gen || info.lat === undefined) return;
    proxy = { proxy: proxyKey(s), lat: info.lat, lon: info.lon, place: info.place || '' };
    send();
  }

  tunnel.whileOpen = () => (own ? null : findOwn(2500, true)); // подключение это не задерживает: замер IP идёт столько же
  tunnel.on('closing', abort);

  return {
    current, send, findOwn, findProxy,
    refreshStale: () => { if (tunnel.state === 'off' && ownAt && Date.now() - ownAt > STALE) findOwn(); },
    /** Переключили «Узнавать ваше место по IP» */
    setAsk(on) {
      if (!on) { abort(); own = null; ownAt = 0; send(); } else if (tunnel.state === 'off') findOwn();
    },
  };
};
