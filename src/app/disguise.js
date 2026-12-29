'use strict';
// Часовой пояс и местоположение Windows: пока туннель включён — как у прокси, потом — как было
const tz = require('../timezone');
const privacy = require('../privacy');
const { loadSettings, patchSettings, proxyKey } = require('./settings');

module.exports = function createDisguise(ctx) {
  const { tunnel } = ctx;
  let info = null; // { iana, win, place, ip } или { error }

  function remember(i) {
    patchSettings({ tzCache: { proxy: proxyKey(loadSettings()), iana: i.iana, win: i.win, place: i.place || '', lat: i.lat, lon: i.lon } });
    ctx.places.send();
  }

  async function applyZone() {
    if (!loadSettings().syncTimezone) return;
    tunnel.log('Определяю часовой пояс прокси…');
    const found = await tz.detectProxyTimezone();
    const cache = loadSettings().tzCache;
    const win = await tz.applyIana(found.iana, cache && cache.iana === found.iana ? cache.win : '');
    info = { ...found, win };
    remember(info);
    tunnel.log(`Часовой пояс Windows: ${found.iana} (${win})${found.place ? `, как у прокси — ${found.place}` : ''}`);
  }

  /** Пояс сбился или прокси сменил адрес: ставим заново, а если узнать нельзя — возвращаем прежний. */
  async function reapplyZone(why) {
    tunnel.log(`Часовой пояс: ${why} — ставлю заново`);
    const prev = info;
    try { info = null; await applyZone(); }
    catch (e) {
      // Геосервисы временно недоступны, но пояс прокси уже стоит — это не проблема
      const cur = prev?.win ? await tz.currentWindowsZone().catch(() => '') : '';
      if (prev?.win && cur === prev.win && why !== 'IP прокси сменился') {
        info = prev;
        tunnel.log('Сервисы определения пояса недоступны — оставляю уже установленный пояс прокси');
        return;
      }
      if (prev?.win && cur !== prev.win) {
        // пояс сбился, а заново определить нельзя — ставим прежний пояс прокси
        try { await tz.applyIana(prev.iana); info = prev; tunnel.log(`Вернул часовой пояс прокси ${prev.iana}`); return; } catch {}
      }
      info = { error: e.message };
      throw e;
    }
  }

  // Местоположение по Wi-Fi: выключено, пока туннель включён
  async function applyLocation(hide) {
    try {
      if (hide) { await privacy.hideLocation(); tunnel.log('Определение местоположения Windows выключено на время туннеля'); }
      else if (await privacy.restoreLocation()) tunnel.log('Определение местоположения Windows возвращено как было');
    } catch (e) { tunnel.log(`Местоположение: ${e.message}`); }
  }

  // Повторное подключение к тому же прокси: пояс из кэша ставим сразу, одновременно с kill switch
  tunnel.beforeCore = async (settings) => {
    const s = loadSettings();
    if (s.hideLocation) applyLocation(true); // одновременно с kill switch, подключение не ждёт
    const c = s.tzCache;
    if (!s.syncTimezone || !c || c.proxy !== proxyKey(settings) || !c.iana) return;
    const win = await tz.applyIana(c.iana, c.win);
    info = { iana: c.iana, win, place: c.place, cached: true };
    tunnel.log(`Часовой пояс Windows: ${c.iana} (из прошлого подключения${c.place ? ` — ${c.place}` : ''}), сверяю в фоне`);
  };
  tunnel.afterConnect = async () => {
    if (!info?.cached) return applyZone().catch((e) => { info = { error: e.message }; throw e; });
    // сверка с геолокацией — в фоне, подключение не ждёт; если пояс прокси сменился — поставим новый
    const prev = info;
    const gen = tunnel.gen;
    tz.detectProxyTimezone().then(async (found) => {
      // ответ от прошлого подключения (туннель уже отключили/переподключили) — не верим ему
      if (gen !== tunnel.gen || !['on', 'connecting'].includes(tunnel.state)) return;
      if (found.iana !== prev.iana) {
        tunnel.log(`Пояс прокси изменился: ${prev.iana} → ${found.iana}`);
        const win = await tz.applyIana(found.iana);
        info = { ...found, win };
      } else info = { ...found, win: prev.win };
      remember(info);
    }).catch((e) => { if (gen === tunnel.gen) tunnel.log(`Сверка часового пояса не удалась (${e.message}), оставляю пояс из прошлого подключения`); });
  };
  tunnel.afterRestore = async () => {
    await applyLocation(false);
    await tz.restore();
    if (info && !info.error) tunnel.log('Часовой пояс Windows возвращён');
    info = null;
  };

  return {
    zone: () => info,
    forget: () => { info = null; }, // новое подключение: пояс определяем заново
    reapplyZone, applyLocation,
    /** Переключили часовой пояс или местоположение при включённом туннеле — применяем сразу. */
    settingsChanged(s, prevHide) {
      if (tunnel.state !== 'on') return;
      if (s.hideLocation !== prevHide) applyLocation(s.hideLocation);
      if (s.syncTimezone && !info?.win) applyZone().catch((e) => tunnel.log(`Часовой пояс: ${e.message}`));
      if (!s.syncTimezone && info) tz.restore().then(() => { info = null; tunnel.log('Часовой пояс Windows возвращён'); }).catch(() => {});
    },
  };
};
