'use strict';
// Пункты раздела «Защита», которые проверяет сама программа. Остальные — в src/leakcheck.js.
// warn: не утечка IP самого компьютера — показываем жёлтым, защищённые приложения не отключаем
const firewall = require('../firewall');
const privacy = require('../privacy');
const tz = require('../timezone');
const { loadSettings } = require('./settings');

module.exports = function addChecks(ctx) {
  const { tunnel } = ctx;

  async function killSwitch() {
    const r = await firewall.killSwitchStatus(tunnel.fwParams?.direct).catch((e) => ({ ok: false, detail: `не удалось проверить (${e.message})` }));
    return [{ key: 'killswitch', name: 'Kill switch', ok: r.ok, detail: r.ok ? r.detail : `не работает: ${r.detail}` }];
  }

  async function guard(s) {
    if (!s.guardedApps.length) return [];
    const st = await firewall.guardStatus();
    const ok = st.task === 'Running' && st.firewall;
    const why = st.task !== 'Running' ? `фоновая задача не работает (${st.task})` : 'брандмауэр Windows выключен';
    return [{ key: 'guard', name: 'Защита «Только через S Tunnel»', ok,
      detail: ok ? `работает (${s.guardedApps.length} прил.)` : `не работает: ${why}` }];
  }

  function exclusions(s) {
    if (!s.excludedApps.length) return [];
    return [{ key: 'excl', name: 'Исключения', ok: true, detail: `напрямую, мимо прокси: ${s.excludedApps.map((x) => x.name).join(', ')}` }];
  }

  async function zone(s) {
    if (!s.syncTimezone) return [];
    const info = ctx.disguise.zone();
    if (!info || info.error) {
      return [{ key: 'tz', name: 'Часовой пояс', ok: false, detail: `не совпадает с прокси: ${info?.error || 'не определён'}` }];
    }
    const cur = await tz.currentWindowsZone().catch(() => '');
    const ok = cur === info.win;
    return [{ key: 'tz', name: 'Часовой пояс', ok, detail: ok ? `${info.iana}${info.place ? ` — ${info.place}` : ''}, как у прокси` : `в Windows ${cur}, а у прокси ${info.win}` }];
  }

  async function location(s) {
    if (!s.hideLocation) return [];
    const hidden = await privacy.locationHidden().catch(() => null);
    if (hidden === null) return [];
    return [{ key: 'location', name: 'Местоположение', ok: true, warn: !hidden,
      detail: hidden ? 'выключено: программы и сайты не видят Wi-Fi сети вокруг и GPS' : 'не удалось выключить — программы могут определить ваш город по Wi-Fi' }];
  }

  let vmTold = ''; // о машинах без сети говорим один раз, а не каждые 30 секунд
  async function virtualMachines(s) {
    const [bridged, nat] = await Promise.all([privacy.bridgedVms().catch(() => []), s.allowLan ? [] : privacy.nattedVms().catch(() => [])]);
    const cut = nat.length ? `без сети, пока включён туннель: ${nat.join(', ')}` : '';
    if (cut !== vmTold) {
      vmTold = cut;
      if (cut) {
        ctx.send('toast', `Hyper-V: ${nat.join(', ')} — без сети, пока включён туннель`);
        tunnel.log(`Виртуальные машины Hyper-V ${cut}. Это не утечка: kill switch закрывает им выход`);
      }
    }
    if (bridged.length) {
      return [{ key: 'vm', name: 'Виртуальные машины', ok: true, warn: true,
        detail: `в режиме «Сетевой мост» выходят мимо туннеля с вашим IP: ${bridged.join(', ')}. Чтобы скрыть IP, отключите мост${cut ? `. Hyper-V ${cut}` : ''}` }];
    }
    return cut ? [{ key: 'vm', name: 'Виртуальные машины', ok: true, detail: `Hyper-V ${cut}. Утечки нет` }] : [];
  }

  tunnel.extraChecks = async () => {
    const s = loadSettings();
    return (await Promise.all([killSwitch(), guard(s), exclusions(s), zone(s), location(s), virtualMachines(s)])).flat();
  };
};
