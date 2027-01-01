'use strict';
// Значок возле часов: состояние, меню и два вида — для прокси и для «Только обход»
const { app, Tray, Menu, nativeImage } = require('electron');
const { asset } = require('./paths');
const { loadSettings } = require('./settings');

const STATE_TEXT = {
  off: 'Отключено', connecting: 'Подключение…', on: 'Защищено',
  broken: 'Обрыв — интернет заблокирован', error: 'Ошибка — интернет заблокирован',
};
const icon = (name) => nativeImage.createFromPath(asset(`tray-${name}.png`));

module.exports = function createTray(ctx) {
  let tray = null;
  let bypassKey = ''; // меню «Только обход» пересобираем, только когда оно изменилось: состояние приходит часто

  function menu(label, action) {
    const up = ctx.updater.status;
    return Menu.buildFromTemplate([
      { label: `Статус: ${label}`, enabled: false },
      { type: 'separator' },
      { label: 'Открыть окно', click: () => ctx.window.setMini(false) },
      { label: 'Открыть виджет', click: () => ctx.window.setMini(true) },
      ...action,
      { type: 'separator' },
      ...(up.state === 'available' ? [{ label: `Доступно обновление ${up.available}`, click: () => ctx.window.showTab('settings') }] : []),
      ...(up.state === 'ready' ? [{ label: `Установить обновление ${up.available}`, click: () => ctx.window.show() }] : []),
      { label: 'Выход', click: () => { ctx.quitting = true; app.quit(); } },
    ]);
  }

  function updateFull(state) {
    const { ok: healthy, stalled } = ctx.health.snapshot();
    const label = state === 'on' && !healthy ? 'Проблема с защитой — см. окно' : state === 'on' && stalled ? 'Прокси завис, IP скрыт' : (STATE_TEXT[state] || state);
    tray.setImage(icon(state === 'off' ? 'off' : state === 'on' && healthy && !stalled ? 'on' : 'warn'));
    tray.setToolTip(`S Tunnel — ${label}`);
    tray.setContextMenu(menu(label, [
      { label: 'Подключить', enabled: state !== 'on' && state !== 'connecting', click: () => ctx.connect() },
      { label: 'Отключить (вернуть обычный интернет)', enabled: state !== 'off', click: () => ctx.disconnect() },
    ]));
  }

  function updateBypass() {
    const st = ctx.bypass.snapshot();
    const on = !!st.cfg.enabled;
    const okAll = (!st.cfg.zapret || st.zapret) && (!st.cfg.tg || st.tg);
    const label = st.busy ? 'Запуск…' : (!on ? 'Обход выключен' : (okAll ? 'Обход работает' : 'Обход работает частично'));
    tray.setImage(icon(!on ? 'off' : (okAll && !st.busy ? 'on' : 'warn')));
    tray.setToolTip(`S Tunnel — ${label}`);
    const key = `${label}|${on}|${ctx.updater.status.state}`;
    if (bypassKey === key) return;
    bypassKey = key;
    tray.setContextMenu(menu(label, [
      { label: on ? 'Выключить обход' : 'Включить обход', enabled: !st.busy, click: () => ctx.setBypassEnabled(!on).catch((e) => ctx.send('toast', e.message)) },
    ]));
  }

  function update(state = ctx.tunnel.state) {
    if (!tray) return;
    if (loadSettings().mode === 'bypass') { updateBypass(); return; }
    bypassKey = '';
    updateFull(state);
  }

  return {
    update,
    start() {
      tray = new Tray(icon('off'));
      tray.on('click', () => ctx.window.show());
      update('off');
    },
  };
};
