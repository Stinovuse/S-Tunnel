'use strict';
// Команды от окна. Полный список — в preload.js; всё, что приходит из окна, проверяем здесь.
const { ipcMain, shell } = require('electron');
const { PROTOCOLS } = require('../core-config');
const firewall = require('../firewall');
const { emergencyScript, instruction } = require('./paths');
const { loadSettings, saveSettings, encryptPassword, publicSettings } = require('./settings');
const { setAutostart, widgetShortcut } = require('./system');

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const FLAGS = ['allowLan', 'syncTimezone', 'fakeIp', 'fastStack', 'hideLocation', 'askPlace', 'startMini', 'widgetTop'];
const BYPASS_FLAGS = ['enabled', 'zapret', 'tg', 'autoUpdate'];
/** Перенести из присланного только известные выключатели. */
const copyFlags = (to, from, keys) => { for (const k of keys) if (typeof from[k] === 'boolean') to[k] = from[k]; };

module.exports = function registerCommands(ctx) {
  const { tunnel, health, updater, bypass, journal, places, disguise, programs, lists, speed, window } = ctx;
  const on = (name, fn) => ipcMain.handle(name, (_e, ...args) => fn(...args));

  // Осталась ли блокировка после сбоя и держит ли она на самом деле (брандмауэр могли сбросить)
  async function leftover() {
    if (tunnel.state !== 'off' || !(await firewall.isActive().catch(() => false))) return { killSwitchLeft: false };
    return { killSwitchLeft: true, killSwitchHolds: (await firewall.killSwitchStatus().catch(() => ({ closed: false }))).closed };
  }
  on('get-init', async () => ({
    settings: publicSettings(),
    status: tunnel.snapshot(),
    log: journal.lines,
    update: updater.status,
    phase: tunnel.phase || 0,
    places: places.current(),
    programs: programs.list(),
    ...(await leftover()),
  }));

  // ---- Настройки ----
  on('save-settings', (inc) => {
    const s = loadSettings();
    const port = parseInt(inc.port, 10);
    if (!inc.host || /\s/.test(inc.host)) throw new Error('Некорректный адрес прокси');
    if (!(port > 0 && port < 65536)) throw new Error('Некорректный порт');
    if (s.host !== inc.host.trim()) s.cachedIp = '';
    const prevHide = s.hideLocation;
    Object.assign(s, {
      host: inc.host.trim(), port, protocol: PROTOCOLS.includes(inc.protocol) ? inc.protocol : 'http', username: (inc.username || '').trim(),
      allowLan: !!inc.allowLan, syncTimezone: inc.syncTimezone !== false,
      fakeIp: inc.fakeIp !== false, fastStack: inc.fastStack !== false, hideLocation: inc.hideLocation !== false,
      dnsServer: /^[0-9.]+$/.test(inc.dnsServer || '') ? inc.dnsServer : '1.1.1.1',
    });
    if (typeof inc.password === 'string' && inc.password !== '') s.passwordEnc = encryptPassword(inc.password);
    if (inc.clearPassword) s.passwordEnc = '';
    saveSettings(s);
    disguise.settingsChanged(s, prevHide);
    places.send();
    return publicSettings(s);
  });
  // Режим работы и выключатели: не требуют настроенного прокси (в режиме «Только обход» его может не быть)
  on('save-prefs', async (inc) => {
    const s = loadSettings();
    const prev = { ...s };
    if (['full', 'bypass'].includes(inc.mode)) s.mode = inc.mode;
    copyFlags(s, inc, ['autostart', 'autoConnect', ...FLAGS]);
    if (IPV4.test(inc.dnsServer || '')) s.dnsServer = inc.dnsServer;
    saveSettings(s);
    if (s.hideLocation !== prev.hideLocation || s.syncTimezone !== prev.syncTimezone) disguise.settingsChanged(s, prev.hideLocation);
    if (s.widgetTop !== prev.widgetTop) window.afterResize();
    if (s.askPlace !== prev.askPlace) places.setAsk(s.askPlace);
    setAutostart(s.autostart);
    if (s.mode !== prev.mode) {
      tunnel.log(s.mode === 'bypass' ? 'Режим: только обход (без прокси)' : 'Режим: прокси + обход');
      if (s.mode === 'bypass' && tunnel.state !== 'off') await ctx.disconnect();
      // в «Только обход» пауза zapret из-за туннеля не нужна — пересматриваем
      if (s.bypass.enabled) bypass.apply().catch(() => {});
      ctx.tray.update();
    }
    return publicSettings(s);
  });

  // ---- Туннель и защита ----
  on('connect', () => ctx.connect());
  on('disconnect', () => ctx.disconnect());
  on('leak-test', () => (tunnel.state === 'on' ? health.check() : []));
  on('health', () => health.snapshot());
  on('proxy-info', () => {
    const zone = disguise.zone();
    return {
      ip: (tunnel.leakResults || []).find((r) => r.key === 'ipv4' && r.ok)?.value || '',
      place: zone && !zone.error ? (zone.place || '') : '',
    };
  });
  on('speed-test', () => speed.run());
  on('speed-cancel', () => speed.cancel());

  // ---- Списки программ ----
  on('apps-list', (which) => lists.view(which));
  on('apps-installed', () => lists.installed());
  on('apps-add-entries', (which, entries) => lists.addEntries(which, entries));
  on('apps-add-folder', (which) => lists.addFolder(which));
  on('apps-add-exe', (which) => lists.addExe(which));
  on('apps-remove', (which, p) => lists.remove(which, p));
  on('guard-status', () => firewall.guardStatus());

  // ---- Обход ----
  const after = (fn) => async (...args) => { await fn(...args); return bypass.snapshot(); };
  on('bypass-status', after(() => bypass.refresh()));
  on('bypass-set', after(async (inc) => {
    const s = loadSettings();
    copyFlags(s.bypass, inc, BYPASS_FLAGS);
    saveSettings(s);
    await bypass.apply();
  }));
  on('bypass-strategy', after((name) => bypass.setStrategy(String(name))));
  on('bypass-update', after(() => bypass.checkUpdates({ install: true })));
  on('bypass-folder', () => bypass.openFolder());
  on('bypass-tests', () => bypass.openTests());
  on('bypass-defender', () => bypass.addDefenderExclusion());
  on('bypass-legacy', () => bypass.legacyManager());
  on('bypass-legacy-remove', () => bypass.removeLegacyAutostart());

  // ---- Обновление ----
  on('update-check', () => updater.check());
  on('update-download', () => updater.download());
  on('update-install', () => updater.install(() => {
    ctx.updating = true;
    if (tunnel.state === 'off') { tunnel.log('Устанавливаю обновление…'); return; }
    tunnel.log('Устанавливаю обновление. Интернет заблокирован до переподключения — утечки нет.');
    tunnel.suspend();
  }));

  // ---- Журнал и отчёт ----
  on('report-make', () => journal.makeReport());
  on('report-copy', () => journal.copyReport());
  on('report-save', () => journal.saveReport());
  on('open-emergency', () => shell.showItemInFolder(emergencyScript));
  on('open-docs', () => shell.showItemInFolder(instruction));

  // ---- Окно ----
  ipcMain.handle('win', (e, what) => window.command(e.sender, what));
  on('widget-shortcut', () => widgetShortcut());
};
