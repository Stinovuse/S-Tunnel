'use strict';
// Главный процесс: собирает части программы, запускает их и возвращает систему в исходное состояние при выходе.
//   src/app/ — сама программа: настройки, окно, трей, журнал, команды от окна
//   src/     — работа с сетью и Windows: туннель, брандмауэр, проверки, обход, обновления
const { app, Menu, dialog, powerMonitor } = require('electron');

if (!app.requestSingleInstanceLock()) { app.quit(); process.exit(0); }

const path = require('path');
const fs = require('fs');
const { Tunnel, FAKEIP_DB } = require('./src/tunnel');
const firewall = require('./src/firewall');
const tz = require('./src/timezone');
const leak = require('./src/leakcheck');
const protect = require('./src/protect');
const { Updater } = require('./src/updater');
const { FirewallWatch } = require('./src/fwwatch');
const { HealthMonitor } = require('./src/health');
const { StallWatch } = require('./src/stall');
const { AppGuard } = require('./src/appguard');
const { WakeGuard } = require('./src/wake');
const { Bypass } = require('./src/bypass');
const { userDir, corePath, guardScript, emergencyScript } = require('./src/app/paths');
const { loadSettings, saveSettings, patchSettings, connectionSettings, publicSettings } = require('./src/app/settings');
const notify = require('./src/app/notify');
const { addTasks } = require('./src/app/system');
const createAppLists = require('./src/app/applists');

// Общее для всех частей. Части берут отсюда друг друга в момент обращения, поэтому порядок создания важен
// только там, где он указан: подписки на события туннеля срабатывают в порядке создания.
const ctx = {
  quitting: false, // выходим: окно закрывается, а не прячется
  updating: false, // ставим обновление: блокировку не снимаем
  send: (channel, data) => ctx.window.send(channel, data),
  connect, disconnect, setBypassEnabled,
};
const tunnel = ctx.tunnel = new Tunnel({ corePath, workDir: path.join(userDir, 'core') });
const log = (line) => tunnel.log(line);
let afterUpdateReconnect = false;

ctx.window = require('./src/app/window')(ctx);
ctx.tray = require('./src/app/tray')(ctx);
ctx.journal = require('./src/app/journal')(ctx);
ctx.places = require('./src/app/places')(ctx);
ctx.disguise = require('./src/app/disguise')(ctx);
ctx.programs = require('./src/app/programs')(ctx);
ctx.speed = require('./src/app/speed')(ctx);
ctx.lists = createAppLists(ctx);
require('./src/app/checks')(ctx);

const updater = ctx.updater = new Updater({
  tunnel,
  log,
  send: (channel, status) => { ctx.send(channel, status); if (status.state === 'ready') ctx.tray.update(); },
  // автоподключение при запуске (или переподключение после обновления) — проверим уже через туннель
  willAutoConnect: () => { const s = loadSettings(); return s.mode !== 'bypass' && !!s.host && (s.autoConnect || afterUpdateReconnect); },
  onAvailable: (version) => {
    ctx.tray.update();
    notify(`Доступна новая версия S Tunnel ${version}`, `У вас ${app.getVersion()}. Нажмите, чтобы открыть и обновить.`, () => ctx.window.showTab('settings'));
  },
});

// ---- Программы «Только с прокси» ----
const lastNotified = new Map();
const guard = ctx.guard = new AppGuard({
  guardScript,
  log,
  getApps: () => createAppLists.guardedWithCompanions(),
  onBlocked: (a) => {
    log(`Закрыто приложение ${a.name}: туннель не подключён или проверка защиты не пройдена`);
    ctx.send('blocked', a.name);
    const now = Date.now();
    if (now - (lastNotified.get(a.path) || 0) < 5000) return;
    lastNotified.set(a.path, now);
    notify(`${a.name} закрыт`, 'Это приложение работает только через S Tunnel, когда все проверки защиты пройдены. Нажмите, чтобы открыть S Tunnel.',
      () => { ctx.window.show(); connect(); });
  },
});
tunnel.beforeRestore = () => guard.beforeRestore();

// ---- События туннеля ----
tunnel.on('state', (st) => {
  ctx.send('state', st);
  ctx.tray.update(st.state);
  if (st.state === 'on') { ctx.places.findProxy(); ctx.programs.ask(); } else if (st.state === 'off') ctx.places.findOwn();
});
tunnel.on('phase', (n) => ctx.send('phase', n));
tunnel.on('retry', () => connect().catch(() => {})); // настройки читаются заново: их могли исправить
tunnel.on('resolved', (ip) => patchSettings({ cachedIp: ip }));
// Быстрый стек не заработал на этом компьютере — запоминаем, чтобы не терять время при каждом подключении
tunnel.on('stack-fallback', () => {
  ctx.send('settings', publicSettings(patchSettings({ fastStack: false })));
  ctx.send('toast', 'Быстрый сетевой стек не заработал на этом компьютере — включён совместимый');
});

// ---- «Обход»: zapret (Discord, YouTube) + TG WS Proxy (Telegram) ----
// Для «Обхода» туннель выключен, если обычный интернет открыт — в том числе после ошибки подключения
const bypassSees = () => (tunnel.state === 'error' && !tunnel.closed ? 'off' : tunnel.state);
const bypass = ctx.bypass = new Bypass({
  log,
  getCfg: () => loadSettings().bypass,
  setCfg: (patch) => { const s = loadSettings(); s.bypass = { ...s.bypass, ...patch }; saveSettings(s); },
  tunnelState: bypassSees,
});
bypass.on('status', (st) => { ctx.send('bypass', st); if (loadSettings().mode === 'bypass') ctx.tray.update(); });
// туннель включился или выключился — ставим zapret на паузу или возвращаем
let wasOff = true;
tunnel.on('state', () => {
  const off = bypassSees() === 'off';
  if (off === wasOff) return;
  wasOff = off;
  if (loadSettings().bypass.enabled) bypass.apply().catch(() => {});
});
async function setBypassEnabled(on) {
  const s = loadSettings();
  s.bypass.enabled = on;
  saveSettings(s);
  await bypass.apply();
}

// ---- Защита: сторож брандмауэра, проверка всех пунктов каждые 30 с, пробуждение после сна ----
const fwWatch = new FirewallWatch({
  tunnel,
  onFix: (why) => notify('S Tunnel вернул блокировку', `Другая программа изменила настройки: ${why}. Обычно это антивирус или «чистильщик».`),
});
const health = ctx.health = new HealthMonitor({
  tunnel,
  getSettings: loadSettings,
  getTz: () => ctx.disguise.zone(),
  repairGuard: () => guard.installTask(),
  reapplyTz: (why) => ctx.disguise.reapplyZone(why),
});
const wake = new WakeGuard({
  tunnel,
  hasNetwork: () => leak.physicalAddresses().some((a) => a.family === 'IPv4'),
  probe: () => leak.publicIPv4(5000),
  reconnect: () => { ctx.disguise.forget(); return tunnel.connect(connectionSettings(), { force: true }); },
  verify: () => health.check(),
});
let alerted = false;
health.on('change', ({ ok, problems, notify: loud }) => {
  ctx.send('health', health.snapshot());
  ctx.tray.update();
  if (!ok && loud && problems.length && tunnel.state !== 'off') {
    const guarded = loadSettings().guardedApps.length > 0;
    alerted = true;
    for (const p of problems) log(`ПРОБЛЕМА: ${p}`);
    if (guarded) log('Программы «Только с прокси» отключены от интернета до устранения проблемы');
    notify('S Tunnel: проблема с защитой', problems.slice(0, 3).join('\n') + (guarded ? '\nПрограммы «Только с прокси» отключены от интернета.' : ''), () => ctx.window.show());
  } else if (ok && alerted) {
    alerted = false;
    log('Все проверки снова пройдены');
    notify('S Tunnel: всё снова в порядке', 'Все проверки пройдены. Программы «Только с прокси» снова работают.');
  }
});

// Прокси завис: IP скрыт, поэтому защищённые программы не трогаем, только предупреждаем
const stall = new StallWatch({ tunnel });
stall.on('change', (stalled) => {
  health.stalled = stalled;
  ctx.send('health', health.snapshot());
  ctx.tray.update();
  if (tunnel.state !== 'on') return; // туннель отключили или он оборвался: об этом скажут и без нас
  log(stalled ? 'Прокси завис: загрузки через него замирают. IP скрыт, утечки нет' : 'Прокси снова работает: загрузки проходят');
  if (stalled) notify('S Tunnel: прокси завис', 'IP скрыт, но сайты почти не грузятся. Дело может быть в прокси или в вашем интернете.', () => ctx.window.show());
  else notify('S Tunnel: прокси снова работает', 'Загрузки через прокси проходят.');
});

// ---- Подключить и отключить ----
async function connect() {
  ctx.disguise.forget();
  const s = loadSettings();
  if (s.mode === 'bypass') throw new Error('Режим «Только обход»: прокси выключен. Переключите режим в Настройках.');
  if (!s.host || !s.port) { ctx.window.show(); ctx.send('toast', 'Укажите адрес и порт прокси'); return; }
  await tunnel.connect(connectionSettings(s));
}
async function disconnect() {
  try { await tunnel.disconnect(); }
  catch (e) {
    dialog.showErrorBox('S Tunnel', `Не удалось восстановить брандмауэр: ${e.message}\n\nЗапустите аварийный скрипт: ${emergencyScript}`);
  }
}

// ---- Запуск ----
require('./src/app/ipc')(ctx);
app.on('second-instance', (_e, argv) => ctx.window.again(argv));

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null); // иначе сочетания Ctrl+R, Ctrl+W и Ctrl+«плюс» действуют на само окно
  ctx.tray.start();
  ctx.window.open();
  addTasks();

  if (!(await firewall.isAdmin())) {
    dialog.showErrorBox('S Tunnel', 'Нужны права администратора (TUN-адаптер и брандмауэр). Запустите приложение от имени администратора.');
  }
  ctx.journal.start();
  const s = loadSettings();
  // папка, из которой фоновая защита работает от имени системы: закрываем её до первого обращения
  await protect.lockState(path.dirname(FAKEIP_DB)).catch((e) => log(`Папка состояния: ${e.message}`));
  guard.start().catch((e) => log(`Фоновая защита приложений: ${e.message}`));
  health.start();
  fwWatch.start();
  stall.start();
  powerMonitor.on('suspend', () => wake.sleep());
  powerMonitor.on('resume', () => wake.wake().catch((e) => log(`После сна: ${e.message}`)));
  bypass.start();
  const afterUpdate = afterUpdateReconnect = updater.consumeReconnectFlag();
  if (!afterUpdate) removeFakeIpTable(); // остатки после сбоя/выключения компьютера
  if (!(await firewall.isActive().catch(() => false))) ctx.disguise.applyLocation(false); // местоположение осталось выключенным после сбоя
  if (afterUpdate) log(`Обновлено до версии ${app.getVersion()}. Переподключаюсь…`);
  if (s.mode !== 'bypass' && (s.autoConnect || afterUpdate) && s.host) connect().catch(() => {});
  else {
    tz.restore().catch(() => {}); // остался пояс прокси после сбоя — возвращаем ваш
    ctx.places.findOwn();
  }
  updater.start();
});

// ---- Выход: ВСЕГДА пытаемся вернуть систему в исходное состояние ----
function removeFakeIpTable() { try { fs.rmSync(FAKEIP_DB, { force: true }); } catch {} } // таблица FakeIP = список посещённых сайтов

process.on('uncaughtExceptionMonitor', (e) => { try { log(`Сбой программы: ${e.stack || e.message}`); ctx.journal.flush(); } catch {} });
app.on('window-all-closed', (e) => e.preventDefault());
app.on('will-quit', () => ctx.journal.flush());

let bypassStopped = false, restored = false;
app.on('before-quit', async (e) => {
  ctx.quitting = true;
  if (ctx.updating) return; // новая версия сама переподключится и подхватит утилиты обхода
  // утилиты обхода живут, пока открыт S Tunnel
  if (!bypassStopped) {
    bypassStopped = true;
    if (loadSettings().bypass.enabled) { e.preventDefault(); await bypass.stopAll().catch(() => {}); app.quit(); return; }
  }
  if (tunnel.state === 'off') { removeFakeIpTable(); return; }
  if (restored) return;
  e.preventDefault();
  try { await tunnel.disconnect(); } catch { /* kill switch останется — это безопасно */ }
  removeFakeIpTable();
  restored = true;
  app.quit();
});
