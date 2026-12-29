'use strict';
const { app, BrowserWindow, Tray, Menu, ipcMain, safeStorage, nativeImage, dialog, shell, Notification, screen, powerMonitor, clipboard } = require('electron');
const path = require('path');
const os = require('os');
const fs = require('fs');
const report = require('./src/report');
const { Tunnel, FAKEIP_DB } = require('./src/tunnel');
const { PROTOCOLS } = require('./src/core-config');
const firewall = require('./src/firewall');
const tz = require('./src/timezone');
const privacy = require('./src/privacy');
const protect = require('./src/protect');
const { Updater } = require('./src/updater');
const { FirewallWatch } = require('./src/fwwatch');
const { HealthMonitor } = require('./src/health');
const { AppGuard } = require('./src/appguard');
const { WakeGuard } = require('./src/wake');
const leak = require('./src/leakcheck');
const { Bypass, TG_EXE } = require('./src/bypass');
const { validateAppPath, validateAppDir, validatePfn, lc } = require('./src/appscan');

if (!app.requestSingleInstanceLock()) { app.quit(); process.exit(0); }

const userDir = app.getPath('userData');
const settingsPath = path.join(userDir, 'settings.json');
const corePath = app.isPackaged
  ? path.join(process.resourcesPath, 'bin', 'sing-box.exe')
  : path.join(__dirname, 'bin', 'sing-box.exe');
const emergencyScript = app.isPackaged
  ? path.join(process.resourcesPath, 'scripts', 'emergency-restore.cmd')
  : path.join(__dirname, 'scripts', 'emergency-restore.cmd');

const DEFAULTS = {
  host: '', port: 8080, protocol: 'http', username: '', passwordEnc: '',
  allowLan: false, dnsServer: '1.1.1.1', autoConnect: false, autostart: false, mode: 'full', fakeIp: true, fastStack: true, hideLocation: true, askPlace: true, cachedIp: '', guardedApps: [], excludedApps: [], syncTimezone: true,
  winBox: null, miniBox: null, startMini: false, widgetTop: false, // размеры окна и виджета; виджет — то же окно, только маленькое
  bypass: {},
};
const BYPASS_DEFAULTS = { enabled: false, zapret: true, tg: true, strategy: 'general.bat', pauseWithTunnel: true, autoUpdate: true,
  zapretVersion: '', tgVersion: '', lastCheck: 0 };

function loadSettings() {
  let s;
  try {
    const raw = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    s = { ...DEFAULTS, ...raw };
    // до 0.17 был один флажок «Запуск с Windows и автоподключение»
    if (!('autostart' in raw)) s.autostart = !!raw.autoConnect;
  } catch { return { ...DEFAULTS, bypass: { ...BYPASS_DEFAULTS } }; }
  // mode: 'full' — прокси + обход; 'bypass' — только обход (zapret и Telegram), без прокси
  if (!['full', 'bypass'].includes(s.mode)) s.mode = 'full';
  // миграция со старой версии, где был флажок tls
  if ('tls' in s) { if (!PROTOCOLS.includes(s.protocol) || s.protocol === 'http') s.protocol = s.tls ? 'https' : 'http'; delete s.tls; }
  if (!PROTOCOLS.includes(s.protocol)) s.protocol = 'http';
  // элементы: {type:'dir'|'exe'|'pkg', path, name}; старые записи (без type) — это .exe
  const clean = (list) => (Array.isArray(list) ? list : [])
    .filter((a) => a && typeof a.path === 'string')
    .map((a) => ({ type: ['dir', 'pkg'].includes(a.type) ? a.type : 'exe', path: a.path, name: String(a.name || path.basename(a.path)) }))
    .filter((a) => !validateEntry(a));
  s.guardedApps = clean(s.guardedApps);
  s.excludedApps = clean(s.excludedApps);
  s.bypass = { ...BYPASS_DEFAULTS, ...(s.bypass && typeof s.bypass === 'object' ? s.bypass : {}) };
  return s;
}
function validateEntry(e) {
  if (e.type === 'dir') return validateAppDir(e.path);
  if (e.type === 'pkg') return validatePfn(e.path);
  return validateAppPath(e.path);
}
function saveSettings(s) {
  fs.mkdirSync(userDir, { recursive: true });
  fs.writeFileSync(settingsPath, JSON.stringify(s, null, 2));
  secretsCache = null;
}
function decryptPassword(s) {
  if (!s.passwordEnc) return '';
  try { return safeStorage.decryptString(Buffer.from(s.passwordEnc, 'base64')); } catch { return ''; }
}
function publicSettings(s) {
  const { passwordEnc, ...rest } = s;
  return { ...rest, hasPassword: !!passwordEnc };
}

let win = null;
let tray = null;
let quitting = false;
const logBuf = [];
// ---- Отчёт о проблеме: журнал без адресов, логина и пароля (src/report.js). Сам никуда не отправляется ----
let secretsCache = null;
function secrets() {
  if (!secretsCache) {
    const s = loadSettings();
    const names = [...s.guardedApps, ...s.excludedApps].flatMap((a) => [a.name, path.win32.basename(a.path)]);
    const env = process.env;
    secretsCache = { host: s.host, port: s.port, username: s.username, password: decryptPassword(s), user: env.USERNAME, computer: env.COMPUTERNAME,
      programs: [...new Set(names.filter((n) => n && n.length > 1))].sort((a, b) => b.length - a.length) };
  }
  return { ...secretsCache, proxyIp: tunnel.proxyIp || '', adapters: Object.keys(os.networkInterfaces()) };
}
const cleaner = new report.Cleaner(secrets);
const savedLog = new report.SavedLog(path.join(userDir, 'last-log.txt'));
let reportText = '';
const tunnel = new Tunnel({ corePath, workDir: path.join(userDir, 'core') });
// Быстрый стек не заработал на этом компьютере — запоминаем, чтобы не терять время при каждом подключении
tunnel.on('stack-fallback', () => {
  const s = loadSettings(); s.fastStack = false; saveSettings(s);
  send('settings', publicSettings(s));
  send('toast', 'Быстрый сетевой стек не заработал на этом компьютере — включён совместимый');
});
const removeFakeIpTable = () => { try { fs.rmSync(FAKEIP_DB, { force: true }); } catch {} };

const send = (ch, data) => { if (win && !win.isDestroyed()) win.webContents.send(ch, data); };
let updating = false;
let afterUpdateReconnect = false;
const updater = new Updater({
  tunnel,
  send: (ch, d) => { send(ch, d); if (d.state === 'ready') updateTray(); },
  log: (l) => tunnel.log(l),
  // автоподключение при запуске (или переподключение после обновления) — проверим уже через туннель
  willAutoConnect: () => { const s = loadSettings(); return s.mode !== 'bypass' && !!s.host && (s.autoConnect || afterUpdateReconnect); },
  onAvailable: (version) => {
    updateTray();
    if (!Notification.isSupported()) return;
    const n = new Notification({
      title: `Доступна новая версия S Tunnel ${version}`,
      body: `У вас ${app.getVersion()}. Нажмите, чтобы открыть и обновить.`,
      icon: path.join(__dirname, 'assets', 'icon.png'),
    });
    n.on('click', () => { showWindow(); send('show-tab', 'settings'); });
    n.show();
  },
});

// ---- «Только через S Tunnel» ----
// Если Telegram работает только через S Tunnel, TG WS Proxy (через него Telegram ходит в сеть по
// 127.0.0.1) получает ту же защиту — иначе при выключенном туннеле Telegram выходил бы напрямую.
const TELEGRAM_RE = /telegram|ayugram|kotatogram|64gram|unigram/i;
function guardedWithCompanions() {
  const s = loadSettings();
  const list = s.guardedApps;
  if (list.some((a) => TELEGRAM_RE.test(`${a.name} ${a.path}`))) {
    return [...list, { type: 'exe', path: TG_EXE, name: 'TG WS Proxy (для Telegram)' }];
  }
  return list;
}

const lastNotified = new Map();
const guard = new AppGuard({
  guardScript: app.isPackaged
    ? path.join(process.resourcesPath, 'scripts', 'guard.ps1')
    : path.join(__dirname, 'scripts', 'guard.ps1'),
  log: (l) => tunnel.log(l),
  getApps: () => guardedWithCompanions(),
  onBlocked: (a) => {
    tunnel.log(`Закрыто приложение ${a.name}: туннель не подключён или проверка защиты не пройдена`);
    send('blocked', a.name);
    const now = Date.now();
    if (now - (lastNotified.get(a.path) || 0) < 5000) return;
    lastNotified.set(a.path, now);
    if (Notification.isSupported()) {
      const n = new Notification({
        title: `${a.name} закрыт`,
        body: 'Это приложение работает только через S Tunnel, когда все проверки защиты пройдены. Нажмите, чтобы открыть S Tunnel.',
        icon: path.join(__dirname, 'assets', 'icon.png'),
      });
      n.on('click', () => { showWindow(); doConnect(); });
      n.show();
    }
  },
});
tunnel.beforeRestore = () => guard.beforeRestore();

// ---- Часовой пояс прокси ----
let tzInfo = null; // { iana, win, place, ip }
const proxyKey = (s) => `${s.host}:${s.port}`;
function saveTzCache(info) {
  const s = loadSettings();
  s.tzCache = { proxy: proxyKey(s), iana: info.iana, win: info.win, place: info.place || '', lat: info.lat, lon: info.lon };
  saveSettings(s);
  sendPlaces();
}
// ---- Точки на планете: «Вы» и прокси ----
let ownPlace = null; // {lat, lon} — только в памяти
let proxyPlace = null; // {proxy, lat, lon, place}
const bootZone = tz.savedZone(path.join(path.dirname(FAKEIP_DB), 'timezone.json')) || Intl.DateTimeFormat().resolvedOptions().timeZone; // запасной вариант, пока место по IP не известно
function places() {
  const s = loadSettings(), c = s.tzCache;
  const p = proxyPlace && proxyPlace.proxy === proxyKey(s) ? proxyPlace : (c && c.proxy === proxyKey(s) && c.lat !== undefined ? c : null);
  return { own: ownPlace, zone: bootZone, proxy: p && { lat: p.lat, lon: p.lon, place: p.place || '' } };
}
function sendPlaces() { send('places', places()); }
// Прямой запрос — только пока сеть открыта: при выключенном туннеле или в начале подключения,
// до kill switch. Перед закрытием сети запрос обрывается.
let ownAsk = null;
let ownAt = 0;
async function findOwnPlace(ms, open) {
  if (ownAsk || !loadSettings().askPlace) return;
  const ask = ownAsk = new AbortController();
  try {
    if (!open && await firewall.isActive().catch(() => true)) return;
    if (ask.signal.aborted) return;
    const place = await tz.detectOwnPlace(ask.signal, ms);
    if (ask.signal.aborted) return; // пока ждали ответ, запрос места выключили
    ownPlace = place;
    ownAt = Date.now();
    sendPlaces();
  } catch (e) { if (!ask.signal.aborted) tunnel.log(`Место на планете: ${e.message}`); } finally { if (ownAsk === ask) ownAsk = null; }
}
tunnel.whileOpen = () => (ownPlace ? null : findOwnPlace(2500, true)); // подключение это не задерживает: замер IP идёт столько же
tunnel.on('closing', () => { ownAsk?.abort(); ownAsk = null; });
// Место прокси, когда часовой пояс не меняем (иначе оно приходит вместе с поясом)
async function findProxyPlace() {
  const s = loadSettings();
  if (places().proxy && (proxyPlace || s.syncTimezone)) return;
  const gen = tunnel.gen;
  const info = await tz.detectProxyTimezone().catch(() => null);
  if (!info || gen !== tunnel.gen || info.lat === undefined) return;
  proxyPlace = { proxy: proxyKey(s), lat: info.lat, lon: info.lon, place: info.place || '' };
  sendPlaces();
}

async function applyProxyTimezone() {
  if (!loadSettings().syncTimezone) return;
  tunnel.log('Определяю часовой пояс прокси…');
  const info = await tz.detectProxyTimezone();
  const cache = loadSettings().tzCache;
  const win = await tz.applyIana(info.iana, cache && cache.iana === info.iana ? cache.win : '');
  tzInfo = { ...info, win };
  saveTzCache(tzInfo);
  tunnel.log(`Часовой пояс Windows: ${info.iana} (${win})${info.place ? `, как у прокси — ${info.place}` : ''}`);
}
// Повторное подключение к тому же прокси: пояс из кэша ставим сразу, одновременно с kill switch
tunnel.beforeCore = async (settings) => {
  const s = loadSettings();
  if (s.hideLocation) applyLocation(true); // одновременно с kill switch, подключение не ждёт
  const c = s.tzCache;
  if (!s.syncTimezone || !c || c.proxy !== proxyKey(settings) || !c.iana) return;
  const win = await tz.applyIana(c.iana, c.win);
  tzInfo = { iana: c.iana, win, place: c.place, cached: true };
  tunnel.log(`Часовой пояс Windows: ${c.iana} (из прошлого подключения${c.place ? ` — ${c.place}` : ''}), сверяю в фоне`);
};
tunnel.afterConnect = async () => {
  if (tzInfo?.cached) {
    // сверка с геолокацией — в фоне, подключение не ждёт; если пояс прокси сменился — поставим новый
    const prev = tzInfo;
    const gen = tunnel.gen;
    tz.detectProxyTimezone().then(async (info) => {
      // ответ от прошлого подключения (туннель уже отключили/переподключили) — не верим ему
      if (gen !== tunnel.gen || !['on', 'connecting'].includes(tunnel.state)) return;
      if (info.iana !== prev.iana) {
        tunnel.log(`Пояс прокси изменился: ${prev.iana} → ${info.iana}`);
        const win = await tz.applyIana(info.iana);
        tzInfo = { ...info, win };
      } else tzInfo = { ...info, win: prev.win };
      saveTzCache(tzInfo);
    }).catch((e) => { if (gen === tunnel.gen) tunnel.log(`Сверка часового пояса не удалась (${e.message}), оставляю пояс из прошлого подключения`); });
    return;
  }
  return applyProxyTimezone().catch((e) => { tzInfo = { error: e.message }; throw e; });
};
// Местоположение по Wi-Fi: выключено, пока туннель включён
async function applyLocation(hide) {
  try {
    if (hide) { await privacy.hideLocation(); tunnel.log('Определение местоположения Windows выключено на время туннеля'); }
    else if (await privacy.restoreLocation()) tunnel.log('Определение местоположения Windows возвращено как было');
  } catch (e) { tunnel.log(`Местоположение: ${e.message}`); }
}
tunnel.afterRestore = async () => { await applyLocation(false); await tz.restore(); if (tzInfo && !tzInfo.error) tunnel.log('Часовой пояс Windows возвращён'); tzInfo = null; };
tunnel.extraChecks = async () => {
  const s0 = loadSettings();
  const excl = s0.excludedApps.length
    ? [{ key: 'excl', name: 'Исключения', ok: true, detail: `напрямую, мимо прокси: ${s0.excludedApps.map((x) => x.name).join(', ')}` }]
    : [];
  const [ks, gd, tzr, loc, vm] = await Promise.all([killSwitchCheck(), guardCheck(s0), tzCheck(), locationCheck(s0), vmCheck()]);
  return [ks, ...gd, ...excl, ...tzr, ...loc, ...vm];
};
// warn: не утечка IP самого компьютера — показываем жёлтым, защищённые приложения не отключаем
async function locationCheck(s0) {
  if (!s0.hideLocation) return [];
  const hidden = await privacy.locationHidden().catch(() => null);
  if (hidden === null) return [];
  return [{ key: 'location', name: 'Местоположение', ok: true, warn: !hidden,
    detail: hidden ? 'выключено: программы и сайты не видят Wi-Fi сети вокруг и GPS' : 'не удалось выключить — программы могут определить ваш город по Wi-Fi' }];
}
let vmTold = ''; // о машинах без сети говорим один раз, а не каждые 30 секунд
async function vmCheck() {
  const [list, nat] = await Promise.all([privacy.bridgedVms().catch(() => []), loadSettings().allowLan ? [] : privacy.nattedVms().catch(() => [])]);
  const cut = nat.length ? `без сети, пока включён туннель: ${nat.join(', ')}` : '';
  if (cut && cut !== vmTold) send('toast', `Hyper-V: ${nat.join(', ')} — без сети, пока включён туннель`);
  if (cut !== vmTold) { vmTold = cut; if (cut) tunnel.log(`Виртуальные машины Hyper-V ${cut}. Это не утечка: kill switch закрывает им выход`); }
  if (list.length) {
    return [{ key: 'vm', name: 'Виртуальные машины', ok: true, warn: true,
      detail: `в режиме «Сетевой мост» выходят мимо туннеля с вашим IP: ${list.join(', ')}. Чтобы скрыть IP, отключите мост${cut ? `. Hyper-V ${cut}` : ''}` }];
  }
  return cut ? [{ key: 'vm', name: 'Виртуальные машины', ok: true, detail: `Hyper-V ${cut}. Утечки нет` }] : [];
}
async function killSwitchCheck() {
  const r = await firewall.killSwitchStatus().catch((e) => ({ ok: false, detail: `не удалось проверить (${e.message})` }));
  return { key: 'killswitch', name: 'Kill switch', ok: r.ok, detail: r.ok ? r.detail : `не работает: ${r.detail}` };
}
async function guardCheck(s0) {
  if (!s0.guardedApps.length) return [];
  const st = await firewall.guardStatus();
  const ok = st.task === 'Running' && st.firewall;
  const why = st.task !== 'Running' ? `фоновая задача не работает (${st.task})` : 'брандмауэр Windows выключен';
  return [{ key: 'guard', name: 'Защита «Только через S Tunnel»', ok,
    detail: ok ? `работает (${s0.guardedApps.length} прил.)` : `не работает: ${why}` }];
}
async function tzCheck() {
  if (!loadSettings().syncTimezone) return [];
  if (!tzInfo || tzInfo.error) {
    return [{ key: 'tz', name: 'Часовой пояс', ok: false, detail: `не совпадает с прокси: ${tzInfo?.error || 'не определён'}` }];
  }
  const cur = await tz.currentWindowsZone().catch(() => '');
  const ok = cur === tzInfo.win;
  return [{ key: 'tz', name: 'Часовой пояс', ok, detail: ok ? `${tzInfo.iana}${tzInfo.place ? ` — ${tzInfo.place}` : ''}, как у прокси` : `в Windows ${cur}, а у прокси ${tzInfo.win}` }];
};

tunnel.on('log', (line) => {
  const l = `[${new Date().toLocaleTimeString('ru-RU')}] ${line}`;
  logBuf.push(l); if (logBuf.length > 500) logBuf.shift();
  try { savedLog.add(cleaner.line(l)); } catch { savedLog.add('[строка скрыта: не удалось убрать личные данные]'); }
  send('log', l);
});
tunnel.on('state', (st) => {
  send('state', st); updateTray(st.state);
  if (st.state === 'on') { findProxyPlace(); askPrograms(); } else if (st.state === 'off') findOwnPlace();
});
tunnel.on('retry', () => doConnect().catch(() => {})); // настройки читаются заново: их могли исправить
tunnel.on('phase', (n) => send('phase', n));

// ---- Какие программы сейчас в туннеле (для линий на планете и списка «Приложения») ----
const KNOWN = { chrome: 'Chrome', msedge: 'Edge', firefox: 'Firefox', browser: 'Яндекс Браузер', telegram: 'Telegram', discord: 'Discord', claude: 'Claude', steam: 'Steam', steamwebhelper: 'Steam', spotify: 'Spotify', code: 'VS Code', epicgameslauncher: 'Epic Games', whatsapp: 'WhatsApp', opera: 'Opera', brave: 'Brave', qbittorrent: 'qBittorrent', zoom: 'Zoom' };
const SYSTEM_RE = /\\windows\\|\\windowsapps\\microsoft(windows)?\.|\\s tunnel\\|sing-box|tgwsproxy|\\windows defender\\/i;
let programs = [];
let programsTimer = null;
const visible = () => win && !win.isDestroyed() && win.isVisible() && !win.isMinimized();
async function askPrograms() {
  clearTimeout(programsTimer);
  if (tunnel.state !== 'on') { programs = []; send('programs', programs); return; }
  if (visible()) {
    try {
      const seen = new Map();
      for (const p of await tunnel.programs()) {
        if (SYSTEM_RE.test(p.path)) continue;
        const base = path.win32.basename(p.path).replace(/\.exe$/i, '');
        const name = KNOWN[base.toLowerCase()] || base.charAt(0).toUpperCase() + base.slice(1);
        if (!seen.has(name)) seen.set(name, { name, path: p.path, direct: p.direct });
      }
      programs = [...seen.values()].slice(0, 30);
      send('programs', programs);
    } catch { /* список не критичен: линии останутся без имён */ }
  }
  programsTimer = setTimeout(askPrograms, 5000);
}

// ---- «Обход блокировок»: zapret (Discord, YouTube) + TG WS Proxy (Telegram) ----
const bypass = new Bypass({
  getCfg: () => loadSettings().bypass,
  setCfg: (patch) => { const s = loadSettings(); s.bypass = { ...s.bypass, ...patch }; saveSettings(s); },
  log: (l) => tunnel.log(l),
  tunnelState: () => tunnel.state,
  hasExclusions: () => loadSettings().excludedApps.length > 0,
});
bypass.on('status', (st) => { send('bypass', st); if (loadSettings().mode === 'bypass') updateTray(); });
// туннель включился/выключился — ставим zapret на паузу или возвращаем
let bypassLastTunnel = 'off';
tunnel.on('state', (st) => {
  const on = st.state === 'on', was = bypassLastTunnel === 'on';
  if (['on', 'off'].includes(st.state)) bypassLastTunnel = st.state;
  if (on !== was && ['on', 'off'].includes(st.state) && loadSettings().bypass.enabled) bypass.apply().catch(() => {});
});

// ---- Сторож блокировки: брандмауэр выключили или сбросили — возвращаем за секунды ----
const fwWatch = new FirewallWatch({ tunnel, onFix: (why) => {
  if (Notification.isSupported()) new Notification({ title: 'S Tunnel вернул блокировку', body: `Другая программа изменила настройки: ${why}. Обычно это антивирус или «чистильщик».`, icon: path.join(__dirname, 'assets', 'icon.png') }).show();
} });

// ---- Постоянный контроль: все пункты проверки каждые 30 с ----
const health = new HealthMonitor({
  tunnel,
  getSettings: loadSettings,
  getTz: () => tzInfo,
  repairGuard: () => guard.installTask(),
  reapplyTz: async (why) => {
    tunnel.log(`Часовой пояс: ${why} — ставлю заново`);
    const prev = tzInfo;
    try { tzInfo = null; await applyProxyTimezone(); }
    catch (e) {
      // Геосервисы временно недоступны, но пояс прокси уже стоит — это не проблема
      const cur = prev?.win ? await tz.currentWindowsZone().catch(() => '') : '';
      if (prev?.win && cur === prev.win && why !== 'IP прокси сменился') {
        tzInfo = prev;
        tunnel.log('Сервисы определения пояса недоступны — оставляю уже установленный пояс прокси');
        return;
      }
      if (prev?.win && cur !== prev.win) {
        // пояс сбился, а заново определить нельзя — ставим прежний пояс прокси
        try { await tz.applyIana(prev.iana); tzInfo = prev; tunnel.log(`Вернул часовой пояс прокси ${prev.iana}`); return; } catch {}
      }
      tzInfo = { error: e.message };
      throw e;
    }
  },
});
// ---- Сон: после пробуждения проверяем туннель сразу, а не ждём плановой проверки ----
const wake = new WakeGuard({
  tunnel,
  hasNetwork: () => leak.physicalAddresses().some((a) => a.family === 'IPv4'),
  probe: () => leak.publicIPv4(5000),
  reconnect: () => { const s = loadSettings(); tzInfo = null; return tunnel.connect({ ...s, password: decryptPassword(s) }, { force: true }); },
  verify: () => health.check(),
});
let healthAlerted = false;
health.on('change', ({ ok, problems, notify }) => {
  send('health', health.snapshot());
  updateTray();
  if (!ok && notify && problems.length && tunnel.state !== 'off') {
    healthAlerted = true;
    for (const p of problems) tunnel.log(`ПРОБЛЕМА: ${p}`);
    if (loadSettings().guardedApps.length) tunnel.log('Приложения «Только через S Tunnel» отключены от интернета до устранения проблемы');
    if (Notification.isSupported()) {
      const guarded = loadSettings().guardedApps.length;
      const n = new Notification({
        title: 'S Tunnel: проблема с защитой',
        body: problems.slice(0, 3).join('\n') + (guarded ? '\nПриложения «Только через S Tunnel» отключены от интернета.' : ''),
        icon: path.join(__dirname, 'assets', 'icon.png'),
      });
      n.on('click', showWindow);
      n.show();
    }
  } else if (ok && healthAlerted) {
    healthAlerted = false;
    tunnel.log('Все проверки снова пройдены');
    if (Notification.isSupported()) {
      new Notification({ title: 'S Tunnel: всё снова в порядке', body: 'Все проверки пройдены. Приложения «Только через S Tunnel» снова работают.', icon: path.join(__dirname, 'assets', 'icon.png') }).show();
    }
  }
});
tunnel.on('resolved', (ip) => { const s = loadSettings(); s.cachedIp = ip; saveSettings(s); });

const STATE_TEXT = {
  off: 'Отключено', connecting: 'Подключение…', on: 'Защищено',
  broken: 'Обрыв — интернет заблокирован', error: 'Ошибка — интернет заблокирован',
};

function trayIcon(state) {
  const healthy = typeof health === 'undefined' || health.snapshot().ok;
  const name = state === 'on' ? (healthy ? 'tray-on.png' : 'tray-warn.png') : (state === 'off' ? 'tray-off.png' : 'tray-warn.png');
  return nativeImage.createFromPath(path.join(__dirname, 'assets', name));
}

function updateTray(state = tunnel.state) {
  if (!tray) return;
  if (loadSettings().mode === 'bypass') return updateTrayBypass();
  tray.setImage(trayIcon(state));
  const label = state === 'on' && !health.snapshot().ok ? 'Проблема с защитой — см. окно' : (STATE_TEXT[state] || state);
  tray.setToolTip(`S Tunnel — ${label}`);
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: `Статус: ${label}`, enabled: false },
    { type: 'separator' },
    { label: 'Открыть окно', click: () => setMini(false) },
    { label: 'Открыть виджет', click: () => setMini(true) },
    { label: 'Подключить', enabled: state !== 'on' && state !== 'connecting', click: () => doConnect() },
    { label: 'Отключить (вернуть обычный интернет)', enabled: state !== 'off', click: () => doDisconnect() },
    { type: 'separator' },
    ...(updater.status.state === 'available'
      ? [{ label: `Доступно обновление ${updater.status.available}`, click: () => { showWindow(); send('show-tab', 'settings'); } }] : []),
    ...(updater.status.state === 'ready'
      ? [{ label: `Установить обновление ${updater.status.available}`, click: showWindow }] : []),
    { label: 'Выход', click: () => { quitting = true; app.quit(); } },
  ]));
}

// Трей в режиме «Только обход»
function updateTrayBypass() {
  const st = bypass.snapshot();
  const on = !!st.cfg.enabled;
  const okAll = (!st.cfg.zapret || st.zapret) && (!st.cfg.tg || st.tg);
  const label = st.busy ? 'Запуск…' : (!on ? 'Обход выключен' : (okAll ? 'Обход работает' : 'Обход работает частично'));
  tray.setImage(nativeImage.createFromPath(path.join(__dirname, 'assets', !on ? 'tray-off.png' : (okAll && !st.busy ? 'tray-on.png' : 'tray-warn.png'))));
  tray.setToolTip(`S Tunnel — ${label}`);
  const key = `${label}|${on}|${updater.status.state}`;
  if (updateTrayBypass.key === key) return;
  updateTrayBypass.key = key;
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: `Статус: ${label}`, enabled: false },
    { type: 'separator' },
    { label: 'Открыть окно', click: () => setMini(false) },
    { label: 'Открыть виджет', click: () => setMini(true) },
    { label: on ? 'Выключить обход' : 'Включить обход', enabled: !st.busy, click: () => setBypassEnabled(!on).catch((e) => send('toast', e.message)) },
    { type: 'separator' },
    ...(updater.status.state === 'available'
      ? [{ label: `Доступно обновление ${updater.status.available}`, click: () => { showWindow(); send('show-tab', 'settings'); } }] : []),
    ...(updater.status.state === 'ready'
      ? [{ label: `Установить обновление ${updater.status.available}`, click: showWindow }] : []),
    { label: 'Выход', click: () => { quitting = true; app.quit(); } },
  ]));
}
async function setBypassEnabled(on) {
  const s = loadSettings();
  s.bypass.enabled = on;
  saveSettings(s);
  await bypass.apply();
}

// Windows не даёт программе, запущенной через запрос прав, встать впереди других окон — поднимаем окно сами
function bringToFront() {
  win.setAlwaysOnTop(true);
  win.show(); win.focus(); win.moveTop();
  setTimeout(() => { if (win && !win.isDestroyed()) win.setAlwaysOnTop(isMini(win.getBounds()) && !win.isMaximized() && !!loadSettings().widgetTop); }, 300);
}
function showWindow() {
  if (!win) createWindow();
  if (win.isMinimized()) win.restore();
  win.show(); win.focus();
  if (tunnel.state === 'off' && ownAt && Date.now() - ownAt > 10 * 60 * 1000) findOwnPlace(); // могли сменить сеть
}

// ---- Окно: рисует себя само, без рамки Windows, и тянется за любой край ----
// Маленькое окно — это виджет: интерфейс перестраивается под размер (renderer/layout.js).
// Последние размеры большого окна и виджета запоминаются отдельно, кнопка переключает между ними.
const BIG = { width: 460, height: 720 }, MINI = { width: 360, height: 170 };
const isMini = (b) => b.width < 340 || b.height < 400;
/** Чтобы окно не оказалось за краем экрана (отключили монитор, сменили разрешение). */
function onScreen(box, size, corner) {
  const area = (box ? screen.getDisplayMatching(box) : screen.getPrimaryDisplay()).workArea;
  const b = box || { ...size, x: corner ? area.x + area.width - size.width - 24 : area.x + (area.width - size.width) / 2, y: corner ? area.y + 24 : area.y + (area.height - size.height) / 2 };
  const width = Math.round(Math.min(b.width, area.width)), height = Math.round(Math.min(b.height, area.height));
  return { width, height, x: Math.round(Math.max(area.x, Math.min(b.x, area.x + area.width - width))), y: Math.round(Math.max(area.y, Math.min(b.y, area.y + area.height - height))) };
}
const boxFor = (mini) => { const s = loadSettings(); return mini ? onScreen(s.miniBox, MINI, true) : onScreen(s.winBox, BIG, false); };
function afterResize() {
  if (!win || win.isDestroyed() || win.isMinimized()) return;
  const b = win.getBounds(), max = win.isMaximized(), mini = !max && isMini(b), s = loadSettings();
  win.setAlwaysOnTop(mini && !!s.widgetTop);
  if (max) return;
  const key = mini ? 'miniBox' : 'winBox', was = s[key];
  if (was && ['x', 'y', 'width', 'height'].every((k) => was[k] === b[k])) return;
  s[key] = b; saveSettings(s);
}
function setMini(mini) {
  if (!win) createWindow();
  if (win.isMaximized()) win.unmaximize();
  win.setBounds(boxFor(mini));
  afterResize();
  showWindow();
}
function lockDown(w) {
  w.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  w.webContents.on('will-navigate', (e) => e.preventDefault());
}

function createWindow() {
  const s = loadSettings(), mini = s.startMini || process.argv.includes('--widget');
  win = new BrowserWindow({
    ...boxFor(mini), minWidth: 200, minHeight: 56, show: false, frame: false, resizable: true, maximizable: true, fullscreenable: false,
    title: 'S Tunnel', backgroundColor: '#0a1020', alwaysOnTop: mini && !!s.widgetTop,
    icon: path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  lockDown(win);
  win.webContents.on('did-finish-load', () => { win.webContents.setZoomFactor(1); send('max', win.isMaximized()); });
  let t;
  const later = () => { clearTimeout(t); t = setTimeout(afterResize, 400); };
  for (const ev of ['resize', 'move']) win.on(ev, later);
  win.on('maximize', () => { send('max', true); afterResize(); });
  win.on('unmaximize', () => { send('max', false); later(); });
  win.on('close', (e) => { if (!quitting) { e.preventDefault(); win.hide(); } });
}

async function doConnect() {
  tzInfo = null;
  const s = loadSettings();
  if (s.mode === 'bypass') throw new Error('Режим «Только обход»: прокси выключен. Переключите режим в Настройках.');
  if (!s.host || !s.port) { showWindow(); send('toast', 'Укажите адрес и порт прокси'); return; }
  await tunnel.connect({ ...s, password: decryptPassword(s) });
}

async function doDisconnect() {
  try { await tunnel.disconnect(); }
  catch (e) {
    dialog.showErrorBox('S Tunnel', `Не удалось восстановить брандмауэр: ${e.message}\n\nЗапустите аварийный скрипт: ${emergencyScript}`);
  }
}

// Автозапуск при входе в Windows. Ключ Run не запускает программы, требующие
// прав администратора, поэтому используем Планировщик с наивысшими правами.
function setAutostart(on) {
  if (!app.isPackaged) return;
  const { execFile } = require('child_process');
  const args = on
    ? ['/Create', '/F', '/TN', 'S Tunnel', '/SC', 'ONLOGON', '/RL', 'HIGHEST', '/TR', `"${process.execPath}" --hidden`]
    : ['/Delete', '/F', '/TN', 'S Tunnel'];
  execFile('schtasks.exe', args, { windowsHide: true }, () => {});
}

// Осталась ли блокировка после сбоя и держит ли она на самом деле (брандмауэр могли сбросить)
async function leftover() {
  if (tunnel.state !== 'off' || !(await firewall.isActive().catch(() => false))) return { killSwitchLeft: false };
  return { killSwitchLeft: true, killSwitchHolds: (await firewall.killSwitchStatus().catch(() => ({ closed: false }))).closed };
}
ipcMain.handle('get-init', async () => ({
  settings: publicSettings(loadSettings()),
  status: tunnel.snapshot(),
  log: logBuf,
  update: updater.status,
  phase: tunnel.phase || 0,
  places: places(),
  programs,
  ...(await leftover()),
}));

ipcMain.handle('save-settings', (_e, inc) => {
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
  if (typeof inc.password === 'string' && inc.password !== '') {
    s.passwordEnc = safeStorage.isEncryptionAvailable()
      ? safeStorage.encryptString(inc.password).toString('base64') : '';
  }
  if (inc.clearPassword) s.passwordEnc = '';
  saveSettings(s);
  applyPrivacyNow(s, prevHide);
  sendPlaces();
  return publicSettings(s);
});

// переключили «часовой пояс прокси» / местоположение при включённом туннеле — применяем сразу
function applyPrivacyNow(s, prevHide) {
  if (tunnel.state === 'on') {
    if (s.hideLocation !== prevHide) applyLocation(s.hideLocation);
    if (s.syncTimezone && !tzInfo?.win) applyProxyTimezone().catch((e) => tunnel.log(`Часовой пояс: ${e.message}`));
    if (!s.syncTimezone && tzInfo) tz.restore().then(() => { tzInfo = null; tunnel.log('Часовой пояс Windows возвращён'); }).catch(() => {});
  }
}

// Режим работы и запуск: не требуют настроенного прокси (в режиме «Только обход» его может не быть)
ipcMain.handle('save-prefs', async (_e, inc) => {
  const s = loadSettings();
  const was = s.mode;
  if (['full', 'bypass'].includes(inc.mode)) s.mode = inc.mode;
  if (typeof inc.autostart === 'boolean') s.autostart = inc.autostart;
  if (typeof inc.autoConnect === 'boolean') s.autoConnect = inc.autoConnect;
  const prev = { ...s };
  for (const k of ['allowLan', 'syncTimezone', 'fakeIp', 'fastStack', 'hideLocation', 'askPlace', 'startMini', 'widgetTop']) if (typeof inc[k] === 'boolean') s[k] = inc[k];
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(inc.dnsServer || '')) s.dnsServer = inc.dnsServer;
  saveSettings(s);
  if (s.hideLocation !== prev.hideLocation || s.syncTimezone !== prev.syncTimezone) applyPrivacyNow(s, prev.hideLocation);
  if (s.widgetTop !== prev.widgetTop) afterResize();
  if (s.askPlace !== prev.askPlace) {
    if (!s.askPlace) { ownAsk?.abort(); ownAsk = null; ownPlace = null; ownAt = 0; sendPlaces(); }
    else if (tunnel.state === 'off') findOwnPlace();
  }
  setAutostart(s.autostart);
  if (was !== s.mode) {
    tunnel.log(s.mode === 'bypass' ? 'Режим: только обход (без прокси)' : 'Режим: прокси + обход');
    if (s.mode === 'bypass' && tunnel.state !== 'off') await doDisconnect();
    // в «Только обход» пауза zapret из-за туннеля не нужна — пересматриваем
    if (s.bypass.enabled) bypass.apply().catch(() => {});
    updateTray();
  }
  return publicSettings(s);
});

// Два списка приложений: guarded — «Только через S Tunnel», excluded — «Исключения (без прокси)»
const LISTS = { guarded: 'guardedApps', excluded: 'excludedApps' };
const listKey = (which) => LISTS[which] || 'guardedApps';

function appsView(which = 'guarded') {
  const s = loadSettings();
  let counts = {};
  if (which === 'guarded') { try { counts = guard.counts(); } catch {} }
  return s[listKey(which)].map((a) => ({
    ...a, count: counts[a.path]?.n ?? null, truncated: !!counts[a.path]?.truncated, missing: !!counts[a.path]?.missing,
  }));
}

/** Пересекаются ли два элемента (одно и то же приложение или одно внутри другого). */
function overlaps(a, b) {
  const pa = lc(a.path), pb = lc(b.path);
  if (pa === pb) return true;
  if (a.type === 'dir' && b.type !== 'pkg' && pb.startsWith(pa + '\\')) return true;
  if (b.type === 'dir' && a.type !== 'pkg' && pa.startsWith(pb + '\\')) return true;
  return false;
}

/** Применить изменения списка: защита — фоновой задаче, исключения — перезапуском ядра. */
async function applyList(which) {
  if (which === 'guarded') { await guard.publish(); return; }
  if (tunnel.state === 'on') {
    tunnel.log('Список исключений изменён — перезапускаю ядро (интернет на пару секунд заблокирован, утечки нет)…');
    const s = loadSettings();
    await tunnel.connect({ ...s, password: decryptPassword(s) }, { force: true }).catch(() => {});
  }
  // с исключениями zapret нужен и при включённом туннеле — пересматриваем паузу
  if (loadSettings().bypass.enabled) bypass.apply().catch(() => {});
}

async function addApps(which, entries) {
  const s = loadSettings();
  const key = listKey(which);
  const otherKey = key === 'guardedApps' ? 'excludedApps' : 'guardedApps';
  const otherName = key === 'guardedApps' ? '«Исключения»' : '«Только через S Tunnel»';
  const errors = [];
  for (const e of entries) {
    const err = validateEntry(e);
    if (err) { errors.push(`${e.name}: ${err}`); continue; }
    if (s[otherKey].some((o) => overlaps(o, e))) { errors.push(`${e.name}: уже в списке ${otherName} — сначала уберите оттуда`); continue; }
    if (s[key].some((a) => lc(a.path) === lc(e.path))) continue;
    s[key].push({ type: e.type, path: e.path, name: e.name });
  }
  saveSettings(s);
  await applyList(which);
  return { apps: appsView(which), errors };
}

ipcMain.handle('apps-list', (_e, which) => appsView(which));
ipcMain.handle('guard-status', () => firewall.guardStatus());

// Установленные приложения из меню «Пуск»: приложение = папка, где лежит его программа
ipcMain.handle('apps-installed', async () => {
  const raw = await firewall.listStartMenuApps().catch(() => []);
  const byDir = new Map();
  for (const r of raw) {
    if (!r || !r.exe || /uninstall|удал|readme|help|справк|documentation|website|сайт/i.test(r.name)) continue;
    if (validateAppPath(r.exe)) continue;
    const dir = path.dirname(r.exe);
    const entry = validateAppDir(dir)
      ? { type: 'exe', path: r.exe, name: r.name }
      : { type: 'dir', path: dir, name: r.name };
    const k = lc(entry.path);
    if (!byDir.has(k) || r.name.length < byDir.get(k).name.length) byDir.set(k, entry);
  }
  // Приложения-пакеты MSIX / Microsoft Store (например Claude Desktop): своих ярлыков .lnk у них нет
  const pkgs = await firewall.listPackagedApps().catch(() => []);
  for (const p of pkgs) {
    if (!p || !p.pfn || validatePfn(p.pfn)) continue;
    byDir.set(`pkg:${p.pfn.toLowerCase()}`, { type: 'pkg', path: p.pfn, name: p.name || p.pfn, where: p.dir });
  }
  return [...byDir.values()].sort((a, b) => a.name.localeCompare(b.name, 'ru'));
});

ipcMain.handle('apps-add-entries', (_e, which, entries) => addApps(which,
  (Array.isArray(entries) ? entries : []).filter((x) => x && typeof x.path === 'string')
    .map((x) => ({ type: ['dir', 'pkg'].includes(x.type) ? x.type : 'exe', path: x.path, name: String(x.name || path.basename(x.path)) }))));

ipcMain.handle('apps-add-folder', async (_e, which) => {
  const r = await dialog.showOpenDialog(win, { title: 'Папка, в которой установлено приложение', properties: ['openDirectory'] });
  if (r.canceled || !r.filePaths[0]) return { apps: appsView(which) };
  const d = r.filePaths[0];
  return addApps(which, [{ type: 'dir', path: d, name: path.basename(d) }]);
});

ipcMain.handle('apps-add-exe', async (_e, which) => {
  const r = await dialog.showOpenDialog(win, {
    title: 'Отдельная программа (.exe)', filters: [{ name: 'Программы', extensions: ['exe'] }], properties: ['openFile', 'multiSelections'],
  });
  if (r.canceled) return { apps: appsView(which) };
  return addApps(which, r.filePaths.map((p) => ({ type: 'exe', path: p, name: path.basename(p, path.extname(p)) })));
});

ipcMain.handle('apps-remove', async (_e, which, p) => {
  const s = loadSettings();
  const key = listKey(which);
  s[key] = s[key].filter((a) => lc(a.path) !== lc(p));
  saveSettings(s);
  await applyList(which);
  return { apps: appsView(which) };
});

// Кнопки в заголовке и вид окна
ipcMain.handle('win', (e, what) => {
  if (e.sender !== win?.webContents) return;
  if (what === 'min') win.minimize();
  else if (what === 'close') win.close();
  else if (what === 'max') { if (win.isMaximized()) win.unmaximize(); else win.maximize(); }
  else if (what === 'mini') setMini(true);
  else if (what === 'big') setMini(false);
});
// Ярлык на рабочем столе, который сразу открывает виджет
ipcMain.handle('widget-shortcut', () => {
  if (process.platform !== 'win32' || !app.isPackaged) throw new Error('Ярлык можно создать только в установленной версии');
  const ok = shell.writeShortcutLink(path.join(app.getPath('desktop'), 'S Tunnel, виджет.lnk'), { target: process.execPath, args: '--widget', description: 'Открыть S Tunnel маленьким окном', icon: process.execPath, iconIndex: 0 });
  if (!ok) throw new Error('Windows не дала создать ярлык');
});
ipcMain.handle('connect', () => doConnect());
ipcMain.handle('disconnect', () => doDisconnect());
ipcMain.handle('leak-test', () => tunnel.state === 'on' ? health.check() : []);
ipcMain.handle('health', () => health.snapshot());

// ---- Проверка скорости ----
const speedtest = require('./src/speedtest');
let speedAbort = null;
ipcMain.handle('speed-test', async () => {
  if (speedAbort) return { error: 'Проверка уже идёт' };
  if (['connecting', 'broken', 'error'].includes(tunnel.state)) return { error: 'Сейчас нет интернета: туннель подключается или заблокирован' };
  speedAbort = new AbortController();
  const via = tunnel.state === 'on' ? 'proxy' : 'direct';
  // если туннель упадёт во время замера — прерываем, чтобы не мерить мусор
  const onState = (st) => { if (st.state !== (via === 'proxy' ? 'on' : 'off')) speedAbort?.abort(); };
  tunnel.on('state', onState);
  try {
    const r = await speedtest.run((p) => send('speed', { ...p, via }), speedAbort.signal);
    tunnel.log(`Скорость (${via === 'proxy' ? 'через прокси' : 'напрямую'}): ↓ ${r.download.toFixed(1)} Мбит/с, ↑ ${r.upload.toFixed(1)} Мбит/с, пинг ${r.ping} мс`);
    return { ...r, via, at: Date.now() };
  } catch (e) {
    return { error: speedAbort.signal.aborted ? 'Проверка прервана' : `Не удалось измерить скорость: ${e.message}` };
  } finally {
    tunnel.off('state', onState);
    speedAbort = null;
  }
});
ipcMain.handle('speed-cancel', () => { speedAbort?.abort(); });
// IP и город прокси для главного экрана
ipcMain.handle('proxy-info', () => ({
  ip: (tunnel.leakResults || []).find((r) => r.key === 'ipv4' && r.ok)?.value || '',
  place: tzInfo && !tzInfo.error ? (tzInfo.place || '') : '',
}));
ipcMain.handle('update-check', () => updater.check());
ipcMain.handle('update-download', () => updater.download());
ipcMain.handle('update-install', () => updater.install(() => {
  updating = true;
  if (tunnel.state === 'off') { tunnel.log('Устанавливаю обновление…'); return; }
  tunnel.log('Устанавливаю обновление. Интернет заблокирован до переподключения — утечки нет.');
  tunnel.suspend();
}));
ipcMain.handle('bypass-status', () => bypass.refresh().then(() => bypass.snapshot()));
ipcMain.handle('bypass-set', async (_e, inc) => {
  const s = loadSettings();
  const b = s.bypass;
  for (const k of ['enabled', 'zapret', 'tg', 'pauseWithTunnel', 'autoUpdate']) if (typeof inc[k] === 'boolean') b[k] = inc[k];
  saveSettings(s);
  await bypass.apply();
  return bypass.snapshot();
});
ipcMain.handle('bypass-strategy', async (_e, name) => { await bypass.setStrategy(String(name)); return bypass.snapshot(); });
ipcMain.handle('bypass-update', async () => { await bypass.checkUpdates({ install: true }); return bypass.snapshot(); });
ipcMain.handle('bypass-folder', () => bypass.openFolder());
ipcMain.handle('bypass-tests', () => bypass.openTests());
ipcMain.handle('bypass-defender', () => bypass.addDefenderExclusion());
ipcMain.handle('bypass-legacy', () => bypass.legacyManager());
ipcMain.handle('bypass-legacy-remove', () => bypass.removeLegacyAutostart());
ipcMain.handle('report-make', async () => {
  const [admin, closed] = await Promise.all([firewall.isAdmin(), firewall.isActive()].map((p) => p.catch(() => null)));
  const st = tunnel.snapshot();
  reportText = report.build({ version: app.getVersion(), windows: `${os.version()}, ${os.release()}, ${process.arch}`, admin, closed,
    adapters: Object.keys(os.networkInterfaces()).length, lock: tunnel.lock.ready, state: st.state, lastError: st.lastError, results: st.leakResults,
    problems: st.state === 'off' ? [] : health.snapshot().problems, settings: loadSettings(), log: savedLog.lines.slice(-300), previous: savedLog.last }, cleaner);
  return reportText;
});
ipcMain.handle('report-copy', () => clipboard.writeText(reportText));
ipcMain.handle('report-save', async () => {
  const r = await dialog.showSaveDialog(win, { title: 'Сохранить отчёт', defaultPath: path.join(app.getPath('desktop'), 'S Tunnel, отчёт.txt'), filters: [{ name: 'Текст', extensions: ['txt'] }] });
  if (r.canceled || !r.filePath) return false;
  fs.writeFileSync(r.filePath, `\uFEFF${reportText}`);
  shell.showItemInFolder(r.filePath);
  return true;
});
ipcMain.handle('open-emergency', () => shell.showItemInFolder(emergencyScript));

app.on('second-instance', (_e, argv) => { if (argv.includes('--widget')) setMini(true); else if (win && isMini(win.getBounds())) setMini(false); else showWindow(); });

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null); // иначе сочетания Ctrl+R, Ctrl+W и Ctrl+«плюс» действуют на само окно
  tray = new Tray(trayIcon('off'));
  tray.on('click', showWindow);
  updateTray('off');
  createWindow();
  // запуск вместе с Windows — в трее, если не выбрано «Открываться виджетом»
  if (!process.argv.includes('--hidden') || loadSettings().startMini) win.once('ready-to-show', () => (process.argv.includes('--hidden') ? win.show() : bringToFront()));
  const back = () => { if (!win.isMaximized() && !win.isMinimized()) win.setBounds(onScreen(win.getBounds())); };
  screen.on('display-metrics-changed', back); screen.on('display-removed', back);
  if (process.platform === 'win32') app.setUserTasks([{ program: process.execPath, arguments: '--widget', iconPath: process.execPath, iconIndex: 0, title: 'Открыть виджет', description: 'S Tunnel маленьким окном' }]);

  if (!(await firewall.isAdmin())) {
    dialog.showErrorBox('S Tunnel', 'Нужны права администратора (TUN-адаптер и брандмауэр). Запустите приложение от имени администратора.');
  }
  savedLog.start();
  const s = loadSettings();
  // папка, из которой фоновая защита работает от имени системы: закрываем её до первого обращения
  await protect.lockState(path.dirname(FAKEIP_DB)).catch((e) => tunnel.log(`Папка состояния: ${e.message}`));
  guard.start().catch((e) => tunnel.log(`Фоновая защита приложений: ${e.message}`));
  health.start();
  fwWatch.start();
  powerMonitor.on('suspend', () => wake.sleep());
  powerMonitor.on('resume', () => wake.wake().catch((e) => tunnel.log(`После сна: ${e.message}`)));
  bypass.start();
  const afterUpdate = updater.consumeReconnectFlag();
  if (!afterUpdate) removeFakeIpTable(); // остатки после сбоя/выключения компьютера
  if (!(await firewall.isActive().catch(() => false))) applyLocation(false); // местоположение осталось выключенным после сбоя
  afterUpdateReconnect = afterUpdate;
  if (afterUpdate) tunnel.log(`Обновлено до версии ${app.getVersion()}. Переподключаюсь…`);
  if (s.mode !== 'bypass' && (s.autoConnect || afterUpdate) && s.host) doConnect().catch(() => {});
  else {
    tz.restore().catch(() => {}); // остался пояс прокси после сбоя — возвращаем ваш
    findOwnPlace();
  }
  updater.start();
});

// При выходе ВСЕГДА пытаемся вернуть систему в исходное состояние
process.on('uncaughtExceptionMonitor', (e) => { try { tunnel.log(`Сбой программы: ${e.stack || e.message}`); savedLog.flush(); } catch {} });
app.on('will-quit', () => savedLog.flush());
app.on('before-quit', async (e) => {
  quitting = true;
  // утилиты обхода живут, пока открыт S Tunnel (при обновлении — не трогаем, новая версия их подхватит)
  if (!updating && !app.__bypassStopped) {
    app.__bypassStopped = true;
    if (loadSettings().bypass.enabled) { e.preventDefault(); await bypass.stopAll().catch(() => {}); app.quit(); return; }
  }
  // при обновлении НЕ снимаем kill switch: новая версия сама переподключится
  if (!updating && tunnel.state === 'off') removeFakeIpTable(); // таблица FakeIP = список посещённых сайтов
  if (updating || tunnel.state === 'off' || app.__cleaned) return;
  e.preventDefault();
  try { await tunnel.disconnect(); } catch { /* kill switch останется — это безопасно */ }
  removeFakeIpTable();
  app.__cleaned = true;
  app.quit();
});

app.on('window-all-closed', (e) => e.preventDefault());
