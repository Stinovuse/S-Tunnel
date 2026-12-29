'use strict';
// Настройки: settings.json в папке пользователя. Пароль зашифрован средствами Windows.
const fs = require('fs');
const path = require('path');
const { safeStorage } = require('electron');
const { PROTOCOLS } = require('../core-config');
const { validateAppPath, validateAppDir, validatePfn } = require('../appscan');
const { userDir } = require('./paths');

const FILE = path.join(userDir, 'settings.json');
const DEFAULTS = {
  host: '', port: 8080, protocol: 'http', username: '', passwordEnc: '',
  allowLan: false, dnsServer: '1.1.1.1', autoConnect: false, autostart: false, mode: 'full', fakeIp: true, fastStack: true, hideLocation: true, askPlace: true, cachedIp: '', guardedApps: [], excludedApps: [], syncTimezone: true,
  winBox: null, miniBox: null, startMini: false, widgetTop: false, // размеры окна и виджета; виджет — то же окно, только маленькое
  bypass: {},
};
const BYPASS_DEFAULTS = { enabled: false, zapret: true, tg: true, strategy: 'general.bat', pauseWithTunnel: true, autoUpdate: true,
  zapretVersion: '', tgVersion: '', lastCheck: 0 };

let version = 0; // растёт при каждом сохранении: по нему журнал узнаёт, что пора перечитать секреты

function loadSettings() {
  let s;
  try {
    const raw = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    s = { ...DEFAULTS, ...raw };
    // до 0.17 был один флажок «Запуск с Windows и автоподключение»
    if (!('autostart' in raw)) s.autostart = !!raw.autoConnect;
  } catch { return { ...DEFAULTS, bypass: { ...BYPASS_DEFAULTS } }; }
  // mode: 'full' — прокси + обход; 'bypass' — только обход (zapret и Telegram), без прокси
  if (!['full', 'bypass'].includes(s.mode)) s.mode = 'full';
  // миграция со старой версии, где был флажок tls
  if ('tls' in s) { if (!PROTOCOLS.includes(s.protocol) || s.protocol === 'http') s.protocol = s.tls ? 'https' : 'http'; delete s.tls; }
  if (!PROTOCOLS.includes(s.protocol)) s.protocol = 'http';
  // старые записи списков (без type) — это .exe
  const clean = (list) => (Array.isArray(list) ? list : []).filter((a) => a && typeof a.path === 'string').map(toEntry).filter((a) => !validateEntry(a));
  s.guardedApps = clean(s.guardedApps);
  s.excludedApps = clean(s.excludedApps);
  s.bypass = { ...BYPASS_DEFAULTS, ...(s.bypass && typeof s.bypass === 'object' ? s.bypass : {}) };
  return s;
}

function saveSettings(s) {
  fs.mkdirSync(userDir, { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify(s, null, 2));
  version += 1;
}

/** Поменять часть настроек: прочитать, изменить, сохранить. */
function patchSettings(patch) {
  const s = Object.assign(loadSettings(), patch);
  saveSettings(s);
  return s;
}

/** Элемент списка программ: { type: 'dir' | 'exe' | 'pkg', path, name } */
function toEntry(a) {
  return { type: ['dir', 'pkg'].includes(a.type) ? a.type : 'exe', path: a.path, name: String(a.name || path.basename(a.path)) };
}
function validateEntry(e) {
  if (e.type === 'dir') return validateAppDir(e.path);
  if (e.type === 'pkg') return validatePfn(e.path);
  return validateAppPath(e.path);
}

function encryptPassword(password) {
  return safeStorage.isEncryptionAvailable() ? safeStorage.encryptString(password).toString('base64') : '';
}
function decryptPassword(s) {
  if (!s.passwordEnc) return '';
  try { return safeStorage.decryptString(Buffer.from(s.passwordEnc, 'base64')); } catch { return ''; }
}
/** Настройки с паролем — только для туннеля. */
function connectionSettings(s = loadSettings()) { return { ...s, password: decryptPassword(s) }; }
/** Настройки для окна: вместо пароля — только «есть или нет». */
function publicSettings(s = loadSettings()) {
  const { passwordEnc, ...rest } = s;
  return { ...rest, hasPassword: !!passwordEnc };
}
/** Метка прокси: по ней понятно, что сохранённые пояс и место относятся к нему. */
const proxyKey = (s) => `${s.host}:${s.port}`;

module.exports = { loadSettings, saveSettings, patchSettings, toEntry, validateEntry, encryptPassword, decryptPassword, connectionSettings, publicSettings, proxyKey, settingsVersion: () => version };
