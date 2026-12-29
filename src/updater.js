'use strict';
// Обновления из GitHub Releases (electron-updater).
// Проверка и скачивание работают при любом подключении: через туннель (GitHub видит IP прокси)
// или при обычном интернете, когда туннель выключен. Если туннель был включён, при установке
// kill switch остаётся включённым, а новая версия после запуска сама подключается снова —
// окна с реальным IP не возникает. Если туннель был выключен — просто перезапуск без подключения.
const { app, Notification } = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const protect = require('./protect');

let autoUpdater = null, CancellationToken = null;
try { ({ autoUpdater } = require('electron-updater')); ({ CancellationToken } = require('builder-util-runtime')); } catch { /* dev без зависимостей */ }

const CHECK_MAX_MS = 45 * 1000;   // проверка: сколько ждать GitHub
const STALL_MS = 60 * 1000;       // загрузка: сколько ждать, если она не двигается
const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;
const SETUP_DIR = path.join(process.env.ProgramData || 'C:\\ProgramData', 'STunnel-Update');

class Updater {
  /** @param {{tunnel, send, log, willAutoConnect?: () => boolean}} o */
  constructor({ tunnel, send, log, willAutoConnect, onAvailable }) {
    this.tunnel = tunnel;
    this.send = send;
    this.log = log;
    this.willAutoConnect = willAutoConnect || (() => false);
    this.onAvailable = onAvailable || (() => {});
    this.notifiedVersion = '';
    this.silentRun = false;  // фоновая проверка: ошибки сети не показываем, а повторяем позже
    this.retries = 0;
    this.status = { state: 'idle', version: app.getVersion(), available: '', percent: 0, error: '' };
    this.flagPath = path.join(app.getPath('userData'), 'reconnect-after-update');
    if (!autoUpdater) return;

    autoUpdater.autoDownload = false;
    autoUpdater.autoInstallOnAppQuit = false;
    autoUpdater.on('checking-for-update', () => this.set({ state: 'checking', error: '' }));
    autoUpdater.on('update-available', (i) => {
      this.set({ state: 'available', available: i.version });
      this.log(`Доступна новая версия ${i.version}`);
      // уведомление — один раз на каждую новую версию
      if (this.notifiedVersion !== i.version) { this.notifiedVersion = i.version; this.onAvailable(i.version); }
    });
    autoUpdater.on('update-not-available', () => { this.retries = 0; this.set({ state: 'latest' }); });
    autoUpdater.on('download-progress', (p) => this.set({ state: 'downloading', percent: Math.round(p.percent) }));
    autoUpdater.on('update-downloaded', (i) => {
      this.setup = { file: i.downloadedFile, sha512: ((i.files || []).find((f) => /\.exe$/i.test(f.url)) || i).sha512 };
      this.set({ state: 'ready', available: i.version }); this.log(`Версия ${i.version} скачана — можно установить`); });
    autoUpdater.on('error', (e) => this.onError(e));
  }

  set(patch) { Object.assign(this.status, patch); this.send('update', this.status); }

  canUseNetwork() {
    if (!autoUpdater || !app.isPackaged) { this.set({ state: 'error', error: 'Обновления работают только в установленной версии' }); return false; }
    // Туннель оборвался / ошибка: kill switch держит интернет заблокированным — скачать нечем
    if (['connecting', 'broken', 'error'].includes(this.tunnel.state)) {
      this.set({ state: 'error', error: 'Сейчас нет интернета (туннель подключается или kill switch заблокировал сеть)' });
      return false;
    }
    return true;
  }

  async check({ silent = false } = {}) {
    if (silent && (!['on', 'off'].includes(this.tunnel.state) || !autoUpdater || !app.isPackaged)) return;
    if (!silent && !this.canUseNetwork()) return;
    if (['checking', 'downloading', 'ready'].includes(this.status.state)) return;
    this.silentRun = silent;
    // У electron-updater нет предела ожидания: если соединение замерло, проверка висела бы несколько минут,
    // а новые вызовы возвращали бы тот же зависший запрос
    let timer;
    const late = new Promise((_, no) => { timer = setTimeout(() => { autoUpdater.checkForUpdatesPromise = null; no(new Error('ETIMEDOUT')); }, CHECK_MAX_MS); });
    const run = autoUpdater.checkForUpdates(); run?.catch?.(() => {});
    try { await Promise.race([run, late]); } catch (e) { this.onError(e); } finally { clearTimeout(timer); }
  }

  onError(e) {
    // Фоновая проверка сразу после запуска: сеть могла ещё не подняться — тихо повторим через минуту
    if (this.silentRun && ['checking', 'idle'].includes(this.status.state)) {
      this.set({ state: 'idle', error: '' });
      if (this.retries < 5) {
        this.retries += 1;
        setTimeout(() => this.check({ silent: true }), 60 * 1000);
      }
      return;
    }
    this.set({ state: 'error', error: shortErr(e) });
  }

  async download() {
    if (!this.canUseNetwork()) return;
    if (this.status.state === 'downloading') return;
    this.set({ state: 'downloading', percent: 0 });
    const token = new CancellationToken(); let moved = Date.now();
    const onMove = () => { moved = Date.now(); };
    autoUpdater.on('download-progress', onMove);
    let timer;
    const stalled = new Promise((_, no) => { timer = setInterval(() => { if (Date.now() - moved > STALL_MS) { clearInterval(timer); token.cancel(); no(new Error('ETIMEDOUT')); } }, 5000); });
    const run = autoUpdater.downloadUpdate(token); run?.catch?.(() => {});
    try { await Promise.race([run, stalled]); } catch (e) { this.set({ state: 'error', error: shortErr(e) }); }
    finally { clearInterval(timer); autoUpdater.off('download-progress', onMove); }
  }

  /**
   * Установка. Если туннель включён: ядро стоп, kill switch НЕ снимаем, после перезапуска —
   * автоподключение. Если выключен — обычный перезапуск без подключения.
   */
  async install(onBeforeQuit) {
    if (this.status.state !== 'ready') return;
    this.set({ state: 'installing' });
    // Установщик скачан в папку, куда может писать любая ваша программа, а запускается от администратора.
    // Поэтому копия кладётся в закрытую папку, сверяется с суммой из релиза ещё раз, и запускается именно она.
    try {
      const { file, sha512 } = this.setup;
      await protect.recreate(SETUP_DIR);
      const copy = path.join(SETUP_DIR, path.basename(file));
      await fs.promises.copyFile(file, copy);
      const h = crypto.createHash('sha512');
      for await (const part of fs.createReadStream(copy)) h.update(part);
      if (!sha512 || h.digest('base64') !== sha512) throw new Error('установщик не совпал с контрольной суммой, обновление не запущено');
      Object.defineProperty(autoUpdater, 'installerPath', { configurable: true, get: () => copy });
    } catch (e) {
      this.log(`Обновление: ${e.message}`);
      this.set({ state: 'error', error: shortErr(e) });
      return;
    }
    if (this.tunnel.state !== 'off') { try { fs.writeFileSync(this.flagPath, '1'); } catch {} }
    // Дальше окно закроется, и какое-то время S Tunnel на экране не будет: предупреждаем заранее
    if (Notification.isSupported()) {
      new Notification({ title: `S Tunnel обновляется до версии ${this.status.available}`,
        body: `Окно откроется само, это займёт до минуты. Если Windows спросит разрешение, нажмите «Да».${this.tunnel.state === 'off' ? '' : ' До этого интернет закрыт.'}` }).show();
    }
    await new Promise((r) => setTimeout(r, 1500)); // чтобы текст успели увидеть
    onBeforeQuit();
    setImmediate(() => autoUpdater.quitAndInstall(true, true));
  }

  /** Вызывается при запуске: true, если надо переподключиться после обновления. */
  consumeReconnectFlag() {
    if (!fs.existsSync(this.flagPath)) return false;
    try { fs.unlinkSync(this.flagPath); } catch {}
    return true;
  }

  start() {
    // Сразу после запуска. Если включено автоподключение — дожидаемся туннеля (пока он
    // поднимается, kill switch держит сеть закрытой), и проверяем уже через прокси.
    setTimeout(() => { if (!this.willAutoConnect()) this.check({ silent: true }); }, 3000);
    setInterval(() => this.check({ silent: true }), CHECK_EVERY_MS);
    // сразу после подключения — тоже (тихо), если ещё не проверяли
    // как только появился интернет (туннель подключился или его выключили) — если ещё не проверяли
    this.tunnel.on('state', (st) => {
      if ((st.state === 'on' || st.state === 'off') && this.status.state === 'idle') this.check({ silent: true });
    });
  }
}

function shortErr(e) {
  const m = String(e?.message || e);
  if (/404|Not Found/i.test(m)) return 'Релизы не найдены (репозиторий приватный или релизов ещё нет)';
  if (/net::|ENOTFOUND|ETIMEDOUT|ECONNRE/i.test(m)) return 'Нет связи с GitHub';
  return m.split('\n')[0].slice(0, 200);
}

module.exports = { Updater };
