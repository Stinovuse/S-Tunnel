'use strict';
// Соединение с GitHub замерло: проверка и загрузка обновления не висят, а сообщают об ошибке, и кнопку можно нажать снова.
const assert = require('assert');
const Module = require('module');
const { EventEmitter } = require('events');

const never = () => new Promise(() => {});
const upd = Object.assign(new EventEmitter(), { checkForUpdatesPromise: null });
upd.checkForUpdates = () => { upd.emit('checking-for-update'); return (upd.checkForUpdatesPromise ||= never()); };
let cancelled = 0; upd.downloadUpdate = () => never();
const fake = {
  electron: { app: { getVersion: () => '1.0.0', getPath: () => '/tmp', isPackaged: true }, Notification: class {} },
  'electron-updater': { autoUpdater: upd },
  'builder-util-runtime': { CancellationToken: class { cancel() { cancelled++; } } },
};
const load = Module._load; Module._load = (name, ...a) => fake[name] || load(name, ...a);

(async () => {
  const { mock } = require('node:test'); mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });
  const { Updater } = require('../src/updater');
  const u = new Updater({ tunnel: Object.assign(new EventEmitter(), { state: 'on' }), send() {}, log() {} });

  let p = u.check(); assert.strictEqual(u.status.state, 'checking');
  mock.timers.tick(46000); await p;
  assert.strictEqual(u.status.state, 'error'); assert.strictEqual(u.status.error, 'Нет связи с GitHub');
  assert.strictEqual(upd.checkForUpdatesPromise, null, 'зависший запрос не должен вернуться при следующей проверке');

  p = u.check({ silent: true }); mock.timers.tick(46000); await p; assert.strictEqual(u.status.state, 'idle');
  upd.checkForUpdates = async () => { upd.emit('checking-for-update'); upd.emit('update-available', { version: '1.0.1' }); };
  await u.check(); assert.strictEqual(u.status.state, 'available');
  console.log(' ok  зависшая проверка обновлений прекращается, повторная работает');

  p = u.download(); assert.strictEqual(u.status.state, 'downloading');
  mock.timers.tick(50000); upd.emit('download-progress', { percent: 40 });
  mock.timers.tick(50000); assert.strictEqual(u.status.state, 'downloading', 'медленная загрузка не прерывается'); assert.strictEqual(cancelled, 0);
  mock.timers.tick(20000); await p;
  assert.strictEqual(u.status.state, 'error'); assert.strictEqual(cancelled, 1); assert.strictEqual(upd.listenerCount('download-progress'), 1);
  console.log(' ok  замершая загрузка прекращается');
  mock.timers.reset();
})().catch((e) => { console.error(e); process.exit(1); });
