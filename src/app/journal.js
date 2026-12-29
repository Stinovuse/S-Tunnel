'use strict';
// Журнал: полный — в памяти и в окне, очищенный от личного — на диске и в отчёте о проблеме.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { app, clipboard, dialog, shell } = require('electron');
const report = require('../report');
const firewall = require('../firewall');
const { userDir } = require('./paths');
const { loadSettings, decryptPassword, settingsVersion } = require('./settings');

const LIMIT = 500;

module.exports = function createJournal(ctx) {
  const lines = [];
  const saved = new report.SavedLog(path.join(userDir, 'last-log.txt'));
  let reportText = '';

  // Что нельзя показывать. Настройки перечитываются, только если их меняли: журнал пишется часто
  let cache = null, cacheVersion = -1;
  function secrets() {
    if (!cache || cacheVersion !== settingsVersion()) {
      const s = loadSettings(), env = process.env;
      const names = [...s.guardedApps, ...s.excludedApps].flatMap((a) => [a.name, path.win32.basename(a.path)]);
      cacheVersion = settingsVersion();
      cache = { host: s.host, port: s.port, username: s.username, password: decryptPassword(s), user: env.USERNAME, computer: env.COMPUTERNAME,
        programs: [...new Set(names.filter((n) => n && n.length > 1))].sort((a, b) => b.length - a.length) };
    }
    return { ...cache, proxyIp: ctx.tunnel.proxyIp || '', adapters: Object.keys(os.networkInterfaces()) };
  }
  const cleaner = new report.Cleaner(secrets);

  ctx.tunnel.on('log', (line) => {
    const l = `[${new Date().toLocaleTimeString('ru-RU')}] ${line}`;
    lines.push(l); if (lines.length > LIMIT) lines.shift();
    try { saved.add(cleaner.line(l)); } catch { saved.add('[строка скрыта: не удалось убрать личные данные]'); }
    ctx.send('log', l);
  });

  return {
    lines,
    start: () => saved.start(),
    flush: () => saved.flush(),

    async makeReport() {
      const [admin, closed] = await Promise.all([firewall.isAdmin(), firewall.isActive()].map((p) => p.catch(() => null)));
      const { tunnel, health } = ctx, st = tunnel.snapshot();
      reportText = report.build({ version: app.getVersion(), windows: `${os.version()}, ${os.release()}, ${process.arch}`, admin, closed,
        adapters: Object.keys(os.networkInterfaces()).length, lock: tunnel.lock.ready, state: st.state, lastError: st.lastError, results: st.leakResults,
        problems: st.state === 'off' ? [] : health.snapshot().problems, settings: loadSettings(), log: saved.lines.slice(-300), previous: saved.last }, cleaner);
      return reportText;
    },
    copyReport: () => clipboard.writeText(reportText),
    async saveReport() {
      const r = await dialog.showSaveDialog(ctx.window.get(), { title: 'Сохранить отчёт', defaultPath: path.join(app.getPath('desktop'), 'S Tunnel, отчёт.txt'), filters: [{ name: 'Текст', extensions: ['txt'] }] });
      if (r.canceled || !r.filePath) return false;
      fs.writeFileSync(r.filePath, `\uFEFF${reportText}`);
      shell.showItemInFolder(r.filePath);
      return true;
    },
  };
};
