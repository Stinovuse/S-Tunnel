'use strict';
// Мелочи Windows: запуск при входе, ярлык виджета, задачи на панели
const path = require('path');
const { execFile } = require('child_process');
const { app, shell } = require('electron');

// Автозапуск при входе в Windows. Ключ Run не запускает программы, требующие
// прав администратора, поэтому используем Планировщик с наивысшими правами.
function setAutostart(on) {
  if (!app.isPackaged) return;
  const args = on
    ? ['/Create', '/F', '/TN', 'S Tunnel', '/SC', 'ONLOGON', '/RL', 'HIGHEST', '/TR', `"${process.execPath}" --hidden`]
    : ['/Delete', '/F', '/TN', 'S Tunnel'];
  execFile('schtasks.exe', args, { windowsHide: true }, () => {});
}

/** Ярлык на рабочем столе, который сразу открывает виджет */
function widgetShortcut() {
  if (process.platform !== 'win32' || !app.isPackaged) throw new Error('Ярлык можно создать только в установленной версии');
  const ok = shell.writeShortcutLink(path.join(app.getPath('desktop'), 'S Tunnel, виджет.lnk'), { target: process.execPath, args: '--widget', description: 'Открыть S Tunnel маленьким окном', icon: process.execPath, iconIndex: 0 });
  if (!ok) throw new Error('Windows не дала создать ярлык');
}

/** Правый щелчок по значку на панели задач */
function addTasks() {
  if (process.platform === 'win32') app.setUserTasks([{ program: process.execPath, arguments: '--widget', iconPath: process.execPath, iconIndex: 0, title: 'Открыть виджет', description: 'S Tunnel маленьким окном' }]);
}

module.exports = { setAutostart, widgetShortcut, addTasks };
