'use strict';
// Где лежат файлы программы: в установленной версии часть из них — в папке resources
const path = require('path');
const { app } = require('electron');

const ROOT = path.join(__dirname, '..', '..');
const resource = (...p) => path.join(app.isPackaged ? process.resourcesPath : ROOT, ...p);

module.exports = {
  userDir: app.getPath('userData'),
  corePath: resource('bin', 'sing-box.exe'),
  emergencyScript: resource('scripts', 'emergency-restore.cmd'),
  instruction: resource('docs', 'instruction.html'),
  guardScript: resource('scripts', 'guard.ps1'),
  preload: path.join(ROOT, 'preload.js'),
  page: path.join(ROOT, 'renderer', 'index.html'),
  asset: (name) => path.join(ROOT, 'assets', name),
};
