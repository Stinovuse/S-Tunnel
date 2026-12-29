'use strict';
// Окно: рисует себя само, без рамки Windows, и тянется за любой край.
// Маленькое окно — это виджет: интерфейс перестраивается под размер (renderer/layout.js).
// Последние размеры большого окна и виджета запоминаются отдельно, кнопка переключает между ними.
const { BrowserWindow, screen } = require('electron');
const { preload, page, asset } = require('./paths');
const { loadSettings, patchSettings } = require('./settings');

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

module.exports = function createWindowManager(ctx) {
  let win = null;
  const alive = () => !!win && !win.isDestroyed();
  const send = (ch, data) => { if (alive()) win.webContents.send(ch, data); };

  function afterResize() {
    if (!alive() || win.isMinimized()) return;
    const b = win.getBounds(), max = win.isMaximized(), mini = !max && isMini(b), s = loadSettings();
    win.setAlwaysOnTop(mini && !!s.widgetTop);
    if (max) return;
    const key = mini ? 'miniBox' : 'winBox', was = s[key];
    if (was && ['x', 'y', 'width', 'height'].every((k) => was[k] === b[k])) return;
    patchSettings({ [key]: b });
  }

  function create() {
    const s = loadSettings(), mini = s.startMini || process.argv.includes('--widget');
    win = new BrowserWindow({
      ...boxFor(mini), minWidth: 200, minHeight: 56, show: false, frame: false, resizable: true, maximizable: true, fullscreenable: false,
      title: 'S Tunnel', backgroundColor: '#0a1020', alwaysOnTop: mini && !!s.widgetTop,
      icon: asset('icon.png'),
      webPreferences: { preload, contextIsolation: true, nodeIntegration: false, sandbox: true },
    });
    win.loadFile(page);
    // окно показывает только само себя: ни новых окон, ни переходов
    win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    win.webContents.on('will-navigate', (e) => e.preventDefault());
    win.webContents.on('did-finish-load', () => { win.webContents.setZoomFactor(1); send('max', win.isMaximized()); });
    let t;
    const later = () => { clearTimeout(t); t = setTimeout(afterResize, 400); };
    for (const ev of ['resize', 'move']) win.on(ev, later);
    win.on('maximize', () => { send('max', true); afterResize(); });
    win.on('unmaximize', () => { send('max', false); later(); });
    win.on('close', (e) => { if (!ctx.quitting) { e.preventDefault(); win.hide(); } });
  }

  function show() {
    if (!win) create();
    if (win.isMinimized()) win.restore();
    win.show(); win.focus();
    ctx.places.refreshStale();
  }

  function setMini(mini) {
    if (!win) create();
    if (win.isMaximized()) win.unmaximize();
    win.setBounds(boxFor(mini));
    afterResize();
    show();
  }

  // Windows не даёт программе, запущенной через запрос прав, встать впереди других окон — поднимаем окно сами
  function bringToFront() {
    win.setAlwaysOnTop(true);
    win.show(); win.focus(); win.moveTop();
    setTimeout(() => { if (alive()) win.setAlwaysOnTop(isMini(win.getBounds()) && !win.isMaximized() && !!loadSettings().widgetTop); }, 300);
  }

  /** Первый показ. Запуск вместе с Windows — в трее, если не выбрано «Открываться виджетом». */
  function open() {
    create();
    const hidden = process.argv.includes('--hidden');
    if (!hidden || loadSettings().startMini) win.once('ready-to-show', () => (hidden ? win.show() : bringToFront()));
    const back = () => { if (!win.isMaximized() && !win.isMinimized()) win.setBounds(onScreen(win.getBounds())); };
    screen.on('display-metrics-changed', back); screen.on('display-removed', back);
  }

  return {
    get: () => win,
    send, open, show, setMini, afterResize,
    showTab: (tab) => { show(); send('show-tab', tab); },
    visible: () => alive() && win.isVisible() && !win.isMinimized(),
    /** Программу запустили ещё раз: показываем то окно, которое просили. */
    again(argv) {
      if (argv.includes('--widget')) setMini(true);
      else if (win && isMini(win.getBounds())) setMini(false);
      else show();
    },
    /** Кнопки в заголовке. Слушаем только своё окно. */
    command(sender, what) {
      if (sender !== win?.webContents) return;
      if (what === 'min') win.minimize();
      else if (what === 'close') win.close();
      else if (what === 'max') { if (win.isMaximized()) win.unmaximize(); else win.maximize(); }
      else if (what === 'mini') setMini(true);
      else if (what === 'big') setMini(false);
    },
  };
};
