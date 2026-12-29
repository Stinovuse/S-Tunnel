'use strict';
// Какие программы сейчас в туннеле: для линий на планете и списка «Приложения»
const path = require('path');

const KNOWN = { chrome: 'Chrome', msedge: 'Edge', firefox: 'Firefox', browser: 'Яндекс Браузер', telegram: 'Telegram', discord: 'Discord', claude: 'Claude', steam: 'Steam', steamwebhelper: 'Steam', spotify: 'Spotify', code: 'VS Code', epicgameslauncher: 'Epic Games', whatsapp: 'WhatsApp', opera: 'Opera', brave: 'Brave', qbittorrent: 'qBittorrent', zoom: 'Zoom' };
const SYSTEM_RE = /\\windows\\|\\windowsapps\\microsoft(windows)?\.|\\s tunnel\\|sing-box|tgwsproxy|\\windows defender\\/i;
const EVERY = 5000;

function titleOf(file) {
  const base = path.win32.basename(file).replace(/\.exe$/i, '');
  return KNOWN[base.toLowerCase()] || base.charAt(0).toUpperCase() + base.slice(1);
}

module.exports = function createPrograms(ctx) {
  let list = [];
  let timer = null;
  async function ask() {
    clearTimeout(timer);
    if (ctx.tunnel.state !== 'on') { list = []; ctx.send('programs', list); return; }
    if (ctx.window.visible()) {
      try {
        const seen = new Map();
        for (const p of await ctx.tunnel.programs()) {
          if (SYSTEM_RE.test(p.path)) continue;
          const name = titleOf(p.path);
          if (!seen.has(name)) seen.set(name, { name, path: p.path, direct: p.direct });
        }
        list = [...seen.values()].slice(0, 30);
        ctx.send('programs', list);
      } catch { /* список не критичен: линии останутся без имён */ }
    }
    timer = setTimeout(ask, EVERY);
  }
  return { ask, list: () => list };
};
