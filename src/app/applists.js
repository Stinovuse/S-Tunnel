'use strict';
// Два списка программ: guarded — «Только с прокси», excluded — «Мимо прокси»
const path = require('path');
const { dialog } = require('electron');
const firewall = require('../firewall');
const { TG_EXE } = require('../bypass');
const { validateAppPath, validateAppDir, validatePfn, lc } = require('../appscan');
const { loadSettings, saveSettings, toEntry, validateEntry, connectionSettings } = require('./settings');

const LISTS = { guarded: 'guardedApps', excluded: 'excludedApps' };
const listKey = (which) => LISTS[which] || LISTS.guarded;

// Если Telegram работает только через S Tunnel, TG WS Proxy (через него Telegram ходит в сеть по
// 127.0.0.1) получает ту же защиту — иначе при выключенном туннеле Telegram выходил бы напрямую.
const TELEGRAM_RE = /telegram|ayugram|kotatogram|64gram|unigram/i;
function guardedWithCompanions() {
  const list = loadSettings().guardedApps;
  if (!list.some((a) => TELEGRAM_RE.test(`${a.name} ${a.path}`))) return list;
  return [...list, { type: 'exe', path: TG_EXE, name: 'TG WS Proxy (для Telegram)' }];
}

/** Пересекаются ли два элемента (одно и то же приложение или одно внутри другого). */
function overlaps(a, b) {
  const pa = lc(a.path), pb = lc(b.path);
  if (pa === pb) return true;
  if (a.type === 'dir' && b.type !== 'pkg' && pb.startsWith(pa + '\\')) return true;
  if (b.type === 'dir' && a.type !== 'pkg' && pa.startsWith(pb + '\\')) return true;
  return false;
}

/** Установленные приложения из меню «Пуск»: приложение = папка, где лежит его программа. */
async function installed() {
  const byDir = new Map();
  for (const r of await firewall.listStartMenuApps().catch(() => [])) {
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
  for (const p of await firewall.listPackagedApps().catch(() => [])) {
    if (!p || !p.pfn || validatePfn(p.pfn)) continue;
    byDir.set(`pkg:${p.pfn.toLowerCase()}`, { type: 'pkg', path: p.pfn, name: p.name || p.pfn, where: p.dir });
  }
  return [...byDir.values()].sort((a, b) => a.name.localeCompare(b.name, 'ru'));
}

module.exports = function createAppLists(ctx) {
  function view(which = 'guarded') {
    let counts = {};
    if (which === 'guarded') { try { counts = ctx.guard.counts(); } catch {} }
    return loadSettings()[listKey(which)].map((a) => ({
      ...a, count: counts[a.path]?.n ?? null, truncated: !!counts[a.path]?.truncated, missing: !!counts[a.path]?.missing,
    }));
  }

  /** Применить изменения списка: защита — фоновой задаче, исключения — перезапуском ядра. */
  async function apply(which) {
    if (which === 'guarded') { await ctx.guard.publish(); return; }
    if (ctx.tunnel.state === 'on') {
      ctx.tunnel.log('Список исключений изменён — перезапускаю ядро (интернет на пару секунд заблокирован, утечки нет)…');
      await ctx.tunnel.connect(connectionSettings(), { force: true }).catch(() => {});
    }
    // программы «Мимо прокси» и zapret при включённом туннеле несовместимы — пересматриваем паузу
    if (loadSettings().bypass.enabled) ctx.bypass.apply().catch(() => {});
  }

  async function add(which, entries) {
    const s = loadSettings();
    const key = listKey(which), guarded = key === LISTS.guarded;
    const other = s[guarded ? LISTS.excluded : LISTS.guarded], otherName = guarded ? '«Исключения»' : '«Только через S Tunnel»';
    const errors = [];
    for (const e of entries) {
      const err = validateEntry(e);
      if (err) { errors.push(`${e.name}: ${err}`); continue; }
      if (other.some((o) => overlaps(o, e))) { errors.push(`${e.name}: уже в списке ${otherName} — сначала уберите оттуда`); continue; }
      if (s[key].some((a) => lc(a.path) === lc(e.path))) continue;
      s[key].push({ type: e.type, path: e.path, name: e.name });
    }
    saveSettings(s);
    await apply(which);
    return { apps: view(which), errors };
  }

  return {
    view, installed,
    addEntries: (which, entries) => add(which, (Array.isArray(entries) ? entries : []).filter((x) => x && typeof x.path === 'string').map(toEntry)),
    async addFolder(which) {
      const r = await dialog.showOpenDialog(ctx.window.get(), { title: 'Папка, в которой установлено приложение', properties: ['openDirectory'] });
      if (r.canceled || !r.filePaths[0]) return { apps: view(which) };
      return add(which, [{ type: 'dir', path: r.filePaths[0], name: path.basename(r.filePaths[0]) }]);
    },
    async addExe(which) {
      const r = await dialog.showOpenDialog(ctx.window.get(), {
        title: 'Отдельная программа (.exe)', filters: [{ name: 'Программы', extensions: ['exe'] }], properties: ['openFile', 'multiSelections'],
      });
      if (r.canceled) return { apps: view(which) };
      return add(which, r.filePaths.map((p) => ({ type: 'exe', path: p, name: path.basename(p, path.extname(p)) })));
    },
    async remove(which, p) {
      const s = loadSettings(), key = listKey(which);
      s[key] = s[key].filter((a) => lc(a.path) !== lc(p));
      saveSettings(s);
      await apply(which);
      return { apps: view(which) };
    },
  };
};
module.exports.guardedWithCompanions = guardedWithCompanions;
