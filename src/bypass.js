'use strict';
// «Обход блокировок» — встроенные утилиты Flowseal (раньше — отдельная программа ZapretTgManager):
//   * zapret-discord-youtube — Discord и YouTube (WinDivert, меняет пакеты на сетевой карте)
//   * tg-ws-proxy            — Telegram (локальный MTProto-прокси 127.0.0.1:1443 поверх WebSocket)
// S Tunnel сам скачивает их с GitHub, запускает, останавливает и обновляет.
//
// Связка с туннелем:
//   * пока туннель включён, zapret ставится на паузу (трафик и так идёт через прокси, а zapret
//     мог бы менять пакеты соединения с прокси). Если есть «Исключения — без прокси», zapret
//     продолжает работать — для них он и нужен;
//   * если Telegram в «Только через S Tunnel», TG WS Proxy получает ту же защиту (см. main.js),
//     иначе Telegram выходил бы в интернет мимо туннеля через 127.0.0.1.
const { EventEmitter } = require('events');
const { spawn, execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { runPsFree } = require('./firewall');
const protect = require('./protect');

const BASE = path.join(process.env.ProgramData || 'C:\\ProgramData', 'STunnel-Bypass'); // без пробелов и кириллицы — так нужно zapret
const ZAPRET_DIR = path.join(BASE, 'zapret');
const TG_DIR = path.join(BASE, 'tg-ws-proxy');
const TG_EXE = path.join(TG_DIR, 'TgWsProxy.exe');
const TMP = path.join(BASE, '_tmp');
const RUN_DIR = path.join(BASE, '_run'); // сюда TG WS Proxy распаковывает свои библиотеки при запуске
const USER_DIR = path.join(BASE, '_user'); // ваши списки zapret на время переустановки
const ZAPRET_REPO = 'Flowseal/zapret-discord-youtube';
const TG_REPO = 'Flowseal/tg-ws-proxy';
const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;

const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const normVer = (v) => String(v || '').replace(/^[vV]/, '').trim();
function isNewer(remote, local) {
  const r = normVer(remote), l = normVer(local);
  if (!l) return true;
  const pr = r.split('.').map(Number), pl = l.split('.').map(Number);
  if (pr.every(Number.isFinite) && pl.every(Number.isFinite)) {
    for (let i = 0; i < Math.max(pr.length, pl.length); i++) {
      if ((pr[i] || 0) !== (pl[i] || 0)) return (pr[i] || 0) > (pl[i] || 0);
    }
    return false;
  }
  return r !== l;
}

function exec(file, args, timeout = 20000) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout }, (err, stdout) => resolve(String(stdout || '')));
  });
}
// zapret 1.x — winws.exe, zapret 2.x — winws2.exe
const WINWS = ['winws.exe', 'winws2.exe'];
async function zapretRunning() {
  const out = (await exec('tasklist.exe', ['/NH', '/FO', 'CSV'])).toLowerCase();
  return WINWS.some((n) => out.includes(`"${n}"`));
}
async function processRunning(image) {
  const out = await exec('tasklist.exe', ['/FI', `IMAGENAME eq ${image}`, '/NH', '/FO', 'CSV']);
  return out.toLowerCase().includes(`"${image.toLowerCase()}"`);
}

/** Ваши списки и переключатели zapret. Из незакрытой папки берутся только они, и только если внутри обычный список. */
function readUserFiles(dir) {
  const res = [];
  const take = (sub, nameRe, ok) => {
    let names = [];
    try { names = fs.readdirSync(path.join(dir, sub)).filter((n) => nameRe.test(n)); } catch { return; }
    for (const n of names.slice(0, 50)) {
      try {
        const f = path.join(dir, sub, n), st = fs.lstatSync(f);
        if (!st.isFile() || st.size > 2 * 1024 * 1024) continue;
        const text = fs.readFileSync(f, 'utf8');
        if (ok(text)) res.push({ sub, name: n, text });
      } catch { /* не читается — значит, не переносим */ }
    }
  };
  take('lists', /^[\w-]+-user\.txt$/i, (t) => t.split(/\r?\n/).every((l) => /^\uFEFF?(#.*|[\w.:/*^\-\u0400-\u04FF]*)\s*$/.test(l)));
  take('lists', /^ipset-all\.txt$/i, (t) => ['', '203.0.113.113/32'].includes(t.trim()));
  take('utils', /^(?!check_updates)[\w-]+\.enabled$/i, (t) => /^\w{0,20}\s*$/.test(t));
  return res;
}

/** Файл из релиза GitHub: адрес — только github.com, контрольная сумма sha256 обязательна. */
function assetSum(asset) {
  if (!/^https:\/\/github\.com\//.test(asset.browser_download_url || '')) throw new Error(`Неожиданный адрес загрузки ${asset.name}`);
  const m = /^sha256:([0-9a-f]{64})$/i.exec(asset.digest || '');
  if (!m) throw new Error(`GitHub не сообщил контрольную сумму ${asset.name}, поэтому файл не установлен`);
  return m[1].toLowerCase();
}
async function verifyFile(file, sum) {
  const h = crypto.createHash('sha256');
  for await (const part of fs.createReadStream(file)) h.update(part);
  if (h.digest('hex') === sum) return;
  fs.rmSync(file, { force: true });
  throw new Error('Скачанный файл не совпал с контрольной суммой GitHub, поэтому он удалён и не установлен');
}

class Bypass extends EventEmitter {
  /**
   * @param {object} o
   * @param {() => object} o.getCfg       настройки обхода (settings.bypass)
   * @param {(patch:object) => void} o.setCfg
   * @param {(line:string) => void} o.log
   * @param {() => string} o.tunnelState
   * @param {() => boolean} o.hasExclusions
   */
  constructor(o) {
    super();
    Object.assign(this, o);
    this.status = { zapret: false, tg: false, busy: '', error: '', paused: false, service: false,
      zapretInstalled: false, tgInstalled: false, strategies: [], updates: null };
    this.op = Promise.resolve();
  }

  // ---------- состояние ----------
  async refresh() {
    const [z, t, svc] = await Promise.all([zapretRunning(), processRunning('TgWsProxy.exe'), this.zapretService()]);
    let strategies = [];
    try { strategies = fs.readdirSync(ZAPRET_DIR).filter((f) => /^general.*\.bat$/i.test(f)).sort(); } catch {}
    Object.assign(this.status, {
      zapret: z || svc === 'running', tg: t, service: !!svc,
      zapretInstalled: fs.existsSync(path.join(ZAPRET_DIR, 'service.bat')),
      tgInstalled: fs.existsSync(TG_EXE), strategies,
    });
    this.emit('status', this.snapshot());
    return this.status;
  }

  snapshot() {
    const c = this.getCfg();
    return { ...this.status, cfg: c, dir: BASE };
  }

  /** '' | 'running' | 'stopped' — zapret, установленный службой (service.bat → Install Service) */
  async zapretService() {
    const out = await exec('sc.exe', ['query', 'zapret']);
    if (!/SERVICE_NAME/i.test(out)) return '';
    return /RUNNING/.test(out) ? 'running' : 'stopped';
  }

  /** Все операции — по очереди; busy показывается в интерфейсе. */
  run(label, fn) {
    const job = this.op.then(async () => {
      this.status.busy = label; this.status.error = ''; this.emit('status', this.snapshot());
      try { return await fn(); }
      catch (e) { this.status.error = e.message; this.log(`Обход блокировок: ${e.message}`); throw e; }
      finally { this.status.busy = ''; await this.refresh().catch(() => {}); }
    });
    this.op = job.catch(() => {});
    return job;
  }

  // ---------- GitHub ----------
  async latest(repo) {
    const r = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
      headers: { 'User-Agent': 'S-Tunnel', Accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(20000),
    });
    if (!r.ok) throw new Error(`GitHub ответил ${r.status} для ${repo}`);
    return r.json();
  }

  async download(asset, dest, label) {
    const sum = assetSum(asset), url = asset.browser_download_url;
    const r = await fetch(url, { headers: { 'User-Agent': 'S-Tunnel' }, signal: AbortSignal.timeout(10 * 60 * 1000) });
    if (!r.ok) throw new Error(`Ошибка загрузки: HTTP ${r.status}`);
    const total = Number(r.headers.get('content-length')) || 0;
    const out = fs.createWriteStream(dest);
    let got = 0, lastPct = -1;
    const reader = r.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        got += value.byteLength;
        if (!out.write(Buffer.from(value))) await new Promise((res) => out.once('drain', res));
        const pct = total ? Math.floor((got * 100) / total) : -1;
        if (pct !== lastPct && pct % 5 === 0) { lastPct = pct; this.status.busy = `${label} ${pct}%`; this.emit('status', this.snapshot()); }
      }
    } finally { await new Promise((res) => out.end(res)); }
    await verifyFile(dest, sum);
    await runPsFree(`Unblock-File -LiteralPath ${q(dest)} -ErrorAction SilentlyContinue; 'ok'`, 20000).catch(() => {});
  }

  /**
   * Утилиты запускаются от администратора, поэтому их папка должна быть закрыта от других программ.
   * Папку прежних версий S Tunnel (или созданную кем-то другим) убираем целиком: подложенный файл
   * от настоящего не отличить. Утилиты потом скачиваются заново, ваши списки переносятся.
   */
  async secure(create = false) {
    if (process.platform !== 'win32') return;
    const st = await protect.check(BASE);
    if (st === 'ok' || (st === 'none' && !create)) return;
    let user = [];
    if (st === 'open') {
      this.log('Папка утилит обхода была открыта для записи другим программам. Удаляю её и скачиваю утилиты заново, ваши списки сохраняю');
      user = readUserFiles(ZAPRET_DIR);
      if (await zapretRunning()) await this.stopZapretNow();
      if (await processRunning('TgWsProxy.exe')) await this.stopTgNow();
    }
    await protect.recreate(BASE);
    for (const f of user) {
      fs.mkdirSync(path.join(USER_DIR, f.sub), { recursive: true });
      fs.writeFileSync(path.join(USER_DIR, f.sub, f.name), f.text);
    }
    if (st === 'open') this.setCfg({ zapretVersion: '', tgVersion: '' });
  }

  needsNetwork() {
    if (['connecting', 'broken', 'error'].includes(this.tunnelState())) {
      throw new Error('Сейчас нет интернета (туннель подключается или kill switch заблокировал сеть)');
    }
  }

  // ---------- zapret ----------
  async installZapret(force = false) {
    this.needsNetwork();
    await this.secure(true);
    const cfg = this.getCfg();
    const rel = await this.latest(ZAPRET_REPO);
    const remote = normVer(rel.tag_name);
    const installed = fs.existsSync(path.join(ZAPRET_DIR, 'service.bat'));
    if (installed && !force && !isNewer(remote, cfg.zapretVersion)) return false;
    const asset = (rel.assets || []).find((a) => /\.zip$/i.test(a.name));
    if (!asset) throw new Error(`В релизе zapret ${remote} нет zip-архива`);

    fs.mkdirSync(TMP, { recursive: true });
    const zip = path.join(TMP, 'zapret.zip');
    await this.download(asset, zip, `Скачиваю zapret ${remote}…`);
    this.status.busy = 'Устанавливаю zapret…'; this.emit('status', this.snapshot());

    const wasRunning = await zapretRunning();
    if (installed && wasRunning) await this.stopZapretNow();
    // Распаковка + перенос пользовательских файлов (lists\*-user.txt, utils\*.enabled, пустой ipset-all) + откат при ошибке
    await runPsFree(`
Add-Type -AssemblyName System.IO.Compression.FileSystem
$Z = ${q(ZAPRET_DIR)}; $T = ${q(TMP)}
$ex = Join-Path $T 'zapret_new'; Remove-Item $ex -Recurse -Force -ErrorAction SilentlyContinue
[System.IO.Compression.ZipFile]::ExtractToDirectory(${q(zip)}, $ex)
$svc = Get-ChildItem -Path $ex -Filter 'service.bat' -Recurse | Select-Object -First 1
if (-not $svc) { throw 'В архиве zapret не найден service.bat' }
$new = $svc.DirectoryName
Get-ChildItem $new -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
$bk = Join-Path $T 'zapret_user'; Remove-Item $bk -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Path $bk -Force | Out-Null
if (Test-Path (Join-Path $Z 'service.bat')) {
  $keep = @()
  $keep += Get-ChildItem (Join-Path $Z 'lists') -Filter '*-user.txt' -ErrorAction SilentlyContinue
  $keep += Get-ChildItem (Join-Path $Z 'utils') -Filter '*.enabled' -ErrorAction SilentlyContinue
  $ip = Join-Path $Z 'lists\\ipset-all.txt'
  if (Test-Path $ip) { $c = ([string](Get-Content $ip -Raw -ErrorAction SilentlyContinue)).Trim(); if ($c -eq '' -or $c -eq '203.0.113.113/32') { $keep += Get-Item $ip } }
  foreach ($f in ($keep | Where-Object { $_ })) { $rel = $f.FullName.Substring($Z.Length).TrimStart('\\'); $d = Join-Path $bk $rel; New-Item -ItemType Directory -Path (Split-Path $d) -Force | Out-Null; Copy-Item $f.FullName $d -Force }
}
$old = "$Z.old"; Remove-Item $old -Recurse -Force -ErrorAction SilentlyContinue
if (Test-Path $Z) { Rename-Item $Z $old }
try {
  Copy-Item $new $Z -Recurse -Force
  Get-ChildItem $bk -Recurse -File | ForEach-Object { $rel = $_.FullName.Substring($bk.Length).TrimStart('\\'); $d = Join-Path $Z $rel; New-Item -ItemType Directory -Path (Split-Path $d) -Force | Out-Null; Copy-Item $_.FullName $d -Force }
} catch {
  Remove-Item $Z -Recurse -Force -ErrorAction SilentlyContinue
  if (Test-Path $old) { Rename-Item $old $Z }
  throw
}
Remove-Item $old -Recurse -Force -ErrorAction SilentlyContinue
# обновлениями занимается S Tunnel — встроенную проверку zapret выключаем
Remove-Item (Join-Path $Z 'utils\\check_updates.enabled') -Force -ErrorAction SilentlyContinue
Remove-Item $T -Recurse -Force -ErrorAction SilentlyContinue
'ok'`, 300000);
    if (fs.existsSync(USER_DIR)) { fs.cpSync(USER_DIR, ZAPRET_DIR, { recursive: true, force: true }); fs.rmSync(USER_DIR, { recursive: true, force: true }); }
    this.setCfg({ zapretVersion: remote });
    this.log(`zapret ${remote} установлен`);
    if (wasRunning) await this.startZapretNow();
    return true;
  }

  async startZapretNow() {
    if (await zapretRunning()) return;
    await this.secure();
    const svc = await this.zapretService();
    if (svc) { await exec('sc.exe', ['start', 'zapret']); this.log('Служба zapret запущена'); return; }
    let strategy = this.getCfg().strategy;
    let list = [];
    try { list = fs.readdirSync(ZAPRET_DIR).filter((f) => /^general.*\.bat$/i.test(f)).sort(); } catch {}
    if (!list.length) throw new Error('zapret не установлен');
    if (!list.includes(strategy)) { strategy = list[0]; this.setCfg({ strategy }); }
    try { fs.unlinkSync(path.join(ZAPRET_DIR, 'utils', 'check_updates.enabled')); } catch {}
    // Без detached: с ним cmd.exe остаётся без консоли, и каждая команда внутри .bat
    // (netsh | findstr и т. п.) открывает своё чёрное окно. Так у cmd скрытая консоль, общая для всех.
    // /s /c ""…"" — имя стратегии со скобками и пробелами, например «general (ALT).bat».
    const p = spawn('cmd.exe', ['/d', '/s', '/c', `""${path.join(ZAPRET_DIR, strategy)}""`],
      { cwd: ZAPRET_DIR, windowsHide: true, windowsVerbatimArguments: true, stdio: 'ignore' });
    p.unref();
    // .bat открывает свёрнутое окно «zapret: …» — прячем его; ждём появления winws.exe / winws2.exe
    const hide = runPsFree(`
Add-Type -TypeDefinition @'
using System; using System.Text; using System.Runtime.InteropServices;
public static class StHide {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int c);
  public static void Hide(string part) {
    EnumWindows(delegate (IntPtr h, IntPtr l) {
      if (IsWindowVisible(h)) { var sb = new StringBuilder(512); GetWindowText(h, sb, 512);
        if (sb.ToString().IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0) ShowWindow(h, 0); }
      return true; }, IntPtr.Zero);
  }
}
'@
for ($i = 0; $i -lt 40; $i++) { [StHide]::Hide('zapret:'); Start-Sleep -Milliseconds 250 }
'ok'`, 30000).catch(() => {});
    for (let i = 0; i < 60; i++) {
      await wait(250);
      if (await zapretRunning()) break;
    }
    if (!(await zapretRunning())) {
      throw new Error(`zapret не запустился. Выберите другую стратегию или откройте «${strategy}» в папке вручную, чтобы увидеть ошибку.`);
    }
    hide.catch(() => {});
    this.log(`zapret запущен: ${strategy}`);
  }

  async stopZapretNow() {
    const svc = await this.zapretService();
    if (svc === 'running') await exec('sc.exe', ['stop', 'zapret']);
    await exec('taskkill.exe', ['/IM', 'winws.exe', '/IM', 'winws2.exe', '/F']);
    await wait(600);
    await exec('sc.exe', ['stop', 'WinDivert']);
    await exec('sc.exe', ['stop', 'WinDivert14']);
    this.log('zapret остановлен');
  }

  // ---------- TG WS Proxy ----------
  async installTg(force = false) {
    this.needsNetwork();
    await this.secure(true);
    const cfg = this.getCfg();
    const rel = await this.latest(TG_REPO);
    const remote = normVer(rel.tag_name);
    const installed = fs.existsSync(TG_EXE);
    if (installed && !force && !isNewer(remote, cfg.tgVersion)) return false;
    const name = process.arch === 'arm64' ? 'TgWsProxy_windows_arm64.exe' : 'TgWsProxy_windows.exe';
    const asset = (rel.assets || []).find((a) => a.name === name);
    if (!asset) throw new Error(`В релизе TG WS Proxy ${remote} нет файла ${name}`);
    fs.mkdirSync(TMP, { recursive: true });
    fs.mkdirSync(TG_DIR, { recursive: true });
    const tmp = path.join(TMP, name);
    await this.download(asset, tmp, `Скачиваю TG WS Proxy ${remote}…`);
    const wasRunning = await processRunning('TgWsProxy.exe');
    if (wasRunning) await this.stopTgNow();
    if (installed) fs.copyFileSync(TG_EXE, `${TG_EXE}.old`);
    try { fs.copyFileSync(tmp, TG_EXE); }
    catch (e) { if (fs.existsSync(`${TG_EXE}.old`)) fs.copyFileSync(`${TG_EXE}.old`, TG_EXE); throw e; }
    try { fs.unlinkSync(`${TG_EXE}.old`); fs.rmSync(TMP, { recursive: true, force: true }); } catch {}
    this.setCfg({ tgVersion: remote });
    this.log(`TG WS Proxy ${remote} установлен`);
    if (wasRunning) await this.startTgNow();
    return true;
  }

  async startTgNow() {
    if (await processRunning('TgWsProxy.exe')) return;
    await this.secure();
    if (!fs.existsSync(TG_EXE)) throw new Error('TG WS Proxy не установлен');
    // Без этого библиотеки распаковались бы в общую временную папку, куда может писать любая программа
    fs.rmSync(RUN_DIR, { recursive: true, force: true });
    fs.mkdirSync(RUN_DIR, { recursive: true });
    const p = spawn(TG_EXE, [], { cwd: TG_DIR, detached: true, stdio: 'ignore', env: { ...process.env, TEMP: RUN_DIR, TMP: RUN_DIR } });
    p.unref();
    await wait(800);
    this.log('TG WS Proxy запущен');
  }

  async stopTgNow() {
    await runPsFree(`Get-Process -Name 'TgWsProxy' -ErrorAction SilentlyContinue | Where-Object { try { $_.Path -ieq ${q(TG_EXE)} } catch { $true } } | Stop-Process -Force -ErrorAction SilentlyContinue; 'ok'`, 20000).catch(() => {});
    await wait(400);
    this.log('TG WS Proxy остановлен');
  }

  // ---------- публичные действия ----------
  /** Нужно ли сейчас держать zapret на паузе из-за туннеля. */
  zapretPaused() {
    const c = this.getCfg();
    // Пакеты, которые zapret отправляет заново, Windows приписывает системе (System), и блокировка мимо туннеля
    // их отбрасывает: программы «Мимо прокси» остались бы без интернета. Поэтому с ними пауза обязательна.
    return this.tunnelState() === 'on' && (c.pauseWithTunnel !== false || this.hasExclusions());
  }

  /** Привести процессы к настройкам: включено ли, какие компоненты, пауза из-за туннеля. */
  apply() {
    return this.run('Применяю…', async () => {
      await this.secure();
      const c = this.getCfg();
      const wantZ = !!(c.enabled && c.zapret);
      const wantT = !!(c.enabled && c.tg);
      if (wantZ && !fs.existsSync(path.join(ZAPRET_DIR, 'service.bat'))) await this.installZapret(true);
      if (wantT && !fs.existsSync(TG_EXE)) await this.installTg(true);
      const paused = wantZ && this.zapretPaused();
      this.status.paused = paused;
      if (wantZ && !paused) await this.startZapretNow(); else await this.stopZapretNow();
      if (wantT) await this.startTgNow(); else if (await processRunning('TgWsProxy.exe')) await this.stopTgNow();
    });
  }

  setStrategy(name) {
    return this.run('Меняю стратегию…', async () => {
      if (!this.status.strategies.includes(name)) throw new Error('Нет такой стратегии');
      this.setCfg({ strategy: name });
      if (await zapretRunning()) { await this.stopZapretNow(); await this.startZapretNow(); }
    });
  }

  /** Проверить обновления (и установить, если install). Тихий режим — без ошибок в интерфейсе. */
  checkUpdates({ install = true, silent = false } = {}) {
    return this.run('Проверяю обновления…', async () => {
      await this.secure();
      await this.refresh();
      const c = this.getCfg();
      const res = {};
      for (const [key, repo, ver, inst] of [['zapret', ZAPRET_REPO, c.zapretVersion, () => this.installZapret()], ['tg', TG_REPO, c.tgVersion, () => this.installTg()]]) {
        if (key === 'zapret' && !this.status.zapretInstalled) continue;
        if (key === 'tg' && !this.status.tgInstalled) continue;
        const rel = await this.latest(repo);
        const remote = normVer(rel.tag_name);
        res[key] = isNewer(remote, ver) ? remote : '';
        if (res[key] && install) await inst();
      }
      this.status.updates = { at: Date.now(), ...res, installed: install };
      this.setCfg({ lastCheck: Date.now() });
    }).catch((e) => { if (!silent) throw e; });
  }

  async stopAll() {
    if (await zapretRunning()) await this.stopZapretNow();
    if (await processRunning('TgWsProxy.exe')) await this.stopTgNow();
  }

  async openFolder() { await this.secure(true); spawn('explorer.exe', [BASE], { detached: true, stdio: 'ignore' }).unref(); }

  async openTests() {
    await this.secure();
    const svc = path.join(ZAPRET_DIR, 'service.bat');
    if (!fs.existsSync(svc)) throw new Error('zapret ещё не установлен — включите обход');
    spawn('cmd.exe', ['/d', '/s', '/c', `"start "zapret tests" "${svc}""`],
      { cwd: ZAPRET_DIR, windowsHide: true, windowsVerbatimArguments: true, stdio: 'ignore' }).unref();
  }

  /** Исключение папки в Защитнике Windows — только по явной просьбе пользователя. */
  async addDefenderExclusion() {
    await this.secure(true);
    await runPsFree(`Add-MpPreference -ExclusionPath ${q(BASE)}; 'ok'`, 60000);
    this.log(`Папка ${BASE} добавлена в исключения Защитника Windows`);
  }

  /** Старая отдельная программа ZapretTgManager (её автозапуск мешал бы: два zapret сразу). */
  async legacyManager() {
    const r = await runPsFree(`@(Get-ScheduledTask -TaskName 'ZapretTgManager*' -ErrorAction SilentlyContinue).Count`, 20000).catch(() => '0');
    return parseInt(r, 10) > 0;
  }
  async removeLegacyAutostart() {
    await runPsFree(`Get-ScheduledTask -TaskName 'ZapretTgManager*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false; 'ok'`, 20000);
    this.log('Автозапуск старой программы ZapretTgManager отключён');
  }

  start() {
    this.refresh().catch(() => {});
    setInterval(() => this.refresh().catch(() => {}), 5000);
    // автообновление раз в 6 часов
    const tick = () => {
      const c = this.getCfg();
      if (c.autoUpdate !== false && (this.status.zapretInstalled || this.status.tgInstalled) && Date.now() - (c.lastCheck || 0) > CHECK_EVERY_MS) {
        this.checkUpdates({ install: true, silent: true });
      }
    };
    setTimeout(tick, 60 * 1000);
    setInterval(tick, 30 * 60 * 1000);
    // папку закрываем и тогда, когда обход выключен: в ней не должно лежать ничего чужого
    if (this.getCfg().enabled) this.apply().catch(() => {}); else this.run('', () => this.secure()).catch(() => {});
  }
}

module.exports = { Bypass, readUserFiles, assetSum, verifyFile, BASE, TG_EXE, ZAPRET_DIR, isNewer };
