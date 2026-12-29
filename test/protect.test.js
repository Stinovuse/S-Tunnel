'use strict';
// Загрузки утилит, перенос списков, сравнение IPv6 — везде; права на папки — на настоящей Windows (в сборке).
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { readUserFiles, assetSum, verifyFile } = require('../src/bypass');
const leak = require('../src/leakcheck');
const tz = require('../src/timezone');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'st-'));
const url = 'https://github.com/x/y/releases/download/1/a.zip';

(async () => {
  // пауза zapret: уже во время подключения (иначе прокси на порту 443 недоступен), даже если в старых настройках она выключена
  const { Bypass } = require('../src/bypass');
  const paused = (state) => new Bypass({ getCfg: () => ({ pauseWithTunnel: false }), setCfg() {}, log() {}, tunnelState: () => state }).zapretPaused();
  assert.deepStrictEqual(['off', 'connecting', 'on', 'broken', 'error'].map(paused), [false, true, true, true, true]);
  console.log(' ok  zapret на паузе, пока включён туннель');

  // настройки переживают обрыв записи: пустой или обрезанный файл — берём копию, список программ не теряется
  const { saveJson, readJson } = require('../src/atomic');
  const cfgFile = path.join(tmp(), 'settings.json'), cfg = { guardedApps: [{ type: 'exe', path: 'C:\\a.exe', name: 'a' }] };
  assert.strictEqual(readJson(cfgFile), null); saveJson(cfgFile, cfg); assert.deepStrictEqual(readJson(cfgFile), cfg); assert.ok(!fs.existsSync(`${cfgFile}.new`));
  for (const bad of ['', '\0\0\0\0', '{"guardedApps":[{"ty', 'null']) { fs.writeFileSync(cfgFile, bad); assert.deepStrictEqual(readJson(cfgFile), cfg); }
  console.log(' ok  повреждённые настройки восстанавливаются из копии');

  // контрольная сумма
  const f = path.join(tmp(), 'a.zip'); fs.writeFileSync(f, 'данные');
  const sum = crypto.createHash('sha256').update('данные').digest('hex');
  assert.strictEqual(assetSum({ name: 'a', digest: `sha256:${sum}`, browser_download_url: url }), sum);
  assert.throws(() => assetSum({ name: 'a', digest: null, browser_download_url: url }), /контрольную сумму/);
  assert.throws(() => assetSum({ name: 'a', digest: `sha256:${sum}`, browser_download_url: 'https://github.com.evil.io/a' }), /адрес/);
  await verifyFile(f, sum); assert.ok(fs.existsSync(f));
  fs.appendFileSync(f, '!');
  await assert.rejects(verifyFile(f, sum), /не совпал/); assert.ok(!fs.existsSync(f));
  console.log(' ok  подменённый или неизвестный файл не устанавливается');

  // свои списки переносятся, всё остальное — нет
  const z = tmp(); fs.mkdirSync(path.join(z, 'lists')); fs.mkdirSync(path.join(z, 'utils'));
  const put = (n, t) => fs.writeFileSync(path.join(z, n), t);
  put('lists/list-general-user.txt', '# мои\r\nexample.com\r\nпример.рф\r\n10.0.0.0/8\r\n'); put('lists/bad-user.txt', 'a.com & calc.exe');
  put('lists/list-general.txt', 'x.com'); put('lists/ipset-all.txt', '203.0.113.113/32\r\n');
  put('utils/game_filter.enabled', 'all\r\n'); put('utils/evil.enabled', 'x" & calc'); put('utils/check_updates.enabled', ''); put('general.bat', 'calc');
  assert.deepStrictEqual(readUserFiles(z).map((x) => `${x.sub}/${x.name}`).sort(), ['lists/ipset-all.txt', 'lists/list-general-user.txt', 'utils/game_filter.enabled']);
  console.log(' ok  переносятся только ваши списки');

  // ни один сервис не спрашивается и до туннеля, и через него
  const src = (n) => fs.readFileSync(path.join(__dirname, '..', 'src', n), 'utf8');
  const hosts = (t) => [...t.matchAll(/https:\/\/([a-z0-9.-]+)/g)].map((m) => m[1].split('.').slice(-2).join('.'));
  const before = new Set([...hosts(leak.OWN_IP_URLS.join(' ')), ...hosts(src('timezone.js').split('OWN_SOURCES = [')[1]?.split('];')[0] || '')]);
  const through = new Set([...hosts(src('leakcheck.js').split('async function publicIPv4')[1].split('async function ownIPv4')[0]), ...hosts(src('timezone.js').split('detectProxyTimezone')[1])]);
  assert.ok(before.size >= 2 && through.size >= 3);
  assert.deepStrictEqual([...before].filter((h) => through.has(h)), []);
  assert.ok(leak.sameNet6('2a02:6b8:0:1::5', '2a02:6b8::1:aaaa:bbbb:cccc:dddd') && !leak.sameNet6('2a02:6b8:0:1::5', '2a02:6b8:0:2::5') && !leak.sameNet6('1.2.3.4', '2a02::1'));
  console.log(` ok  до туннеля: ${[...before].join(', ')}; через туннель: ${[...through].join(', ')}`);
  void tz;

  if (process.platform !== 'win32') { console.log(' --  права на папки проверяются только в Windows'); return; }
  const protect = require('../src/protect');
  const run = (c, a) => execFileSync(c, a, { encoding: 'utf8', timeout: 60000 });
  const root = path.join(process.env.ProgramData, `st-test-${process.pid}`);
  const user = 'st_plain', pass = `Aa1!${crypto.randomBytes(8).toString('hex')}`;
  run('net.exe', ['user', user, pass, '/add', '/y']);
  // от имени обычного пользователя, без прав администратора; ответ: 'can' — получилось, 'cannot' — Windows не дала
  const asUser = (script) => run('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(`
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
Add-Type -Namespace St -Name Logon -MemberDefinition '[DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool LogonUserW(string u, string d, string p, int t, int v, out IntPtr h);'
$h = [IntPtr]::Zero
if (-not [St.Logon]::LogonUserW('${user}', '.', '${pass}', 2, 0, [ref]$h)) { throw 'вход тестового пользователя не удался' }
$acl0 = New-Object Security.AccessControl.FileSecurity
$utf = [Text.Encoding]::ASCII
$ctx = [Security.Principal.WindowsIdentity]::Impersonate($h)
try { ${script}; $r = 'can' } catch { $r = 'cannot'; $why = $_.Exception.GetBaseException().GetType().Name } finally { $ctx.Undo() }
"$r $why"`, 'utf16le').toString('base64')]).trim();
  try {
    assert.strictEqual(await protect.check(root), 'none');
    // обычный пользователь сам создал папку и подложил файл
    assert.strictEqual(asUser(`[void][IO.Directory]::CreateDirectory('${root}\\zapret'); [IO.File]::WriteAllText('${root}\\zapret\\winws.exe', 'evil')`), 'can');
    assert.ok(fs.existsSync(path.join(root, 'zapret', 'winws.exe')));
    assert.strictEqual(await protect.check(root), 'open');
    // одного списка прав мало: владелец остался прежним
    run('icacls.exe', [root, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F']);
    assert.strictEqual(await protect.check(root), 'open');
    // ссылка внутри не должна привести к удалению того, на что она указывает
    const safe = tmp(); fs.writeFileSync(path.join(safe, 'keep.txt'), '1'); fs.symlinkSync(safe, path.join(root, 'link'), 'junction');
    await protect.recreate(root);
    assert.deepStrictEqual(fs.readdirSync(root), []); assert.ok(fs.existsSync(path.join(safe, 'keep.txt')));
    assert.deepStrictEqual(fs.readdirSync(process.env.ProgramData).filter((n) => n.startsWith(`${path.basename(root)}.old`)), []);
    assert.strictEqual(await protect.check(root), 'ok');
    // администратор пишет, обычный пользователь — нет: ни новый файл, ни замена, ни смена прав
    fs.writeFileSync(path.join(root, 'tool.exe'), 'good');
    const cant = (cmd) => assert.match(asUser(cmd), /^cannot (Unauthorized|IO)/, cmd); // Move сообщает об отказе как IOException
    cant(`[IO.File]::WriteAllText('${root}\\new.exe', 'evil')`); cant(`[IO.File]::WriteAllText('${root}\\tool.exe', 'evil')`); cant(`[IO.File]::Delete('${root}\\tool.exe')`); cant(`[IO.Directory]::Move('${root}', '${root}-moved')`);
    cant(`$acl0.SetAccessRuleProtection($false, $false); [IO.File]::SetAccessControl('${root}\\tool.exe', $acl0)`);
    assert.strictEqual(asUser(`[void][IO.File]::ReadAllText('${root}\\tool.exe')`), 'can');
    console.log(' ok  папка утилит: чужое удалено, обычная программа не может ничего изменить');
    // папка-ссылка вместо папки
    fs.rmSync(root, { recursive: true, force: true }); fs.symlinkSync(safe, root, 'junction');
    assert.strictEqual(await protect.check(root), 'open'); await protect.recreate(root);
    assert.strictEqual(await protect.check(root), 'ok'); assert.ok(fs.existsSync(path.join(safe, 'keep.txt')));
    fs.rmSync(root, { recursive: true, force: true });
    // папка состояния: файлы остаются, доступ чужой программы — нет
    asUser(`[void][IO.Directory]::CreateDirectory('${root}'); [IO.File]::WriteAllText('${root}\\killswitch.json', '{}')`);
    await protect.lockState(root);
    assert.strictEqual(await protect.check(root), 'ok'); assert.ok(fs.existsSync(path.join(root, 'killswitch.json')));
    cant(`[IO.File]::WriteAllText('${root}\\killswitch.json', 'evil')`); cant(`[void][IO.File]::ReadAllText('${root}\\killswitch.json')`);
    console.log(' ok  папка состояния: файлы сохранены, доступ закрыт');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    run('net.exe', ['user', user, '/delete']);
  }
})().catch((e) => { console.error(e); process.exit(1); });
