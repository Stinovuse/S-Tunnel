'use strict';
// Kill switch на Windows Firewall.
// Пока защита включена: исходящее по умолчанию = Block, все прочие разрешающие
// правила временно выключены, разрешено только:
//   * sing-box.exe -> IP:порт прокси (TCP)
//   * трафик с адреса TUN (т.е. уже внутри туннеля)
//   * DHCP (чтобы не терять аренду адреса)
//   * локальная сеть — только если включено в настройках
// Если ядро упадёт — интернет просто пропадает, реальный IP не уходит наружу.
// Состояние до включения сохраняется в C:\ProgramData\STunnel\killswitch.json,
// откуда его восстанавливает и приложение, и аварийный скрипт.

const { spawn } = require('child_process');
const { TUN_V4, TUN_V6 } = require('./core-config');

const GROUP = 'STunnel';
const LAN = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16',
  '224.0.0.0/4', 'fe80::/10', 'ff00::/8'];

// подсеть туннеля (адреса TUN /30 и /126): откуда стек mixed передаёт ядру соединения программ
const TUN_NETS = ['172.31.249.0/30', 'fdfe:5354:4e4c:1::/126'];
const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
const { complement } = require('./addr');
const qList = (arr) => arr.map(q).join(',');

// Изменения правил брандмауэра выполняются строго по очереди (runPs).
// Чтение и операции, не трогающие правила, идут параллельно (runPsFree) — так быстрее.
let queue = Promise.resolve();
function runPs(script, timeoutMs = 120000) {
  const run = queue.then(() => runPsNow(script, timeoutMs));
  queue = run.catch(() => {});
  return run;
}
function runPsFree(script, timeoutMs = 120000) {
  return runPsNow(script, timeoutMs);
}

function runPsNow(script, timeoutMs) {
  return new Promise((resolve, reject) => {
    // Ошибку отдаём обычной строкой в UTF-8, а не в формате CLIXML
    const full = `[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
try {
${script}
} catch {
  [Console]::Out.WriteLine('STUNNEL_ERR:' + $_.Exception.Message)
  exit 1
}`;
    const enc = Buffer.from(full, 'utf16le').toString('base64');
    const p = spawn('powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', enc],
      { windowsHide: true });
    let out = '', err = '';
    p.stdout.setEncoding('utf8');
    p.stderr.setEncoding('utf8');
    p.stdout.on('data', (d) => { out += d; });
    p.stderr.on('data', (d) => { err += d; });
    const t = setTimeout(() => { p.kill(); reject(new Error('PowerShell: таймаут')); }, timeoutMs);
    p.on('error', (e) => { clearTimeout(t); reject(e); });
    p.on('close', (code) => {
      clearTimeout(t);
      const m = out.match(/STUNNEL_ERR:(.*)/);
      if (code === 0 && !m) { resolve(out.trim()); return; }
      reject(new Error(m ? m[1].trim() : cleanClixml(err || out) || `PowerShell код ${code}`));
    });
  });
}

/** Запасной вариант: достаём текст ошибок из CLIXML. */
function cleanClixml(text) {
  if (!/CLIXML/.test(text)) return text.trim();
  const parts = [...text.matchAll(/<S S="Error">([\s\S]*?)<\/S>/g)].map((x) => x[1]);
  return parts.join('').replace(/_x000D__x000A_/g, '\n').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&').split('\n')[0].trim();
}

const STATE_PS = `$dir = Join-Path $env:ProgramData 'STunnel'; $state = Join-Path $dir 'killswitch.json'`;

async function isActive() {
  const r = await runPsFree(`${STATE_PS}; if (Test-Path $state) { 'yes' } else { 'no' }`);
  return r === 'yes';
}

/**
 * @param {object} o
 * @param {string} o.corePath  полный путь к sing-box.exe
 * @param {string} o.proxyIp
 * @param {number} o.proxyPort
 * @param {boolean} o.allowLan
 * @param {boolean} o.udp       SOCKS5: разрешить ядру UDP к серверу прокси
 * @param {boolean} o.direct    есть приложения-исключения: ядру разрешён прямой выход
 * @param {boolean} [o.systemStack]  стек mixed: TCP-соединения программ Windows передаёт ядру как входящие
 */
// Быстрая работа с правилами через COM HNetCfg.FwPolicy2 (в десятки раз быстрее
// командлетов NetSecurity, которые на сотнях правил занимали ~15 секунд).
// Ключ правила — набор его полей (COM не даёт уникальный ID): по нему правила
// выключаются при включении защиты и включаются обратно при отключении.
const COM_PS = `
$fw = New-Object -ComObject HNetCfg.FwPolicy2
function RuleKey($r) { '{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}' -f $r.Name, $r.ApplicationName, $r.ServiceName, $r.Protocol, $r.LocalPorts, $r.RemotePorts, $r.RemoteAddresses, $r.Grouping, $r.Profiles }
function Add-FwRule([string]$name, [string]$app, [int]$proto, [string]$remote, [string]$rport, [string]$local, [string]$lport) {
  $r = New-Object -ComObject HNetCfg.FWRule
  $r.Name = $name; $r.Grouping = '${GROUP}'; $r.Direction = 2; $r.Action = 1; $r.Profiles = 0x7FFFFFFF
  if ($app) { $r.ApplicationName = $app }
  $r.Protocol = $proto
  if ($rport) { $r.RemotePorts = $rport }
  if ($lport) { $r.LocalPorts = $lport }
  if ($remote) { $r.RemoteAddresses = $remote }
  if ($local) { $r.LocalAddresses = $local }
  $r.Enabled = $true
  $fw.Rules.Add($r)
}
$PROF = @{ 1 = 'Domain'; 2 = 'Private'; 4 = 'Public' }
# Политика исходящих для профиля через netsh (быстро, без модуля NetSecurity); входящие не меняем
function Set-Outbound([int]$v, [string]$out) {
  $in = if ($fw.BlockAllInboundTraffic($v)) { 'blockinboundalways' } elseif ($fw.DefaultInboundAction($v) -eq 0) { 'blockinbound' } else { 'allowinbound' }
  $pn = @{ 1 = 'domainprofile'; 2 = 'privateprofile'; 4 = 'publicprofile' }[$v]
  & netsh.exe advfirewall set $pn firewallpolicy ($in + ',' + $out) | Out-Null
}
function Add-FwIn([string]$name, [string]$app, [int]$proto, [string]$remote, [string]$local) {
  $r = New-Object -ComObject HNetCfg.FWRule
  $r.Name = $name; $r.Grouping = '${GROUP}'; $r.Direction = 1; $r.Action = 1; $r.Profiles = 0x7FFFFFFF
  $r.ApplicationName = $app; $r.Protocol = $proto
  $r.RemoteAddresses = $remote; $r.LocalAddresses = $local
  $r.Enabled = $true
  $fw.Rules.Add($r)
}
function Add-FwBlock([string]$name, [int]$proto, [string]$local, [string]$remote, [string]$rport) {
  $r = New-Object -ComObject HNetCfg.FWRule
  $r.Name = $name; $r.Grouping = '${GROUP}'; $r.Direction = 2; $r.Action = 0; $r.Profiles = 0x7FFFFFFF
  $r.Protocol = $proto
  if ($rport) { $r.RemotePorts = $rport }
  $r.LocalAddresses = $local
  $r.RemoteAddresses = $remote
  $r.Enabled = $true
  $fw.Rules.Add($r)
}
function Remove-OurRules { foreach ($r in @($fw.Rules)) { if ($r.Grouping -eq '${GROUP}') { $fw.Rules.Remove($r.Name) } } }
function Restore-State($s) {
  # Файлу не доверяем вслепую: восстанавливаем только допустимые значения.
  # Брандмауэр по этому файлу никогда не ВЫКЛЮЧАЕТСЯ (Enabled=False игнорируется).
  foreach ($p in @($s.profiles)) {
    if ($p -and @('Domain','Private','Public') -contains $p.Name -and
        @('Allow','Block','NotConfigured') -contains $p.DefaultOutboundAction) {
      $v = @{ Domain = 1; Private = 2; Public = 4 }[[string]$p.Name]
      Set-Outbound $v $(if ($p.DefaultOutboundAction -eq 'Block') { 'blockoutbound' } else { 'allowoutbound' })
    }
  }
  $keys = @{}; foreach ($k in @($s.comRules)) { if ($k -is [string] -and $k) { $keys[$k] = $true } }
  if ($keys.Count) {
    foreach ($r in @($fw.Rules)) {
      if (-not $r.Enabled -and $r.Direction -eq 2 -and $r.Action -eq 1 -and $keys.ContainsKey((RuleKey $r))) { $r.Enabled = $true }
    }
  }
  # формат версий до 0.11 — имена правил
  $names = @(@($s.rules) | Where-Object { $_ -is [string] -and $_ })
  if ($names.Count) {
    $ok = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled False -ErrorAction SilentlyContinue |
      Where-Object { $names -contains $_.Name } | ForEach-Object { $_.Name })
    if ($ok.Count) { Enable-NetFirewallRule -Name $ok -ErrorAction SilentlyContinue }
  }
}`;

/**
 * @param {object} o
 * @param {string} o.corePath  полный путь к sing-box.exe
 * @param {string} o.proxyIp
 * @param {number} o.proxyPort
 * @param {boolean} o.allowLan
 * @param {boolean} o.udp       SOCKS5: разрешить ядру UDP к серверу прокси
 * @param {boolean} o.direct    есть приложения-исключения: ядру разрешён прямой выход
 */
async function enable(o) {
  // Быстрый способ (без исключений): запрещающие правила «всё мимо туннеля», которые сильнее
  // любых разрешающих правил других программ — их не нужно выключать по одному
  // (Windows тратит ~40 мс на каждое: на 178 правил это 7 секунд).
  // Запрещено: с любого локального адреса, КРОМЕ адресов туннеля, на любой адрес, КРОМЕ
  // IP прокси (и локальной сети, если она разрешена). DHCP (UDP 67/547) не трогаем.
  // С исключениями ядру нужен прямой выход куда угодно — тогда прежний способ.
  const fast = !o.direct;
  const local = [...complement(4, [TUN_V4, '127.0.0.0/8']), ...complement(6, [TUN_V6, '::1'])].join(',');
  const remoteEx = [o.proxyIp, ...(o.allowLan ? LAN : [])];
  const remote = [...complement(4, remoteEx), ...complement(6, remoteEx)].join(',');
  // Все протоколы (6in4, GRE, ESP…) и порты DHCP в интернет: программа со своим правилом «разрешить всё»
  // иначе отправила бы их мимо туннеля. Локальные адреса не трогаем, чтобы DHCP продолжал работать.
  const inetEx = [o.proxyIp, ...LAN, '0.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '255.255.255.255', '::/127', 'fc00::/7'];
  const inet = [...complement(4, inetEx), ...complement(6, inetEx)].join(',');
  // Исключения работают через ядро (правило process_path -> direct), поэтому прямой выход
  // разрешён только sing-box.exe — программы по-прежнему не могут выйти мимо туннеля сами.
  // UDP-ретранслятор SOCKS5 выдаёт порт динамически: порт не ограничиваем, адрес — только IP прокси.
  const script = `
${STATE_PS}
${COM_PS}
$sw = [Diagnostics.Stopwatch]::StartNew(); $tm = @()
$svc = Get-Service MpsSvc
if ($svc.Status -ne 'Running') { throw 'Служба «Брандмауэр Защитника Windows» не запущена (возможно, её отключил сторонний антивирус). Без неё защита от утечек невозможна.' }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
# Писать в папку состояния могут только Администраторы и SYSTEM
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 2>&1 | Out-Null
$st = $null
if (Test-Path $state) { try { $st = Get-Content -Raw -Path $state | ConvertFrom-Json } catch {} }
$fast = ${o.direct ? '$false' : '$true'}
# Медленный способ нужен, если ещё не выключали чужие разрешающие правила (в т.ч. при смене режима на ходу)
# Проверяем каждый раз: новые программы и обновления Windows добавляют свои разрешающие правила
$needDisable = -not $fast
# Один проход по всем правилам: наши старые правила + разрешающие исходящие, которые надо выключить
$ours = @(); $toDisable = New-Object System.Collections.ArrayList
foreach ($r in $fw.Rules) {
  if ($r.Grouping -eq '${GROUP}') { $ours += $r.Name; continue }
  if ($needDisable -and $r.Direction -eq 2 -and $r.Action -eq 1 -and $r.Enabled) { [void]$toDisable.Add($r) }
}
$tm += ('проход по правилам ' + $sw.ElapsedMilliseconds + ' мс'); $sw.Restart()
if (-not $st -or $needDisable) {
  if ($st) { $profiles = @($st.profiles); $keys = @($st.comRules) }
  else {
    $profiles = @(foreach ($v in 1, 2, 4) { @{ Name = $PROF[$v]; Enabled = [string]$fw.FirewallEnabled($v); DefaultOutboundAction = $(if ($fw.DefaultOutboundAction($v) -eq 0) { 'Block' } else { 'Allow' }) } })
    $keys = @()
  }
  $keys = @($keys | Where-Object { $_ }) + @($toDisable | ForEach-Object { RuleKey $_ })
  # Сначала сохраняем состояние, потом меняем — чтобы его всегда можно было восстановить
  (@{ profiles = $profiles; comRules = $keys; slow = [bool]($needDisable -or ($st -and $st.slow)) } | ConvertTo-Json -Depth 4) | Set-Content -Encoding UTF8 -Path $state
  foreach ($r in $toDisable) { $r.Enabled = $false }
  if ($needDisable) { $tm += ('выключено правил ' + $toDisable.Count + ': ' + $sw.ElapsedMilliseconds + ' мс') }
  $sw.Restart()
}
foreach ($n in $ours) { $fw.Rules.Remove($n) }
# Сначала разрешающие правила S Tunnel, потом блокировка по умолчанию — ядро не теряет связь с прокси
Add-FwRule 'STunnel: ядро -> прокси' ${q(o.corePath)} 6 ${q(o.proxyIp)} ${q(String(Number(o.proxyPort)))} '' ''
Add-FwRule 'STunnel: трафик внутри туннеля' '' 256 '' '' ${q(`${TUN_V4},${TUN_V6}`)} ''
Add-FwRule 'STunnel: DHCP' '' 17 '' '67' '' '68'
Add-FwRule 'STunnel: DHCPv6' '' 17 '' '547' '' '546'
${o.udp ? `Add-FwRule 'STunnel: ядро -> прокси (UDP)' ${q(o.corePath)} 17 ${q(o.proxyIp)} '' '' ''` : ''}
${o.direct ? `Add-FwRule 'STunnel: ядро -> напрямую (исключения)' ${q(o.corePath)} 256 '' '' '' ''` : ''}
${o.systemStack ? `# Стек mixed: Windows отдаёт ядру соединения программ как ВХОДЯЩИЕ на адрес туннеля.
# Разрешаем только sing-box.exe, только TCP и только внутри подсети туннеля — снаружи она недоступна.
Add-FwIn 'STunnel: ядро <- программы (стек mixed)' ${q(o.corePath)} 6 ${q(TUN_NETS.join(','))} ${q(`${TUN_V4},${TUN_V6}`)}` : ''}
${o.allowLan ? `Add-FwRule 'STunnel: локальная сеть' '' 256 ${q(LAN.join(','))} '' '' ''` : ''}
${o.allowLan ? `# Локальная сеть разрешена, но спрашивать у роутера внешний IP (UPnP/SSDP, NAT-PMP/PCP) нельзя:
# так торрент-клиенты и игры узнают ваш реальный IP в обход прокси. Запрет сильнее разрешения.
Add-FwBlock 'STunnel: запрет UPnP/NAT-PMP (внешний IP у роутера)' 17 '*' ${q(LAN.join(','))} '1900,5351'
# И спрашивать адреса сайтов у роутера мимо туннеля нельзя: их увидит провайдер. Пока S Tunnel открыт, это держит
# и второй замок, но если программу закроют аварийно, останется только это правило.
Add-FwBlock 'STunnel: запрет DNS роутера (UDP)' 17 ${q(local)} ${q(LAN.join(','))} '53,853'
Add-FwBlock 'STunnel: запрет DNS роутера (TCP)' 6 ${q(local)} ${q(LAN.join(','))} '53,853'` : ''}
if ($fast) {
  Add-FwBlock 'STunnel: запрет мимо туннеля (TCP)' 6 ${q(local)} ${q(remote)} ''
  Add-FwBlock 'STunnel: запрет мимо туннеля (UDP)' 17 ${q(local)} ${q(remote)} '1-66,68-546,548-65535'
  Add-FwBlock 'STunnel: запрет мимо туннеля (ICMP)' 1 ${q(local)} ${q(remote)} ''
  Add-FwBlock 'STunnel: запрет мимо туннеля (ICMPv6)' 58 ${q(local)} ${q(remote)} ''
  Add-FwBlock 'STunnel: запрет мимо туннеля (все протоколы)' 256 ${q(local)} ${q(inet)} ''
}
& netsh.exe advfirewall set allprofiles state on | Out-Null
foreach ($v in 1, 2, 4) { Set-Outbound $v 'blockoutbound' }
$tm += ('правила и профили ' + $sw.ElapsedMilliseconds + ' мс')
'ok: ' + ($tm -join ', ')`;
  return runPs(script);
}

async function disable() {
  const script = `
${STATE_PS}
${COM_PS}
Remove-OurRules
if (Test-Path $state) {
  $s = $null
  try { $s = Get-Content -Raw -Path $state | ConvertFrom-Json } catch {}
  Restore-State $s
  Remove-Item -Force -Path $state -ErrorAction SilentlyContinue
} else {
  Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { $_.DefaultOutboundAction -eq 'Block' } |
    ForEach-Object { Set-NetFirewallProfile -Name $_.Name -DefaultOutboundAction NotConfigured }
}
'ok'`;
  return runPs(script);
}

/**
 * Удаляет «зависшие» адреса туннеля, оставшиеся после принудительного завершения ядра
 * (иначе: "set ipv4 address: The object already exists"). Подсеть уникальна для
 * S Tunnel, поэтому чужие адаптеры это не затрагивает.
 */
async function cleanupTunAddresses() {
  const script = `
foreach ($ip in @(${q(TUN_V4)}, ${q(TUN_V6)})) {
  foreach ($store in @('ActiveStore', 'PersistentStore')) {
    Get-NetIPAddress -IPAddress $ip -PolicyStore $store -ErrorAction SilentlyContinue |
      Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  }
}
# Старая версия использовала 172.19.0.1 — чистим, только если адрес висит на нашем адаптере STunnel
Get-NetIPAddress -InterfaceAlias 'STunnel' -ErrorAction SilentlyContinue |
  Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
'ok'`;
  try { await runPsFree(script, 30000); } catch { /* не критично: ядро само сообщит об ошибке */ }
}

// ---- Соединения, открытые ДО подключения туннеля ----
// Новый маршрут не действует на уже установленные TCP-соединения: они привязаны к
// адресу физического адаптера и продолжают идти мимо туннеля с реальным IP.
const PRIVATE_RE = String.raw`^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|f[cd][0-9a-f]{2}:)`;
// Не интернет: частные сети, CGNAT/Tailscale (100.64/10), link-local, multicast, loopback.
// Соединения с такими адресами не раскрывают ваш публичный IP и утечкой не считаются.
const LOCAL_RE = String.raw`^(127\.|::1$|0\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|fe80:|f[cd][0-9a-f]{2}:|ff[0-9a-f]{2}:)`;

function directConnFilter(o) {
  const phys = o.phys.length ? qList(o.phys) : "''";
  return `
$phys = @(${phys})
$proxy = ${q(o.proxyIp)}
$corePids = @(Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
$conns = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {
  ($phys -contains $_.LocalAddress) -and ($_.RemoteAddress -ne $proxy) -and ($corePids -notcontains $_.OwningProcess) -and
  ($_.RemoteAddress -notmatch '${LOCAL_RE}')
})`;
}

/**
 * Принудительно закрывает (DELETE_TCB) IPv4-соединения, идущие мимо туннеля.
 * Программы переподключатся — уже через туннель. Для IPv6 Windows такого API не даёт,
 * но новые IPv6-соединения мимо туннеля и так заблокированы брандмауэром.
 * @returns {Promise<number>} сколько соединений сброшено
 */
async function resetDirectConnections(o) {
  const script = `${directConnFilter(o)}
Add-Type -Namespace STunnel -Name Tcp -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct MIB_TCPROW { public uint dwState; public uint dwLocalAddr; public uint dwLocalPort; public uint dwRemoteAddr; public uint dwRemotePort; }
[DllImport("iphlpapi.dll")]
public static extern uint SetTcpEntry(ref MIB_TCPROW row);
'@
function AddrU([string]$ip) { [BitConverter]::ToUInt32(([Net.IPAddress]::Parse($ip)).GetAddressBytes(), 0) }
function PortU([int]$p) { [uint32]((($p -shr 8) -band 0xFF) -bor (($p -band 0xFF) -shl 8)) }
$n = 0
foreach ($c in $conns) {
  if ($c.LocalAddress -notmatch '^\\d+\\.\\d+\\.\\d+\\.\\d+$') { continue }
  $row = New-Object STunnel.Tcp+MIB_TCPROW
  $row.dwState = 12
  $row.dwLocalAddr = AddrU $c.LocalAddress; $row.dwLocalPort = PortU $c.LocalPort
  $row.dwRemoteAddr = AddrU $c.RemoteAddress; $row.dwRemotePort = PortU $c.RemotePort
  if ([STunnel.Tcp]::SetTcpEntry([ref]$row) -eq 0) { $n++ }
}
"$n"`;
  return parseInt(await runPsFree(script, 60000), 10) || 0;
}

/** Список соединений, всё ещё идущих мимо туннеля: [{proc, remote}] */
async function listDirectConnections(o) {
  const script = `${directConnFilter(o)}
$out = foreach ($c in $conns) {
  $name = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
  [pscustomobject]@{ proc = [string]$name; remote = "$($c.RemoteAddress):$($c.RemotePort)" }
}
ConvertTo-Json -Compress -InputObject @($out)`;
  const r = await runPsFree(script, 60000);
  try { const j = JSON.parse(r || '[]'); return Array.isArray(j) ? j : [j]; } catch { return []; }
}

// ---- «Только через S Tunnel» ----


/** Закрывает процессы из списка exes и из папок dirs; возвращает пути закрытых. */
async function stopAppProcesses(exes, dirs) {
  if (!exes.length && !dirs.length) return [];
  const list = (a) => (a.length ? a.map((x) => q(x.toLowerCase())).join(',') : '');
  const r = await runPs(`$exes = @(${list(exes)}); $dirs = @(${list(dirs)})
$hit = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
  $p = $_.ExecutablePath; if (-not $p) { return $false }; $l = $p.ToLower()
  if ($exes -contains $l) { return $true }
  foreach ($d in $dirs) { if ($l.StartsWith($d + '\\')) { return $true } }
  $false })
foreach ($p in $hit) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
ConvertTo-Json -Compress -InputObject @($hit | ForEach-Object { [string]$_.ExecutablePath } | Select-Object -Unique)`, 60000);
  try { const j = JSON.parse(r || '[]'); return Array.isArray(j) ? j : [j]; } catch { return []; }
}

/** Установленные приложения: ярлыки меню «Пуск» -> [{name, exe}] */
async function listStartMenuApps() {
  const r = await runPsFree(`$dirs = @([Environment]::GetFolderPath('CommonStartMenu'), [Environment]::GetFolderPath('StartMenu'))
$sh = New-Object -ComObject WScript.Shell
$out = foreach ($l in @(Get-ChildItem -Path $dirs -Recurse -Filter *.lnk -ErrorAction SilentlyContinue)) {
  $t = ''
  try { $t = $sh.CreateShortcut($l.FullName).TargetPath } catch {}
  if ($t -and $t.ToLower().EndsWith('.exe') -and (Test-Path -LiteralPath $t)) {
    [pscustomobject]@{ name = $l.BaseName; exe = $t }
  }
}
ConvertTo-Json -Compress -InputObject @($out)`, 120000);
  try { const j = JSON.parse(r || '[]'); return Array.isArray(j) ? j : [j]; } catch { return []; }
}

/** Установленные приложения-пакеты (MSIX/Store, не системные) -> [{name, pfn, dir}] */
async function listPackagedApps() {
  const r = await runPsFree(`$names = @{}
try {
  foreach ($a in @(Get-StartApps)) {
    if ($a.AppID -like '*!*') { $pfn = $a.AppID.Split('!')[0]; if (-not $names.ContainsKey($pfn)) { $names[$pfn] = $a.Name } }
  }
} catch {}
$seen = @{}
$out = foreach ($p in @(Get-AppxPackage -AllUsers -PackageTypeFilter Main -ErrorAction SilentlyContinue)) {
  if ($p.IsFramework -or $p.SignatureKind -eq 'System' -or -not $p.InstallLocation) { continue }
  if ($seen.ContainsKey($p.PackageFamilyName)) { continue }
  $seen[$p.PackageFamilyName] = $true
  $n = $names[$p.PackageFamilyName]
  if (-not $n) {
    try { $d = [string](Get-AppxPackageManifest -Package $p.PackageFullName -ErrorAction Stop).Package.Properties.DisplayName } catch { $d = '' }
    $n = if ($d -and $d -notlike 'ms-resource*') { $d } else { $p.Name }
  }
  [pscustomobject]@{ name = [string]$n; pfn = [string]$p.PackageFamilyName; dir = [string]$p.InstallLocation }
}
ConvertTo-Json -Compress -InputObject @($out)`, 180000);
  try { const j = JSON.parse(r || '[]'); return Array.isArray(j) ? j : [j]; } catch { return []; }
}

/** Текущие папки установки пакетов (после обновления путь меняется) -> {pfn: [dir,...]} */
async function resolvePackages(pfns) {
  if (!pfns.length) return {};
  const r = await runPsFree(`$want = @(${pfns.map(q).join(',')})
$res = @{}
foreach ($p in @(Get-AppxPackage -AllUsers -PackageTypeFilter Main -ErrorAction SilentlyContinue)) {
  if ($want -contains $p.PackageFamilyName -and $p.InstallLocation) {
    if (-not $res.ContainsKey($p.PackageFamilyName)) { $res[$p.PackageFamilyName] = @() }
    if ($res[$p.PackageFamilyName] -notcontains $p.InstallLocation) { $res[$p.PackageFamilyName] += [string]$p.InstallLocation }
  }
}
ConvertTo-Json -Compress -Depth 3 -InputObject $res`, 120000);
  try { return JSON.parse(r || '{}') || {}; } catch { return {}; }
}

/** .exe внутри папки пакета (WindowsApps читаем силами PowerShell от администратора). */
async function listExesInDir(dir) {
  const r = await runPsFree(`$out = @(Get-ChildItem -LiteralPath ${q(dir)} -Recurse -Filter *.exe -File -ErrorAction SilentlyContinue | Select-Object -First 400 | ForEach-Object { $_.FullName })
ConvertTo-Json -Compress -InputObject $out`, 120000);
  try { const j = JSON.parse(r || '[]'); return Array.isArray(j) ? j : [j]; } catch { return []; }
}

/**
 * Kill switch на месте? Брандмауэр включён во всех профилях, исходящие по умолчанию — Block,
 * и на месте ключевые правила S Tunnel. -> { ok, detail, closed }
 * direct: есть программы «Мимо прокси» — тогда запрещающих правил нет и быть не должно; не указано — определяем по самим правилам
 * closed: прямой выход закрыт, даже если не хватает дополнительного правила (оно осталось от прошлой версии)
 */
async function killSwitchStatus(direct) {
  const r = await runPsFree(`$fw = New-Object -ComObject HNetCfg.FwPolicy2
$problems = @()
if ((Get-Service MpsSvc).Status -ne 'Running') { $problems += 'служба брандмауэра Windows остановлена' }
foreach ($v in 1, 2, 4) {
  $pn = @{ 1 = 'Domain'; 2 = 'Private'; 4 = 'Public' }[$v]
  if (-not $fw.FirewallEnabled($v)) { $problems += ('брандмауэр выключен (профиль ' + $pn + ')') }
  elseif ($fw.DefaultOutboundAction($v) -ne 0) { $problems += ('исходящие соединения не заблокированы (профиль ' + $pn + ')') }
}
$names = @(@($fw.Rules) | Where-Object { $_.Grouping -eq '${GROUP}' -and $_.Enabled } | ForEach-Object { $_.Name })
$blockNames = @(@($fw.Rules) | Where-Object { $_.Grouping -eq '${GROUP}' -and $_.Enabled -and $_.Action -eq 0 } | ForEach-Object { $_.Name })
$fastMode = ${direct === undefined ? `@($blockNames | Where-Object { $_ -like 'STunnel: запрет мимо туннеля*' }).Count -gt 0
if (-not $fastMode) { ${STATE_PS}; try { $st = Get-Content -Raw -Path $state | ConvertFrom-Json; if ($null -ne $st.slow -and -not $st.slow) { $fastMode = $true } } catch {} } # правила мог кто-то удалить` : direct ? '$false' : '$true'}
$needed = @('STunnel: ядро -> прокси', 'STunnel: трафик внутри туннеля')
if ($fastMode) { $needed += @('STunnel: запрет мимо туннеля (TCP)', 'STunnel: запрет мимо туннеля (UDP)', 'STunnel: запрет мимо туннеля (все протоколы)') }
foreach ($need in $needed) {
  if ($names -notcontains $need) { $problems += ('нет правила «' + $need + '»') }
}
$problems -join '; '`, 30000);
  const left = r.split('; ').filter((x) => x && x !== 'нет правила «STunnel: запрет мимо туннеля (все протоколы)»');
  return { ok: !r, closed: !left.length, detail: r || 'брандмауэр включён, исходящие мимо туннеля заблокированы' };
}

/** Состояние фоновой задачи «S Tunnel Guard»: Running / Ready / Disabled / missing */
async function guardStatus() {
  try {
    const r = await runPsFree(`$t = Get-ScheduledTask -TaskName 'S Tunnel Guard' -ErrorAction SilentlyContinue
$st = if ($t) { [string]$t.State } else { 'missing' }
$fw = ((Get-Service MpsSvc).Status -eq 'Running') -and -not (@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count)
"$st|$fw"`, 20000);
    const [task, fw] = r.split('|');
    return { task: task || 'missing', firewall: fw === 'True' };
  } catch { return { task: 'unknown', firewall: true }; }
}

async function isAdmin() {
  try {
    const r = await runPsFree(`([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`, 20000);
    return r.toLowerCase() === 'true';
  } catch { return false; }
}

module.exports = { runPsFree, killSwitchStatus, listPackagedApps, resolvePackages, listExesInDir, stopAppProcesses, listStartMenuApps, guardStatus, enable, disable, resetDirectConnections, listDirectConnections, isActive, isAdmin, cleanupTunAddresses, cleanClixml, runPs, GROUP };
