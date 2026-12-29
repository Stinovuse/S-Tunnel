# S Tunnel Guard — фоновая защита «Только через S Tunnel».
# Работает как задача Планировщика от имени SYSTEM: запускается вместе с Windows
# и не зависит от того, открыт ли S Tunnel.
#
# 1. Для каждого .exe из выбранных приложений держит ПОСТОЯННО включённое правило
#    брандмауэра Block для любого исходящего трафика, КРОМЕ трафика с адреса туннеля.
#    Туннель включён -> программа работает через прокси; выключен -> сети нет.
#    Правило не переключается, поэтому окон с реальным IP нет вообще.
# 3. Читает health.json от S Tunnel: если любая проверка не пройдена или S Tunnel не обновлял
#    файл дольше минуты — включает ПОЛНУЮ блокировку этих приложений и закрывает их.
# 2. Следит за запуском процессов: программа из выбранных приложений без туннеля
#    сразу закрывается; для нового .exe (после обновления) тут же добавляется правило.

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$Dir      = Join-Path $env:ProgramData 'STunnel'
$AppsFile = Join-Path $Dir 'apps.json'
$LogFile  = Join-Path $Dir 'guard-events.log'
$HealthFile = Join-Path $Dir 'health.json'   # пишет S Tunnel каждые 15 с: все ли проверки пройдены
$LockGroup = 'STunnelLock'                     # полная блокировка выбранных приложений при проблеме
$StaleSeconds = 60
$Group    = 'STunnelOnly'
$OldGroup = 'STunnelApps'
$TunName  = 'STunnel'
$RescanMinutes = 2

# Исходящий трафик блокируется со ВСЕХ локальных адресов, кроме адресов туннеля
# (172.31.249.1, fdfe:5354:4e4c:1::1) и loopback (127.0.0.0/8, ::1).
$LocalExceptTunnel = @(
  '0.0.0.0-126.255.255.255',
  '128.0.0.0-172.31.249.0',
  '172.31.249.2-255.255.255.255',
  '::2-fdfe:5354:4e4c:1::',
  'fdfe:5354:4e4c:1::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
)

$Forbidden = @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'conhost.exe', 'explorer.exe', 'svchost.exe',
               'sing-box.exe', 's tunnel.exe', 'icacls.exe', 'schtasks.exe', 'netsh.exe')

function Log([string]$kind, [string]$text) {
  try { Add-Content -LiteralPath $LogFile -Value ((Get-Date).ToString('o') + "`t" + $kind + "`t" + $text) -Encoding UTF8 } catch {}
}

function Test-TunnelUp {
  foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($n.Name -eq $TunName -and $n.OperationalStatus -eq 'Up') { return $true }
  }
  return $false
}

function Read-Apps {
  if (-not (Test-Path -LiteralPath $AppsFile)) { return @() }
  # Повреждённый или недописанный файл — не пустой список: пустой снял бы защиту со всех программ
  $j = Get-Content -Raw -LiteralPath $AppsFile -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
  if ($null -eq $j -or $null -eq $j.PSObject.Properties['apps']) { throw 'список программ повреждён' }
  return @($j.apps)
}

# «C:\PROGRA~1\...», ссылка на папку и диск subst — это та же программа: Windows сравнивает настоящий путь к файлу
function Get-LongPath([string]$path) {
  try { if ('StGuardLock' -as [type]) { $r = [StGuardLock]::RealPath($path); if ($r) { return $r } } } catch {}
  if ($path -notmatch '~') { return $path }
  try { [IO.Path]::GetFullPath($path) } catch { $path }
}

function Add-Exe($t, [string]$path) {
  $path = Get-LongPath $path
  $leaf = [IO.Path]::GetFileName($path).ToLower()
  if ($Forbidden -contains $leaf) { return }
  if ($path.ToLower().StartsWith($env:SystemRoot.ToLower() + '\')) { return }
  $t.exes[$path.ToLower()] = $path
}

function Add-Folder($t, [string]$folder) {
  $folder = Get-LongPath $folder
  $t.dirs += $folder.ToLower().TrimEnd('\')
  Get-ChildItem -LiteralPath $folder -Recurse -Filter *.exe -File -ErrorAction SilentlyContinue |
    Select-Object -First 400 | ForEach-Object { Add-Exe $t $_.FullName }
}

function Get-Targets {
  $t = @{ exes = @{}; dirs = @(); rx = @() }
  $apps = Read-Apps
  $pkgs = $null
  foreach ($a in $apps) {
    if (-not $a -or -not $a.path) { continue }
    switch ([string]$a.type) {
      'exe' { Add-Exe $t ([string]$a.path) }
      'dir' { Add-Folder $t ([string]$a.path) } # папки сейчас нет (отключён диск) — всё равно следим за запуском из неё
      'pkg' {
        $m = [regex]::Match([string]$a.path, '^([A-Za-z0-9.-]+)_([a-z0-9]{13})$')
        if (-not $m.Success) { continue }
        $t.rx += ('\\windowsapps\\' + [regex]::Escape($m.Groups[1].Value.ToLower()) + '_[^\\]*__' + $m.Groups[2].Value + '\\')
        if ($null -eq $pkgs) { $pkgs = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main -ErrorAction SilentlyContinue) }
        foreach ($p in $pkgs) {
          if ($p.PackageFamilyName -eq $a.path -and $p.InstallLocation) { Add-Folder $t ([string]$p.InstallLocation) }
        }
      }
    }
  }
  return $t
}

function New-Rule([string]$path) {
  New-NetFirewallRule -DisplayName ('S Tunnel: только через туннель — ' + [IO.Path]::GetFileName($path)) `
    -Group $Group -Direction Outbound -Action Block -Program $path `
    -LocalAddress $LocalExceptTunnel -Enabled True -ErrorAction SilentlyContinue | Out-Null
}

# Правило без файла оставляем, если вся папка программы пропала (отключённый диск): она может вернуться
function Test-Keep($t, [string]$k) {
  if (-not (Test-Guarded $t $k)) { return $false }
  if (Test-Path -LiteralPath $k) { return $true }
  foreach ($d in $t.dirs) { if ($k.StartsWith($d + '\') -and -not (Test-Path -LiteralPath $d)) { return $true } }
  return $false
}

function Sync-Rules($t) {
  $have = @{}
  foreach ($f in @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) {
    $k = ([string]$f.Program).ToLower()
    if (-not $k -or $have.ContainsKey($k) -or -not ($t.exes.ContainsKey($k) -or (Test-Keep $t $k))) {
      Remove-NetFirewallRule -Name $f.InstanceID -ErrorAction SilentlyContinue
    } else { $have[$k] = $true }
  }
  foreach ($k in @($t.exes.Keys)) { if (-not $have.ContainsKey($k)) { New-Rule $t.exes[$k] } }
  # правила постоянно включены — на случай, если их кто-то выключил
  Enable-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
}

# Проверки S Tunnel пройдены и файл свежий? Нет файла / устарел / проблема -> $false
function Test-Healthy {
  try {
    $h = Get-Content -Raw -LiteralPath $HealthFile -ErrorAction Stop | ConvertFrom-Json
    $age = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - [int64]$h.at) / 1000
    return ($h.ok -eq $true -and $age -ge -30 -and $age -le $StaleSeconds)
  } catch { return $false }
}

function Get-HealthReason {
  try {
    $h = Get-Content -Raw -LiteralPath $HealthFile -ErrorAction Stop | ConvertFrom-Json
    $age = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - [int64]$h.at) / 1000
    if ($age -gt $StaleSeconds) { return 'S Tunnel не отвечает (проверки не обновлялись)' }
    return (@($h.problems) -join '; ')
  } catch { return 'нет данных проверок S Tunnel' }
}

# Правила полной блокировки (без исключения для туннеля): включаются только при проблеме
function New-LockRule([string]$path, [bool]$enabled) {
  New-NetFirewallRule -DisplayName ('S Tunnel: проблема с защитой — ' + [IO.Path]::GetFileName($path)) `
    -Group $LockGroup -Direction Outbound -Action Block -Program $path `
    -Enabled ($(if ($enabled) { 'True' } else { 'False' })) -ErrorAction SilentlyContinue | Out-Null
}

function Sync-LockRules($t, [bool]$enabled) {
  $have = @{}
  foreach ($f in @(Get-NetFirewallRule -Group $LockGroup -ErrorAction SilentlyContinue | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) {
    $k = ([string]$f.Program).ToLower()
    if (-not $k -or $have.ContainsKey($k) -or -not ($t.exes.ContainsKey($k) -or (Test-Keep $t $k))) {
      Remove-NetFirewallRule -Name $f.InstanceID -ErrorAction SilentlyContinue
    } else { $have[$k] = $true }
  }
  foreach ($k in @($t.exes.Keys)) { if (-not $have.ContainsKey($k)) { New-LockRule $t.exes[$k] $enabled } }
  if ($enabled) { Enable-NetFirewallRule -Group $LockGroup -ErrorAction SilentlyContinue }
  else { Disable-NetFirewallRule -Group $LockGroup -ErrorAction SilentlyContinue }
}

function Test-Guarded($t, [string]$path) {
  $l = $path.ToLower()
  if ($t.exes.ContainsKey($l)) { return $true }
  foreach ($d in $t.dirs) { if ($l.StartsWith($d + '\')) { return $true } }
  foreach ($r in $t.rx) { if ($l -match $r) { return $true } }
  return $false
}

function Stop-Guarded($t) {
  foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    if ($p.ExecutablePath -and (Test-Guarded $t $p.ExecutablePath)) {
      Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
      Log 'closed' $p.ExecutablePath
    }
  }
}

# ---- Второй замок: фильтры в сетевом ядре Windows (WFP), независимые от брандмауэра ----
# Брандмауэр могут выключить или сбросить — тогда правила выше перестают действовать, а программа
# успевает выйти напрямую раньше, чем мы её закроем. Эти фильтры держат её и в этом случае.
# Сеанс «динамический»: сторож остановлен (удаление S Tunnel) — Windows убирает фильтры сама.
$WfpCode = @'
using System; using System.Net; using System.Runtime.InteropServices; using System.Collections.Generic;
public static class StGuardLock {
  [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] static extern uint FwpmEngineOpen0(string srv, uint auth, IntPtr id, IntPtr session, out IntPtr engine);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr e);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr e, IntPtr sub, IntPtr sd);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr e, IntPtr filter, IntPtr sd, out ulong id);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr e, uint flags);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr e);
  [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint mode, uint flags, IntPtr template);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetFinalPathNameByHandle(IntPtr h, System.Text.StringBuilder path, uint len, uint flags);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  // Настоящий путь: без сокращений, ссылок на папки и дисков subst. Нет файла — null
  public static string RealPath(string path) {
    IntPtr h = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero); if (h.ToInt64() == -1) return null;
    try {
      var b = new System.Text.StringBuilder(32768); uint n = GetFinalPathNameByHandle(h, b, (uint)b.Capacity, 0); if (n == 0 || n >= b.Capacity) return null;
      string r = b.ToString(); return r.StartsWith(@"\\?\UNC\") ? @"\\" + r.Substring(8) : r.StartsWith(@"\\?\") ? r.Substring(4) : r;
    } finally { CloseHandle(h); }
  }
  // Новые .exe в защищаемых папках: фильтр нужен раньше, чем программу запустят
  static readonly System.Collections.Generic.Dictionary<string, System.IO.FileSystemWatcher> watch = new System.Collections.Generic.Dictionary<string, System.IO.FileSystemWatcher>();
  public static volatile bool Changed;
  public static void Watch(string[] keys) { // «папка|маска|1 — с вложенными»
    var want = new System.Collections.Generic.HashSet<string>(keys);
    foreach (string k in new System.Collections.Generic.List<string>(watch.Keys)) if (!want.Contains(k)) { watch[k].Dispose(); watch.Remove(k); }
    foreach (string k in want) {
      if (watch.ContainsKey(k)) continue;
      string[] a = k.Split('|');
      try {
        var w = new System.IO.FileSystemWatcher(a[0], a[1]); w.IncludeSubdirectories = a[2] == "1"; w.NotifyFilter = System.IO.NotifyFilters.FileName;
        w.Created += delegate { Changed = true; }; w.Renamed += delegate { Changed = true; };
        w.Error += delegate { Changed = true; };
        w.EnableRaisingEvents = true; watch[k] = w;
      } catch { }
    }
  }
  static readonly Guid V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
  static readonly Guid APP = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971"), LOCAL = new Guid("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957"), FLAGS = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
  static IntPtr current; static readonly List<IntPtr> mem = new List<IntPtr>();
  static IntPtr Z(int n) { IntPtr p = Marshal.AllocHGlobal(n); for (int i = 0; i < n; i++) Marshal.WriteByte(p, i, 0); mem.Add(p); return p; }
  static IntPtr S(string s) { IntPtr p = Marshal.StringToHGlobalUni(s); mem.Add(p); return p; }
  static void G(IntPtr p, int o, Guid g) { Marshal.Copy(g.ToByteArray(), 0, new IntPtr(p.ToInt64() + o), 16); }
  static void Ok(uint r, string what) { if (r != 0) throw new Exception(what + ": 0x" + r.ToString("X8")); }
  class C { public Guid Key; public int Match, Type; public long Val; }
  static void Add(IntPtr e, Guid sub, Guid layer, bool permit, byte weight, List<C> cs) {
    IntPtr f = Z(200), c = Z(40 * cs.Count);
    for (int i = 0; i < cs.Count; i++) { int o = i * 40; G(c, o, cs[i].Key); Marshal.WriteInt32(c, o + 16, cs[i].Match); Marshal.WriteInt32(c, o + 24, cs[i].Type); Marshal.WriteInt64(c, o + 32, cs[i].Val); }
    Marshal.WriteIntPtr(f, 16, S("S Tunnel Guard")); G(f, 64, layer); G(f, 80, sub);
    Marshal.WriteInt32(f, 96, 1); Marshal.WriteByte(f, 104, weight);
    Marshal.WriteInt32(f, 112, cs.Count); Marshal.WriteIntPtr(f, 120, c); Marshal.WriteInt32(f, 128, permit ? 0x1002 : 0x1001);
    ulong id; Ok(FwpmFilterAdd0(e, f, IntPtr.Zero, out id), "FilterAdd");
  }
  // Программам exes закрыто всё, кроме адреса туннеля и самого компьютера; full — закрыт и туннель. Возвращает число программ под замком.
  public static int Apply(string[] exes, string tun4, string tun6, bool full) {
    IntPtr e = IntPtr.Zero, old = current; int n = 0;
    try {
      var ids = new List<C>();
      foreach (string x in exes) { IntPtr blob; if (FwpmGetAppIdFromFileName0(x, out blob) == 0) { ids.Add(new C { Key = APP, Type = 12, Val = blob.ToInt64() }); n++; } }
      if (n > 0) {
        IntPtr s = Z(72); Marshal.WriteIntPtr(s, 16, S("S Tunnel Guard")); Marshal.WriteInt32(s, 32, 1);
        Ok(FwpmEngineOpen0(null, 10, IntPtr.Zero, s, out e), "EngineOpen");
        Ok(FwpmTransactionBegin0(e, 0), "Begin");
        Guid sub = Guid.NewGuid(); IntPtr l = Z(72); G(l, 0, sub); Marshal.WriteIntPtr(l, 16, S("S Tunnel Guard")); Marshal.WriteInt16(l, 64, unchecked((short)0xFFE0));
        Ok(FwpmSubLayerAdd0(e, l, IntPtr.Zero), "SubLayerAdd");
        foreach (Guid layer in new[] { V4, V6 }) {
          Add(e, sub, layer, true, 14, new List<C> { new C { Key = FLAGS, Type = 3, Val = 1, Match = 6 } });
          if (!full) {
            bool v6 = layer == V6; byte[] b = IPAddress.Parse(v6 ? tun6 : tun4).GetAddressBytes(); IntPtr a = Z(20); int type;
            if (v6) { Marshal.Copy(b, 0, a, 16); Marshal.WriteByte(a, 16, 128); type = 0x101; }
            else { Marshal.WriteInt32(a, 0, b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]); Marshal.WriteInt32(a, 4, -1); type = 0x100; }
            Add(e, sub, layer, true, 13, new List<C> { new C { Key = LOCAL, Type = type, Val = a.ToInt64() } });
          }
          for (int i = 0; i < ids.Count; i += 100) Add(e, sub, layer, false, 1, ids.GetRange(i, Math.Min(100, ids.Count - i))); // одинаковые условия — «любая из программ»
        }
        Ok(FwpmTransactionCommit0(e), "Commit");
      }
      // новые фильтры стоят раньше, чем уходят старые: щели нет
      current = e; if (old != IntPtr.Zero) FwpmEngineClose0(old);
      return n;
    } catch { if (e != IntPtr.Zero) FwpmEngineClose0(e); throw; }
    finally { foreach (IntPtr p in mem) Marshal.FreeHGlobal(p); mem.Clear(); }
  }
}
'@
$WfpKey = ''
try { Add-Type -TypeDefinition $WfpCode } catch { Log 'error' ('Второй замок: ' + $_.Exception.Message) }
# Диски, за которыми можно следить: открытая папка на съёмном диске не дала бы его безопасно извлечь
$Drives = @{}
function Test-Watchable([string]$path) {
  if ($path -notmatch '^([a-z]):\\') { return $false }
  $l = $Matches[1].ToLower()
  if ("$l`:" -eq $env:SystemDrive.ToLower()) { return $true }
  if (-not $Drives.ContainsKey($l)) {
    try { $Drives[$l] = [string](Get-Partition -DriveLetter $l -ErrorAction Stop | Get-Disk -ErrorAction Stop).BusType -notin 'USB', 'SD', 'MMC', '1394', '' } catch { return $false }
  }
  return $Drives[$l]
}

function Watch-Files($t) {
  try {
    $keys = @($t.dirs | Where-Object { Test-Watchable $_ } | ForEach-Object { "$_|*.exe|1" })
    $keys += @($t.exes.Values | Where-Object { Test-Watchable $_ } | ForEach-Object { [IO.Path]::GetDirectoryName($_).ToLower() + '|' + [IO.Path]::GetFileName($_).ToLower() + '|0' })
    [StGuardLock]::Watch([string[]]@($keys | Where-Object { Test-Path -LiteralPath ($_ -split '\|')[0] } | Select-Object -Unique))
  } catch {}
}

function Sync-Wfp($t, [bool]$full) {
  # файла ещё нет (диск подключат позже, программа обновляется) — фильтр для него поставим, как только он появится
  $exes = @($t.exes.Values | Where-Object { Test-Path -LiteralPath $_ } | Sort-Object)
  $key = "$full|" + ($exes -join '|')
  if ($key -eq $script:WfpKey) { return }
  try {
    $n = [StGuardLock]::Apply([string[]]$exes, '172.31.249.1', 'fdfe:5354:4e4c:1::1', $full)
    $script:WfpKey = $(if ($n -eq $exes.Count) { $key } else { '' }) # не все встали — повторим
    Log 'filters' "$n$(if ($full) { ' полностью' })"
  } catch { Log 'error' ('Второй замок: ' + $_.Exception.Message) }
}

# ---- старт ----
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
# правила старых версий (переключаемые) больше не нужны
Remove-NetFirewallRule -Group $OldGroup -ErrorAction SilentlyContinue

Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier stunnel_guard | Out-Null
Log 'started' $PID

$t = @{ exes = @{}; dirs = @(); rx = @() }
$stamp = -1; $badStamp = -1
$lastScan = [datetime]::MinValue
$downSince = Get-Date   # при старте туннеля ещё нет — через 5 секунд закроем выбранные приложения
$swept = $false
$locked = $null

while ($true) {
  try {
    $s = 0
    if (Test-Path -LiteralPath $AppsFile) { $s = (Get-Item -LiteralPath $AppsFile).LastWriteTimeUtc.Ticks }
    if ($s -ne $stamp -or ((Get-Date) - $lastScan).TotalMinutes -ge $RescanMinutes) {
      $new = $null
      try { $new = Get-Targets } catch { if ($badStamp -ne $s) { $badStamp = $s; Log 'error' ('Список программ не прочитан, действует прежний: ' + $_.Exception.Message) } }
      if ($new) {
        $t = $new; $stamp = $s
        Sync-Wfp $t ([bool]$locked)
        Watch-Files $t
        Sync-Rules $t
        Sync-LockRules $t ([bool]$locked)
        $lastScan = Get-Date
      }
    } elseif (('StGuardLock' -as [type]) -and [StGuardLock]::Changed) {
      # появился новый .exe (установка, обновление): фильтр сразу, правила — только если список изменился
      [StGuardLock]::Changed = $false
      $new = Get-Targets
      $same = (@($new.exes.Keys | Sort-Object) -join '|') -eq (@($t.exes.Keys | Sort-Object) -join '|')
      $t = $new
      Sync-Wfp $t ([bool]$locked)
      if (-not $same) { Sync-Rules $t; Sync-LockRules $t ([bool]$locked) }
    }

    # Туннель пропал больше чем на 5 секунд -> закрываем выбранные приложения.
    # Короткие перерывы (перезапуск ядра) не трогаем: сеть у них всё равно заблокирована правилом.
    $up = Test-TunnelUp

    # Туннель есть, но проверки S Tunnel не пройдены (или S Tunnel завис) -> полная блокировка
    $healthy = Test-Healthy
    $nowLocked = $up -and -not $healthy
    if ($nowLocked -ne $locked) {
      Sync-Wfp $t $nowLocked
      if ($nowLocked) {
        Enable-NetFirewallRule -Group $LockGroup -ErrorAction SilentlyContinue
        Log 'locked' (Get-HealthReason)
        Stop-Guarded $t
      } else {
        Disable-NetFirewallRule -Group $LockGroup -ErrorAction SilentlyContinue
        if ($null -ne $locked) { Log 'unlocked' '' }
      }
      $locked = $nowLocked
    }

    if ($up) { $downSince = $null; $swept = $false }
    elseif (-not $swept) {
      if (-not $downSince) { $downSince = Get-Date }
      if (((Get-Date) - $downSince).TotalSeconds -ge 5) { Stop-Guarded $t; $swept = $true }
    }

    $e = Wait-Event -SourceIdentifier stunnel_guard -Timeout 2
    while ($e) {
      $procId = $e.SourceEventArgs.NewEvent.ProcessID
      Remove-Event -EventIdentifier $e.EventIdentifier
      if ($t.exes.Count -or $t.dirs.Count -or $t.rx.Count) {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
        if ($p -and $p.ExecutablePath -and (Test-Guarded $t $p.ExecutablePath)) {
          if (-not ((Test-TunnelUp) -and (Test-Healthy))) {
            Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
            Log 'closed' $p.ExecutablePath
          }
          $k = $p.ExecutablePath.ToLower()
          Sync-Wfp $t ([bool]$locked)              # файл мог появиться только что
          if (-not $t.exes.ContainsKey($k)) {      # новый .exe (обновление) — сразу правило
            Add-Exe $t $p.ExecutablePath
            if ($t.exes.ContainsKey($k)) { Sync-Wfp $t ([bool]$locked); New-Rule $p.ExecutablePath; New-LockRule $p.ExecutablePath ([bool]$locked); Log 'rule' $p.ExecutablePath }
          }
        }
      }
      $e = Get-Event -SourceIdentifier stunnel_guard -ErrorAction SilentlyContinue | Select-Object -First 1
    }
  } catch {
    Log 'error' $_.Exception.Message
    Start-Sleep -Seconds 2
  }
}
