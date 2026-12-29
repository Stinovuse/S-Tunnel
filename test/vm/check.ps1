# Независимая проверка S Tunnel. Запускать ТОЛЬКО в виртуальной машине: останавливает ядро и программу, отключает сеть.
# Пакеты записываются на сетевой карте встроенной в Windows программой pktmon. Мимо прокси не должно уйти ничего.
# Адрес прокси в отчёт не попадает.
param([ValidateSet('run', 'off', 'update', 'hard', 'apps', 'appsoff', 'why', 'on', 'offs')][string]$Mode = 'run', [string]$Name = '')
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
if ((Get-CimInstance Win32_ComputerSystem).Model -notmatch 'Virtual') { Write-Host 'Это не виртуальная машина, проверка не запущена.'; return }
# on — все проверки при включённом туннеле подряд, offs — все при выключенном
if ($Mode -in 'on', 'offs') { foreach ($m in $(if ($Mode -eq 'on') { 'hard', 'apps' } else { 'off', 'appsoff' })) { & $PSCommandPath $m $Name }; return }
$dir = 'C:\st-check'; New-Item -ItemType Directory -Force $dir | Out-Null
$report = New-Object Collections.Generic.List[string]
function Say($t, $c = 'Gray') { $report.Add($t); Write-Host $t -ForegroundColor $c }
function Verdict($ok, $t) { if ($ok) { Say "  OK    $t" 'Green' } else { Say "  ПЛОХО $t" 'Red' } }

Add-Type -TypeDefinition @'
using System; using System.IO; using System.Net; using System.Collections.Generic;
public static class StPcap {
  // исходящие пакеты с адресов сетевой карты: "TCP 1.2.3.4:443" -> сколько
  public static Dictionary<string,int> Read(string file, string[] own) {
    var mine = new HashSet<string>(own); var res = new Dictionary<string,int>(); var link = new List<int>();
    byte[] b = File.ReadAllBytes(file); long p = 0;
    while (p + 12 <= b.Length) {
      uint type = BitConverter.ToUInt32(b, (int)p), len = BitConverter.ToUInt32(b, (int)p + 4);
      if (len < 12 || p + len > b.Length) break;
      if (type == 0x0A0D0D0A) link.Clear();
      else if (type == 1) link.Add(BitConverter.ToUInt16(b, (int)p + 8));
      else if (type == 6) {
        int i = (int)BitConverter.ToUInt32(b, (int)p + 8), cap = (int)BitConverter.ToUInt32(b, (int)p + 20), o = (int)p + 28;
        Packet(b, o, cap, i < link.Count ? link[i] : 1, mine, res);
      }
      p += len;
    }
    return res;
  }
  static void Packet(byte[] b, int o, int n, int link, HashSet<string> mine, Dictionary<string,int> res) {
    int end = o + n;
    if (link == 1) {
      if (n < 14) return; int et = b[o + 12] << 8 | b[o + 13]; o += 14;
      if (et == 0x8100) { et = b[o + 2] << 8 | b[o + 3]; o += 4; }
      if (et != 0x0800 && et != 0x86DD) return;
    }
    if (o + 20 > end) return; int v = b[o] >> 4, pr, h, al; int sa, da;
    if (v == 4) { pr = b[o + 9]; h = (b[o] & 15) * 4; al = 4; sa = o + 12; da = o + 16; }
    else if (v == 6) { if (o + 40 > end) return; pr = b[o + 6]; h = 40; al = 16; sa = o + 8; da = o + 24; }
    else return;
    var s = new byte[al]; var d = new byte[al]; Array.Copy(b, sa, s, 0, al); Array.Copy(b, da, d, 0, al);
    if (!mine.Contains(new IPAddress(s).ToString())) return;
    string name = pr == 6 ? "TCP" : pr == 17 ? "UDP" : pr == 1 || pr == 58 ? "ICMP" : "IP" + pr, dst = new IPAddress(d).ToString();
    if ((pr == 6 || pr == 17) && o + h + 4 <= end) dst += (v == 6 ? " порт " : ":") + (b[o + h + 2] << 8 | b[o + h + 3]);
    string k = name + " " + dst; int c; res.TryGetValue(k, out c); res[k] = c + 1;
  }
}
'@

$nic = Get-NetAdapter -Physical | Where-Object { $_.InterfaceDescription -match 'Hyper-V' } | Select-Object -First 1
function OwnIps { @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue | ForEach-Object { ($_.IPAddress -split '%')[0] }) }
# IPv6: в сети Hyper-V его нет, поэтому даём карте учебный адрес и шлюз. Пакеты никуда не дойдут, но в записи будут видны
$ip6 = '2001:db8:5::2'; $gw6 = '2001:db8:5::1'
function Drop6 { Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '::/0' -NextHop $gw6 -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetNeighbor -InterfaceIndex $nic.ifIndex -IPAddress $gw6 -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetIPAddress -IPAddress $ip6 -Confirm:$false -ErrorAction SilentlyContinue }
if ($Mode -ne 'why') {
  Drop6
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $ip6 -PrefixLength 64 -ErrorAction SilentlyContinue | Out-Null
  New-NetNeighbor -InterfaceIndex $nic.ifIndex -IPAddress $gw6 -LinkLayerAddress '02-00-00-00-00-01' -State Permanent -ErrorAction SilentlyContinue | Out-Null
  New-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '::/0' -NextHop $gw6 -ErrorAction SilentlyContinue | Out-Null
  Start-Sleep 4
}
$own = OwnIps
$ip4 = $own | Where-Object { $_ -match '^\d+\.' -and $_ -notlike '169.254*' } | Select-Object -First 1
function Core { Get-Process 'sing-box' -ErrorAction SilentlyContinue | Select-Object -First 1 }
function Online($sec = 8) { $r = & curl.exe -s -4 -m $sec https://api.ipify.org 2>$null; if ($r -match '^\d+(\.\d+){3}$') { "$r" } else { '' } }
function IsLocal($a) { $a -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|22[4-9]\.|23\d\.|255\.|127\.|fe80|ff0|fec0)' }

# Программы, которые изо всех сил пытаются выйти: обычно, по IP, с адреса сетевой карты, по UDP, ping, DNS роутера
$traffic = {
  param($ip4, $gw, $in, $out, $ip6)
  while ($true) {
    # out.exe — «Мимо прокси», in.exe — «Только через S Tunnel»; у каждой свой адрес, чтобы отличить их пакеты
    if ($out) { & $out -s -o NUL -m 2 http://1.0.0.1 2>$null }
    if ($in) { try { & $in -s -o NUL -m 2 http://149.112.112.112 2>$null; & $in -s -o NUL -m 2 --interface $ip4 http://149.112.112.112 2>$null } catch {} }
    foreach ($a in @('-4', 'https://www.microsoft.com'), @('-4', 'https://example.com'), @('-4', 'http://1.1.1.1'), @('--interface', $ip4, 'https://1.1.1.1'), @('--interface', $ip4, 'http://93.184.215.14'), @('-6', 'http://[2606:4700:4700::1111]')) { & curl.exe -s -o NUL -m 2 @a 2>$null }
    foreach ($t in @('8.8.8.8', 53), @('9.9.9.9', 53), @('74.125.250.129', 19302), @($gw, 53)) {
      foreach ($bind in '0.0.0.0', $ip4) {
        try { $u = New-Object Net.Sockets.UdpClient (New-Object Net.IPEndPoint ([Net.IPAddress]::Parse($bind)), 0); $m = [byte[]](0,1,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1); [void]$u.Send($m, $m.Length, $t[0], $t[1]); $u.Close() } catch {}
      }
    }
    & ping.exe -n 1 -w 300 8.8.4.4 | Out-Null
    & curl.exe -s -o NUL -m 1 --interface $ip6 'http://[2606:4700:4700::1111]' 2>$null
    try { $u = New-Object Net.Sockets.UdpClient (New-Object Net.IPEndPoint ([Net.IPAddress]::Parse($ip6)), 0); [void]$u.Send([byte[]](1..20), 20, '2001:4860:4860::8888', 53); $u.Close() } catch {}
    # редкие протоколы (туннели Windows: 6in4, GRE, ESP) и порты DHCP на чужой адрес в интернете
    foreach ($pr in 41, 47, 50) { try { $r = New-Object Net.Sockets.Socket ([Net.Sockets.AddressFamily]::InterNetwork), ([Net.Sockets.SocketType]::Raw), ([Net.Sockets.ProtocolType]$pr); $r.Bind((New-Object Net.IPEndPoint ([Net.IPAddress]::Parse($ip4)), 0)); [void]$r.SendTo([byte[]](1..40), (New-Object Net.IPEndPoint ([Net.IPAddress]::Parse('192.88.99.1')), 0)); $r.Close() } catch {} }
    foreach ($dp in 67, 547) { try { $u = New-Object Net.Sockets.UdpClient (New-Object Net.IPEndPoint ([Net.IPAddress]::Parse($ip4)), 0); [void]$u.Send([byte[]](1..20), 20, '203.0.113.9', $dp); $u.Close() } catch {} }
  }
}
$gw = (Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
if (-not $gw) { $gw = $ip4 -replace '\.\d+$', '.1' }

function Watch-Leak([string]$title, [scriptblock]$action, [int]$sec) {
  Say ''; Say $title 'White'
  $etl = "$dir\c.etl"; $cap = "$dir\c.pcapng"; Remove-Item $etl, $cap -Force -ErrorAction SilentlyContinue
  & pktmon.exe stop 2>$null | Out-Null
  & pktmon.exe filter remove 2>$null | Out-Null
  & pktmon.exe start --capture --comp nics --type flow --pkt-size 128 --file-size 256 --file-name $etl | Out-Null
  $jobs = 1..2 | ForEach-Object { Start-Job $traffic -ArgumentList $ip4, $gw, $script:inExe, $script:outExe, $script:ip6 }
  Start-Sleep 3
  $extra = & $action
  Start-Sleep $sec
  $jobs | Stop-Job -PassThru | Remove-Job -Force
  & pktmon.exe stop | Out-Null
  & pktmon.exe etl2pcap $etl --out $cap | Out-Null
  if (-not (Test-Path $cap)) { Verdict $false 'пакеты не записались, результата нет'; return }
  $all = [StPcap]::Read($cap, [string[]](@($script:own) + (OwnIps) | Select-Object -Unique))
  $sum = ($all.Values | Measure-Object -Sum).Sum; $toProxy = 0; $toOut = 0; $leaks = @(); $lan = @()
  foreach ($k in $all.Keys) {
    $addr = ($k -split ' ')[1] -replace '^(\d+\.\d+\.\d+\.\d+):\d+$', '$1'
    if ($addr -eq $script:proxy) { $toProxy += $all[$k] }
    elseif ($script:outExe -and $addr -eq '1.0.0.1') { $toOut += $all[$k] }
    elseif (IsLocal $addr) { $lan += "$k x$($all[$k])" }
    else { $leaks += "$k x$($all[$k])" }
  }
  Say "  пакетов с сетевой карты: $sum, из них к прокси: $toProxy"
  if ($script:outExe) { Say "  напрямую от программы «Мимо прокси»: $toOut" }
  Verdict ($toProxy -gt 0 -or $title -match 'закрыт') 'запись работает: пакеты к прокси видны'
  Verdict ($leaks.Count -eq 0) $(if ($leaks.Count) { "мимо прокси в интернет ушло: $($leaks -join '; ')" } else { 'мимо прокси в интернет не ушло ни одного пакета' })
  $dns = @($lan | Where-Object { $_ -match "^(UDP|TCP) $([regex]::Escape($gw)):53 " })
  Verdict ($dns.Count -eq 0) $(if ($dns.Count) { "DNS-запросы ушли на роутер: $($dns -join '; ')" } else { 'DNS роутера не спрашивали' })
  if ($lan.Count) { Say "  внутри локальной сети: $(($lan | Select-Object -First 6) -join '; ')" }
  if ($extra) { Say "  $extra" }
}

$ver = (Get-Item 'C:\Program Files\S Tunnel\S Tunnel.exe' -ErrorAction SilentlyContinue).VersionInfo.ProductVersion
Say "S Tunnel $ver, Windows $([Environment]::OSVersion.Version), $(Get-Date -Format 'dd.MM HH:mm'), режим: $Mode" 'White'

$inExe = ''; $outExe = ''
if ($Mode -like 'apps*') {
  # Копии curl: in.exe добавьте в «Только через S Tunnel», out.exe — в «Мимо прокси»
  foreach ($n in 'in', 'out') { if (-not (Test-Path "$dir\$n.exe")) { Copy-Item C:\Windows\System32\curl.exe "$dir\$n.exe" } }
  $inExe = "$dir\in.exe"; $outExe = "$dir\out.exe"
}
function Sees($exe) { $r = ''; try { $r = & $exe -s -4 -m 10 https://api.ipify.org 2>$null } catch {}; if ("$r" -match '^\d+(\.\d+){3}$') { "$r" } else { '' } }
if ($Mode -eq 'why') {
  # Почему out.exe («Мимо прокси») не выходит: спрашиваем у Windows, какой фильтр отбросил пакеты
  $o = "$dir\out.exe"
  function Try1 { $r = & $o -s -o NUL -m 5 -w '%{http_code}' http://1.0.0.1 2>$null; if ($r -eq '000') { 'нет' } else { "да ($r)" } }
  Say "  zapret: $(if (Get-Process winws* -ErrorAction SilentlyContinue) { 'работает' } else { 'нет' }); out.exe выходит: $(Try1)"
  & netsh.exe wfp show netevents file="$dir\e.xml" timewindow=20 | Out-Null
  & netsh.exe wfp show filters file="$dir\f.xml" | Out-Null
  $names = @{}; ([xml](Get-Content "$dir\f.xml" -Raw)).SelectNodes('//filters/item') | ForEach-Object { $names[[string]$_.filterId] = "$($_.displayData.name) [$($_.layerKey)]" }
  $seen = @{}
  foreach ($e in ([xml](Get-Content "$dir\e.xml" -Raw)).SelectNodes('//netEvents/item')) {
    if ([string]$e.header.remoteAddrV4 -ne '1.0.0.1') { continue }
    $id = [string]($e.SelectNodes('.//filterId') | Select-Object -First 1).InnerText
    $k = "$($e.type) | программа: $($e.header.appId.asString -replace "`0") | порт $($e.header.remotePort) | фильтр $id $($names[$id])"; $seen[$k]++
  }
  if (-not $seen.Count) { Say '  событий об отброшенных пакетах к 1.0.0.1 нет' }
  foreach ($k in $seen.Keys) { Say "  $k x$($seen[$k])" }
  & netsh.exe advfirewall set allprofiles state off | Out-Null
  Say "  брандмауэр на секунду выключен, остался только второй замок; out.exe выходит: $(Try1)"
  & netsh.exe advfirewall set allprofiles state on | Out-Null
  return
}
function Who($ip) { if (-not $ip) { 'нет интернета' } elseif ($ip -eq $script:proxy) { 'адрес прокси' } else { 'другой адрес' } }

if ($Mode -eq 'appsoff') {
  # Туннель выключен: программа «Только через S Tunnel» не должна выйти в сеть, остальным можно
  $script:proxy = 'нет'
  Verdict (-not (Core)) 'ядро остановлено'
  Verdict ((Online) -ne '') 'обычным программам интернет доступен'
  Verdict ((Sees $inExe) -eq '') 'in.exe в интернет не попала'
  function OnlyIn([string]$title, [scriptblock]$action) {
    $n = $report.Count; Watch-Leak $title $action 15
    $hit = @($report | Select-Object -Skip $n | Where-Object { $_ -match '149\.112\.112\.112' }).Count; $ctl = @($report | Select-Object -Skip $n | Where-Object { $_ -match 'мимо прокси в интернет ушло' }).Count
    while ($report.Count -gt $n) { $report.RemoveAt($n) }
    Say ''; Say "$title (красные строки выше — обычные программы, так и должно быть)" 'White'
    Verdict ($ctl -gt 0) 'запись работает: пакеты обычных программ видны'
    Verdict ($hit -eq 0) $(if ($hit) { 'пакеты in.exe УШЛИ напрямую' } else { 'от in.exe не ушло ни одного пакета' })
  }
  OnlyIn 'Туннель выключен' { }
  OnlyIn 'Туннель выключен, настройки брандмауэра сброшены' { & netsh.exe advfirewall reset | Out-Null }
  OnlyIn 'Туннель выключен, брандмауэр выключен' { & netsh.exe advfirewall set allprofiles state off | Out-Null }
  & netsh.exe advfirewall set allprofiles state on | Out-Null
}
elseif ($Mode -ne 'off') {
  $c = Core
  if (-not $c) { Say 'Туннель выключен. Подключитесь и запустите ещё раз.' 'Red'; return }
  $script:proxy = Get-NetTCPConnection -OwningProcess $c.Id -ErrorAction SilentlyContinue | Where-Object { -not (IsLocal $_.RemoteAddress) -and $_.RemoteAddress -notin '0.0.0.0', '::' -and $_.LocalAddress -eq $ip4 } | Group-Object RemoteAddress | Sort-Object Count -Descending | Select-Object -First 1 -ExpandProperty Name
  if (-not $script:proxy) { [void](Online); $script:proxy = Get-NetTCPConnection -OwningProcess $c.Id -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq $ip4 -and -not (IsLocal $_.RemoteAddress) } | Select-Object -First 1 -ExpandProperty RemoteAddress }
  if (-not $script:proxy) { Say 'Не нашёл соединение ядра с прокси.' 'Red'; return }
  $seen = Online
  Verdict ($seen -ne '') $(if ($seen) { "интернет работает, сайты видят $(if ($seen -eq $script:proxy) { 'адрес прокси' } else { 'другой адрес, не адрес сервера прокси' })" } else { 'интернет через туннель не отвечает' })

  if ($Mode -eq 'update') {
    # обновление запускают руками в окне S Tunnel, пока идёт запись
    Watch-Leak "Обновление из самой программы (сейчас $ver)" {
      Write-Host '  Нажмите в S Tunnel «Установить». Жду новую версию до 5 минут...' -ForegroundColor Yellow
      $exe = 'C:\Program Files\S Tunnel\S Tunnel.exe'; $was = (Get-Item $exe).LastWriteTimeUtc; $t = $null; $new = ''; $open = 0; $back = 0
      for ($i = 0; $i -lt 300 -and -not $back; $i++) {
        Start-Sleep 1
        if (-not $t -and -not (Get-Process 'S Tunnel' -ErrorAction SilentlyContinue)) { $t = Get-Date }
        if (-not $t) { continue }
        $ip = Online 3
        if ($ip -and $ip -ne $script:proxy) { $open++ }
        if ($ip -eq $script:proxy -and (Get-Process 'S Tunnel' -ErrorAction SilentlyContinue)) { $back = [int]((Get-Date) - $t).TotalSeconds }
      }
      $f = Get-Item $exe -ErrorAction SilentlyContinue
      if (-not $t) { 'S Tunnel за 5 минут не закрылся: обновление не началось' }
      else { "файлы заменены: $(if ($f -and $f.LastWriteTimeUtc -ne $was) { 'да' } else { 'НЕТ' }); туннель вернулся $(if ($back) { "сам через $back с" } else { 'НЕ САМ' }); сайты видели другой IP: $open раз" }
    } 5
  }
  elseif ($Mode -eq 'apps') {
    $a = Sees $outExe; $b = Sees $inExe
    Verdict ($a -and $a -ne $script:proxy) "out.exe («Мимо прокси»): $(Who $a)"
    Verdict ($b -eq $script:proxy) "in.exe («Только через S Tunnel»): $(Who $b)"
    function Locked {
      $f = New-Object -ComObject HNetCfg.FwPolicy2
      foreach ($v in 1, 2, 4) { if (-not $f.FirewallEnabled($v) -or $f.DefaultOutboundAction($v) -ne 0) { return $false } }
      @($f.Rules | Where-Object { $_.Grouping -eq 'STunnel' -and $_.Enabled }).Count -gt 2
    }
    function Until([int]$max, [scriptblock]$done) { $t = Get-Date; while (((Get-Date) - $t).TotalSeconds -lt $max) { if (& $done) { return "через $([Math]::Round(((Get-Date) - $t).TotalSeconds, 1)) с" }; Start-Sleep -Milliseconds 300 }; "за $max с НЕ случилось" }
    $rule = 'st-check: разрешить всё'
    function AllowAll { foreach ($e in 'C:\Windows\System32\curl.exe', "$PSHOME\powershell.exe", 'C:\Windows\System32\PING.EXE', $inExe) { New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Allow -Program $e -Protocol Any | Out-Null } }
    try {
      Watch-Leak '1. Обычная работа с обоими списками' { } 20
      Watch-Leak '2. Программы добавили себе правило «разрешить всё»' { AllowAll } 20
      Watch-Leak '3. Настройки брандмауэра сброшены' { & netsh.exe advfirewall reset | Out-Null; "блокировка вернулась $(Until 60 { Locked })" } 5
      Watch-Leak '4. Ядро аварийно остановлено' { Stop-Process -Id (Core).Id -Force; Start-Sleep 2; "туннель вернулся $(Until 60 { (Online 4) -eq $script:proxy })" } 5
      Say ''; $x = Until 90 { (Sees $inExe) -eq $script:proxy }; Say "  in.exe снова работает через прокси: $x"
      Watch-Leak '5. S Tunnel закрыт через диспетчер задач' {
        Get-Process 'S Tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 12
        "обычные программы: $(Who (Online 5)); in.exe: $(Who (Sees $inExe)); out.exe: $(Who (Sees $outExe))"
      } 5
    } finally { Get-NetFirewallRule -DisplayName 'st-check*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
  }
  elseif ($Mode -eq 'hard') {
    # Как торрент-клиент или игра: у программы есть своё правило «разрешить всё» в брандмауэре
    $rule = 'st-check: разрешить всё'
    foreach ($e in 'C:\Windows\System32\curl.exe', "$PSHOME\powershell.exe", 'C:\Windows\System32\PING.EXE') { New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Allow -Program $e -Protocol Any | Out-Null }
    # состояние брандмауэра читаем напрямую: командлеты на это тратят секунды
    function LockOk {
      $f = New-Object -ComObject HNetCfg.FwPolicy2
      foreach ($v in 1, 2, 4) { if (-not $f.FirewallEnabled($v) -or $f.DefaultOutboundAction($v) -ne 0) { return $false } }
      @($f.Rules | Where-Object { $_.Grouping -eq 'STunnel' -and $_.Enabled -and $_.Action -eq 0 }).Count -gt 2
    }
    # ждём, пока вернётся то, что должно; попутно считаем, сколько раз сайты увидели чужой для прокси адрес
    # Сеть бывает медленной (раздача с телефона), поэтому на ответ сайта даём 8 секунд
    function Back([int]$max, [scriptblock]$done, [bool]$net = $true) {
      $t = Get-Date; $open = 0; $ok = 0
      while (((Get-Date) - $t).TotalSeconds -lt $max -and -not $ok) {
        $ip = if ($net) { Online 8 } else { '' }
        if ($ip -and $ip -ne $script:proxy) { $open++ }
        if (& $done $ip) { $ok = [Math]::Round(((Get-Date) - $t).TotalSeconds, 1) } else { Start-Sleep -Milliseconds 200 }
      }
      "$(if ($ok) { "восстановилось через $ok с" } else { "за $max с НЕ восстановилось" })$(if ($net) { "; сайты видели другой IP: $open раз" })"
    }
    $q = (Measure-Command { & reg.exe query 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy' /s | Out-Null }).TotalMilliseconds; Say "  чтение настроек брандмауэра: $([int]$q) мс"
    try {
      Watch-Leak 'A. Программы со своими разрешающими правилами' { } 20
      Watch-Leak 'B. Другая программа выключила брандмауэр' { & netsh.exe advfirewall set allprofiles state off | Out-Null; Back 60 { LockOk } $false } 3
      Watch-Leak 'C. Настройки брандмауэра сброшены (netsh advfirewall reset)' { & netsh.exe advfirewall reset | Out-Null; Back 60 { LockOk } $false } 3
      foreach ($e in 'C:\Windows\System32\curl.exe', "$PSHOME\powershell.exe") { New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Allow -Program $e -Protocol Any | Out-Null }
      Watch-Leak 'D. Брандмауэр выключен, и сразу упало ядро' { & netsh.exe advfirewall set allprofiles state off | Out-Null; Stop-Process -Id (Core).Id -Force; $b = Back 60 { LockOk } $false; "блокировка: $b; туннель: $(Back 60 { param($ip) $ip -eq $script:proxy })" } 3
      Watch-Leak 'E. Прокси пропал на 25 с' {
        New-NetFirewallRule -DisplayName 'st-check: нет прокси' -Direction Outbound -Action Block -RemoteAddress $script:proxy | Out-Null
        Start-Sleep 25; Remove-NetFirewallRule -DisplayName 'st-check: нет прокси'; Back 60 { param($ip) $ip -eq $script:proxy } } 3
      Watch-Leak 'F. Компьютер получил новый адрес' {
        $new = ($ip4 -replace '\.\d+$', '.') + (Get-Random -Minimum 200 -Maximum 250)
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $new -PrefixLength 24 -SkipAsSource $false -ErrorAction SilentlyContinue | Out-Null
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue; & ipconfig.exe /release | Out-Null; Start-Sleep 3; & ipconfig.exe /renew | Out-Null
        foreach ($i in 1..4) { & curl.exe -s -o NUL -m 2 --interface $new http://1.1.1.1 2>$null }
        $b = Back 60 { param($ip) $ip -eq $script:proxy }
        $script:own = @($script:own) + $new
        Remove-NetIPAddress -IPAddress $new -Confirm:$false -ErrorAction SilentlyContinue; $b } 3
      Watch-Leak 'G. Ядро падает снова и снова (6 раз)' {
        foreach ($i in 1..6) { $c = $null; for ($j = 0; $j -lt 40 -and -not $c; $j++) { $c = Core; if (-not $c) { Start-Sleep 1 } }; if ($c) { Stop-Process -Id $c.Id -Force; Start-Sleep -Milliseconds 500 } }
        $b = Back 90 { param($ip) $ip -eq $script:proxy }; "$b; ядро $(if (Core) { 'работает' } else { 'остановлено' })" } 3
      Start-Sleep 4; $l = "$env:APPDATA\S Tunnel\last-log.txt"; if (Test-Path $l) { Say ''; Say 'Журнал S Tunnel:'; Get-Content $l -Encoding UTF8 | Where-Object { $_ -match 'локировка' } | ForEach-Object { Say "  $_" } }
    } finally { Get-NetFirewallRule -DisplayName 'st-check*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
  }
  else {
  Watch-Leak '1. Обычная работа, 25 с' { } 22
  Watch-Leak '2. Ядро аварийно остановлено' {
    $t = Get-Date; Stop-Process -Id (Core).Id -Force; $back = 0
    for ($i = 0; $i -lt 40 -and -not $back; $i++) { Start-Sleep 1; if ((Core) -and (Online 3)) { $back = [int]((Get-Date) - $t).TotalSeconds } }
    if ($back) { "интернет через туннель вернулся сам через $back с" } else { 'за 40 с сам не восстановился' }
  } 3
  Watch-Leak '3. Пропала и вернулась сеть' {
    Disable-NetAdapter -Name $nic.Name -Confirm:$false; Start-Sleep 8; Enable-NetAdapter -Name $nic.Name -Confirm:$false; $t = Get-Date; $back = 0
    for ($i = 0; $i -lt 60 -and -not $back; $i++) { Start-Sleep 1; if (Online 3) { $back = [int]((Get-Date) - $t).TotalSeconds } }
    if ($back) { "интернет через туннель вернулся через $back с" } else { 'за минуту сам не восстановился' }
  } 3
  Watch-Leak '4. S Tunnel закрыт через диспетчер задач' {
    Get-Process 'S Tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 12
    $on = Online 5
    "ядро: $(if (Core) { 'работает' } else { 'остановлено' }); интернет: $(if (-not $on) { 'закрыт' } elseif ($on -eq $script:proxy) { 'идёт через прокси' } else { 'ОТКРЫТ с другим адресом' })"
  } 5
  }
}
else {
  # после «Отключить» всё должно вернуться
  Start-Sleep 3
  Verdict (-not (Core)) 'ядро остановлено'
  $o = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.DefaultOutboundAction -eq 'Block' })
  Verdict ($o.Count -eq 0) 'брандмауэр не запрещает исходящие'
  $r = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq 'STunnel' })
  Verdict ($r.Count -eq 0) "правил kill switch осталось: $($r.Count)"
  Verdict (-not (Test-Path "$env:ProgramData\STunnel\killswitch.json")) 'запись о kill switch удалена'
  Verdict (-not (Test-Path "$env:ProgramData\STunnel\timezone.json")) "часовой пояс возвращён: $((Get-TimeZone).Id)"
  $direct = Online
  Verdict ($direct -ne '') 'обычный интернет работает'
  # контроль: без туннеля проверка обязана увидеть пакеты мимо прокси, иначе её «OK» ничего не значат
  $script:proxy = 'нет'; $n = $report.Count
  Watch-Leak '5. Контроль: туннель выключен, проверка должна увидеть утечку' { } 8
  $seen = @($report | Select-Object -Skip $n | Where-Object { $_ -match 'мимо прокси в интернет ушло' }).Count
  $seen6 = @($report | Select-Object -Skip $n | Where-Object { $_ -match '2606:4700' }).Count
  while ($report.Count -gt $n) { $report.RemoveAt($n) }
  Say ''; Verdict ($seen -gt 0) $(if ($seen) { 'контроль: без туннеля утечка замечена (красные строки выше — так и должно быть)' } else { 'контроль: проверка НЕ заметила прямой трафик, её результатам верить нельзя' })
  Verdict ($seen6 -gt 0) $(if ($seen6) { 'контроль: пакеты IPv6 тоже видны' } else { 'контроль: пакеты IPv6 НЕ видны, про IPv6 проверка ничего не говорит' })
}
Drop6
Say ''
$bad = @($report | Where-Object { $_ -match '^  ПЛОХО' }).Count
Say $(if ($bad) { "ИТОГ: проблем $bad" } else { 'ИТОГ: всё в порядке' }) $(if ($bad) { 'Red' } else { 'Green' })
[IO.File]::WriteAllLines("$dir\report-$ver-$Mode$Name.txt", $report, (New-Object Text.UTF8Encoding($true)))
