# S Tunnel — аварийное восстановление интернета.
# Убирает kill switch и возвращает правила брандмауэра в состояние до подключения.
$ErrorActionPreference = 'Continue'
Get-Process sing-box -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-NetFirewallRule -Group 'STunnel' -ErrorAction SilentlyContinue
$state = Join-Path $env:ProgramData 'STunnel\killswitch.json'
if (Test-Path $state) {
  $s = $null
  try { $s = Get-Content -Raw -Path $state | ConvertFrom-Json } catch {}
  # Файлу не доверяем вслепую: восстанавливаем только допустимые значения.
  # Брандмауэр по этому файлу никогда не ВЫКЛЮЧАЕТСЯ (Enabled=False игнорируется).
  foreach ($p in @($s.profiles)) {
    if ($p -and @('Domain','Private','Public') -contains $p.Name -and
        @('Allow','Block','NotConfigured') -contains $p.DefaultOutboundAction) {
      Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction $p.DefaultOutboundAction -ErrorAction SilentlyContinue
    }
  }
  # правила, выключенные версией 0.11+ (ключи COM)
  $keys = @{}; foreach ($k in @($s.comRules)) { if ($k -is [string] -and $k) { $keys[$k] = $true } }
  if ($keys.Count) {
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    foreach ($r in @($fw.Rules)) {
      $key = '{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}' -f $r.Name, $r.ApplicationName, $r.ServiceName, $r.Protocol, $r.LocalPorts, $r.RemotePorts, $r.RemoteAddresses, $r.Grouping, $r.Profiles
      if (-not $r.Enabled -and $r.Direction -eq 2 -and $r.Action -eq 1 -and $keys.ContainsKey($key)) { $r.Enabled = $true }
    }
  }
  $names = @(@($s.rules) | Where-Object { $_ -is [string] -and $_ })
  if ($names.Count) {
    $ok = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled False -ErrorAction SilentlyContinue |
      Where-Object { $names -contains $_.Name } | ForEach-Object { $_.Name })
    if ($ok.Count) { Enable-NetFirewallRule -Name $ok -ErrorAction SilentlyContinue }
  }
  Remove-Item -Force -Path $state -ErrorAction SilentlyContinue
  Write-Host 'Правила брандмауэра восстановлены из сохранённого состояния.'
} else {
  Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { $_.DefaultOutboundAction -eq 'Block' } |
    ForEach-Object { Set-NetFirewallProfile -Name $_.Name -DefaultOutboundAction NotConfigured }
  Write-Host 'Сохранённого состояния нет; исходящие соединения разрешены по умолчанию.'
}
$tzState = Join-Path $env:ProgramData 'STunnel\timezone.json'
if (Test-Path $tzState) {
  try {
    $t = Get-Content -Raw -Path $tzState | ConvertFrom-Json
    if ($t.original -and (Get-TimeZone -ListAvailable | Where-Object { $_.Id -eq $t.original })) { Set-TimeZone -Id $t.original }
    if ($null -ne $t.tzauto -and @(2,3,4) -contains [int]$t.tzauto) { Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' -Name Start -Value ([int]$t.tzauto) }
    Write-Host "Часовой пояс возвращён: $($t.original)"
  } catch {}
  Remove-Item -Force -Path $tzState -ErrorAction SilentlyContinue
}
$locState = Join-Path $env:ProgramData 'STunnel\location.json'
if (Test-Path $locState) {
  try {
    $l = Get-Content -Raw -Path $locState | ConvertFrom-Json
    $ck = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    $pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'
    if (@('Allow','Deny') -contains $l.consent) { Set-ItemProperty -Path $ck -Name Value -Value $l.consent -Type String } else { Remove-ItemProperty -Path $ck -Name Value -ErrorAction SilentlyContinue }
    if (@(0,1) -contains $l.policy) { Set-ItemProperty -Path $pk -Name DisableLocation -Value ([int]$l.policy) -Type DWord } else { Remove-ItemProperty -Path $pk -Name DisableLocation -ErrorAction SilentlyContinue }
    Write-Host 'Определение местоположения возвращено как было.'
  } catch {}
  Remove-Item -Force -Path $locState -ErrorAction SilentlyContinue
}
Write-Host 'Готово. Интернет должен работать.'
Write-Host 'Приложения из списка «Только через S Tunnel» по-прежнему выходят в интернет только через туннель — так задумано.'
