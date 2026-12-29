# Настоящая Windows: поставить программу, включить блокировку, как при работающем туннеле, и удалить программу.
# Запускается в сборке; локально — только на ненужной машине.
$ErrorActionPreference = 'Stop'
$setup = (Get-ChildItem dist/S-Tunnel-Setup-*.exe | Select-Object -First 1).FullName
$dir = Join-Path $env:ProgramFiles 'S Tunnel'
Start-Process $setup -ArgumentList '/S' -Wait
if (-not (Test-Path "$dir\S Tunnel.exe")) { throw 'программа не установилась' }

$data = Join-Path $env:ProgramData 'STunnel'
New-Item -ItemType Directory -Force $data | Out-Null
$before = @(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { @{ Name = $_.Name; Enabled = [string]$_.Enabled; DefaultOutboundAction = [string]$_.DefaultOutboundAction } })
$tz = (Get-TimeZone).Id
@{ profiles = $before; comRules = @(); rules = @() } | ConvertTo-Json -Depth 4 | Set-Content "$data\killswitch.json" -Encoding utf8
@{ original = $tz } | ConvertTo-Json | Set-Content "$data\timezone.json" -Encoding utf8
Set-TimeZone -Id 'Singapore Standard Time'
# Правило «всё можно» нужно самой сборке, чтобы она не потеряла связь; удаление убирает его вместе с блокировкой
New-NetFirewallRule -DisplayName 'STunnel: проверка' -Group 'STunnel' -Direction Outbound -Action Allow | Out-Null
Set-NetFirewallProfile -All -DefaultOutboundAction Block

try {
  # _?= — удаление не копирует себя во временную папку, поэтому -Wait ждёт до конца
  Start-Process "$dir\Uninstall S Tunnel.exe" -ArgumentList '/S', "_?=$dir" -Wait
  $after = @(Get-NetFirewallProfile -PolicyStore PersistentStore)
  $after | ForEach-Object { "$($_.Name): $($_.DefaultOutboundAction)" }
  if ($after | Where-Object { $_.DefaultOutboundAction -eq 'Block' }) { throw 'после удаления интернет остался закрытым' }
  if (Get-NetFirewallRule -Group 'STunnel' -ErrorAction SilentlyContinue) { throw 'остались правила STunnel' }
  if (Test-Path "$data\killswitch.json") { throw 'остался файл состояния блокировки' }
  if ((Get-TimeZone).Id -ne $tz) { throw 'часовой пояс не возвращён' }
  if (Test-Path "$dir\S Tunnel.exe") { throw 'программа не удалилась' }
  $r = Invoke-WebRequest 'http://example.com' -UseBasicParsing -TimeoutSec 20
  "интернет после удаления: $($r.StatusCode)"
} finally {
  Set-NetFirewallProfile -All -DefaultOutboundAction NotConfigured
  Set-TimeZone -Id $tz
}
