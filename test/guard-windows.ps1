# Настоящая Windows: программа «Только с прокси» не выходит в сеть, даже если брандмауэр выключен или сброшен.
# Сторож запускается в своей временной папке, систему не трогает.
$ErrorActionPreference = 'Stop'; $url = 'http://1.1.1.1/cdn-cgi/trace'
$base = Join-Path $env:TEMP ('st-guard-' + [guid]::NewGuid().ToString('N')); $dir = Join-Path $base 'STunnel'; New-Item -ItemType Directory -Force $dir | Out-Null
$exe = Join-Path $base 'in.exe'; Copy-Item "$env:SystemRoot\System32\curl.exe" $exe
Write-Host "     путь: $exe -> $([IO.Path]::GetFullPath($exe))"
function Code($e) { $global:LASTEXITCODE = -1; $r = & $e -s -o NUL -m 6 -w '%{http_code}' $url 2>$null; "$r/$LASTEXITCODE" }
function Need($ok, $what) { if (-not $ok) { if (Test-Path "$dir\guard-events.log") { Get-Content "$dir\guard-events.log" -Encoding UTF8 | Write-Host } else { Write-Host 'журнала сторожа нет' }; throw $what }; Write-Host " ok  $what" }
Need ((Code $exe) -match '^[1-5]') 'без защиты программа выходит в сеть'
@{ apps = @(@{ type = 'exe'; path = $exe; name = 'in' }) } | ConvertTo-Json -Depth 4 | Set-Content "$dir\apps.json" -Encoding UTF8
$old = $env:ProgramData; $env:ProgramData = $base
$g = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Resolve-Path "$PSScriptRoot\..\scripts\guard.ps1").Path
$env:ProgramData = $old
try {
  for ($i = 0; $i -lt 60; $i++) { if ((Test-Path "$dir\guard-events.log") -and (Get-Content "$dir\guard-events.log" -Encoding UTF8 | Where-Object { $_ -match "filters`t1" })) { break }; Start-Sleep 1 }
  Need ($i -lt 60) "фильтры встали за $i с"
  Need ((Code 'curl.exe') -match '^[1-5]') 'другие программы не затронуты'
  foreach ($c in @('state', 'off'), @('reset')) {
    if ($c[0] -eq 'reset') { & netsh.exe advfirewall reset | Out-Null } else { & netsh.exe advfirewall set allprofiles state off | Out-Null }
    $r = 1..6 | ForEach-Object { Code $exe }
    Need (-not ($r -match '^[1-5]')) "брандмауэр $($c -join ' '): программа закрыта ($($r -join ' '))"
    # код 7 — соединение запретила Windows, а не сторож успел закрыть программу
    Need (@($r -match '/7$').Count -gt 0) 'соединение запрещено фильтром'
  }
  # файл списка повреждён или недописан — защита остаётся прежней
  & netsh.exe advfirewall set allprofiles state off | Out-Null
  foreach ($bad in '', '{"apps":[{"ty', 'null', '{}') { [IO.File]::WriteAllText("$dir\apps.json", $bad); Start-Sleep 5; Need (-not ((Code $exe) -match '^[1-5]')) "список повреждён ('$bad'): программа закрыта" }
  # программа выбрана через ссылку на папку; файла в этот момент ещё нет
  $real = Join-Path $base 'real'; $link = Join-Path $base 'link'; New-Item -ItemType Directory $real | Out-Null; New-Item -ItemType Junction -Path $link -Target $real | Out-Null
  @{ apps = @(@{ type = 'dir'; path = $link; name = 'link' }) } | ConvertTo-Json -Depth 4 | Set-Content "$dir\apps.json" -Encoding UTF8; Start-Sleep 10
  Copy-Item "$env:SystemRoot\System32\curl.exe" "$real\app.exe"; [void](Code "$link\app.exe"); Start-Sleep 5
  foreach ($p in "$link\app.exe", "$real\app.exe") { $r = 1..3 | ForEach-Object { Code $p }; Need (-not ($r -match '^[1-5]') -and @($r -match '/7$').Count -gt 0) "программа по ссылке закрыта фильтром ($($r -join ' '))" }
  & netsh.exe advfirewall set allprofiles state on | Out-Null
  # убрали из списка — снова работает
  '{"apps":[]}' | Set-Content "$dir\apps.json" -Encoding UTF8; Start-Sleep 12
  Need ((Code $exe) -match '^[1-5]') 'убрали из списка: интернет вернулся'
  @{ apps = @(@{ type = 'exe'; path = $exe; name = 'in' }) } | ConvertTo-Json -Depth 4 | Set-Content "$dir\apps.json" -Encoding UTF8; Start-Sleep 12
  Need (-not ((Code $exe) -match '^[1-5]')) 'вернули в список: закрыта'
} finally { Stop-Process -Id $g.Id -Force -ErrorAction SilentlyContinue; Start-Sleep 2; & netsh.exe advfirewall set allprofiles state on | Out-Null; Get-NetFirewallRule -Group STunnelOnly, STunnelLock -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
Need ((Code $exe) -match '^[1-5]') 'сторож остановлен: фильтры Windows убрала сама'
exit 0
