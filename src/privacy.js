'use strict';
// Защита от разоблачения прокси помимо IP:
//  1) Местоположение. Windows и программы определяют, где вы, по Wi-Fi сетям вокруг (BSSID),
//     без всякого IP — и это выдаёт реальный город даже через прокси. Пока туннель включён,
//     службы определения местоположения выключаются: с Windows 11 24H2 тот же запрет закрывает
//     программам и список Wi-Fi сетей. При отключении возвращается прежнее состояние.
//  2) Виртуальные машины в режиме «сетевой мост» выходят в сеть мимо Windows (и туннеля)
//     со своим адресом в вашей сети — с вашим реальным IP. Их находим и предупреждаем.
const fs = require('fs');
const path = require('path');
const { runPsFree } = require('./firewall');

const STATE_DIR = path.join(process.env.ProgramData || 'C:\\ProgramData', 'STunnel');
const LOC_STATE = path.join(STATE_DIR, 'location.json');
const CONSENT = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location';
const POLICY = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors';
const q = (s) => `'${String(s).replace(/'/g, "''")}'`;

// Прочитать текущее состояние: { consent: 'Allow'|'Deny'|null, policy: number|null }
const READ_PS = `
$c = (Get-ItemProperty -Path ${q(CONSENT)} -Name Value -ErrorAction SilentlyContinue).Value
$p = (Get-ItemProperty -Path ${q(POLICY)} -Name DisableLocation -ErrorAction SilentlyContinue).DisableLocation
@{ consent = $c; policy = $p } | ConvertTo-Json -Compress`;

/** Выключить определение местоположения (запомнив прежнее состояние). */
async function hideLocation() {
  // Состояние сохраняем один раз: если файл уже есть (сбой, переподключение) — там исходное
  if (!fs.existsSync(LOC_STATE)) {
    const before = JSON.parse(await runPsFree(READ_PS, 20000) || '{}');
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(LOC_STATE, JSON.stringify({ consent: before.consent ?? null, policy: before.policy ?? null }));
  }
  await runPsFree(`
New-Item -Path ${q(CONSENT)} -Force | Out-Null
Set-ItemProperty -Path ${q(CONSENT)} -Name Value -Value 'Deny' -Type String
New-Item -Path ${q(POLICY)} -Force | Out-Null
Set-ItemProperty -Path ${q(POLICY)} -Name DisableLocation -Value 1 -Type DWord
'ok'`, 20000);
}

/** Вернуть местоположение как было до S Tunnel. Ничего не делает, если S Tunnel его не менял. */
async function restoreLocation() {
  if (!fs.existsSync(LOC_STATE)) return false;
  let st = {};
  try { st = JSON.parse(fs.readFileSync(LOC_STATE, 'utf8')); } catch {}
  // Файлу не доверяем вслепую: только допустимые значения
  const consent = ['Allow', 'Deny'].includes(st.consent) ? st.consent : null;
  const policy = Number.isInteger(st.policy) && st.policy >= 0 && st.policy <= 1 ? st.policy : null;
  await runPsFree(`
${consent ? `Set-ItemProperty -Path ${q(CONSENT)} -Name Value -Value ${q(consent)} -Type String` : `Remove-ItemProperty -Path ${q(CONSENT)} -Name Value -ErrorAction SilentlyContinue`}
${policy !== null ? `Set-ItemProperty -Path ${q(POLICY)} -Name DisableLocation -Value ${policy} -Type DWord` : `Remove-ItemProperty -Path ${q(POLICY)} -Name DisableLocation -ErrorAction SilentlyContinue`}
'ok'`, 20000);
  fs.rmSync(LOC_STATE, { force: true });
  return true;
}

async function locationHidden() {
  const st = JSON.parse(await runPsFree(READ_PS, 20000) || '{}');
  return st.consent === 'Deny' || st.policy === 1;
}

/**
 * Запущенные виртуальные машины с сетевым мостом (VirtualBox, VMware, Hyper-V).
 * @returns {Promise<string[]>} «VirtualBox: имя ВМ», …
 */
async function bridgedVms() {
  const out = await runPsFree(`
$found = @()
$procs = @(Get-CimInstance Win32_Process -Filter "Name='VirtualBoxVM.exe' OR Name='vmware-vmx.exe'" -ErrorAction SilentlyContinue)
# VirtualBox: --startvm <uuid>; .vbox ищем по реестру ВМ пользователя, запустившего процесс
foreach ($p in $procs | Where-Object Name -eq 'VirtualBoxVM.exe') {
  try {
    $cl = [string]$p.CommandLine
    if ($cl -notmatch '--startvm\\s+"?\\{?([0-9a-fA-F-]{36})') { continue }
    $id = $matches[1].ToLower()
    $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
    $prof = (Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -like ('*\\' + $owner.User) } | Select-Object -First 1).LocalPath
    $reg = Join-Path $prof '.VirtualBox\\VirtualBox.xml'
    if (-not (Test-Path $reg)) { continue }
    [xml]$x = Get-Content -Raw -LiteralPath $reg
    $m = @($x.GetElementsByTagName('MachineEntry')) | Where-Object { $_.uuid.Trim('{}').ToLower() -eq $id } | Select-Object -First 1
    if (-not $m) { continue }
    $src = $m.src; if (-not [IO.Path]::IsPathRooted($src)) { $src = Join-Path (Split-Path $reg) $src }
    [xml]$v = Get-Content -Raw -LiteralPath $src
    $name = $v.VirtualBox.Machine.name
    $br = @($v.GetElementsByTagName('Adapter')) | Where-Object { $_.enabled -eq 'true' -and $_.SelectSingleNode('*[local-name()="BridgedInterface"]') }
    if ($br) { $found += ('VirtualBox: ' + $name) }
  } catch {}
}
# VMware: последний аргумент — путь к .vmx; ethernetN.connectionType = bridged (по умолчанию тоже мост)
foreach ($p in $procs | Where-Object Name -eq 'vmware-vmx.exe') {
  try {
    if ([string]$p.CommandLine -notmatch '"([^"]+\\.vmx)"\\s*$') { continue }
    $vmx = $matches[1]; $cfg = @{}
    foreach ($l in Get-Content -LiteralPath $vmx) { if ($l -match '^\\s*([^=\\s]+)\\s*=\\s*"(.*)"') { $cfg[$matches[1].ToLower()] = $matches[2] } }
    $bridged = $false
    foreach ($k in @($cfg.Keys | Where-Object { $_ -match '^ethernet\\d+\\.present$' })) {
      $n = $k -replace '\\.present$', ''
      if ($cfg[$k] -ieq 'TRUE') { $t = $cfg[$n + '.connectiontype']; if (-not $t -or $t -ieq 'bridged') { $bridged = $true } }
    }
    if ($bridged) { $found += ('VMware: ' + $(if ($cfg['displayname']) { $cfg['displayname'] } else { Split-Path $vmx -Leaf })) }
  } catch {}
}
# Hyper-V: запущенные ВМ на внешнем коммутаторе
if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
  try {
    $ext = @(Get-VMSwitch -SwitchType External -ErrorAction Stop | ForEach-Object Name)
    if ($ext.Count) {
      foreach ($vm in Get-VM -ErrorAction Stop | Where-Object State -eq 'Running') {
        if (@(Get-VMNetworkAdapter -VM $vm | Where-Object { $ext -contains $_.SwitchName }).Count) { $found += ('Hyper-V: ' + $vm.Name) }
      }
    }
  } catch {}
}
$found -join [char]10`, 30000);
  return String(out || '').split('\n').map((x) => x.trim()).filter(Boolean);
}

/** Запущенные машины Hyper-V во внутренней сети компьютера: при включённом туннеле kill switch закрывает им выход. */
async function nattedVms() {
  const out = await runPsFree(`
$found = @()
if ((Get-Service vmms -ErrorAction SilentlyContinue).Status -eq 'Running' -and (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
  try {
    $int = @(Get-VMSwitch -ErrorAction Stop | Where-Object { $_.SwitchType -eq 'Internal' } | ForEach-Object Name)
    foreach ($vm in Get-VM -ErrorAction Stop | Where-Object State -eq 'Running') {
      $names = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object SwitchName)
      if (@($names | Where-Object { $int -contains $_ }).Count) { $found += $vm.Name }
    }
  } catch {}
}
$found -join [char]10`, 30000);
  return String(out || '').split('\n').map((x) => x.trim()).filter(Boolean);
}

module.exports = { hideLocation, restoreLocation, locationHidden, bridgedVms, nattedVms };
