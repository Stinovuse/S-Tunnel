'use strict';
// Папки, из которых S Tunnel запускает что-либо с правами администратора, закрыты для записи обычным программам.
// Создать папку в C:\ProgramData может любая программа, и тогда она остаётся её владельцем и может вернуть
// себе доступ. Поэтому проверяется не только список прав, но и владелец.
const { runPsFree } = require('./firewall');

const q = (s) => `'${String(s).replace(/'/g, "''")}'`;

// S-1-5-32-544 — администраторы, S-1-5-18 — SYSTEM, S-1-5-32-545 — пользователи,
// S-1-3-4 — «права владельца»: владелец файла не может сам переписать права на него
const PS = `
$adm = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
$own = @('S-1-5-32-544', 'S-1-5-18')
function New-StAcl([bool]$read) {
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetOwner($adm)
  $acl.SetAccessRuleProtection($true, $false)
  $rules = @(@('S-1-5-32-544', 'FullControl'), @('S-1-5-18', 'FullControl'), @('S-1-3-4', 'ReadAndExecute'))
  if ($read) { $rules += , @('S-1-5-32-545', 'ReadAndExecute') }
  foreach ($r in $rules) {
    $sid = New-Object Security.Principal.SecurityIdentifier $r[0]
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, $r[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
  }
  return $acl
}
function Test-StLink($p) { return [bool]([int][IO.File]::GetAttributes($p) -band 0x400) }
# Папкой владеют администраторы или SYSTEM, и больше никто не может в неё писать
function Test-StTrusted($p) {
  if (Test-StLink $p) { return $false }
  $acl = [IO.Directory]::GetAccessControl($p)
  if ($own -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $false }
  if (-not $acl.AreAccessRulesProtected) { return $false }
  foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -ne 'Allow' -or $own -contains $r.IdentityReference.Value) { continue }
    if ([int]$r.FileSystemRights -band 0x500D0156) { return $false } # запись, удаление, смена прав и владельца
  }
  return $true
}
`;

/** Состояние папки: 'none' — её нет, 'ok' — закрыта, 'open' — в неё могла писать другая программа. */
async function check(dir) {
  return runPsFree(`${PS}
$d = ${q(dir)}
if (-not (Test-Path -LiteralPath $d)) { 'none' } elseif (Test-StTrusted $d) { 'ok' } else { 'open' }`, 30000);
}

/** Создать закрытую папку заново. Прежнее содержимое удаляется: доверять ему нельзя. */
async function recreate(dir) {
  return runPsFree(`${PS}
$d = ${q(dir)}
if (Test-Path -LiteralPath $d) {
  if (Test-StLink $d) { [IO.Directory]::Delete($d, $false) } # только сама ссылка, не то, на что она указывает
  else {
    $bad = $d + '.old-' + [Guid]::NewGuid().ToString('N')
    $moved = $false
    for ($i = 0; $i -lt 10 -and -not $moved; $i++) { try { [IO.Directory]::Move($d, $bad); $moved = $true } catch { Start-Sleep -Milliseconds 500 } }
    if (-not $moved) { throw ('Не удалось освободить папку ' + $d + ': её файлы заняты. Перезагрузите компьютер') }
    try { [IO.Directory]::Delete($bad, $true) } catch {
      & takeown.exe /F $bad /A /R /SKIPSL /D Y 2>&1 | Out-Null
      & icacls.exe $bad /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /L /Q 2>&1 | Out-Null
      try { [IO.Directory]::Delete($bad, $true) } catch {}
    }
  }
}
[IO.Directory]::CreateDirectory($d, (New-StAcl $true)) | Out-Null
if (-not (Test-StTrusted $d)) { throw ('Не удалось закрыть папку ' + $d) }
'ok'`, 60000);
}

/** Закрыть папку состояния, сохранив её файлы (в них — как вернуть брандмауэр и часовой пояс после сбоя). */
async function lockState(dir) {
  return runPsFree(`${PS}
$d = ${q(dir)}
if ((Test-Path -LiteralPath $d) -and (Test-StLink $d)) { [IO.Directory]::Delete($d, $false) }
if (-not (Test-Path -LiteralPath $d)) { [IO.Directory]::CreateDirectory($d, (New-StAcl $false)) | Out-Null }
elseif (-not (Test-StTrusted $d)) {
  & takeown.exe /F $d /A 2>&1 | Out-Null
  [IO.Directory]::SetAccessControl($d, (New-StAcl $false))
  foreach ($f in [IO.Directory]::GetFiles($d)) {
    if (Test-StLink $f) { [IO.File]::Delete($f); continue }
    & takeown.exe /F $f /A 2>&1 | Out-Null
    & icacls.exe $f /reset /Q 2>&1 | Out-Null
  }
}
if (-not (Test-StTrusted $d)) { throw ('Не удалось закрыть папку ' + $d) }
'ok'`, 60000);
}

module.exports = { check, recreate, lockState };
