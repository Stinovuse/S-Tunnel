'use strict';
// Часовой пояс Windows = часовой пояс страны/города прокси.
// Само время не меняется (оно синхронизировано и точное) — меняется только пояс,
// как если бы компьютер находился там же, где прокси. При отключении пояс возвращается.
// Исходный пояс хранится в C:\ProgramData\STunnel\timezone.json (только для администраторов),
// поэтому его восстановит и S Tunnel после сбоя, и аварийный скрипт.
const { runPsFree: runPs } = require('./firewall');
const session = require('./session');

const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
const IANA_RE = /^[A-Za-z_]+(\/[A-Za-z0-9_+\-]+){0,2}$|^UTC$/;

// Запасная таблица IANA -> Windows (основной способ — ICU, встроенный в Windows 10 1903+)
const FALLBACK = {
  'Europe/Moscow': 'Russian Standard Time', 'Europe/London': 'GMT Standard Time', 'Europe/Dublin': 'GMT Standard Time',
  'Europe/Berlin': 'W. Europe Standard Time', 'Europe/Amsterdam': 'W. Europe Standard Time', 'Europe/Vienna': 'W. Europe Standard Time',
  'Europe/Zurich': 'W. Europe Standard Time', 'Europe/Stockholm': 'W. Europe Standard Time', 'Europe/Rome': 'W. Europe Standard Time',
  'Europe/Paris': 'Romance Standard Time', 'Europe/Brussels': 'Romance Standard Time', 'Europe/Madrid': 'Romance Standard Time',
  'Europe/Warsaw': 'Central European Standard Time', 'Europe/Prague': 'Central Europe Standard Time', 'Europe/Budapest': 'Central Europe Standard Time',
  'Europe/Kyiv': 'FLE Standard Time', 'Europe/Kiev': 'FLE Standard Time', 'Europe/Helsinki': 'FLE Standard Time', 'Europe/Riga': 'FLE Standard Time',
  'Europe/Vilnius': 'FLE Standard Time', 'Europe/Tallinn': 'FLE Standard Time', 'Europe/Istanbul': 'Turkey Standard Time',
  'Europe/Minsk': 'Belarus Standard Time', 'Asia/Almaty': 'Central Asia Standard Time', 'Asia/Tbilisi': 'Georgian Standard Time',
  'Asia/Yerevan': 'Caucasus Standard Time', 'Asia/Dubai': 'Arabian Standard Time', 'Asia/Kolkata': 'India Standard Time',
  'Asia/Singapore': 'Singapore Standard Time', 'Asia/Kuala_Lumpur': 'Singapore Standard Time', 'Asia/Shanghai': 'China Standard Time',
  'Asia/Hong_Kong': 'China Standard Time', 'Asia/Taipei': 'Taipei Standard Time', 'Asia/Tokyo': 'Tokyo Standard Time',
  'Asia/Seoul': 'Korea Standard Time', 'Asia/Bangkok': 'SE Asia Standard Time', 'Asia/Jakarta': 'SE Asia Standard Time',
  'Australia/Sydney': 'AUS Eastern Standard Time', 'America/New_York': 'Eastern Standard Time', 'America/Toronto': 'Eastern Standard Time',
  'America/Chicago': 'Central Standard Time', 'America/Denver': 'Mountain Standard Time', 'America/Phoenix': 'US Mountain Standard Time',
  'America/Los_Angeles': 'Pacific Standard Time', 'America/Sao_Paulo': 'E. South America Standard Time', 'UTC': 'UTC',
};

async function getJson(url) {
  const r = await fetch(url, { signal: session.signal(7000), headers: { Accept: 'application/json' } });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// координаты для точки на планете
function at(lat, lon) {
  const a = parseFloat(lat), b = parseFloat(lon);
  return Math.abs(a) <= 90 && Math.abs(b) <= 180 ? { lat: a, lon: b } : {};
}

/**
 * Ваше место по IP — для точки «Вы». Спрашивается, только пока сеть открыта напрямую, как это делает любая
 * открытая страница. Сервисы нарочно не те, с которыми S Tunnel работает через прокси, и не за Cloudflare
 * (через него идут проверки и DNS туннеля): ни один из них не должен видеть оба адреса.
 * Ответ живёт только в памяти, на диск не пишется.
 *
 * Базы ошибаются по-разному, а не зная города, отдают центр страны (для России это Москва). Поэтому
 * ответы без города отбрасываются, а из остальных побеждает место, на котором сошлось больше баз.
 */
const OWN_SOURCES = [
  { weight: 3, url: 'https://ipinfo.io/json', read: (j) => ({ city: j.city, ...at(...String(j.loc || '').split(',')) }) },
  { weight: 2, url: 'https://api.sypexgeo.net/json/', read: (j) => ({ city: j.city && j.city.name_ru, ...at(j.city && j.city.lat, j.city && j.city.lon) }) },
];
const KM = (a, b) => { const r = Math.PI / 180, h = Math.sin((b.lat - a.lat) * r / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin((b.lon - a.lon) * r / 2) ** 2; return 12742 * Math.asin(Math.sqrt(h)); };
/** Из ответов разных баз — место, на котором сошлось больше всего. votes: [{city, lat, lon, weight}] */
function pickPlace(votes) {
  const good = votes.filter((v) => v && v.lat !== undefined && v.city && v.city !== '-');
  if (!good.length) return null;
  const score = (v) => good.reduce((n, o) => n + (KM(v, o) < 120 ? o.weight : 0), 0) + v.weight / 100;
  const best = good.reduce((a, b) => (score(b) > score(a) ? b : a));
  return { lat: best.lat, lon: best.lon, city: best.city };
}
async function detectOwnPlace(sig, ms = 5000) {
  const stop = AbortSignal.any([AbortSignal.timeout(ms), sig]);
  const votes = await Promise.all(OWN_SOURCES.map(async ({ url, weight, read }) => {
    try {
      const r = await fetch(url, { signal: stop, headers: { Accept: 'application/json' } });
      return r.ok ? { ...read(await r.json()), weight } : null;
    } catch { return null; }
  }));
  if (sig.aborted && !votes.some(Boolean)) throw new Error('прервано');
  const p = pickPlace(votes);
  if (!p) throw new Error('сервисы не знают город по этому IP');
  return p;
}

/** Часовой пояс по внешнему IP. Запрос идёт ЧЕРЕЗ туннель, т.е. определяется по IP прокси. */
async function detectProxyTimezone() {
  const sources = [
    async () => { const j = await getJson('https://ipwho.is/?lang=ru'); if (j.success === false) throw new Error(j.message); return { iana: j.timezone?.id, ip: j.ip, place: [j.city, j.country].filter(Boolean).join(', '), ...at(j.latitude, j.longitude) }; },
    async () => { const j = await getJson('https://ipapi.co/json/'); return { iana: j.timezone, ip: j.ip, place: [j.city, j.country_name].filter(Boolean).join(', '), ...at(j.latitude, j.longitude) }; },
  ];
  // все сервисы одновременно — берём первый корректный ответ
  try {
    return await Promise.any(sources.map(async (src) => {
      const r = await src();
      if (!r.iana || !IANA_RE.test(r.iana)) throw new Error('сервис не вернул часовой пояс');
      return r;
    }));
  } catch (e) {
    const last = e.errors ? e.errors[e.errors.length - 1] : e;
    throw new Error(`не удалось определить часовой пояс прокси (${last?.message})`);
  }
}

/** IANA (Asia/Singapore) -> Windows ID (Singapore Standard Time) через ICU Windows, иначе таблица. */
async function ianaToWindows(iana) {
  if (!IANA_RE.test(iana)) throw new Error('некорректный часовой пояс');
  const r = await runPs(`
$win = ''
try {
  Add-Type -Namespace STunnel -Name Icu -MemberDefinition @'
[DllImport("icu.dll", CharSet = CharSet.Unicode)]
public static extern int ucal_getWindowsTimeZoneID(string id, int len, System.Text.StringBuilder winid, int cap, ref int status);
'@
  $sb = New-Object System.Text.StringBuilder 128
  $st = 0
  $n = [STunnel.Icu]::ucal_getWindowsTimeZoneID(${q(iana)}, ${iana.length}, $sb, 128, [ref]$st)
  if ($st -le 0 -and $n -gt 0) { $win = $sb.ToString().Substring(0, $n) }
} catch {}
if (-not $win) { $win = ${q(FALLBACK[iana] || '')} }
if ($win -and -not (Get-TimeZone -ListAvailable | Where-Object { $_.Id -eq $win })) { $win = '' }
$win`, 60000);
  if (!r) throw new Error(`нет соответствия в Windows для ${iana}`);
  return r;
}

const STATE = `$dir = Join-Path $env:ProgramData 'STunnel'; $state = Join-Path $dir 'timezone.json'
$tzKey = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\tzautoupdate'`;

/** Поставить пояс. Исходный пояс и автоопределение пояса сохраняются один раз. */
async function apply(winId) {
  return runPs(`${STATE}
New-Item -ItemType Directory -Force -Path $dir | Out-Null
if (-not (Test-Path $state)) {
  $auto = $null
  try { $auto = (Get-ItemProperty -Path $tzKey -Name Start -ErrorAction Stop).Start } catch {}
  (@{ original = (Get-TimeZone).Id; tzauto = $auto } | ConvertTo-Json) | Set-Content -Encoding UTF8 -Path $state
}
# Автоопределение пояса Windows вернуло бы его обратно — выключаем на время туннеля
try { Set-ItemProperty -Path $tzKey -Name Start -Value 4 -ErrorAction Stop; Stop-Service tzautoupdate -Force -ErrorAction SilentlyContinue } catch {}
Set-TimeZone -Id ${q(winId)}
'ok'`, 60000);
}

/** Вернуть исходный пояс (если менялся). */
async function restore() {
  return runPs(`${STATE}
if (Test-Path $state) {
  $s = $null
  try { $s = Get-Content -Raw -Path $state | ConvertFrom-Json } catch {}
  if ($s -and $s.original -and (Get-TimeZone -ListAvailable | Where-Object { $_.Id -eq $s.original })) { Set-TimeZone -Id $s.original }
  if ($s -and $null -ne $s.tzauto -and @(2,3,4) -contains [int]$s.tzauto) {
    try { Set-ItemProperty -Path $tzKey -Name Start -Value ([int]$s.tzauto) -ErrorAction Stop } catch {}
  }
  Remove-Item -Force -Path $state -ErrorAction SilentlyContinue
}
'ok'`, 60000);
}

// Российские пояса, которых нет в таблице выше: нужны, чтобы по имени Windows узнать место
const RU_ZONES = {
  'Kaliningrad Standard Time': 'Europe/Kaliningrad', 'Russia Time Zone 3': 'Europe/Samara', 'Saratov Standard Time': 'Europe/Saratov',
  'Volgograd Standard Time': 'Europe/Volgograd', 'Astrakhan Standard Time': 'Europe/Astrakhan', 'Ekaterinburg Standard Time': 'Asia/Yekaterinburg',
  'Omsk Standard Time': 'Asia/Omsk', 'N. Central Asia Standard Time': 'Asia/Novosibirsk', 'Altai Standard Time': 'Asia/Barnaul',
  'Tomsk Standard Time': 'Asia/Tomsk', 'North Asia Standard Time': 'Asia/Krasnoyarsk', 'North Asia East Standard Time': 'Asia/Irkutsk',
  'Transbaikal Standard Time': 'Asia/Chita', 'Yakutsk Standard Time': 'Asia/Yakutsk', 'Vladivostok Standard Time': 'Asia/Vladivostok',
  'Magadan Standard Time': 'Asia/Magadan', 'Sakhalin Standard Time': 'Asia/Sakhalin', 'Russia Time Zone 11': 'Asia/Kamchatka',
};
/**
 * Ваш пояс, если в Windows сейчас стоит пояс прокси (после сбоя или обновления). '' — пояс не менялся или неизвестен.
 * Без этого точка «Вы» после сбоя временно вставала у прокси.
 */
function savedZone(file) {
  let win = '';
  try { win = JSON.parse(require('fs').readFileSync(file, 'utf8').replace(/^\uFEFF/, '')).original || ''; } catch { return ''; }
  return RU_ZONES[win] || (Object.entries(FALLBACK).find(([, w]) => w === win) || [])[0] || '';
}

async function currentWindowsZone() {
  return runPs('(Get-TimeZone).Id', 20000);
}

const winCache = new Map(); // IANA -> Windows ID (на время работы приложения)

/**
 * Сопоставить пояс и сразу поставить его — один вызов PowerShell вместо двух.
 * Если пояс уже стоит (переподключение) — ничего не меняет. Возвращает Windows ID.
 */
async function applyIana(iana, knownWin = '') {
  if (!IANA_RE.test(iana)) throw new Error('некорректный часовой пояс');
  if (knownWin && !/^[A-Za-z0-9 .()+\-]+$/.test(knownWin)) knownWin = '';
  const known = knownWin || winCache.get(iana) || '';
  const r = await runPs(`${STATE}
$win = ${q(known)}
if (-not $win) {
  try {
    Add-Type -Namespace STunnel -Name Icu -MemberDefinition @'
[DllImport("icu.dll", CharSet = CharSet.Unicode)]
public static extern int ucal_getWindowsTimeZoneID(string id, int len, System.Text.StringBuilder winid, int cap, ref int status);
'@
    $sb = New-Object System.Text.StringBuilder 128
    $st = 0
    $n = [STunnel.Icu]::ucal_getWindowsTimeZoneID(${q(iana)}, ${iana.length}, $sb, 128, [ref]$st)
    if ($st -le 0 -and $n -gt 0) { $win = $sb.ToString().Substring(0, $n) }
  } catch {}
  if (-not $win) { $win = ${q(FALLBACK[iana] || '')} }
}
if (-not $win) { throw ('нет соответствия в Windows для ' + ${q(iana)}) }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
if (-not (Test-Path $state)) {
  $auto = $null
  try { $auto = (Get-ItemProperty -Path $tzKey -Name Start -ErrorAction Stop).Start } catch {}
  (@{ original = (Get-TimeZone).Id; tzauto = $auto } | ConvertTo-Json) | Set-Content -Encoding UTF8 -Path $state
}
try { Set-ItemProperty -Path $tzKey -Name Start -Value 4 -ErrorAction Stop; Stop-Service tzautoupdate -Force -ErrorAction SilentlyContinue } catch {}
if ((Get-TimeZone).Id -ne $win) { Set-TimeZone -Id $win }
$win`, 60000);
  if (!r) throw new Error(`нет соответствия в Windows для ${iana}`);
  winCache.set(iana, r);
  return r;
}

module.exports = { detectProxyTimezone, ianaToWindows, apply, applyIana, restore, currentWindowsZone, FALLBACK, detectOwnPlace, pickPlace, savedZone };
