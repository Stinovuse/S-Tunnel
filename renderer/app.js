'use strict';
const $ = (id) => document.getElementById(id);
const api = window.stunnel;

let current = 'off';
let mode = 'full';      // 'full' — прокси + обход, 'bypass' — только обход
let settings = {};
let health = null;
let lastStatus = { state: 'off', leakResults: [] };

function toast(msg) {
  const t = $('toast'); t.textContent = msg; t.classList.remove('hidden');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.add('hidden'), 3500);
}
const cleanErr = (e) => String(e?.message || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
function plural(n, a, b, c) { const m = n % 10, h = n % 100; return m === 1 && h !== 11 ? a : (m >= 2 && m <= 4 && (h < 12 || h > 14) ? b : c); }

// ---------- вкладки ----------
function showTab(name) {
  if (mode === 'bypass' && (name === 'apps' || name === 'check')) name = 'home';
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.id === `tab-${name}`));
  document.querySelectorAll('.tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  $('tab-' + name).parentElement.scrollTop = 0;
}
document.querySelectorAll('.tabs button').forEach((b) => { b.onclick = () => showTab(b.dataset.tab); });
$('tileProt').onclick = () => showTab('check');
$('tileProto').onclick = () => showTab('settings');

// ---------- настройки ----------
const PROTO_NAME = { socks5: 'SOCKS5', https: 'HTTPS', http: 'HTTP' };
const HINTS = {
  socks5: 'UDP идёт через прокси, если сервер его поддерживает. Канал до прокси не шифруется.',
  https: 'Канал до прокси зашифрован. UDP заблокирован.',
  http: 'Без шифрования канала. UDP заблокирован.',
};
function protoHint() { $('protoHint').textContent = HINTS[$('protocol').value] || ''; }
$('protocol').onchange = protoHint;

function fillSettings(s) {
  settings = s;
  $('autostart').checked = !!s.autostart;
  setMode(s.mode || 'full');
  $('host').value = s.host || '';
  $('port').value = s.port || '';
  $('username').value = s.username || '';
  $('password').value = '';
  $('password').placeholder = s.hasPassword ? '•••••• (сохранён)' : '';
  $('protocol').value = s.protocol || 'http';
  protoHint();
  $('allowLan').checked = !!s.allowLan;
  $('autoConnect').checked = !!s.autoConnect;
  $('syncTimezone').checked = s.syncTimezone !== false;
  $('fakeIp').checked = s.fakeIp !== false;
  $('fastStack').checked = s.fastStack !== false;
  $('hideLocation').checked = s.hideLocation !== false;
  $('dnsServer').value = s.dnsServer || '1.1.1.1';
  $('protoValue').textContent = s.host ? (PROTO_NAME[s.protocol] || s.protocol) : 'не настроен';
}

async function save({ quiet = false } = {}) {
  try {
    const s = await api.save({
      host: $('host').value, port: $('port').value, username: $('username').value,
      password: $('password').value, protocol: $('protocol').value, allowLan: $('allowLan').checked,
      syncTimezone: $('syncTimezone').checked, fakeIp: $('fakeIp').checked, fastStack: $('fastStack').checked, hideLocation: $('hideLocation').checked, dnsServer: $('dnsServer').value.trim(),
    });
    fillSettings(s);
    if (!quiet) toast(current === 'on' ? 'Сохранено. Переподключитесь, чтобы применить.' : 'Сохранено');
    return true;
  } catch (e) { toast(cleanErr(e)); return false; }
}
$('save').onclick = () => save();
// переключатели сохраняются сразу
['syncTimezone', 'allowLan', 'fakeIp', 'fastStack', 'hideLocation'].forEach((id) => { $(id).onchange = () => { if ($('host').value) save(); }; });

// ---------- режим работы и запуск с Windows ----------
function setMode(m) {
  mode = m;
  document.body.classList.toggle('mode-bypass', m === 'bypass');
  $('modeFull').classList.toggle('active', m === 'full');
  $('modeBypass').classList.toggle('active', m === 'bypass');
  $('modeFull').setAttribute('aria-checked', m === 'full');
  $('modeBypass').setAttribute('aria-checked', m === 'bypass');
  const guarded = (settings.guardedApps || []).length;
  $('modeHint').textContent = m === 'bypass'
    ? 'Без прокси: работают только zapret (Discord, YouTube) и TG WS Proxy (Telegram). Сайты видят ваш настоящий IP.'
      + (guarded ? ` Приложения из «Только через S Tunnel» (${guarded}) в этом режиме остаются без интернета.` : '')
    : 'Весь интернет идёт через прокси, без утечек IP. Zapret и Telegram настраиваются в плитке «Обход».';
  const a = $('autostart').checked, c = $('autoConnect').checked;
  $('autostartHint').textContent = !a ? ''
    : m === 'bypass' ? 'При входе в Windows S Tunnel запустится в трее и включит обход, если он был включён.'
    : c ? 'При входе в Windows S Tunnel запустится в трее и подключит прокси.'
    : 'При входе в Windows S Tunnel запустится в трее без прокси. Обход (zapret, Telegram) включится, если он был включён.';
  if (!['home', 'settings'].includes(document.querySelector('.tabs button.active')?.dataset.tab) && m === 'bypass') showTab('home');
  renderHome();
}
async function savePrefs(patch) {
  try { fillSettings(await api.savePrefs(patch)); }
  catch (e) { toast(cleanErr(e)); fillSettings(settings); }
}
document.querySelectorAll('.seg button').forEach((b) => {
  b.onclick = async () => {
    if (b.dataset.mode === mode) return;
    if (b.dataset.mode === 'bypass' && current !== 'off') toast('Отключаю прокси…');
    await savePrefs({ mode: b.dataset.mode });
    toast(mode === 'bypass' ? 'Режим «Только обход»' : 'Режим «Прокси + обход»');
  };
});
$('autostart').onchange = (e) => savePrefs({ autostart: e.target.checked });
$('autoConnect').onchange = (e) => savePrefs({ autoConnect: e.target.checked });

// ---------- главная: кнопка и статус ----------
$('toggle').onclick = async () => {
  const btn = $('toggle');
  if (btn.disabled) return;
  if (mode === 'bypass') {
    if (!byp) return;
    btn.disabled = true;
    try { renderBypass(await api.bypassSet({ enabled: !byp.cfg.enabled })); }
    catch (e) { toast(cleanErr(e)); }
    finally { btn.disabled = false; }
    return;
  }
  if (current === 'off') {
    if (!$('host').value.trim()) { showTab('settings'); $('host').focus(); toast('Укажите адрес и порт прокси'); return; }
    btn.disabled = true;
    try { if (await save({ quiet: true })) await api.connect(); } finally { btn.disabled = current === 'connecting'; }
  } else {
    btn.disabled = true;
    $('stateText').textContent = 'Отключаю…';
    try { await api.disconnect(); } finally { btn.disabled = false; }
  }
};

async function refreshSub() {
  const sub = $('stateSub');
  if (mode === 'bypass') return;
  if (current === 'off') { sub.textContent = 'Нажмите, чтобы подключиться'; return; }
  if (current === 'connecting') { sub.textContent = 'Включаю защиту и туннель…'; return; }
  if (current !== 'on') { sub.textContent = 'Интернет заблокирован — утечки нет'; return; }
  const info = await api.proxyInfo().catch(() => ({}));
  if (current !== 'on') return;
  sub.textContent = info.ip ? `IP ${info.ip}${info.place ? ' · ' + info.place : ''}` : 'Определяю IP прокси…';
}

// Главная в режиме «Только обход»: большая кнопка включает zapret и Telegram
function renderBypassHome() {
  const p = $('toggle');
  const st = byp;
  ['banner', 'healthBanner'].forEach((id) => $(id).classList.add('hidden'));
  if (!st) { p.className = 'power off'; $('stateText').textContent = 'Обход'; $('stateSub').textContent = ''; return; }
  const c = st.cfg || {};
  const okZ = !c.zapret || st.zapret, okT = !c.tg || st.tg;
  let cls = 'off', title = 'Обход выключен', sub = 'Нажмите, чтобы включить Discord, YouTube и Telegram';
  if (st.busy) { cls = 'busy'; title = st.busy; sub = 'Подождите…'; }
  else if (c.enabled && okZ && okT) { cls = 'on'; title = 'Обход работает'; sub = [c.zapret && 'Discord, YouTube', c.tg && 'Telegram'].filter(Boolean).join(' · ') || 'Ничего не выбрано'; }
  else if (c.enabled) { cls = 'warn'; title = 'Работает частично'; sub = st.error || 'Откройте плитку, чтобы выбрать другую стратегию'; }
  p.className = `power ${cls}`;
  p.disabled = !!st.busy;
  $('stateText').textContent = title;
  $('stateSub').textContent = sub;
  const tile = (dot, val, want, run, onText) => {
    $(dot).className = 'dot' + (run ? ' on' : (c.enabled && want ? ' warn' : ''));
    $(val).className = 'tvalue' + (run ? ' ok' : (c.enabled && want ? ' warn' : ''));
    $(val).textContent = !want ? 'Не выбран' : run ? onText : (c.enabled ? 'Не запущен' : 'Выкл');
  };
  tile('tzDot', 'tzValue', c.zapret, st.zapret, 'Работает');
  tile('ttDot', 'ttValue', c.tg, st.tg, '127.0.0.1:1443');
}

function renderHome() {
  if (mode === 'bypass') return renderBypassHome();
  const p = $('toggle');
  const h = health;
  let cls = 'off', title = 'Отключено';
  if (current === 'connecting') { cls = 'busy'; title = 'Подключение…'; }
  else if (current === 'broken') { cls = 'warn'; title = 'Обрыв соединения'; }
  else if (current === 'error') { cls = 'bad'; title = 'Ошибка подключения'; }
  else if (current === 'on') {
    if (!h || h.pending) { cls = 'busy'; title = 'Проверяю защиту…'; }
    else if (h.ok) { cls = 'on'; title = 'Защищено'; }
    else { cls = 'warn'; title = 'Есть проблема с защитой'; }
  }
  p.className = `power ${cls}`;
  p.disabled = current === 'connecting';
  $('stateText').textContent = title;
  refreshSub();

  // плитка «Защита» и значок на вкладке
  const pv = $('protValue');
  const res = lastStatus.leakResults || [];
  const { total, bad } = tally(res);
  if (current !== 'on') { pv.textContent = current === 'off' ? 'Выключена' : 'Сеть заблокирована'; pv.className = 'tvalue' + (current === 'off' ? '' : ' warn'); }
  else if (!h || h.pending || !res.length) { pv.textContent = 'Проверка…'; pv.className = 'tvalue'; }
  else if (!bad) { pv.textContent = `✔ ${total} из ${total}`; pv.className = 'tvalue ok'; }
  else { pv.textContent = `✖ ${bad} ${plural(bad, 'проблема', 'проблемы', 'проблем')}`; pv.className = 'tvalue bad'; }
  $('checkBadge').classList.toggle('hidden', !(current === 'on' && h && !h.ok && !h.pending && h.problems.length));

  // баннеры: ошибка подключения и короткая сводка проблем
  const b = $('banner');
  if (lastStatus.lastError) { b.textContent = lastStatus.lastError; b.classList.remove('hidden'); } else b.classList.add('hidden');
  const hb = $('healthBanner');
  if (current === 'on' && h && !h.pending && !h.ok && h.problems.length) {
    hb.className = 'banner';
    hb.textContent = `${h.problems.length} ${plural(h.problems.length, 'проблема', 'проблемы', 'проблем')} с защитой. Приложения «Только через S Tunnel» отключены от интернета.`;
    const more = document.createElement('button'); more.className = 'link'; more.textContent = 'Подробнее';
    more.onclick = () => showTab('check');
    hb.append(' ', more);
  } else hb.className = 'banner hidden';
}

// Пункты проверки: все проверки обхода туннеля (по каждому адаптеру) считаются одним пунктом
function tally(res) {
  const bypass = res.filter((r) => r.key === 'bypass');
  const rest = res.filter((r) => r.key !== 'bypass');
  const total = rest.length + (bypass.length ? 1 : 0);
  const bad = rest.filter((r) => !r.ok).length + (bypass.some((r) => !r.ok) ? 1 : 0);
  return { total, bad };
}

// ---------- проверка ----------
const KEY_ORDER = ['killswitch', 'ipv4', 'ipv6', 'dns', 'udp', 'bypass', 'oldconn', 'tz', 'guard', 'excl'];
function checkRow(r) {
  const li = document.createElement('li'); li.className = !r.ok ? 'fail' : (r.warn ? 'warn' : 'ok');
  const ic = document.createElement('i'); ic.className = 'ic'; ic.textContent = !r.ok ? '✕' : (r.warn ? '!' : '✓');
  const d = document.createElement('div');
  const n = document.createElement('b'); n.textContent = r.name;
  const t = document.createElement('span'); t.textContent = r.detail; t.title = r.detail;
  d.append(n, t); li.append(ic, d);
  return li;
}
function renderChecks() {
  const ul = $('results'); ul.innerHTML = '';
  const res = lastStatus.leakResults || [];
  const at = lastStatus.leakCheckedAt;
  if (current !== 'on' || !res.length) {
    $('checkTitle').textContent = 'Проверка защиты';
    $('checkedAt').textContent = current === 'on' ? 'Проверяю…' : 'Подключитесь, чтобы проверить';
    return;
  }
  const bad = res.filter((r) => !r.ok);
  const tl = tally(res);
  $('checkTitle').textContent = tl.bad ? `Проблем: ${tl.bad}` : 'Всё в порядке';
  $('checkedAt').textContent = `${tl.total - tl.bad} из ${tl.total} пройдено${at ? ' · ' + new Date(at).toLocaleTimeString() : ''}`;

  const order = (r) => { const i = KEY_ORDER.indexOf(r.key); return i < 0 ? 99 : i; };
  // проблемы — наверху, с подробностями
  for (const r of [...bad].sort((a, b) => order(a) - order(b))) ul.append(checkRow(r));
  // пройденные; проверки обхода по всем адаптерам — одной строкой
  const good = res.filter((r) => r.ok);
  const bypass = good.filter((r) => r.key === 'bypass');
  const rest = good.filter((r) => r.key !== 'bypass').sort((a, b) => order(a) - order(b));
  if (bad.length && good.length) { const g = document.createElement('li'); g.className = 'group'; g.textContent = 'Пройдено'; ul.append(g); }
  for (const r of rest) {
    ul.append(checkRow(r));
    if (r.key === 'udp' && bypass.length) {
      const ad = new Set(bypass.map((r) => r.name.replace(/^[^(]*\(/, '').replace(/(, IPv[46])?\)$/, '')));
      ul.append(checkRow({ ok: true, name: 'Обход туннеля', detail: `заблокирован на всех сетевых адаптерах: ${[...ad].join(', ')}` }));
    }
  }
  if (bypass.length && !rest.some((r) => r.key === 'udp')) {
    ul.append(checkRow({ ok: true, name: 'Обход туннеля', detail: `заблокирован на всех адаптерах (${bypass.length})` }));
  }
}
$('test').onclick = async () => {
  if (current !== 'on') { toast('Сначала подключитесь'); return; }
  $('test').disabled = true; $('test').textContent = 'Проверяю…';
  try { await api.leakTest(); } finally { $('test').disabled = false; $('test').textContent = 'Проверить'; }
};

// ---------- скорость ----------
let speedRunning = false;
const fmt = (v) => (v == null ? '—' : v >= 100 ? Math.round(v) : v.toFixed(1));
function setSpeed({ ping, download, upload, live }) {
  $('spPing').textContent = ping == null ? '—' : ping;
  $('spDown').textContent = fmt(download);
  $('spUp').textContent = fmt(upload);
  $('spDown').classList.toggle('live', live === 'download');
  $('spUp').classList.toggle('live', live === 'upload');
}
api.onSpeed((p) => {
  if (!speedRunning) return;
  const step = { ping: 0, download: 1, upload: 2 }[p.phase];
  $('spFill').style.width = `${((step + (p.progress || 0)) / 3) * 100}%`;
  $('spNote').textContent = { ping: 'Измеряю пинг…', download: 'Измеряю загрузку…', upload: 'Измеряю отдачу…' }[p.phase];
  setSpeed({
    ping: p.ping,
    download: p.phase === 'download' ? p.value : p.download,
    upload: p.phase === 'upload' ? p.value : null,
    live: p.phase,
  });
});
$('speedBtn').onclick = async () => {
  if (speedRunning) { api.speedCancel(); return; }
  speedRunning = true;
  $('speedBtn').textContent = 'Отмена';
  $('spBar').classList.remove('hidden'); $('spFill').style.width = '0';
  setSpeed({});
  $('spNote').textContent = 'Начинаю…';
  try {
    const r = await api.speedTest();
    if (r.error) { $('spNote').textContent = r.error; setSpeed({}); return; }
    setSpeed(r);
    $('spNote').textContent = `${r.via === 'proxy' ? 'Через прокси' : 'Напрямую, без прокси'} · ${new Date(r.at).toLocaleTimeString()}`;
  } catch (e) {
    $('spNote').textContent = cleanErr(e);
  } finally {
    speedRunning = false;
    $('speedBtn').textContent = 'Проверить';
    $('spBar').classList.add('hidden');
  }
};

// ---------- приложения ----------
const GUARD_TEXT = {
  Running: '', Ready: 'Фоновая защита запустится вместе с Windows',
  Disabled: '⚠ Фоновая защита отключена в Планировщике заданий', missing: '⚠ Фоновая защита не установлена', unknown: '',
};
async function refreshGuard(apps) {
  if (!apps.length) { $('guardState').textContent = ''; return; }
  const st = await api.guardStatus().catch(() => ({ task: 'unknown', firewall: true }));
  let text = GUARD_TEXT[st.task] ?? `Фоновая защита: ${st.task}`;
  if (!st.firewall) text = '⚠ Брандмауэр Windows выключен — блокировка не действует';
  $('guardState').textContent = text;
}

const LIST_UL = { guarded: 'apps', excluded: 'exclApps' };
const EMPTY = { guarded: 'Пока пусто', excluded: 'Пока пусто — всё идёт через прокси' };
function renderApps(apps, which = 'guarded') {
  if (which === 'guarded') refreshGuard(apps);
  const ul = $(LIST_UL[which]); ul.innerHTML = '';
  if (!apps.length) {
    const li = document.createElement('li'); li.className = 'empty'; li.textContent = EMPTY[which];
    ul.append(li); return;
  }
  for (const a of apps) {
    const li = document.createElement('li');
    const info = document.createElement('div');
    const n = document.createElement('b'); n.textContent = a.name;
    const p = document.createElement('span');
    if (a.type === 'pkg') p.textContent = a.missing ? 'не установлено' : 'приложение из Store';
    else if (a.type === 'dir') p.textContent = 'всё приложение';
    else p.textContent = 'один файл .exe';
    if (which === 'guarded' && a.count != null && a.type !== 'exe') p.textContent += ` · ${a.count}${a.truncated ? '+' : ''} ${plural(a.count, 'программа', 'программы', 'программ')}`;
    p.title = a.path; n.title = a.path;
    info.append(n, p);
    const rm = document.createElement('button'); rm.className = 'small link'; rm.textContent = 'Убрать';
    rm.onclick = async () => renderApps((await api.appsRemove(which, a.path)).apps, which);
    li.append(info, rm); ul.append(li);
  }
}
function afterAdd(r, which) {
  renderApps(r.apps, which);
  if (r.errors && r.errors.length) toast(r.errors.join('; '));
}

let installed = [];
const picked = new Set();
function renderPicker() {
  const f = $('pkSearch').value.trim().toLowerCase();
  const ul = $('pkList'); ul.innerHTML = '';
  const list = installed.filter((a) => !f || a.name.toLowerCase().includes(f) || a.path.toLowerCase().includes(f));
  if (!list.length) {
    const li = document.createElement('li'); li.className = 'empty';
    li.textContent = installed.length ? 'Ничего не найдено' : 'Приложения не найдены — выберите папку вручную';
    ul.append(li);
  }
  for (const a of list) {
    const li = document.createElement('li');
    const cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = picked.has(a.path);
    cb.onchange = () => { cb.checked ? picked.add(a.path) : picked.delete(a.path); updPickBtn(); };
    const info = document.createElement('div');
    const n = document.createElement('b'); n.textContent = a.name;
    const p = document.createElement('span'); p.textContent = a.type === 'pkg' ? 'приложение из Store' : a.path; p.title = a.where || a.path;
    info.append(n, p);
    const label = document.createElement('label'); label.className = 'pickrow';
    label.append(cb, info); li.append(label); ul.append(li);
  }
  updPickBtn();
}
function updPickBtn() {
  $('pkAdd').textContent = picked.size ? `Добавить (${picked.size})` : 'Добавить';
  $('pkAdd').disabled = !picked.size;
}
let pickerFor = 'guarded';
async function openPicker(which) {
  pickerFor = which;
  $('pkTitle').textContent = which === 'guarded' ? 'Только через S Tunnel' : 'Исключения';
  picked.clear(); $('pkSearch').value = '';
  $('picker').classList.remove('hidden');
  $('pkList').innerHTML = '<li class="empty">Загружаю список приложений…</li>';
  try { installed = await api.appsInstalled(); } catch { installed = []; }
  renderPicker();
  $('pkSearch').focus();
}
const closePicker = () => $('picker').classList.add('hidden');
$('appsAdd').onclick = () => openPicker('guarded');
$('exclAdd').onclick = () => openPicker('excluded');
$('pkClose').onclick = closePicker;
$('picker').onclick = (e) => { if (e.target === $('picker')) closePicker(); };
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closePicker(); });
$('pkSearch').oninput = renderPicker;
$('pkAdd').onclick = async () => {
  const entries = installed.filter((a) => picked.has(a.path));
  $('pkAdd').disabled = true; $('pkAdd').textContent = 'Добавляю…';
  afterAdd(await api.appsAddEntries(pickerFor, entries), pickerFor);
  closePicker();
};
$('pkFolder').onclick = async () => { const r = await api.appsAddFolder(pickerFor); afterAdd(r, pickerFor); if (!r.errors?.length) closePicker(); };
$('pkExe').onclick = async () => { const r = await api.appsAddExe(pickerFor); afterAdd(r, pickerFor); if (!r.errors?.length) closePicker(); };

// ---------- обновления ----------
let upd = { state: 'idle' };
function renderUpdate(u) {
  upd = u;
  $('appVersion').textContent = `Установлена версия ${u.version}`;
  const btn = $('updBtn');
  const map = {
    idle: ['Проверяется автоматически', 'Проверить'],
    checking: ['Проверяю…', null],
    latest: ['Последняя версия', 'Проверить'],
    available: [`Доступна версия ${u.available}`, 'Скачать'],
    downloading: [`Скачиваю… ${u.percent || 0}%`, null],
    ready: [`Версия ${u.available} готова к установке`, 'Установить'],
    error: [u.error || 'Ошибка', 'Повторить'],
  };
  const [text, label] = map[u.state] || map.idle;
  $('updText').textContent = text;
  btn.classList.toggle('primary', ['available', 'ready'].includes(u.state));
  if (label) { btn.textContent = label; btn.classList.remove('hidden'); } else btn.classList.add('hidden');
  // готовое обновление заметно и на главной
  document.querySelector('.tabs [data-tab="settings"]').classList.toggle('has-update', u.state === 'ready' || u.state === 'available');
}
$('updBtn').onclick = () => {
  if (upd.state === 'available') api.updateDownload();
  else if (upd.state === 'ready') api.updateInstall();
  else api.updateCheck();
};

// ---------- журнал ----------
function addLog(line) {
  const el = $('log');
  el.textContent += line + '\n';
  if (el.textContent.length > 60000) el.textContent = el.textContent.slice(-50000);
  el.scrollTop = el.scrollHeight;
}
$('emergency').onclick = () => api.openEmergency();

// ---------- события ----------
api.onState((st) => { lastStatus = st; current = st.state; renderHome(); renderChecks(); });
api.onHealth((h) => { health = h; renderHome(); });
api.onUpdate(renderUpdate);
api.onLog(addLog);
api.onToast(toast);
api.onSettings((s) => fillSettings(s));
api.onShowTab(showTab);

api.init().then(async (d) => {
  fillSettings(d.settings);
  lastStatus = d.status; current = d.status.state;
  health = await api.health().catch(() => null);
  renderHome(); renderChecks();
  d.log.forEach(addLog);
  renderUpdate(d.update);
  api.appsList('guarded').then((a) => renderApps(a, 'guarded'));
  api.appsList('excluded').then((a) => renderApps(a, 'excluded'));
  if (d.killSwitchLeft) {
    lastStatus = { ...lastStatus, lastError: 'Kill switch остался включён после прошлого сбоя — интернет заблокирован. Нажмите кнопку, чтобы вернуть обычный интернет.' };
    current = 'error';
    renderHome();
  }
  if (!d.settings.host) showTab('settings');
});

// ---------- «Обход блокировок» (zapret + TG WS Proxy) ----------
let byp = null;
function renderBypass(st) {
  if (!st) return;
  byp = st;
  const c = st.cfg || {};
  const wantZ = c.enabled && c.zapret, wantT = c.enabled && c.tg;
  const okZ = !wantZ || st.zapret || st.paused, okT = !wantT || st.tg;
  // плитка
  const dot = $('bypDot'), val = $('bypValue');
  dot.className = 'dot proxyonly';
  val.className = 'tvalue';
  if (st.busy) { dot.classList.add('busy'); val.textContent = 'Работаю…'; }
  else if (!c.enabled) { val.textContent = 'Выкл'; }
  else if (okZ && okT) {
    dot.classList.add('on'); val.classList.add('ok');
    val.textContent = st.paused && !wantT ? 'Пауза' : (st.paused ? 'Вкл · TG' : 'Вкл');
  } else { dot.classList.add('warn'); val.classList.add('warn'); val.textContent = 'Частично'; }

  if (mode === 'bypass') {
    val.className = 'tvalue';
    val.textContent = (c.strategy || '—').replace(/\.bat$/i, '').replace(/^general\s*/i, '').replace(/^\((.*)\)$/, '$1') || 'general';
    renderBypassHome();
  }

  // панель
  if (document.activeElement !== $('bpEnabled')) $('bpEnabled').checked = !!c.enabled;
  $('bpZapret').checked = !!c.zapret;
  $('bpTg').checked = !!c.tg;
  $('bpPause').checked = c.pauseWithTunnel !== false;
  $('bpAuto').checked = c.autoUpdate !== false;
  $('bpBusy').textContent = st.busy || '';
  $('bpBusy').classList.toggle('hidden', !st.busy);
  $('bpError').textContent = st.error || '';
  $('bpError').classList.toggle('hidden', !st.error);
  const dis = !!st.busy;
  ['bpEnabled', 'bpZapret', 'bpTg', 'bpStrategy', 'bpUpdate'].forEach((id) => { $(id).disabled = dis; });

  const zd = $('bpZDot'), td = $('bpTDot');
  zd.className = 'dot' + (st.zapret ? ' on' : (wantZ && st.paused ? '' : (wantZ ? ' warn' : '')));
  td.className = 'dot' + (st.tg ? ' on' : (wantT ? ' warn' : ''));
  const zv = c.zapretVersion ? `zapret ${c.zapretVersion}` : 'zapret';
  $('bpZInfo').textContent = !st.zapretInstalled ? `${zv} · скачается при включении`
    : st.zapret ? `${zv} · работает${st.service ? ' (служба)' : ''}`
    : st.paused ? `${zv} · пауза: трафик и так идёт через прокси` : `${zv} · выключен`;
  const tv = c.tgVersion ? `TG WS Proxy ${c.tgVersion}` : 'TG WS Proxy';
  $('bpTInfo').textContent = !st.tgInstalled ? `${tv} · скачается при включении`
    : st.tg ? `${tv} · работает · 127.0.0.1:1443` : `${tv} · выключен`;

  const sel = $('bpStrategy');
  const list = st.strategies || [];
  const key = list.join('|') + '#' + c.strategy;
  if (sel.dataset.key !== key) {
    sel.dataset.key = key;
    sel.innerHTML = '';
    if (!list.length) sel.append(new Option('после установки', ''));
    for (const n of list) sel.append(new Option(n.replace(/\.bat$/i, ''), n, false, n === c.strategy));
  }
  sel.disabled = dis || !list.length || st.service;
  sel.title = st.service ? 'zapret установлен службой — стратегия задаётся в service.bat' : '';
}

async function bypassCall(fn, okMsg) {
  try { const r = await fn(); if (r && r.cfg) renderBypass(r); if (okMsg) toast(okMsg); }
  catch (e) { toast(cleanErr(e)); api.bypassStatus().then(renderBypass).catch(() => {}); }
}
async function openBypass() {
  $('bypass').classList.remove('hidden');
  api.bypassStatus().then(renderBypass).catch(() => {});
  $('bpLegacy').classList.toggle('hidden', !(await api.bypassLegacy().catch(() => false)));
}
const closeBypass = () => $('bypass').classList.add('hidden');
$('tileByp').onclick = openBypass;
$('tileZ').onclick = openBypass;
$('tileT').onclick = openBypass;
$('bpClose').onclick = closeBypass;
$('bypass').onclick = (e) => { if (e.target === $('bypass')) closeBypass(); };
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeBypass(); });

$('bpEnabled').onchange = (e) => bypassCall(() => api.bypassSet({ enabled: e.target.checked }));
$('bpZapret').onchange = (e) => bypassCall(() => api.bypassSet({ zapret: e.target.checked }));
$('bpTg').onchange = (e) => bypassCall(() => api.bypassSet({ tg: e.target.checked }));
$('bpPause').onchange = (e) => bypassCall(() => api.bypassSet({ pauseWithTunnel: e.target.checked }));
$('bpAuto').onchange = (e) => bypassCall(() => api.bypassSet({ autoUpdate: e.target.checked }));
$('bpStrategy').onchange = (e) => { if (e.target.value) bypassCall(() => api.bypassStrategy(e.target.value), 'Стратегия применена'); };
$('bpUpdate').onclick = () => bypassCall(async () => {
  const r = await api.bypassUpdate();
  const u = r.updates || {};
  toast(u.zapret || u.tg ? `Обновлено: ${[u.zapret && `zapret ${u.zapret}`, u.tg && `TG WS Proxy ${u.tg}`].filter(Boolean).join(', ')}` : 'Обновлений нет');
  return r;
});
$('bpTests').onclick = () => bypassCall(() => api.bypassTests());
$('bpFolder').onclick = () => bypassCall(() => api.bypassFolder());
$('bpDefender').onclick = () => bypassCall(() => api.bypassDefender(), 'Папка добавлена в исключения Защитника');
$('bpLegacyOff').onclick = () => bypassCall(async () => { await api.bypassLegacyRemove(); $('bpLegacy').classList.add('hidden'); }, 'Автозапуск старой программы отключён');
api.onBypass(renderBypass);
api.bypassStatus().then(renderBypass).catch(() => {});
