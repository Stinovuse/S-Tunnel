'use strict';
// Главное окно. Состояние приходит из main.js (туннель, проверки, программы, обход), здесь — только показ и кнопки.
(() => {
  const api = window.stunnel, $ = (id) => document.getElementById(id);
  const render = mountView($('view'), $('root'));
  const S = {
    // из главного процесса
    settings: {}, tunnel: 'off', lastError: '', leaks: [], checkedAt: 0, health: null, phase: 0, left: false, holds: true, closed: true, places: { zone: Intl.DateTimeFormat().resolvedOptions().timeZone },
    programs: [], guarded: [], excluded: [], guard: null, byp: null, upd: { state: 'idle', version: '' }, log: [], max: false, ip: '',
    // только этого окна
    tab: 'home', sub: '', open: '', planet: false, held: false, query: '', picked: {}, installed: null, form: {}, saved: true, done: false, pass: false, stopping: false, sure: 0, checking: false, copied: false, legacy: false, sp: null, spRun: false, dns: null,
  };
  let queued = false, globe = null;
  const set = (o) => { Object.assign(S, o); if (!queued) { queued = true; queueMicrotask(() => { queued = false; draw(); }); } };
  const cleanErr = (e) => String(e?.message || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
  function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('is-on'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('is-on'), 3800); }
  const plural = (n, a, b, c) => { const m = n % 10, h = n % 100; return m === 1 && h !== 11 ? a : m >= 2 && m <= 4 && (h < 12 || h > 14) ? b : c; };
  const num = (v, d) => (v ? v.toFixed(d).replace('.', ',') : '…');
  const low = (x) => String(x).toLowerCase();

  // ---------- действия ----------
  async function toggle() {
    const { st } = readStatus(S);
    if (S.settings.mode === 'bypass') { if (S.byp && !S.byp.busy) await bypassCall(() => api.bypassSet({ enabled: !S.byp.cfg.enabled })); return; }
    if (S.stopping) return;
    if (st === 'off' || st === 'fail') { // после сбоя кнопка подключает прокси, а не открывает обычный интернет
      if (!S.settings.host) { set({ tab: 'settings', sub: 'proxy' }); toast('Укажите адрес и порт прокси'); return; }
      try { await api.connect(); } catch (e) { toast(cleanErr(e)); }
    } else {
      // В виджете легко нажать случайно, а отключение сразу открывает сайтам ваш IP: просим второе нажатие
      if (planLayout(innerWidth, innerHeight, false, devicePixelRatio).mini) {
        const now = Date.now();
        if (!S.sure) { set({ sure: now }); toggle.t = setTimeout(() => set({ sure: 0 }), 4000); return; }
        if (now - S.sure < 500) return; // двойной щелчок — это всё ещё одно случайное нажатие
      }
      clearTimeout(toggle.t); set({ sure: 0 });
      await stop();
    }
  }
  async function stop() { set({ stopping: true, left: false }); try { await api.disconnect(); } catch (e) { toast(cleanErr(e)); } finally { set({ stopping: false }); } }
  async function check() { if (S.checking) return; set({ checking: true }); try { await api.leakTest(); } catch (e) { toast(cleanErr(e)); } finally { set({ checking: false }); if (globe) globe.pulse(); } }
  async function measure() {
    if (S.spRun) { api.speedCancel(); return; }
    set({ spRun: true, sp: [0, 0, 0] });
    try { const r = await api.speedTest(); if (r.error) { toast(r.error); set({ sp: null }); } else set({ sp: [r.download, r.upload, r.ping] }); }
    catch (e) { toast(cleanErr(e)); set({ sp: null }); } finally { set({ spRun: false }); }
  }
  async function prefs(o, note) { try { takeSettings(await api.savePrefs(o)); if (note && S.tunnel === 'on') toast('Сохранено. Подключитесь заново, чтобы применить'); } catch (e) { toast(cleanErr(e)); set({}); } }
  async function bypassCall(fn, ok) { try { const r = await fn(); if (r && r.cfg) set({ byp: r }); if (ok) toast(ok); return r; } catch (e) { toast(cleanErr(e)); api.bypassStatus().then((byp) => set({ byp })).catch(() => {}); } }
  async function saveProxy() {
    const f = proxyForm();
    try {
      takeSettings(await api.save({ ...S.settings, host: f.host, port: f.port, username: f.user, password: S.form.pass || '', protocol: f.proto }));
      set({ form: {}, saved: true, done: true, pass: false }); setTimeout(() => set({ done: false }), 2600);
      if (S.tunnel === 'on') toast('Сохранено. Подключитесь заново, чтобы применить');
    } catch (e) { toast(cleanErr(e)); }
  }
  const proxyForm = () => ({ host: S.form.host ?? S.settings.host ?? '', port: String(S.form.port ?? S.settings.port ?? ''), user: S.form.user ?? S.settings.username ?? '', proto: S.form.proto ?? S.settings.protocol ?? 'socks5' });
  function takeSettings(settings) { set({ settings, guarded: settings.guardedApps ? S.guarded : [], dns: null }); }

  // ---------- программы: одно правило на программу ----------
  async function loadApps() {
    const [guarded, excluded] = await Promise.all([api.appsList('guarded'), api.appsList('excluded')]);
    const guard = guarded.length ? await api.guardStatus().catch(() => null) : null;
    set({ guarded, excluded, guard });
  }
  async function setRule(app, rule) {
    if (app.rule === rule || S.appBusy) return;
    set({ appBusy: true });
    try {
      const list = { only: 'guarded', direct: 'excluded' };
      if (app.rule !== 'proxy') await api.appsRemove(list[app.rule], app.path);
      if (rule !== 'proxy') {
        let r = await api.appsAddEntries(list[rule], [{ type: app.type, path: app.path, name: app.name }]);
        // у программы из туннеля известен только файл: сначала пробуем всю её папку, иначе один .exe
        if (r.errors?.length && app.exe) r = await api.appsAddEntries(list[rule], [{ type: 'exe', path: app.exe, name: app.name }]);
        if (r.errors?.length) {
          toast(r.errors.join('; '));
          if (app.rule !== 'proxy') await api.appsAddEntries(list[app.rule], [{ type: app.type, path: app.path, name: app.name }]); // прежнее правило не теряем
        }
      }
    } catch (e) { toast(cleanErr(e)); } finally { set({ appBusy: false }); loadApps(); }
  }
  const covers = (e, p) => { const a = low(e.path), b = low(p.path); return e.type === 'dir' ? b.startsWith(a.replace(/\\+$/, '') + '\\') : e.type === 'exe' ? a === b : b.includes('\\windowsapps\\') && b.includes(a.split('_')[0] + '_'); };
  function allApps() {
    const own = [...S.guarded.map((a) => ({ ...a, rule: 'only' })), ...S.excluded.map((a) => ({ ...a, rule: 'direct' }))].map((a) => ({ ...a, live: S.programs.some((p) => covers(a, p)) }));
    const rest = S.programs.filter((p) => !own.some((a) => covers(a, p) || low(a.name) === low(p.name))).map((p) => ({ name: p.name, exe: p.path, type: 'dir', path: p.path.replace(/\\[^\\]*$/, ''), rule: 'proxy', live: true }));
    return [...own, ...rest];
  }
  async function openPick() { set({ sub: 'pick', tab: 'apps', query: '', picked: {} }); try { set({ installed: await api.appsInstalled() }); } catch { set({ installed: [] }); } }
  async function addPicked(run) { set({ appBusy: true }); try { const r = await run(); if (r.errors?.length) toast(r.errors.join('; ')); else set({ sub: '', picked: {} }); } catch (e) { toast(cleanErr(e)); } finally { set({ appBusy: false }); loadApps(); } }

  // ---------- проверки ----------
  const ORDER = ['ipv4', 'ipv6', 'dns', 'udp', 'killswitch', 'bypass', 'oldconn', 'tz', 'location', 'guard', 'excl', 'vm'];
  const NICE = { ipv4: 'Адрес IPv4', ipv6: 'Адрес IPv6', dns: 'DNS', udp: 'UDP: звонки и игры', killswitch: 'Без прокси интернета нет', bypass: 'Выход мимо туннеля', oldconn: 'Старые соединения', guard: 'Только с прокси', excl: 'Мимо прокси' };
  const BLANK = ['ipv4', 'ipv6', 'dns', 'udp', 'killswitch', 'bypass', 'oldconn', 'tz'].map((key) => ({ key, name: NICE[key] || 'Часовой пояс' }));
  function readChecks() {
    const res = S.leaks, by = res.filter((r) => r.key === 'bypass'), bad = by.filter((r) => !r.ok), list = res.filter((r) => r.key !== 'bypass').map((r) => ({ ...r, name: NICE[r.key] || r.name }));
    if (by.length) list.push(bad.length ? { key: 'bypass', ok: false, name: NICE.bypass, detail: bad.map((r) => `${r.name}: ${r.detail}`).join('; ') } : { key: 'bypass', ok: true, name: NICE.bypass, detail: `закрыт на всех сетевых адаптерах (${by.length} ${plural(by.length, 'проверка', 'проверки', 'проверок')})` });
    const at = (r) => { const i = ORDER.indexOf(r.key); return i < 0 ? 99 : i; };
    return list.sort((a, b) => at(a) - at(b));
  }

  // ---------- размер окна ----------
  let size = '';
  function measureWindow(open) {
    const L = planLayout(innerWidth, innerHeight, open, devicePixelRatio), key = [innerWidth, innerHeight, devicePixelRatio].join(), changed = key !== size;
    size = key; setScene(L.scene);
    return { L, changed };
  }

  // ---------- показ ----------
  const OK = 'M5 12.5l4.5 4.5L19 7.5', DASH = 'M7 12h10', WARN = 'M12 6v7.5M12 17.6v.2', LOAD = 'M12 3a9 9 0 1 0 9 9';
  const green = '#7ee08c', soft = '#a9b6d4', amber = '#ffc98a', dot = (x) => (x ? 's6-radio is-on' : 's6-radio'), edge = (i) => (i ? '' : 'border-top: 0 !important');
  const RULES = [['proxy', 'Через прокси', 'Обычное правило'], ['only', 'Только с прокси', 'Без туннеля интернета у программы нет'], ['direct', 'Мимо прокси', 'Сайты увидят ваш настоящий IP']];
  function hexes(list) {
    const n = list.length, c = Math.max(4, Math.ceil(n / 2)), k = Math.min(1, 164 / (37 * c + 19)), y0 = 46 - 16.5 * k;
    return list.map((r, i) => { const row = i >= c ? 1 : 0, x = (20 + (i - row * c) * 37 + row * 18.5) * k, y = y0 + row * 33 * k; return { ...r, d: `${Array.from({ length: 6 }, (_, j) => { const t = (60 * j - 90) * RAD; return `${j ? 'L' : 'M'}${(x + 18.6 * k * Math.cos(t)).toFixed(1)} ${(y + 18.6 * k * Math.sin(t)).toFixed(1)}`; }).join('')}Z` }; });
  }
  function draw() {
    const set0 = S.settings, only = set0.mode === 'bypass', now = readStatus(S), { st, step } = now, on = ['on', 'warn', 'stuck'].includes(st), conn = st === 'connecting', off = st === 'off', bad = st === 'fail', lost = st === 'lost', { tab, sub, planet } = S;
    const { L, changed } = measureWindow(tab !== 'home'), desk = L.kind === 'desk', small = L.kind === 'win', mini = L.mini;
    const byp = S.byp, bc = byp?.cfg || {}, bypOn = !!bc.enabled, zapOk = !bc.zapret || byp.zapret || byp.paused, tgOk = !bc.tg || byp.tg, bypHalf = bypOn && !byp.busy && !(zapOk && tgOk);
    const place = readPlaces(S.places), up = small && tab !== 'home' && !planet, lit = only ? LIT[bypOn ? 'bypassOn' : 'bypassOff'] : LIT[st];
    const go = (id) => () => { if (globe) globe.over = null; const same = tab === id && !sub; set({ tab: same && !desk ? 'home' : id, sub: '' }); if (id === 'apps') loadApps(); if (id === 'bypass') { api.bypassStatus().then((b) => set({ byp: b })).catch(() => {}); api.bypassLegacy().then((legacy) => set({ legacy: !!legacy })).catch(() => {}); } };
    const page = (id) => () => set({ sub: id, tab: 'settings' });

    // проверки
    const wait = S.tunnel === 'on' && (!S.health || S.health.pending), rows = on && S.leaks.length ? readChecks() : BLANK, blank = rows === BLANK, fails = blank ? 0 : rows.filter((r) => !r.ok).length, busy = wait || S.checking;
    const ago = S.checkedAt ? Math.max(0, Math.floor((Date.now() - S.checkedAt) / 1000)) : 0, when = ago < 3 ? 'только что' : ago < 60 ? `${ago} с назад` : ago < 3600 ? `${Math.floor(ago / 60)} мин назад` : new Date(S.checkedAt).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
    const flat = rows.map((r, i) => { const b = blank; return { name: r.name, text: b ? (wait ? 'Проверяю' : 'Не проверено') : r.detail.charAt(0).toUpperCase() + r.detail.slice(1), color: b ? (wait ? '#aebeff' : '#7584ab') : r.ok && !r.warn ? green : amber, icon: b ? (wait ? LOAD : DASH) : r.ok && !r.warn ? OK : WARN, spin: b && wait ? 's6-spin' : '', edge: i ? 'border-top-width: 1px' : 'border-top: 0 !important',
      fill: b ? (wait ? '#3d4f94' : '#1a2446') : r.ok && !r.warn ? '#2f8f55' : '#a8743a', line: b ? (wait ? '#aebeff' : '#33426f') : r.ok && !r.warn ? green : amber }; });
    const problem = S.health?.problems?.[0] || '';
    const shut = S.left ? S.holds : S.closed; // при ошибке до включения защиты интернет ещё открыт

    // программы
    const apps = tab === 'apps' ? allApps() : [], busyApps = !!S.appBusy;
    const appRows = apps.map((a, i) => { const r = RULES.find((x) => x[0] === a.rule), key = `${a.rule}|${a.path}`, open = S.open === key; return { name: a.name, letter: a.name.charAt(0).toUpperCase(), edge: edge(i), open, turn: open ? 270 : 90, rule: r[1], color: a.rule === 'direct' ? amber : a.rule === 'only' ? '#aebeff' : soft,
      now: a.missing ? 'Не установлена' : a.rule === 'only' && !on ? 'Интернет закрыт, прокси выключен' : a.live ? (a.rule === 'direct' ? 'В сети, сайты видят ваш IP' : 'В сети') : a.rule === 'direct' ? 'Сайты видят ваш IP' : a.count ? `${a.count}${a.truncated ? '+' : ''} ${plural(a.count, 'файл', 'файла', 'файлов')} под защитой` : 'Сейчас не в сети',
      toggle: () => set({ open: open ? '' : key }), removable: false, rules: RULES.map(([id, name, hint]) => ({ name, hint, on: id === a.rule, dot: dot(id === a.rule), pick: () => { set({ open: '' }); setRule(a, id); } })) }; });
    const q = low(S.query.trim()), found = (S.installed || []).filter((a) => !q || low(a.name).includes(q) || low(a.path).includes(q)), chosen = (S.installed || []).filter((a) => S.picked[a.path]);
    const guardWarn = !S.guarded.length || !S.guard ? '' : !S.guard.firewall ? 'Брандмауэр Windows выключен, блокировка не действует' : S.guard.task === 'Disabled' ? 'Фоновая защита отключена в Планировщике заданий' : S.guard.task === 'missing' ? 'Фоновая защита не установлена' : '';

    // настройки
    const f = proxyForm(), portBad = !/^\d+$/.test(f.port) || +f.port < 1 || +f.port > 65535, hostBad = !f.host.trim() || /\s/.test(f.host.trim()), edit = (k) => (e) => set({ form: { ...S.form, [k]: e.target.value }, saved: false });
    const has = (k) => set0[k] !== false, opt = { start: !!set0.autostart, auto: !!set0.autoConnect, tz: has('syncTimezone'), geo: has('hideLocation'), place: has('askPlace'), dns: has('fakeIp'), stack: has('fastStack'), lan: !!set0.allowLan, mini: !!set0.startMini, top: !!set0.widgetTop, zap: !!bc.zapret, tg: !!bc.tg, upd: bc.autoUpdate !== false };
    const key = { start: 'autostart', auto: 'autoConnect', tz: 'syncTimezone', geo: 'hideLocation', place: 'askPlace', dns: 'fakeIp', stack: 'fastStack', lan: 'allowLan', mini: 'startMini', top: 'widgetTop' }, bk = { zap: 'zapret', tg: 'tg', upd: 'autoUpdate' };
    const flip = { ...Object.fromEntries(Object.entries(key).map(([k, id]) => [k, () => prefs({ [id]: !opt[k] }, ['dns', 'stack', 'lan'].includes(k))])), ...Object.fromEntries(Object.entries(bk).map(([k, id]) => [k, () => bypassCall(() => api.bypassSet({ [id]: !opt[k] }))])) };
    const u = S.upd, upd = { idle: ['Обновления проверяются автоматически', 'Проверить'], checking: ['Проверяю обновления', 'Проверяю'], latest: ['Установлена последняя версия', 'Проверить'], available: [`Доступна версия ${u.available}`, 'Скачать'], downloading: [`Скачиваю, ${u.percent || 0}%`, 'Скачиваю'], ready: [`Версия ${u.available} готова`, 'Установить'], installing: [`Устанавливаю ${u.available}. Окно закроется и откроется само, это до минуты`, 'Устанавливаю'], error: [u.error || 'Не получилось проверить', 'Повторить'] }[u.state] || ['', 'Проверить'];
    const sp = S.sp, lowMode = planet ? '' : bad && (S.left || (S.closed && !only)) ? 'free' : only ? '' : lost ? 'again' : on || S.spRun ? 'speed' : '';

    const scope = {
      lit: `rgb(${lit.join(', ')})`, ...shutter(now, only, bypOn), desk, small, mini, roomy: !mini, kind: L.kind, u: L.u.toFixed(3), miniL: L.left || 0, cvW: L.cv ? `${L.cv}px` : '100%', cvH: L.cv ? `${L.cv}px` : '100%', stageL: NAV, stageR: L.panel || 0, sky: `radial-gradient(${Math.round(L.w * (desk ? 0.8 : 1.2))}px ${Math.round(L.h * (desk ? 0.95 : 0.59))}px at ${desk ? 16 : 22}% 6.4%, #16204a 0%, #0d1530 46%, #0a1020 100%)`,
      // заголовок окна
      winMin: () => api.win('min'), winMax: () => api.win('max'), winMini: () => { set({ planet: false }); api.win('mini'); }, winBig: () => api.win('big'), winClose: () => api.win('close'), maxLabel: S.max ? 'Вернуть размер' : 'Развернуть', maxIcon: S.max ? 'M4 4V2h6v6H8M2 4h6v6H2z' : 'M2.5 2.5h7v7h-7z',
      // виджет
      short: S.sure && mini ? (L.kind === 'square' ? 'Отключу?' : 'Отключить?') : only ? (bypOn ? 'Обход включён' : 'Обход выключен') : S.stopping ? 'Отключаю…' : { off: 'Отключено', connecting: 'Включаю', on: 'Защищено', warn: 'Проблема', stuck: L.kind === 'square' ? 'Зависло' : 'Прокси завис', fail: S.left ? 'Закрыто' : 'Нет ответа', lost: 'Нет связи' }[st],
      miniPlace: S.sure && mini ? (L.kind === 'square' ? 'Ещё раз' : 'Нажмите ещё раз') : only ? 'IP не скрыт' : st === 'on' ? place.city : conn ? `Шаг ${step + 1} из 3` : st === 'warn' ? 'Откройте окно' : st === 'stuck' ? 'IP скрыт' : off || (bad && !shut) ? 'IP не скрыт' : 'Интернет закрыт',
      miniGuard: S.sure && mini ? 'Сайты увидят ваш IP' : only ? '' : { off: '', connecting: 'Интернет закрыт', on: 'Утечек нет', warn: '', stuck: 'Утечек нет', fail: shut ? 'IP не раскрыт' : '', lost: 'IP не раскрыт' }[st], miniHint: 'Перетащите в удобное место, потяните за край, чтобы изменить размер',
      // планета
      planet, canLook: !mini && !planet && (desk || tab === 'home'), lookR: desk ? (L.panel || 0) + 16 : 14, lookT: 52, zoomR: desk ? 20 : 14, globeLabel: on ? `Планета: линия от вас до прокси, ${place.city}` : 'Планета', globeCursor: up ? 'pointer' : !planet ? 'default' : S.held ? 'grabbing' : 'grab',
      openPlanet: () => { globe.openPlanet(L.r0); set({ planet: true }); }, closePlanet: () => { globe.over = null; set({ planet: false }); }, closer: () => globe.zoomBy(1.3), farther: () => globe.zoomBy(1 / 1.3),
      move: (e) => globe && globe.move(e), leave: () => globe && globe.leave(), grab: (e) => { if (up) set({ tab: 'home', sub: '' }); else if (planet) globe.grab(e, (held) => set({ held })); },
      hudO: planet ? 0 : 1, hudV: planet ? 'hidden' : 'visible', hudY: planet ? 20 : up ? L.sheet - 77 - (L.h - 258) : 0, titleK: up ? 0.69 : 1, subO: up ? 0 : 1, powerK: up ? 0.56 : 1, lowO: up || planet ? 0 : 1, lowV: up || planet ? 'hidden' : 'visible',
      dockBox: desk ? `right: 0; top: 0; width: ${L.panel}px; height: 100%; padding-top: 44px` : `left: 0; right: 0; top: ${L.sheet}px; bottom: 0; border-radius: 22px 22px 0 0`, dockO: planet ? 0 : 1, dockV: planet || (desk && !L.panel) ? 'hidden' : 'visible', dockX: 0, dockY: desk || up ? 0 : planet ? L.h - (L.sheet || 0) : L.h - 76 - (L.sheet || 0),
      isTabHome: tab === 'home', goHome: () => set({ tab: 'home', sub: '' }), panelTitle: { apps: 'Приложения', check: 'Защита', bypass: 'Обход', settings: 'Настройки' }[tab] || '',
      // статус
      swap: ['off', 'connecting', 'on', 'fail', 'warn', 'lost', 'stuck'].indexOf(st) + (conn ? step : 0) + (S.stopping ? 1 : 0) & 1 ? 's6-in1' : 's6-in0', toggle,
      stateTitle: S.stopping ? 'Отключаю…' : only ? (byp?.busy ? 'Запускаю обход' : bypHalf ? 'Обход частично' : bypOn ? 'Обход включён' : 'Обход выключен') : { off: 'Отключено', connecting: 'Подключение…', on: 'Защищено', warn: 'Есть проблема', stuck: 'Прокси завис', fail: S.left ? (shut ? 'Интернет закрыт' : 'Защита сбилась') : 'Нет ответа', lost: 'Связь оборвалась' }[st],
      stateSub: S.stopping ? 'Возвращаю настройки Windows' : only ? (byp?.busy || (bypHalf ? byp.error || 'Выберите другую стратегию в разделе «Обход»' : bypOn ? 'Прокси не используется, сайты видят ваш IP' : 'Нажмите, чтобы открыть Discord, YouTube и Telegram')) : { off: set0.host ? 'Нажмите, чтобы подключиться' : 'Сначала укажите прокси', connecting: ['Закрываю прямой выход в интернет', 'Поднимаю туннель до прокси', 'Проверяю, нет ли утечек'][step], on: S.ip ? `Сайты видят ${S.ip}, ${place.city}` : `Сайты видят IP прокси, ${place.city}`, warn: problem || 'Откройте раздел «Защита»', stuck: 'IP скрыт, но сайты почти не грузятся', fail: S.left ? (shut ? 'Защита осталась после сбоя. Нажмите, чтобы подключить прокси' : 'Интернет открыт без прокси. Нажмите, чтобы подключить прокси') : `${shut ? 'Интернет закрыт.' : 'Интернет открыт без прокси.'} ${S.lastError ? S.lastError.charAt(0).toUpperCase() + S.lastError.slice(1) : 'Нажмите, чтобы повторить'}`, lost: 'Интернет закрыт, восстанавливаю туннель' }[st],
      powerLabel: S.sure && mini ? 'Нажмите ещё раз, чтобы отключить' : only ? (bypOn ? 'Выключить обход' : 'Включить обход') : off ? 'Подключить' : conn ? 'Отменить подключение' : bad && !S.left ? 'Повторить подключение' : bad ? 'Подключить' : 'Отключить',
      netLive: lowMode === 'speed' && !!sp, netIdle: lowMode === 'speed' && !sp, netIdleText: 'Скорость не измерялась', down: sp ? num(sp[0], 1) : '', up: sp ? num(sp[1], 1) : '', netTail: sp && sp[2] && !S.spRun ? `Мбит/с, пинг ${sp[2]} мс` : 'Мбит/с',
      hasLow: !!lowMode, deskLow: lowMode === 'speed' && !sp && !S.spRun ? 'Измерить скорость' : lowMode === 'free' ? 'Вернуть обычный интернет' : lowMode === 'again' ? 'Подключить заново' : S.spRun ? 'Остановить' : 'Повторить', lowBtn: lowMode === 'free' ? 'Вернуть обычный интернет' : lowMode === 'again' ? 'Подключить заново' : S.spRun ? 'Остановить' : sp ? 'Повторить' : 'Измерить', lowAct: lowMode === 'free' ? stop : lowMode === 'again' ? () => api.connect().catch((e) => toast(cleanErr(e))) : measure,
      // разделы
      isTabApps: tab === 'apps', isTabCheck: tab === 'check', isTabBypass: tab === 'bypass', isTabSettings: tab === 'settings', goApps: go('apps'), goCheck: go('check'), goBypass: go('bypass'), goSettings: go('settings'), goBack: () => set({ sub: '', form: {}, saved: true, pass: false }),
      isApps: tab === 'apps' && sub !== 'pick', isPick: tab === 'apps' && sub === 'pick', isCheck: tab === 'check', isBypass: tab === 'bypass', isSettings: tab === 'settings' && !sub, isProxy: tab === 'settings' && sub === 'proxy', isLog: tab === 'settings' && sub === 'log', isReport: tab === 'settings' && sub === 'report',
      dotCheck: only ? 'transparent' : wait ? '#aebeff' : on ? (fails || !S.health?.ok ? amber : '#56d364') : bad || lost ? amber : 'transparent', dotBypass: !bypOn ? 'transparent' : byp.busy ? '#aebeff' : bypHalf ? amber : byp.paused && !bc.tg ? '#8f9dc0' : '#56d364',
      // приложения
      apps: appRows, noApps: !appRows.length, guardWarn, appsHint: only ? 'В режиме «Только обход» прокси выключен. Программы с правилом «Только с прокси» остаются без интернета.' : 'Всё идёт через прокси. Отдельной программе можно задать своё правило.', openPick,
      query: S.query, search: (e) => set({ query: e.target.value }), found: found.map((a, i) => ({ name: a.name, maker: a.type === 'pkg' ? 'Приложение из Microsoft Store' : a.path, letter: a.name.charAt(0).toUpperCase(), edge: edge(i), on: !!S.picked[a.path], flip: () => set({ picked: { ...S.picked, [a.path]: !S.picked[a.path] } }) })),
      nothing: !found.length, nothingText: S.installed ? 'Такой программы в списке нет. Укажите её файл .exe или папку кнопками ниже.' : 'Собираю список программ…', noPicked: !chosen.length || busyApps, addText: busyApps ? 'Добавляю' : chosen.length ? `Добавить: ${chosen.length}` : 'Выберите программы',
      addPicked: () => addPicked(() => api.appsAddEntries('guarded', chosen)), pickFolder: () => addPicked(() => api.appsAddFolder('guarded')), pickExe: () => addPicked(() => api.appsAddExe('guarded')),
      // защита
      comb: hexes(flat), flat, score: only || !on ? 'Не проверено' : blank ? 'Проверяю' : `${rows.length - fails} из ${rows.length}`, sumTitle: only ? 'Прокси не используется' : wait ? 'Проверяю защиту' : !on ? (lost || (bad && shut) ? 'Интернет закрыт' : 'Защита выключена') : fails ? (fails === 1 ? 'Одна проверка не пройдена' : `Не пройдено: ${fails}`) : 'Утечек нет',
      sumWhen: only ? 'Сайты видят ваш IP' : !on ? (conn ? 'Это займёт несколько секунд' : 'Проверка начнётся после подключения') : S.checking ? 'Проверяю ещё раз' : `Проверено ${when}`, sumBtn: only ? 'Включить режим с прокси' : on ? (S.checking ? 'Проверяю' : fails ? 'Проверить снова' : 'Проверить') : bad || lost ? 'Подключить заново' : 'Подключить', sumBusy: !only && (busy || conn || S.stopping),
      sumAct: only ? () => prefs({ mode: 'full' }) : on ? check : async () => { if (!desk) set({ tab: 'home', sub: '' }); if (lost || (bad && !S.left)) api.connect().catch((e) => toast(cleanErr(e))); else toggle(); },
      // обход
      byp: bypOn, bypO: bypOn ? 1 : 0.6, flipBypass: () => bypassCall(() => api.bypassSet({ enabled: !bypOn })), bypBusy: byp?.busy || '', bypError: byp?.error || '', bypBusyNow: !!byp?.busy, legacy: S.legacy, legacyOff: () => bypassCall(async () => { await api.bypassLegacyRemove(); set({ legacy: false }); }, 'Автозапуск старой программы отключён'),
      zapText: !byp ? '' : !byp.zapretInstalled ? 'Скачается при включении' : byp.zapret ? `Работает, zapret ${bc.zapretVersion || ''}`.trim() : byp.paused ? 'На паузе, пока включён туннель' : bypOn && bc.zapret ? 'Не запущен' : 'Выключено', tgText: !byp ? '' : !byp.tgInstalled ? 'Скачается при включении' : byp.tg ? `Работает, TG WS Proxy ${bc.tgVersion || ''}`.trim() : bypOn && bc.tg ? 'Не запущен' : 'Выключено',
      strategies: (byp?.strategies?.length ? byp.strategies : [bc.strategy || '']).map((id) => ({ id, name: byp?.strategies?.length ? id.replace(/\.bat$/i, '') : 'после установки' })), strategy: bc.strategy || '', noStrategy: !byp?.strategies?.length || !!byp.busy || !!byp.service, setStrategy: (e) => bypassCall(() => api.bypassStrategy(e.target.value), 'Стратегия применена'),
      copyBtn: S.copied ? 'Скопировано' : 'Скопировать', copy: async () => { try { await navigator.clipboard.writeText('127.0.0.1:1443'); set({ copied: true }); setTimeout(() => set({ copied: false }), 1600); } catch { toast('Не удалось скопировать: 127.0.0.1, порт 1443'); } },
      bypUpdate: async () => { const r = await bypassCall(() => api.bypassUpdate()); if (r) { const x = r.updates || {}; toast(x.zapret || x.tg ? `Обновлено: ${[x.zapret && `zapret ${x.zapret}`, x.tg && `TG WS Proxy ${x.tg}`].filter(Boolean).join(', ')}` : 'Обновлений нет'); } }, bypTests: () => bypassCall(() => api.bypassTests()), bypDefender: () => bypassCall(() => api.bypassDefender(), 'Папка добавлена в исключения Защитника'), bypFolder: () => bypassCall(() => api.bypassFolder()),
      // настройки
      opt, flip, modes: [['full', 'Прокси и обход', 'Весь интернет идёт через прокси, ваш IP скрыт'], ['bypass', 'Только обход', 'Без прокси. Открываются Discord, YouTube и Telegram']].map(([id, name, hint]) => ({ name, hint, on: (set0.mode || 'full') === id, dot: dot((set0.mode || 'full') === id), pick: () => { if (set0.mode !== id) prefs({ mode: id }); } })),
      proxyText: set0.host || 'Не настроен', openProxy: page('proxy'), openLog: page('log'), shortcut: async () => { try { await api.widgetShortcut(); toast('Ярлык «S Tunnel, виджет» на рабочем столе'); } catch (e) { toast(cleanErr(e)); } },
      dns: S.dns ?? set0.dnsServer ?? '1.1.1.1', setDns: (e) => set({ dns: e.target.value }), saveDns: () => { if (S.dns === null || S.dns === set0.dnsServer) return; if (/^\d{1,3}(\.\d{1,3}){3}$/.test(S.dns.trim())) prefs({ dnsServer: S.dns.trim() }, true); else { toast('Нужен IP-адрес, например 1.1.1.1'); set({ dns: null }); } },
      version: u.version || '', updText: upd[0], updBtn: upd[1], updBusy: ['checking', 'downloading', 'installing'].includes(u.state), update: () => (u.state === 'available' ? api.updateDownload() : u.state === 'ready' ? api.updateInstall() : api.updateCheck()),
      protos: [['socks5', 'SOCKS5', 'Работают звонки и игры, если прокси пропускает UDP'], ['https', 'HTTPS', 'Канал до прокси зашифрован, звонки не работают'], ['http', 'HTTP', 'Без шифрования, звонки не работают']].map(([id, name, hint]) => ({ name, hint, on: f.proto === id, dot: dot(f.proto === id), pick: () => set({ form: { ...S.form, proto: id }, saved: false }) })),
      host: f.host, port: f.port, user: f.user, pass: S.form.pass || '', portBad, setHost: edit('host'), setPort: edit('port'), setUser: edit('user'), setPass: edit('pass'), passHint: set0.hasPassword ? 'сохранён' : '', passType: S.pass ? 'text' : 'password', passBtn: S.pass ? 'Скрыть' : 'Показать', showPass: () => set({ pass: !S.pass }),
      formText: S.done ? 'Сохранено' : S.saved ? '' : hostBad ? 'Укажите адрес прокси' : portBad ? 'Порт должен быть числом от 1 до 65535' : S.tunnel === 'on' ? 'Новый прокси заработает после повторного подключения' : '', formColor: S.done ? green : hostBad || portBad ? amber : soft, cantSave: S.saved || portBad || hostBad, save: saveProxy,
      logText: sub === 'log' ? S.log.join('\n') || 'Пока пусто' : '', emergency: () => api.openEmergency(), docs: () => api.openDocs(),
      reportText: S.report || 'Собираю…', noReport: !S.report, backLog: page('log'),
      openReport: async () => { set({ sub: 'report', report: '' }); try { set({ report: await api.reportMake() }); } catch (e) { set({ report: '' }); toast(cleanErr(e)); } },
      reportCopy: async () => { await api.reportCopy(); toast('Отчёт скопирован'); },
      reportSave: async () => { try { if (await api.reportSave()) toast('Отчёт сохранён'); } catch (e) { toast(cleanErr(e)); } },
    };
    document.body.classList.toggle('is-desk', desk);
    const logEl = $('log'), stick = !logEl || logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 40;
    render(scope);
    if (sub === 'log' && stick) { const l = $('log'); l.scrollTop = l.scrollHeight; }
    if (!globe) globe = new Globe($('globe'));
    globe.apps = S.programs.filter((p) => !p.direct).map((p) => p.name); globe.zooms = [(L.r0 || 0) * 0.85, (L.r0 || 0) * 2.7]; globe.tags = !mini; globe.clear = L.kind === 'strip'; globe.state.ping = sp && !S.spRun ? sp[2] : 0;
    globe.updateView({ guess: S.places.own ? '' : has('askPlace') ? 'Вы (место уточняю)' : 'Вы (примерно)', st: only ? 'off' : st, ai: place.ai, bi: place.bi, city: place.city, p: off || only ? 0 : bad ? 0.56 : conn ? [0.3, 0.64, 0.9][step] : 1, box: L.box, lit, tilt: L.tilt, up, upH: L.upH, py: L.py, ph: L.ph, planet: planet && !mini, busy: S.spRun });
    if (changed) { if (!planet) globe.jump(); globe.resize(); }
  }

  // ---------- события ----------
  addEventListener('resize', () => set({}));
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { if (S.planet) set({ planet: false }); else if (S.sub) set({ sub: '', form: {}, saved: true }); else if (S.tab !== 'home') set({ tab: 'home' }); return; }
    if (e.key === 'F11') { api.win('max'); return; }
    if (S.planet && globe) globe.key(e);
  });
  const askIp = async () => { const i = await api.proxyInfo().catch(() => ({})); if (S.tunnel === 'on') set({ ip: i.ip || '' }); };
  function takeState(d) {
    const was = S.tunnel;
    if (was !== d.state) set({ sure: 0 });
    set({ tunnel: d.state, lastError: d.lastError || '', leaks: d.leakResults || [], checkedAt: d.leakCheckedAt || 0, left: false, closed: d.closed !== false });
    if (d.state === 'on') askIp(); else set({ ip: '', sp: null });
    if (was !== d.state) loadApps();
  }
  api.onState(takeState);
  api.onHealth((health) => { const was = S.health; set({ health }); if (health.ok) { askIp(); if (globe && was && was.ok) globe.pulse(); } });
  api.onPhase((phase) => set({ phase })); api.onPlaces((places) => set({ places })); api.onPrograms((programs) => set({ programs })); api.onMax((max) => set({ max }));
  api.onBlocked((name) => { if (globe) globe.tryLeak(performance.now(), name); });
  api.onBypass((byp) => set({ byp })); api.onUpdate((upd) => set({ upd: { ...upd } })); api.onSettings(takeSettings); api.onToast(toast);
  api.onLog((line) => { S.log.push(line); if (S.log.length > 500) S.log.shift(); if (S.sub === 'log') set({}); });
  api.onShowTab((tab) => set({ tab: ['apps', 'check', 'bypass', 'settings'].includes(tab) ? tab : 'home', sub: '' }));
  api.onSpeed((p) => { if (S.spRun) set({ sp: [p.phase === 'download' ? p.value : p.download, p.phase === 'upload' ? p.value : 0, p.ping] }); });
  setInterval(() => { if (!document.hidden && S.tab === 'check') set({}); }, 5000);

  api.init().then(async (d) => {
    S.log = d.log.slice();
    set({ settings: d.settings, upd: { ...d.update }, places: d.places, programs: d.programs, phase: d.phase });
    takeState(d.status); set({ left: d.killSwitchLeft, holds: d.killSwitchHolds !== false });
    set({ health: await api.health().catch(() => null) });
    api.bypassStatus().then((byp) => set({ byp })).catch(() => {});
    if (!d.settings.host && d.settings.mode !== 'bypass') set({ tab: 'settings', sub: 'proxy' });
  });
})();
