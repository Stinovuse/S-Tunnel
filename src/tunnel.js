'use strict';
// Управление туннелем: kill switch -> ядро sing-box -> проверка утечек -> сторож.
const { EventEmitter } = require('events');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const dns = require('dns');
const net = require('net');

const { buildConfig, supportsUdp } = require('./core-config');
const firewall = require('./firewall');
const { NetLock } = require('./wfp');
const leak = require('./leakcheck');
const session = require('./session');

// Таблица FakeIP («198.18.x.x = сайт»): переживает перезапуски ядра, удаляется при выходе из S Tunnel.
// Папка доступна только Администраторам и SYSTEM.
const FAKEIP_DB = path.join(process.env.ProgramData || 'C:\\ProgramData', 'STunnel', 'fakeip.db');

/** Полный путь через туннель: HTTP-запрос к 1.1.1.1 (по IP, без DNS). true — ответ пришёл. */
function probeTcp(ms = 6000) {
  return new Promise((resolve) => {
    const http = require('http');
    const req = http.get({ host: '1.1.1.1', port: 80, path: '/cdn-cgi/trace', agent: false, timeout: ms, headers: { Connection: 'close' } }, (res) => {
      res.resume(); resolve(true);
    });
    req.on('timeout', () => { req.destroy(); resolve(false); });
    req.on('error', () => resolve(false));
  });
}

/** Открывается ли порт прокси. Работает, только пока прямой выход не закрыт: потом к прокси пускают одно ядро. */
function reachProxy(host, port, ms = 4000) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port: Number(port) });
    const done = (ok) => { clearTimeout(t); s.destroy(); resolve(ok); };
    const t = setTimeout(() => done(false), ms);
    s.once('connect', () => done(true)); s.once('error', () => done(false));
  });
}

// Отпечатки реальных IP: сам адрес НЕ хранится — только SHA-256 с солью, по которым
// можно проверить «это ваш IP?», но нельзя узнать сам адрес. Нужны, чтобы проверки
// работали и после перезапуска S Tunnel при включённом kill switch (когда замерить нельзя).
const crypto = require('crypto');
class RealIpPrints {
  constructor(file) {
    this.file = file;
    try { this.data = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { this.data = null; }
    if (!this.data || typeof this.data.salt !== 'string' || !Array.isArray(this.data.prints)) {
      this.data = { salt: crypto.randomBytes(16).toString('hex'), prints: [] };
    }
  }
  hash(ip) { return crypto.createHash('sha256').update(this.data.salt + '|' + String(ip).toLowerCase()).digest('hex'); }
  add(ip) {
    if (!ip) return;
    const h = this.hash(ip);
    this.data.prints = [h, ...this.data.prints.filter((x) => x !== h)].slice(0, 20); // последние 20 адресов
    try { fs.writeFileSync(this.file, JSON.stringify(this.data)); } catch {}
  }
  has(ip) { return !!ip && this.data.prints.includes(this.hash(ip)); }
  get known() { return this.data.prints.length > 0; }
}

class Tunnel extends EventEmitter {
  constructor({ corePath, workDir }) {
    super();
    this.beforeRestore = null; // async-хук перед снятием kill switch (защита программ)
    this.afterConnect = null;  // async-хук после подключения (часовой пояс прокси)
    this.beforeCore = null;    // async-хук одновременно с kill switch (часовой пояс из кэша)
    this.afterRestore = null;  // async-хук после отключения (вернуть часовой пояс)
    this.extraChecks = null;   // async () => [{name, ok, detail}] — доп. пункты проверки утечек
    this.corePath = corePath;
    this.workDir = workDir;
    this.proc = null;
    this.state = 'off'; // off | connecting | on | broken | error
    this.stopping = false;
    this.lock = new NetLock((l) => this.log(l)); // второй замок, не зависит от брандмауэра Windows
    this.restarts = 0;
    this.deadTries = 0;   // сколько раз подряд не ответил прокси
    this.closed = false;  // после ошибки: закрыт ли прямой выход в интернет
    this.reach = reachProxy; this.probe = probeTcp; // подменяются в тестах
    this.real = {};
    this.settings = null;
    this.gen = 0; // поколение подключения: старые автоперезапуски не мешают новым
    this.lastError = '';
    this.leakResults = [];
    fs.mkdirSync(workDir, { recursive: true });
    this.cfgPath = path.join(workDir, 'config.json');
    this.prints = new RealIpPrints(path.join(workDir, '..', 'real-ip-prints.json'));
    this.wipeConfig(); // остаток после аварийного завершения
  }

  /** Конфиг с паролем лежит на диске только на время запуска ядра. */
  wipeConfig() {
    try { if (fs.existsSync(this.cfgPath)) { fs.writeFileSync(this.cfgPath, ''); fs.unlinkSync(this.cfgPath); } } catch {}
  }

  setState(state, extra = {}) {
    this.state = state;
    Object.assign(this, extra);
    this.emit('state', this.snapshot());
  }

  snapshot() {
    return {
      state: this.state,
      lastError: this.lastError,
      leakResults: this.leakResults,
      leakCheckedAt: this.leakCheckedAt || 0,
      closed: this.closed,
      tries: this.deadTries,
    };
  }

  log(line) { this.emit('log', line); }

  /** Этап подключения: 0 — закрываю прямой выход, 1 — поднимаю туннель, 2 — проверяю. */
  setPhase(n) { this.phase = n; this.emit('phase', n); }

  /** Программы, у которых сейчас открыты соединения в туннеле: [{path, direct}]. Адреса сайтов не читаются. */
  async programs() {
    const out = new Map();
    for (const c of await this.connections()) {
      const p = String((c.metadata && c.metadata.processPath) || '').replace(/ \([^()\\/]*\)$/, ''); // «…\app.exe (имя пользователя)»
      if (p) out.set(p.toLowerCase(), { path: p, direct: (c.chains || []).includes('direct') });
    }
    return [...out.values()];
  }

  /** Сколько байт пришло по каждому TCP-соединению через прокси: [{id, down}]. */
  async flows() {
    return (await this.connections())
      .filter((c) => c.metadata?.network === 'tcp' && !(c.chains || []).includes('direct'))
      .map((c) => ({ id: c.id, down: Number(c.download) || 0 }));
  }

  /** Открытые соединения по данным ядра. */
  async connections() {
    if (this.state !== 'on' || !this.api) return [];
    const r = await fetch(`http://127.0.0.1:${this.api.port}/connections`, { headers: { Authorization: `Bearer ${this.api.secret}` }, signal: AbortSignal.timeout(3000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return (await r.json()).connections || [];
  }

  /**
   * Пропускает ли прокси в интернет: ядро само открывает через него страницу, без участия Windows и адаптера.
   * true/false, null — узнать не удалось.
   */
  async proxyAnswers(ms = 5000) {
    if (!this.api) return null;
    // только https: адреса http:// ядро молча заменяет своим
    const ask = async (url) => {
      const r = await fetch(`http://127.0.0.1:${this.api.port}/proxies/proxy/delay?timeout=${ms}&url=${encodeURIComponent(url)}`, { headers: { Authorization: `Bearer ${this.api.secret}` }, signal: AbortSignal.timeout(ms + 1500) });
      if (r.ok) return true;
      throw new Error(`HTTP ${r.status}`);
    };
    try { return await Promise.any(['https://1.1.1.1/cdn-cgi/trace', 'https://www.gstatic.com/generate_204'].map(ask)); }
    catch (e) { return (e.errors || []).every((x) => /^HTTP 50[34]$/.test(x.message)) ? false : null; }
  }

  async resolveProxy(s) {
    if (net.isIP(s.host)) return s.host;
    try {
      const r = await Promise.race([
        dns.promises.lookup(s.host, { family: 4 }),
        new Promise((_, rej) => setTimeout(() => rej(new Error('таймаут DNS')), 6000)),
      ]);
      // служебный адрес FakeIP (из кэша DNS Windows при переподключении) — это не настоящий IP прокси
      if (/^198\.(18|19)\./.test(r.address)) throw new Error('получен служебный адрес FakeIP');
      return r.address;
    } catch (e) {
      // Если kill switch уже активен (например, после сбоя), DNS заблокирован — берём кэш
      if (s.cachedIp && net.isIP(s.cachedIp)) { this.log(`Не удалось разрешить ${s.host} (${e.message}), использую сохранённый IP ${s.cachedIp}`); return s.cachedIp; }
      throw new Error(`Не удалось получить IP прокси ${s.host}: ${e.message}`);
    }
  }

  /** @param {{force?:boolean}} [opts]  force: переподключиться при уже включённом туннеле (kill switch не снимается) */
  connect(settings, opts = {}) {
    if (this.state === 'connecting' || this._disconnecting) return Promise.resolve();
    if (this.state === 'on' && !opts.force) return Promise.resolve();
    // отключение ждёт, пока начатое подключение остановится: иначе оно могло бы включить
    // kill switch или ядро уже после отключения
    this._connecting = this._connect(settings).finally(() => { this._connecting = null; });
    return this._connecting;
  }

  async _connect(settings) {
    session.end();
    this.gen += 1;
    this.killCore();
    this.settings = settings;
    this.stopping = false;
    this.restarts = 0;
    this.leakResults = [];
    this.lastError = '';
    let gen = this.gen;
    const alive = () => { if (this.gen !== gen) throw Object.assign(new Error('подключение отменено'), { cancelled: true }); };
    this.setState('connecting');
    this.setPhase(0);
    const t0 = Date.now();
    // замер каждого шага — в журнал, чтобы было видно, что тормозит
    const times = [];
    const step = async (name, p) => { const t = Date.now(); try { return await p; } finally { times.push(`${name} ${((Date.now() - t) / 1000).toFixed(1)}`); } };
    try {
      if (!fs.existsSync(this.corePath)) throw new Error(`Не найдено ядро: ${this.corePath}`);
      const [proxyIp, ksActive] = await step('адрес прокси', Promise.all([this.resolveProxy(settings), firewall.isActive()]));
      alive();
      this.emit('resolved', proxyIp);

      let reached = null; // порт прокси: true, false или null, если проверить нельзя
      // Запоминаем реальный IP до подключения (только чтобы сравнить в проверках; не показывается и никуда не отправляется)
      if (!ksActive) {
        const [r4, , r] = await step('замер вашего IP', Promise.allSettled([leak.ownIPv4(5000), this.whileOpen ? this.whileOpen() : null, this.reach(proxyIp, settings.port)]));
        reached = r.value === true;
        this.real = {
          realIPv4: r4.status === 'fulfilled' ? r4.value : undefined,
          realIPv6: leak.ownIPv6()[0],
        };
        this.prints.add(this.real.realIPv4);
        for (const ip of leak.ownIPv6()) this.prints.add(ip);
      }

      alive();
      this.emit('closing'); // дальше прямых запросов быть не должно
      session.begin(); // с этого момента запросы проверок принадлежат этому подключению
      this.log('Включаю kill switch (Windows Firewall)…');
      // правила брандмауэра и очистка старых адресов туннеля — одновременно
      const cleanup = firewall.cleanupTunAddresses();
      // Стек mixed (TCP — стеком Windows) быстрее; если на этом компьютере он не работает — откат на gVisor ниже
      let stack = settings.fastStack !== false ? 'mixed' : 'gvisor';
      this.fwParams = { corePath: this.corePath, proxyIp, proxyPort: settings.port, allowLan: settings.allowLan, udp: supportsUdp(settings.protocol), direct: (settings.excludedApps || []).length > 0, systemStack: stack === 'mixed' };
      const locked = this.lock.on({ corePath: this.corePath, allowLan: !!settings.allowLan }); // встаёт в фоне, параллельно с остальным
      // Kill switch и (если есть в кэше) часовой пояс прокси — одновременно
      const [ksOut] = await Promise.all([
        step('kill switch', firewall.enable(this.fwParams)),
        this.beforeCore ? step('часовой пояс из кэша', this.beforeCore(settings).catch((e) => this.log(`Часовой пояс: ${e.message}`))) : null,
      ]);
      const ksLine = String(ksOut || '').split(/\r?\n/).filter(Boolean).pop() || '';
      if (ksLine.startsWith('ok: ')) this.log(`Kill switch: ${ksLine.slice(4)}`);

      alive();
      // Прямой выход уже закрыт, поэтому здесь можно остановиться: ваш IP не откроется
      if (reached === false) throw Object.assign(new Error('прокси не отвечает'), { dead: true });
      this.setPhase(1);

      const api = await freePort().then((port) => ({ port, secret: crypto.randomBytes(24).toString('hex') })).catch(() => null);
      this.api = api; // список программ в туннеле: только с этого компьютера и только с паролем
      const makeCfg = (st) => JSON.stringify(buildConfig({
        proxyIp, port: settings.port, protocol: settings.protocol, sni: net.isIP(settings.host) ? '' : settings.host,
        username: settings.username, password: settings.password,
        allowLan: settings.allowLan, dnsServer: settings.dnsServer, excluded: settings.excludedApps || [],
        fakeIp: settings.fakeIp !== false, cacheFile: FAKEIP_DB, stack: st, api,
      }), null, 2);
      this.cfgJson = makeCfg(stack); // только в памяти

      await step('очистка адаптера', cleanup);
      alive();
      await step('запуск ядра', this.spawnCore());
      alive();
      this.setPhase(2);
      this.proxyIp = proxyIp;
      // Сброс старых соединений и часовой пояс прокси — одновременно, ДО статуса «включено»:
      // приложения «Только через S Tunnel» получат сеть, только когда монитор проверит ВСЕ пункты
      const answers = this.proxyAnswers();
      const [, , opened] = await Promise.all([
        step('сброс старых соединений', this.resetOldConnections()),
        this.afterConnect ? step('часовой пояс', this.afterConnect().catch((e) => this.log(`После подключения: ${e.message}`))) : null,
        step('проверка стека', this.probe()),
        step('второй замок', Promise.race([locked, new Promise((r) => setTimeout(r, 9000).unref())])),
      ]);
      alive();
      // Через туннель не открылось ничего: виноват прокси или быстрый стек? Прокси ядро проверяет само
      if (!opened && (await answers) === false) {
        alive();
        throw reached ? new Error('прокси есть, но в интернет не пускает. Проверьте логин и пароль') : Object.assign(new Error('прокси не отвечает'), { dead: true });
      }
      alive();
      if (!opened && stack === 'mixed') {
        // Стек mixed не пропустил соединение — пробуем совместимый gVisor
        this.log('Быстрый сетевой стек (mixed) не пропускает соединения — переключаюсь на совместимый (gVisor)…');
        stack = 'gvisor';
        this.gen += 1; // старое ядро останавливаем намеренно — это не сбой
        gen = this.gen;
        const old = this.proc;
        const exited = old ? new Promise((r) => { old.once('exit', r); setTimeout(r, 5000); }) : null;
        this.killCore();
        await exited; // адаптер освобождается только после выхода старого ядра
        alive();
        this.cfgJson = makeCfg(stack);
        await step('ядро (gVisor)', this.startCore());
        if (await this.probe()) {
          this.log('С gVisor соединения проходят — быстрый стек на этом компьютере выключен (можно включить снова в Настройках).');
          this.emit('stack-fallback');
        } else {
          this.log('Соединения не проходят и с gVisor — похоже, не отвечает сам прокси.');
        }
      }
      alive();
      this.stack = stack;
      this.connectedAt = Date.now();
      this.deadTries = 0;
      this.log(`Туннель поднят за ${((Date.now() - t0) / 1000).toFixed(1)} с (${times.join(' с, ')} с), проверяю защиту…`);
      this.setState('on');
    } catch (e) {
      if (e.cancelled || this.gen !== gen) { this.log('Подключение отменено'); return; }
      this.log(`Ошибка: ${e.message}`);
      this.gen += 1; gen = this.gen; // ядро останавливаем сами: это не сбой, перезапускать его не нужно
      this.killCore();
      // kill switch оставляем включённым: лучше без интернета, чем с утечкой
      const closed = (await firewall.killSwitchStatus(this.fwParams?.direct).catch(() => ({ closed: false }))).closed; // смотрим сами правила, а не запись о них
      if (this.gen !== gen) return;
      if (e.dead) this.deadTries += 1;
      this.setState('error', { lastError: e.dead ? `${e.message}, пробую снова` : e.message, closed });
      // Прокси может вернуться, а сеть — появиться: повторяем сами, пока подключение не отменили
      if (e.dead) {
        this.log(`Попробую снова через ${Math.min(60, 10 * this.deadTries)} с. Интернет ${closed ? 'закрыт, утечки нет' : 'открыт без прокси'}`);
        setTimeout(() => { if (this.gen === gen && this.state === 'error') this.emit('retry'); }, Math.min(60, 10 * this.deadTries) * 1000).unref();
      }
    }
  }

  async startCore() {
    await firewall.cleanupTunAddresses();
    return this.spawnCore();
  }

  spawnCore() {
    return new Promise((resolve, reject) => {
      this.log('Запускаю ядро sing-box…');
      fs.writeFileSync(this.cfgPath, this.cfgJson, { mode: 0o600 });
      const p = spawn(this.corePath, ['run', '-c', this.cfgPath, '-D', this.workDir],
        { windowsHide: true, cwd: path.dirname(this.corePath) });
      this.proc = p;
      const myGen = this.gen;
      let started = false;
      let fatal = '';
      const timer = setTimeout(() => {
        if (!started) { reject(new Error('Ядро не запустилось за 20 секунд')); this.killCore(); }
      }, 20000);
      const onData = (d) => {
        for (const line of String(d).split(/\r?\n/)) {
          if (!line.trim()) continue;
          // не показываем пароль, если он вдруг попадёт в лог
          const clean = line.replace(/\x1b\[[0-9;]*m/g, '');
          const safe = this.settings?.password ? clean.split(this.settings.password).join('***') : clean;
          // Записи ядра о каждом соединении и DNS-запросе (INFO/DEBUG) в журнал не пишем —
          // они за минуты вытесняли из него всё важное. Остаются запуск ядра, WARN, ERROR, FATAL.
          const noisy = /\b(INFO|DEBUG|TRACE)\b/.test(safe) && !/sing-box started|started at|default interface/.test(safe);
          if (!noisy) this.log(safe.replace(/^[+-]\d{4} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d /, ''));
          if (/FATAL/.test(safe)) fatal = safe.replace(/^.*FATAL\S*\s*(\[\d+\]\s*)?/, '');
          if (!started && /sing-box started/i.test(line)) { started = true; clearTimeout(timer); this.wipeConfig(); resolve(); }
        }
      };
      // Потоки читаем постоянно, иначе переполненный буфер подвесит ядро
      p.stdout.on('data', onData);
      p.stderr.on('data', onData);
      p.on('error', (e) => { clearTimeout(timer); this.wipeConfig(); if (!started) reject(e); });
      p.on('exit', (code) => {
        clearTimeout(timer);
        this.wipeConfig();
        if (this.proc === p) this.proc = null;
        if (!started) { reject(new Error(explainFatal(fatal) || `Ядро завершилось с кодом ${code} — смотрите журнал`)); return; }
        if (!this.stopping && myGen === this.gen) this.onCrash(code);
      });
    });
  }

  async onCrash(code) {
    const gen = this.gen;
    this.log(`Ядро неожиданно остановилось (код ${code}). Интернет заблокирован kill switch'ем — утечки нет.`);
    this.setState('broken', { lastError: `Ядро остановилось (код ${code})` });
    // сбои с большими перерывами не складываются
    if (Date.now() - (this.crashedAt || 0) > 5 * 60000) this.restarts = 0;
    this.crashedAt = Date.now();
    this.restarts += 1;
    await new Promise((r) => setTimeout(r, Math.min(60, 3 * this.restarts) * 1000));
    if (this.stopping || gen !== this.gen) return;
    try {
      await this.startCore();
      this.setState('on', { lastError: '' });
      this.log('Туннель восстановлен.');
    } catch (e) {
      this.log(`Перезапуск не удался: ${e.message}`);
      this.onCrash(-1);
    }
  }

  killCore() {
    if (this.proc) { try { this.proc.kill(); } catch {} this.proc = null; }
  }

  /** Восстановить правила kill switch (если их кто-то изменил или выключил брандмауэр). */
  async repairKillSwitch() {
    if (!this.guarded()) return false;
    await firewall.enable(this.fwParams);
    return true;
  }

  /** Прямой выход сейчас должен быть закрыт: туннель включён, оборвался или не смог подключиться. */
  guarded() {
    return !!this.fwParams && !this.stopping && (this.state === 'on' || this.state === 'broken' || (this.state === 'error' && this.closed));
  }

  /** Закрыть соединения, открытые до туннеля (они шли бы мимо него с реальным IP). */
  async resetOldConnections() {
    try {
      const phys = leak.physicalAddresses().map((a) => a.address);
      const n = await firewall.resetDirectConnections({ phys, proxyIp: this.proxyIp, allowLan: this.settings.allowLan });
      if (n) this.log(`Сброшено соединений, открытых до подключения: ${n}. Программы переподключатся уже через туннель.`);
    } catch (e) { this.log(`Не удалось сбросить старые соединения: ${e.message}`); }
  }

  /**
   * Полная проверка всех пунктов. quiet: писать в журнал только изменения
   * (её каждые 30 секунд запускает монитор src/health.js).
   */
  async runLeakTest({ quiet = false, publish = true } = {}) {
    if (!quiet) this.log('Проверяю утечки…');
    const gen = this.gen;
    const stale = () => gen !== this.gen || this.state !== 'on';
    const results = await leak.runAll(this.real, {
      isRealIp: (ip) => this.prints.has(ip),
      realKnown: this.prints.known,
      udpExpected: supportsUdp(this.settings?.protocol),
      proxyIp: this.proxyIp,
      allowLan: this.settings?.allowLan,
    });
    if (this.extraChecks) {
      try { results.push(...(await this.extraChecks())); } catch {}
    }
    // Пока шла проверка, туннель отключили или переподключили — результат устарел, не пишем и не используем
    if (stale()) return null;
    const prev = new Map((this.leakResults || []).map((r) => [r.name, r]));
    for (const r of results) {
      const old = prev.get(r.name);
      if (!quiet || !old || old.ok !== r.ok) this.log(`${r.ok ? '✔' : '✖'} ${r.name}: ${r.detail}`);
    }
    if (publish) {
      this.leakResults = results;
      this.leakCheckedAt = Date.now();
      this.emit('state', this.snapshot());
    }
    return results;
  }

  /** Остановить ядро, но оставить kill switch (используется при установке обновления). */
  suspend() {
    session.end();
    this.stopping = true;
    this.gen += 1;
    this.killCore();
  }

  /** Полное отключение: ядро стоп + восстановление правил брандмауэра. */
  disconnect() {
    // Повторный вызов (двойной клик, трей + кнопка) ждёт уже идущее отключение
    if (!this._disconnecting) {
      this._disconnecting = this._disconnect().finally(() => { this._disconnecting = null; });
    }
    return this._disconnecting;
  }

  async _disconnect() {
    session.end(); // сначала обрываем запросы этого подключения, потом снимаем kill switch
    this.cfgJson = '';
    this.deadTries = 0;
    this.stopping = true;
    this.gen += 1;
    this.killCore();
    if (this._connecting) await this._connecting.catch(() => {});
    this.killCore();
    if (this.beforeRestore) {
      try { await this.beforeRestore(); } catch (e) { this.log(`Защита программ: ${e.message}`); }
    }
    await this.lock.off();
    this.log('Восстанавливаю исходные правила брандмауэра…');
    try { await firewall.disable(); } catch (e) { this.log(`Ошибка восстановления: ${e.message}`); throw e; }
    // Программы могли запомнить служебные адреса FakeIP (198.18.x.x) — сбрасываем кэш DNS Windows
    require('child_process').execFile('ipconfig.exe', ['/flushdns'], { windowsHide: true }, () => {});
    this.leakResults = [];
    if (this.afterRestore) {
      try { await this.afterRestore(); } catch (e) { this.log(`После отключения: ${e.message}`); }
    }
    this.setState('off', { lastError: '' });
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  });
}

function explainFatal(f) {
  if (!f) return '';
  if (/already exists/i.test(f)) return `Адрес виртуального адаптера занят другой программой (VPN/прокси-клиент). Закройте её и подключитесь снова. (${f})`;
  if (/access is denied|permission/i.test(f)) return `Нет прав администратора для создания адаптера. (${f})`;
  return `Ядро не запустилось: ${f}`;
}

module.exports = { Tunnel, FAKEIP_DB };
