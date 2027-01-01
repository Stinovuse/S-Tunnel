'use strict';
// Постоянный контроль соединения, пока туннель включён: каждые 30 секунд — ВСЕ пункты
// «Проверки утечек» (внешний IPv4/прокси, IPv6, DNS, UDP, обход туннеля по каждому адаптеру,
// старые соединения, часовой пояс). Что можно — исправляется само (часовой пояс, старые
// соединения), затем пункт перепроверяется; разовые сбои отсекаются повторной проверкой.
// Результат пишется в C:\ProgramData\STunnel\health.json (каждые 15 с — «пульс»).
// Фоновая защита (guard.ps1, SYSTEM) читает его: если есть проблема ИЛИ файл не обновлялся
// больше минуты (S Tunnel завис/закрыт), приложения «Только через S Tunnel» полностью
// отключаются от интернета и закрываются, пока всё не станет нормально.
const { EventEmitter } = require('events');
const fs = require('fs');
const path = require('path');
const leak = require('./leakcheck');

const STATE_DIR = path.join(process.env.ProgramData || 'C:\\ProgramData', 'STunnel');
const HEALTH_FILE = path.join(STATE_DIR, 'health.json');
const HEARTBEAT_MS = 15 * 1000;
const CHECK_MS = 30 * 1000;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

class HealthMonitor extends EventEmitter {
  /**
   * @param {object} o
   * @param {import('./tunnel').Tunnel} o.tunnel
   * @param {() => object} o.getSettings
   * @param {() => ({win?:string, error?:string}|null)} o.getTz       ожидаемый пояс прокси
   * @param {(reason:string) => Promise<void>} o.reapplyTz              поставить пояс прокси заново
   */
  constructor(o) {
    super();
    Object.assign(this, o);
    this.problems = ['проверка ещё не выполнялась'];
    this.verified = false;   // все проверки прошли хотя бы раз после подключения
    this.lastIp = '';
    this.lastCheck = 0;
    this.pending = false;    // туннель включён, первая проверка ещё идёт
    this.running = false;
    this.timer = null;
    this.stalled = false;    // прокси завис (src/stall.js): только для показа, на ok и health.json не влияет
    // любое изменение состояния туннеля: не «on» -> сразу «не в порядке»
    this.tunnel.on('state', (st) => {
      if (st.state === 'on' && !this.verified && !this.running) {
        this.pending = true;
        this.emit('change', { ok: false, problems: this.problems, notify: false });
        this.check();
        return;
      }
      if (st.state !== 'on') {
        this.verified = false;
        this.pending = false;
        const why = { off: 'туннель выключен', connecting: 'идёт подключение', broken: 'туннель оборвался', error: st.lastError || 'ошибка туннеля' }[st.state] || st.state;
        this.set([why], st.state === 'broken' || (st.state === 'error' && !(st.tries > 1))); // о повторных попытках не напоминаем
      }
    });
  }

  start() {
    this.write();
    this.timer = setInterval(() => this.tick(), HEARTBEAT_MS);
  }

  async tick() {
    this.write(); // пульс — даже пока идёт длинная проверка
    if (this.tunnel.state === 'on' && Date.now() - this.lastCheck >= CHECK_MS - 1000) await this.check();
  }

  /** Полная проверка всех пунктов. Вызывается по таймеру, сразу после подключения и по кнопке. */
  async check() {
    if (this.running || this.tunnel.state !== 'on') return this.problems;
    this.running = true;
    try {
      let results = await this.tunnel.runLeakTest({ quiet: true, publish: false });
      if (!results || this.tunnel.state !== 'on') return this.problems;

      let bad = results.filter((r) => !r.ok);
      if (bad.length) {
        // Автоисправление того, что можно исправить, и повторная проверка через 3 с
        if (bad.some((r) => r.key === 'oldconn')) await this.tunnel.resetOldConnections().catch(() => {});
        if (bad.some((r) => r.key === 'tz')) await this.reapplyTz('часовой пояс сбился').catch(() => {});
        if (bad.some((r) => r.key === 'killswitch')) await this.tunnel.repairKillSwitch().catch(() => {});
        if (bad.some((r) => r.key === 'guard') && this.repairGuard) await this.repairGuard().catch(() => {});
        // DNS: Windows запоминает неудачные ответы на минуты — очищаем кэш перед повтором
        if (bad.some((r) => r.key === 'dns')) await require('./firewall').runPsFree('Clear-DnsClientCache', 20000).catch(() => {});
        await wait(3000);
        if (this.tunnel.state !== 'on') return this.problems;
        results = await this.tunnel.runLeakTest({ quiet: true, publish: false });
        if (!results || this.tunnel.state !== 'on') return this.problems;
        bad = results.filter((r) => !r.ok);
      }

      // Сменился IP прокси (ротация) — пояс мог стать другим
      const ip = results.find((r) => r.key === 'ipv4' && r.ok)?.value;
      if (ip && this.lastIp && ip !== this.lastIp && this.getSettings().syncTimezone) {
        this.tunnel.log(`IP прокси сменился: ${this.lastIp} → ${ip} — обновляю часовой пояс`);
        await this.reapplyTz('IP прокси сменился').catch(() => {});
      }
      if (ip) this.lastIp = ip;

      // показываем в окне последнюю проверку
      this.tunnel.leakResults = results;
      this.tunnel.leakCheckedAt = Date.now();
      this.tunnel.emit('state', this.tunnel.snapshot());

      this.lastCheck = Date.now();
      const wasPending = this.pending;
      if (wasPending && this.tunnel.connectedAt) {
        this.tunnel.log(`Первая проверка защиты: ${((Date.now() - this.tunnel.connectedAt) / 1000).toFixed(1)} с${bad.length ? ' (с повтором после автоисправления)' : ''}`);
      }
      this.pending = false;
      this.set(bad.map((r) => `${r.name}: ${r.detail}`), true);
      if (wasPending && !bad.length) this.emit('change', { ok: true, problems: [], notify: false });
      if (!bad.length) this.verified = true;
      return this.problems;
    } catch (e) {
      this.set([`Проверка не выполнилась: ${e.message}`], true);
      return this.problems;
    } finally {
      this.running = false;
    }
  }

  set(problems, notify) {
    const before = this.problems.join('|');
    this.problems = problems;
    this.write();
    if (before !== problems.join('|')) this.emit('change', { ok: !problems.length, problems, notify });
  }

  write() {
    if (process.platform !== 'win32') return;
    const ok = this.tunnel.state === 'on' && this.problems.length === 0;
    try {
      fs.mkdirSync(STATE_DIR, { recursive: true });
      fs.writeFileSync(HEALTH_FILE, JSON.stringify({ ok, problems: this.problems, at: Date.now() }));
    } catch { /* фоновая защита сочтёт файл устаревшим и отключит приложения — безопасно */ }
  }

  snapshot() {
    return { ok: this.tunnel.state === 'on' && !this.problems.length && !this.pending, pending: this.pending, problems: this.problems, stalled: this.stalled };
  }
}

module.exports = { HealthMonitor, HEALTH_FILE };
