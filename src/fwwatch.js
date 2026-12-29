'use strict';
// Сторож блокировки: раз в 3 секунды смотрит в реестр, на месте ли kill switch, и сразу его возвращает.
// Брандмауэр может выключить или сбросить антивирус, «чистильщик» или другая программа с правами
// администратора. Полная проверка защиты идёт раз в 30 секунд и занимает время — для этого слишком долго.
const { spawn } = require('child_process');

const KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy';
const EVERY = 3000;
const PROFILES = { domainprofile: 'Domain', standardprofile: 'Private', publicprofile: 'Public' };

/**
 * Разбор вывода reg query /s.
 * @param {string} text
 * @param {boolean} direct  есть программы «Мимо прокси»: чужие разрешающие правила должны быть выключены
 * @returns {{kind:'off'|'rules'|'foreign', reset?:boolean, detail:string}|null}  null — всё на месте
 */
function problem(text, direct) {
  const prof = {}; const ours = new Set(); let foreign = 0, key = '';
  for (const line of text.split(/\r?\n/)) {
    if (/^HKEY_/i.test(line)) {
      key = line.trim().split('\\').pop().toLowerCase();
      // RestrictedServices\AppIso\FirewallRules — правила изоляции самой Windows: их не выключить, и доступа мимо туннеля они не дают
      if (/\\RestrictedServices\\/i.test(line)) key = '';
      continue;
    }
    if (PROFILES[key]) {
      const m = line.match(/^\s+(EnableFirewall|DefaultOutboundAction)\s+REG_DWORD\s+0x([0-9a-f]+)/i);
      if (m) (prof[key] ||= {})[m[1].toLowerCase()] = parseInt(m[2], 16);
    } else if (key === 'firewallrules') {
      const i = line.indexOf('|'); if (i < 0) continue;
      const r = line.slice(i);
      if (!/\|Active=TRUE\|/i.test(r) || !/\|Dir=Out\|/i.test(r)) continue;
      if (/\|EmbedCtxt=STunnel\|/.test(r)) ours.add(/\|Action=Block\|/i.test(r) ? 'block' : 'allow');
      else if (/\|Action=Allow\|/i.test(r)) foreign++;
    }
  }
  const seen = Object.keys(PROFILES).filter((p) => prof[p]);
  if (!seen.length) return null; // вывод не разобрали — решает полная проверка
  const off = seen.filter((p) => prof[p].enablefirewall !== 1);
  if (off.length) return { kind: 'off', detail: 'брандмауэр Windows выключен' };
  if (seen.some((p) => prof[p].defaultoutboundaction !== 1)) return { kind: 'rules', reset: !ours.size, detail: ours.size ? 'исходящие соединения разрешены' : 'настройки брандмауэра сброшены' };
  if (!ours.has('allow') || (!direct && !ours.has('block'))) return { kind: 'rules', reset: !ours.size, detail: 'правила S Tunnel удалены' };
  if (direct && foreign) return { kind: 'foreign', detail: `появились чужие разрешающие правила (${foreign})` };
  return null;
}

function run(exe, args, ms = 5000) {
  return new Promise((resolve, reject) => {
    const p = spawn(exe, args, { windowsHide: true }); const out = [];
    const t = setTimeout(() => { p.kill(); reject(new Error(`${exe}: таймаут`)); }, ms);
    p.stdout.on('data', (d) => out.push(d));
    p.on('error', (e) => { clearTimeout(t); reject(e); });
    p.on('close', () => { clearTimeout(t); resolve(Buffer.concat(out).toString('latin1')); });
  });
}

class FirewallWatch {
  /** @param {{tunnel:object, onFix?:(detail:string)=>void}} o */
  constructor(o) {
    Object.assign(this, o);
    this.read = () => run('reg.exe', ['query', KEY, '/s']);
    this.turnOn = () => run('netsh.exe', ['advfirewall', 'set', 'allprofiles', 'state', 'on']);
    // после полного сброса: закрыть исходящие сразу, правила S Tunnel вернутся следом
    this.shut = () => run('netsh.exe', ['advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'blockinbound,blockoutbound']);
    this.slowUntil = 0;
    this.busy = false; this.fixes = []; this.told = 0;
  }

  start() { if (process.platform === 'win32') this.timer = setInterval(() => this.tick().catch(() => {}), EVERY); }

  async tick() {
    if (this.busy || Date.now() < this.slowUntil || !this.tunnel.guarded()) return false;
    this.busy = true;
    try {
      const { gen } = this.tunnel;
      const t0 = Date.now(), text = await this.read(), took = Date.now() - t0;
      this.slowUntil = took > 200 ? Date.now() + Math.min(5000, took * 10) : 0; // медленный или занятый компьютер не нагружаем
      const p = problem(text, !!this.tunnel.fwParams.direct);
      if (!p || gen !== this.tunnel.gen || !this.tunnel.guarded()) return false;
      // кто-то меняет брандмауэр снова и снова — чиним, но не чаще раза в 10 секунд; чужие правила — раз в минуту
      const now = Date.now(); this.fixes = this.fixes.filter((t) => now - t < 60000);
      const gap = p.kind === 'foreign' ? 60000 : this.fixes.length >= 3 ? 10000 : 0;
      if (gap && this.fixes.length && now - this.fixes[this.fixes.length - 1] < gap) return false;
      this.fixes.push(now);
      this.tunnel.log(`Блокировка нарушена: ${p.detail}. Возвращаю`);
      if (p.kind === 'off') await this.turnOn().catch(() => {}); // самое быстрое: правила обычно на месте
      if (p.reset) await this.shut().catch(() => {});
      const fixed = await this.tunnel.repairKillSwitch();
      if (fixed) this.tunnel.log(`Блокировка возвращена за ${((Date.now() - now) / 1000).toFixed(1)} с`);
      if (fixed && p.kind !== 'foreign' && now - this.told > 60000) { this.told = now; this.onFix?.(p.detail); }
      return !!fixed;
    } finally { this.busy = false; }
  }
}

module.exports = { FirewallWatch, problem };
