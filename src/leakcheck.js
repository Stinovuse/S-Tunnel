'use strict';
// Проверки утечек. Запускаются после подключения и по кнопке.
const os = require('os');
const net = require('net');
const dgram = require('dgram');
const dns = require('dns');
const { TUN_V4, TUN_V6 } = require('./core-config');
const session = require('./session');
// DNS-сервер, который Windows видит на адаптере туннеля (следующий адрес после TUN_V4)
const TUN_DNS = TUN_V4.replace(/\.(\d+)$/, (m, d) => `.${+d + 1}`);

async function getText(url, ms = 8000) {
  const r = await fetch(url, { signal: session.signal(ms), cache: 'no-store' });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return (await r.text()).trim();
}

/** Есть ли на компьютере глобальный IPv6 (не link-local и не ULA туннеля). Нет — и проверять нечего. */
function hasGlobalIPv6() {
  return ownIPv6().length > 0; // 2000::/3 — глобальные адреса
}

const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const IPV6_RE = /^[0-9a-f:]+$/i;

/** Cloudflare trace по IP-адресу: не зависит от DNS, отвечает «ip=<адрес, с которого пришёл запрос>». */
async function cfTrace(host, ms) {
  const t = await getText(`https://${host}/cdn-cgi/trace`, ms);
  const m = /^ip=(.+)$/m.exec(t);
  if (!m) throw new Error('нет ip в ответе');
  return m[1].trim();
}

/**
 * Внешний IPv4 — несколько независимых источников одновременно, берётся первый ответ.
 * Ошибка только если не ответил НИ ОДИН (значит, нет выхода в интернет через прокси).
 */
async function publicIPv4(ms = 6000) {
  const check = (p) => p.then((ip) => { if (!IPV4_RE.test(ip)) throw new Error('не IPv4'); return ip; });
  try {
    return await Promise.any([
      check(cfTrace('1.1.1.1', ms)),          // без DNS
      check(cfTrace('1.0.0.1', ms)),          // без DNS, второй адрес
      check(getText('https://api.ipify.org', ms)),
      check(getText('https://ipv4.icanhazip.com', ms)),
    ]);
  } catch (e) {
    throw new Error((e.errors && e.errors[0] && e.errors[0].message) || e.message);
  }
}

/**
 * Ваш настоящий IPv4 — до включения туннеля, только чтобы потом сравнить с ним. Сервисы нарочно не те,
 * что отвечают через прокси: иначе один и тот же сервис видел бы оба адреса и мог бы их связать.
 */
async function ownIPv4(ms = 5000) {
  const check = (p) => p.then((ip) => { if (!IPV4_RE.test(ip)) throw new Error('не IPv4'); return ip; });
  return Promise.any(OWN_IP_URLS.map((u) => check(getText(u, ms))));
}
const OWN_IP_URLS = ['https://ipinfo.io/ip', 'https://checkip.amazonaws.com/'];

/** Ваши IPv6 — без запросов в сеть: IPv6 не прячется за роутером, поэтому адреса есть на самом компьютере. */
function ownIPv6() {
  return Object.values(os.networkInterfaces()).flat()
    .filter((a) => a && a.family === 'IPv6' && !a.internal && /^[23]/.test(a.address)).map((a) => a.address);
}
/** Один ли это участок сети (/64): Windows время от времени меняет вторую половину адреса. */
function sameNet6(a, b) {
  const full = (ip) => {
    const [l, r] = ip.toLowerCase().split('::').map((x) => (x ? x.split(':') : []));
    const all = r ? [...l, ...Array(Math.max(0, 8 - l.length - r.length)).fill('0'), ...r] : l;
    return all.slice(0, 4).map((x) => parseInt(x, 16)).join(':');
  };
  return a.includes(':') && b.includes(':') && full(a) === full(b);
}

/**
 * Внешний IPv6 — запрос по IPv6-адресу напрямую (без DNS: DNS туннеля отдаёт только IPv4,
 * поэтому проверка по имени сайта не увидела бы утечку IPv6).
 */
async function publicIPv6(ms = 3000) {
  if (!hasGlobalIPv6()) throw new Error('IPv6 нет');
  const ip = await cfTrace('[2606:4700:4700::1111]', ms);
  if (!IPV6_RE.test(ip) || !ip.includes(':')) throw new Error('не IPv6');
  return ip;
}

/** Адреса физических адаптеров (всё, кроме loopback, link-local и самого TUN). */
function physicalAddresses() {
  const res = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const a of list || []) {
      if (a.internal) continue;
      if (a.address === TUN_V4 || a.address === TUN_V6) continue;
      if (a.family === 'IPv6' && a.address.toLowerCase().startsWith('fe80')) continue;
      if (a.address.startsWith('169.254.')) continue;
      res.push({ iface: name, address: a.address, family: a.family, cidr: a.cidr });
    }
  }
  return res;
}

function ip4ToInt(ip) { return ip.split('.').reduce((n, o) => ((n << 8) | (+o & 255)) >>> 0, 0); }
function inCidr4(ip, cidr) {
  if (!cidr || !IPV4_RE.test(ip)) return false;
  const [base, bits] = cidr.split('/');
  const mask = +bits === 0 ? 0 : (~0 << (32 - +bits)) >>> 0;
  return (ip4ToInt(ip) & mask) === (ip4ToInt(base) & mask);
}

/** DNS-серверы Windows, находящиеся в локальной сети (роутер и т.п.), с адресом адаптера для них. */
function lanDnsServers(phys) {
  let servers = [];
  try { servers = dns.getServers(); } catch {}
  const out = [];
  for (const srv of servers) {
    const ip = srv.replace(/^\[|\](:\d+)?$/g, '').replace(/:\d+$/, '');
    if (!IPV4_RE.test(ip) || ip === TUN_DNS || ip.startsWith('127.')) continue;
    const via = phys.find((a) => a.family === 'IPv4' && inCidr4(ip, a.cidr));
    if (via && !out.some((o) => o.server === ip)) out.push({ server: ip, via });
  }
  return out;
}

/** Пытаемся выйти в интернет напрямую с адреса физического адаптера. Должно НЕ получиться. */
function tryDirectTcp(localAddress, family) {
  const host = family === 'IPv6' ? '2606:4700:4700::1111' : '1.1.1.1';
  return new Promise((resolve) => {
    const s = net.connect({ host, port: 443, localAddress, family: family === 'IPv6' ? 6 : 4 });
    const done = (leaked) => { s.destroy(); resolve(leaked); };
    s.setTimeout(2000, () => done(false)); // нормальное соединение устанавливается быстрее
    s.on('connect', () => done(true));
    s.on('error', () => done(false));
  });
}

function tryDirectUdpDns(localAddress, server = '1.1.1.1') {
  // Простой DNS-запрос A example.com на server:53 с физического адреса
  const query = Buffer.from('abcd01000001000000000000076578616d706c6503636f6d0000010001', 'hex');
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    let finished = false;
    const done = (leaked) => { if (finished) return; finished = true; try { sock.close(); } catch {} resolve(leaked); };
    sock.on('error', () => done(false));
    sock.on('message', () => done(true));
    sock.bind(0, localAddress, () => {
      sock.send(query, 53, server, (e) => { if (e) done(false); });
    });
    setTimeout(() => done(false), 2000);
  });
}

/**
 * STUN Binding Request (RFC 5389): сервер отвечает, с какого IP:порта пришёл UDP-пакет.
 * Через SOCKS5 это должен быть IP прокси; через HTTP(S) запрос не должен пройти вовсе.
 */
function stunMappedIp(host, port, ms = 4000) {
  return new Promise((resolve, reject) => {
    const tid = require('crypto').randomBytes(12);
    const req = Buffer.concat([Buffer.from([0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]), tid]);
    const sock = dgram.createSocket('udp4');
    let finished = false;
    let resend = null;
    const done = (err, ip) => {
      if (finished) return; finished = true; clearTimeout(t); clearInterval(resend);
      try { sock.close(); } catch {}
      err ? reject(err) : resolve(ip);
    };
    const t = setTimeout(() => done(new Error('нет ответа')), ms);
    const sess = session.current();
    if (sess) { if (sess.aborted) return done(new Error('туннель отключён')); sess.addEventListener('abort', () => done(new Error('туннель отключён')), { once: true }); }
    sock.on('error', (e) => done(e));
    sock.on('message', (msg) => {
      if (msg.length < 20 || msg.readUInt16BE(0) !== 0x0101 || !msg.subarray(8, 20).equals(tid)) return;
      let off = 20;
      while (off + 4 <= msg.length) {
        const type = msg.readUInt16BE(off), len = msg.readUInt16BE(off + 2), v = off + 4;
        if ((type === 0x0020 || type === 0x0001) && msg[v + 1] === 0x01 && len >= 8) {
          const b = msg.subarray(v + 4, v + 8);
          const ip = type === 0x0020
            ? [b[0] ^ 0x21, b[1] ^ 0x12, b[2] ^ 0xa4, b[3] ^ 0x42].join('.')
            : [...b].join('.');
          return done(null, ip);
        }
        off = v + len + ((4 - (len % 4)) % 4);
      }
      done(new Error('ответ STUN без адреса'));
    });
    // Первый UDP-пакет через SOCKS5 часто теряется (пока прокси открывает UDP-канал) —
    // повторяем запрос до 3 раз. Повторы только повышают шанс заметить UDP, в т.ч. утечку.
    let sent = 0;
    const send = () => { if (finished || sent >= 3) return; sent += 1; sock.send(req, port, host, (e) => { if (e) done(e); }); };
    send();
    resend = setInterval(send, Math.max(500, Math.floor(ms / 3.5)));
  });
}

async function udpPublicIp() {
  // оба STUN-сервера одновременно, берём первый ответ
  return Promise.any([stunMappedIp('stun.cloudflare.com', 3478, 4000), stunMappedIp('stun.l.google.com', 19302, 4000)]);
}

/**
 * @param {{realIPv4?:string, realIPv6?:string}} real  адреса, измеренные ДО подключения
 * @param {{udpExpected?:boolean, proxyIp?:string, allowLan?:boolean}} [opts]  udpExpected: true для SOCKS5
 * @returns {Promise<Array<{name:string, ok:boolean, detail:string}>>}
 */
async function runAll(real = {}, opts = {}) {
  // Все проверки выполняются ОДНОВРЕМЕННО — полная проверка занимает несколько секунд.
  const phys = physicalAddresses();
  // «Это ваш реальный IP?» — по адресам, измеренным до подключения, и по сохранённым
  // отпечаткам (хэшам) прошлых замеров, чтобы сравнение работало и после перезапуска.
  const isReal = (ip) => !!ip && (ip === real.realIPv4 || ip === real.realIPv6 || (opts.isRealIp ? opts.isRealIp(ip) : false) ||
    (ip.includes(':') && module.exports.ownIPv6().some((own) => sameNet6(own, ip))));
  const realKnown = !!(real.realIPv4 || opts.realKnown);
  const withTimeout = (p, ms, msg) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(msg)), ms))]);

  const pIPv4 = module.exports.publicIPv4().then((ip) => {
    const ok = !isReal(ip);
    return { key: 'ipv4', value: ip, name: 'Внешний IPv4', ok,
      detail: !ok ? 'УТЕЧКА: сайты видят ваш реальный IP'
        : `сайты видят ${ip}${realKnown ? ' (IP прокси, не ваш)' : ' (сравнить с вашим IP пока не с чем)'}` };
  }, (e) => ({ key: 'ipv4', name: 'Внешний IPv4', ok: false, detail: `прокси не отвечает — нет выхода в интернет через прокси (${e.message})` }));

  const pIPv6 = module.exports.publicIPv6().then((ip6) => {
    const ok = !isReal(ip6);
    return { key: 'ipv6', name: 'IPv6', ok, detail: ok ? `через прокси: ${ip6}` : 'УТЕЧКА: сайты видят ваш реальный IPv6' };
  }, (e) => ({ key: 'ipv6', name: 'IPv6', ok: true,
    detail: e.message === 'IPv6 нет' ? 'на компьютере нет IPv6 (утечки нет)' : 'заблокирован (утечки нет)' }));

  // DNS: 1) кто резолвит (whoami.akamai.net возвращает IP резолвера) — для поиска утечки;
  //      2) если этот служебный домен не ответил — работает ли DNS вообще (несколько обычных доменов).
  //      Один неответивший домен больше не считается «DNS не работает».
  const lookup4 = (h) => withTimeout(dns.promises.lookup(h, { family: 4 }), 4000, 'таймаут');
  const pDns = (async () => {
    let who = null; let err = null;
    for (let i = 0; i < 2 && !who; i++) {
      try { who = await lookup4('whoami.akamai.net'); } catch (e) { err = e; }
    }
    if (who) {
      const ok = !isReal(who.address);
      return { key: 'dns', name: 'DNS', ok, detail: ok ? `запросы видит резолвер ${who.address} (DoH через прокси)` : 'УТЕЧКА: DNS-запросы идут с вашего реального IP' };
    }
    const any = await Promise.any(['cloudflare.com', 'example.com', 'microsoft.com', 'wikipedia.org'].map(lookup4)).catch(() => null);
    if (any) return { key: 'dns', name: 'DNS', ok: true, detail: 'работает (DoH через прокси)' };
    return { key: 'dns', name: 'DNS', ok: false, detail: `DNS не работает: сайты не открываются по имени (${err?.code || err?.message || 'нет ответа'})` };
  })();

  const pUdp = module.exports.udpPublicIp().then((uip) => {
    if (isReal(uip)) return { key: 'udp', name: 'UDP (звонки, игры, QUIC)', ok: false, detail: 'УТЕЧКА: UDP показывает ваш реальный IP' };
    // HTTP/HTTPS-прокси физически не передаёт UDP: если UDP всё же работает — он идёт мимо прокси
    if (!opts.udpExpected) return { key: 'udp', name: 'UDP (звонки, игры, QUIC)', ok: false, detail: 'УТЕЧКА: UDP работает, хотя HTTP(S)-прокси его не передаёт — значит, он идёт мимо прокси' };
    return { key: 'udp', name: 'UDP (звонки, игры, QUIC)', ok: true, detail: `работает через прокси, виден ${uip}` };
  }, () => ({ key: 'udp', name: 'UDP (звонки, игры, QUIC)', ok: true,
    detail: opts.udpExpected
      ? 'не работает: сервер SOCKS5 не пропускает UDP (утечки нет, но звонки/игры работать не будут)'
      : 'заблокирован — HTTP(S)-прокси не передаёт UDP (утечки нет)' }));

  // Обход туннеля: все адаптеры и оба протокола параллельно
  const pBypass = Promise.all(phys.flatMap((a) => {
    const list = [tryDirectTcp(a.address, a.family).then((leaked) => ({
      key: 'bypass', name: `Обход туннеля TCP (${a.iface}, ${a.family})`, ok: !leaked,
      detail: leaked ? 'УТЕЧКА: прямое соединение прошло' : 'заблокировано',
    }))];
    if (a.family === 'IPv4') {
      list.push(tryDirectUdpDns(a.address).then((leaked) => ({
        key: 'bypass', name: `Обход туннеля UDP/DNS (${a.iface})`, ok: !leaked,
        detail: leaked ? 'УТЕЧКА: прямой DNS-запрос прошёл' : 'заблокировано',
      })));
    }
    return list;
  }));

  const pOld = opts.proxyIp ? (async () => {
    try {
      const fw = require('./firewall');
      const list = await fw.listDirectConnections({ phys: phys.map((a) => a.address), proxyIp: opts.proxyIp, allowLan: !!opts.allowLan });
      const procs = [...new Set(list.map((c) => c.proc || '?'))];
      return [{ key: 'oldconn', name: 'Старые соединения мимо туннеля', ok: list.length === 0,
        detail: list.length === 0 ? 'нет' : `УТЕЧКА: ${list.length} шт. (${procs.join(', ')}) — перезапустите эти программы` }];
    } catch (e) {
      return [{ key: 'oldconn', name: 'Старые соединения мимо туннеля', ok: true, detail: `проверка недоступна (${e.message})` }];
    }
  })() : Promise.resolve([]);

  // DNS-серверы из локальной сети (роутер): запрос к ним мимо туннеля должен быть заблокирован,
  // иначе Windows может отправлять имена сайтов провайдеру через роутер
  const pLanDns = Promise.all(lanDnsServers(phys).map(({ server, via }) => tryDirectUdpDns(via.address, server).then((leaked) => ({
    key: 'bypass', name: `DNS роутера мимо туннеля (${via.iface})`, ok: !leaked,
    detail: leaked ? 'УТЕЧКА: DNS-сервер локальной сети отвечает мимо туннеля' : 'заблокировано',
  }))));

  const [v4, v6, d, u, bypass, lanDns, old] = await Promise.all([pIPv4, pIPv6, pDns, pUdp, pBypass, pLanDns, pOld]);
  const results = [v4, v6, d, u, ...bypass, ...lanDns];
  if (!phys.length) results.push({ key: 'bypass', name: 'Обход туннеля', ok: true, detail: 'физические адаптеры не найдены' });
  results.push(...old);
  return results;
}

module.exports = { runAll, udpPublicIp, stunMappedIp, publicIPv4, publicIPv6, ownIPv4, ownIPv6, sameNet6, OWN_IP_URLS, physicalAddresses, inCidr4, lanDnsServers };
