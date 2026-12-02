'use strict';
// Проверки утечек. Запускаются после подключения и по кнопке.
const os = require('os');
const net = require('net');
const dgram = require('dgram');
const dns = require('dns');
const { TUN_V4, TUN_V6 } = require('./core-config');

async function getText(url, ms = 8000) {
  const r = await fetch(url, { signal: AbortSignal.timeout(ms), cache: 'no-store' });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return (await r.text()).trim();
}

/** Есть ли на компьютере глобальный IPv6 (не link-local и не ULA туннеля). Нет — и проверять нечего. */
function hasGlobalIPv6() {
  return Object.values(os.networkInterfaces()).flat().some((a) => a && a.family === 'IPv6' && !a.internal &&
    /^[23]/.test(a.address)); // 2000::/3 — глобальные адреса
}

async function publicIPv4(ms = 6000) { return getText('https://api.ipify.org', ms); }
async function publicIPv6(ms = 3000) {
  if (!hasGlobalIPv6()) throw new Error('IPv6 нет');
  return getText('https://api6.ipify.org', ms);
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
      res.push({ iface: name, address: a.address, family: a.family });
    }
  }
  return res;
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

function tryDirectUdpDns(localAddress) {
  // Простой DNS-запрос A example.com на 1.1.1.1:53 с физического адреса
  const query = Buffer.from('abcd01000001000000000000076578616d706c6503636f6d0000010001', 'hex');
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    let finished = false;
    const done = (leaked) => { if (finished) return; finished = true; try { sock.close(); } catch {} resolve(leaked); };
    sock.on('error', () => done(false));
    sock.on('message', () => done(true));
    sock.bind(0, localAddress, () => {
      sock.send(query, 53, '1.1.1.1', (e) => { if (e) done(false); });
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
    const done = (err, ip) => {
      if (finished) return; finished = true; clearTimeout(t);
      try { sock.close(); } catch {}
      err ? reject(err) : resolve(ip);
    };
    const t = setTimeout(() => done(new Error('нет ответа')), ms);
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
    sock.send(req, port, host, (e) => { if (e) done(e); });
  });
}

async function udpPublicIp() {
  // оба STUN-сервера одновременно, берём первый ответ
  return Promise.any([stunMappedIp('stun.cloudflare.com', 3478, 3000), stunMappedIp('stun.l.google.com', 19302, 3000)]);
}

/**
 * @param {{realIPv4?:string, realIPv6?:string}} real  адреса, измеренные ДО подключения
 * @param {{udpExpected?:boolean, proxyIp?:string, allowLan?:boolean}} [opts]  udpExpected: true для SOCKS5
 * @returns {Promise<Array<{name:string, ok:boolean, detail:string}>>}
 */
async function runAll(real = {}, opts = {}) {
  // Все проверки выполняются ОДНОВРЕМЕННО — полная проверка занимает несколько секунд.
  const phys = physicalAddresses();
  const withTimeout = (p, ms, msg) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(msg)), ms))]);

  const pIPv4 = publicIPv4().then((ip) => {
    const ok = !real.realIPv4 || ip !== real.realIPv4;
    return { key: 'ipv4', value: ip, name: 'Внешний IPv4', ok, detail: ok ? `сайты видят ${ip} (IP прокси)` : 'УТЕЧКА: сайты видят ваш реальный IP' };
  }, (e) => ({ key: 'ipv4', name: 'Внешний IPv4', ok: false, detail: `прокси не отвечает — нет выхода в интернет через прокси (${e.message})` }));

  const pIPv6 = publicIPv6().then((ip6) => {
    const ok = !real.realIPv6 || ip6 !== real.realIPv6;
    return { key: 'ipv6', name: 'IPv6', ok, detail: ok ? `через прокси: ${ip6}` : 'УТЕЧКА: сайты видят ваш реальный IPv6' };
  }, () => ({ key: 'ipv6', name: 'IPv6', ok: true, detail: 'заблокирован (утечки нет)' }));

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
      const ok = !real.realIPv4 || who.address !== real.realIPv4;
      return { key: 'dns', name: 'DNS', ok, detail: ok ? `запросы видит резолвер ${who.address} (DoH через прокси)` : 'УТЕЧКА: DNS-запросы идут с вашего реального IP' };
    }
    const any = await Promise.any(['cloudflare.com', 'example.com', 'microsoft.com', 'wikipedia.org'].map(lookup4)).catch(() => null);
    if (any) return { key: 'dns', name: 'DNS', ok: true, detail: 'работает (DoH через прокси)' };
    return { key: 'dns', name: 'DNS', ok: false, detail: `DNS не работает: сайты не открываются по имени (${err?.code || err?.message || 'нет ответа'})` };
  })();

  const pUdp = udpPublicIp().then((uip) => {
    const ok = !real.realIPv4 || uip !== real.realIPv4;
    return { key: 'udp', name: 'UDP (звонки, игры, QUIC)', ok, detail: ok ? `работает через прокси, виден ${uip}` : 'УТЕЧКА: UDP показывает ваш реальный IP' };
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

  const [v4, v6, d, u, bypass, old] = await Promise.all([pIPv4, pIPv6, pDns, pUdp, pBypass, pOld]);
  const results = [v4, v6, d, u, ...bypass];
  if (!phys.length) results.push({ key: 'bypass', name: 'Обход туннеля', ok: true, detail: 'физические адаптеры не найдены' });
  results.push(...old);
  return results;
}

module.exports = { runAll, udpPublicIp, stunMappedIp, publicIPv4, publicIPv6, physicalAddresses };
