'use strict';
// Сценарии для каждой проверки: «всё хорошо», «ложная тревога не должна сработать»,
// «настоящая утечка должна быть найдена». Сеть подменяется.
const assert = require('assert');
const dns = require('dns');
const leak = require('../src/leakcheck');

const REAL = '9.9.9.9';
const PROXY = '188.220.100.22';
let failed = 0;

function stub({ v4 = async () => PROXY, v6 = async () => { throw new Error('IPv6 нет'); }, udp = async () => { throw new Error('нет ответа'); }, lookup }) {
  leak.publicIPv4 = v4;
  leak.publicIPv6 = v6;
  leak.udpPublicIp = udp;
  dns.promises.lookup = lookup || (async (h) => ({ address: h === 'whoami.akamai.net' ? '162.158.184.39' : '1.2.3.4' }));
}
async function check(title, stubs, opts, expect) {
  stub(stubs);
  const res = await leak.runAll({ realIPv4: REAL }, opts);
  const got = Object.fromEntries(res.filter((r) => ['ipv4', 'ipv6', 'dns', 'udp'].includes(r.key)).map((r) => [r.key, r.ok]));
  const bad = Object.entries(expect).filter(([k, v]) => got[k] !== v);
  const line = res.filter((r) => r.key in expect).map((r) => `${r.ok ? '✔' : '✖'} ${r.key}`).join('  ');
  console.log(`${bad.length ? 'FAIL' : ' ok '}  ${title.padEnd(52)} ${line}`);
  if (bad.length) { failed++; console.log('      ожидалось', expect, 'получено', got); }
}

(async () => {
  // --- IPv4 / прокси
  await check('всё хорошо (HTTP-прокси)', {}, {}, { ipv4: true, ipv6: true, dns: true, udp: true });
  await check('утечка IPv4: виден реальный IP', { v4: async () => REAL }, {}, { ipv4: false });
  await check('прокси не отвечает ни одному сервису', { v4: async () => { throw new Error('timeout'); } }, {}, { ipv4: false });
  // --- IPv6
  await check('IPv6 нет на компьютере — не проблема', {}, {}, { ipv6: true });
  await check('IPv6 через прокси (другой адрес)', { v6: async () => '2a01::1' }, {}, { ipv6: true });
  await check('утечка IPv6: виден реальный IPv6', { v6: async () => '2a02::77' }, { isRealIp: (ip) => ip === '2a02::77' }, { ipv6: false });
  // --- UDP
  await check('HTTP-прокси: UDP заблокирован — норма', {}, { udpExpected: false }, { udp: true });
  await check('HTTP-прокси: UDP работает = идёт мимо прокси', { udp: async () => PROXY }, { udpExpected: false }, { udp: false });
  await check('SOCKS5: UDP через прокси', { udp: async () => PROXY }, { udpExpected: true }, { udp: true });
  await check('SOCKS5: UDP показывает реальный IP', { udp: async () => REAL }, { udpExpected: true }, { udp: false });
  await check('SOCKS5: сервер не пропускает UDP — не утечка', {}, { udpExpected: true }, { udp: true });
  // --- DNS
  await check('DNS: служебный домен не ответил, сайты резолвятся', { lookup: async (h) => { if (h === 'whoami.akamai.net') { const e = new Error('x'); e.code = 'ENOTFOUND'; throw e; } return { address: '1.2.3.4' }; } }, {}, { dns: true });
  await check('DNS не работает совсем', { lookup: async () => { const e = new Error('x'); e.code = 'ENOTFOUND'; throw e; } }, {}, { dns: false });
  await check('утечка DNS: резолвер = реальный IP', { lookup: async () => ({ address: REAL }) }, {}, { dns: false });
  // --- отпечатки реального IP после перезапуска (реальный IP в памяти неизвестен)
  stub({ v4: async () => REAL });
  const r = await leak.runAll({}, { isRealIp: (ip) => ip === REAL, realKnown: true });
  const ok = r.find((x) => x.key === 'ipv4').ok === false;
  console.log(`${ok ? ' ok ' : 'FAIL'}  ${'после перезапуска утечка ловится по отпечатку'.padEnd(52)}`);
  if (!ok) failed++;

  // --- CIDR для DNS роутера
  assert.ok(leak.inCidr4('192.168.1.1', '192.168.1.5/24'));
  assert.ok(!leak.inCidr4('192.168.2.1', '192.168.1.5/24'));
  console.log(failed ? `\n${failed} сценариев не прошли` : '\nвсе сценарии проверок пройдены');
  process.exit(failed ? 1 : 0);
})();
