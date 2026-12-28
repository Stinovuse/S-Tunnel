'use strict';
// Генерация конфига sing-box (проверено по схеме 1.13.x).
// Принцип: ВЕСЬ трафик -> TUN -> прокси (HTTP, HTTPS или SOCKS5).
// HTTP/HTTPS: UDP невозможен (CONNECT = только TCP) -> UDP отклоняется.
// SOCKS5: UDP идёт через прокси (UDP ASSOCIATE). Если провайдер его не поддерживает,
// UDP просто не работает — мимо прокси он всё равно не уйдёт.
// DNS всегда перехватывается и уходит как DNS-over-HTTPS ЧЕРЕЗ прокси.

const TUN_NAME = 'STunnel';
// Редкая подсеть: 172.19.0.1 по умолчанию занимают v2rayN/Hiddify/Nekoray и др.
const TUN_V4 = '172.31.249.1';
const TUN_V6 = 'fdfe:5354:4e4c:1::1';

const PRIVATE_RANGES = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '169.254.0.0/16',
  'fc00::/7',
  'fe80::/10',
];

/**
 * @param {object} o
 * @param {string} o.proxyIp      IP прокси (уже разрешённый, чтобы ядру не нужен был DNS)
 * @param {number} o.port
 * @param {string} [o.sni]        имя хоста для TLS (HTTPS-прокси)
 * @param {'http'|'https'|'socks5'} o.protocol
 * @param {string} [o.username]
 * @param {string} [o.password]
 * @param {boolean} o.allowLan    пускать локальную сеть (принтеры, NAS) мимо туннеля
 * @param {string} o.dnsServer    IP DoH-сервера, например 1.1.1.1
 * @param {string} [o.logLevel]
 * @param {Array<{type:'dir'|'exe'|'pkg', path:string}>} [o.excluded]  приложения-исключения: идут напрямую
 * @param {boolean} [o.fakeIp]     FakeIP: DNS отвечает мгновенно служебным адресом, имя сайта резолвит прокси
 * @param {string}  [o.cacheFile]  где хранить таблицу FakeIP (переживает переподключения)
 * @param {{port:number, secret:string}} [o.api]  список соединений ядра для главного экрана (127.0.0.1, с паролем)
 * @param {'mixed'|'gvisor'} [o.stack]  сетевой стек TUN: mixed — TCP стеком Windows (быстрее), gvisor — совместимый
 */
// Служебные домены проверок: им нужен настоящий DNS-ответ (иначе проверка DNS увидит FakeIP)
const REAL_DNS_DOMAINS = ['whoami.akamai.net'];
// Имена локальной сети — не в FakeIP
const LOCAL_SUFFIXES = ['local', 'lan', 'home.arpa', 'internal', 'localhost'];
const FAKEIP_V4 = '198.18.0.0/15';
const PROTOCOLS = ['http', 'https', 'socks5'];

// Регулярки путей процессов (RE2) для исключений
const reEsc = (x) => String(x).replace(/[\\.+*?()|[\]{}^$]/g, '\\$&');
function exclusionRegexes(list = []) {
  const { pkgPathRegex } = require('./appscan');
  const out = [];
  for (const a of list) {
    if (!a || typeof a.path !== 'string') continue;
    if (a.type === 'dir') out.push(`(?i)^${reEsc(a.path.replace(/[\\/]+$/, ''))}\\\\`);
    else if (a.type === 'pkg') { const rx = pkgPathRegex(a.path); if (rx) out.push(`(?i)${rx}`); }
    else out.push(`(?i)^${reEsc(a.path)}$`);
  }
  return out;
}
const supportsUdp = (protocol) => protocol === 'socks5';

function buildConfig(o) {
  const protocol = PROTOCOLS.includes(o.protocol) ? o.protocol : 'http';
  const proxy = protocol === 'socks5'
    ? { type: 'socks', tag: 'proxy', server: o.proxyIp, server_port: Number(o.port), version: '5' }
    : { type: 'http', tag: 'proxy', server: o.proxyIp, server_port: Number(o.port) };
  if (o.username) {
    proxy.username = o.username;
    proxy.password = o.password || '';
  }
  if (protocol === 'https') {
    proxy.tls = { enabled: true, server_name: o.sni || o.proxyIp };
  }

  const rules = [
    { action: 'sniff' },
    { protocol: 'dns', action: 'hijack-dns' },
    { port: 53, action: 'hijack-dns' },
  ];
  // Исключения: эти приложения идут напрямую (без прокси, с вашим обычным IP), TCP и UDP
  const excl = exclusionRegexes(o.excluded);
  if (excl.length) rules.push({ process_path_regex: excl, action: 'route', outbound: 'direct' });
  // FakeIP + UDP: имя сайта в UDP-пакетах SOCKS5-сервер может не поддерживать —
  // для UDP узнаём настоящий IP сами (DoH через прокси, как без FakeIP). TCP идёт с именем сайта.
  if (o.fakeIp && supportsUdp(protocol)) rules.push({ network: 'udp', action: 'resolve', server: 'doh' });
  // Для HTTP(S) UDP отклоняем (QUIC, WebRTC/STUN, игры) — пусть программы падают на TCP
  if (!supportsUdp(protocol)) rules.push({ network: 'udp', action: 'reject' });
  rules.push({ ip_is_private: true, action: 'reject' });

  const tun = {
    type: 'tun',
    tag: 'tun-in',
    interface_name: TUN_NAME,
    address: [`${TUN_V4}/30`, `${TUN_V6}/126`], // IPv6 тоже захватываем, чтобы он не шёл мимо
    mtu: 1500,
    auto_route: true,
    strict_route: true, // на Windows: блок DNS (53) мимо TUN через WFP
    stack: o.stack === 'mixed' ? 'mixed' : 'gvisor',
  };
  if (o.allowLan) tun.route_exclude_address = PRIVATE_RANGES;

  const dns = {
    servers: [
      { type: 'https', tag: 'doh', server: o.dnsServer || '1.1.1.1', detour: 'proxy' },
    ],
    final: 'doh',
    strategy: 'ipv4_only',
  };
  if (o.fakeIp) {
    dns.servers.push({ type: 'fakeip', tag: 'fakeip', inet4_range: FAKEIP_V4 });
    dns.rules = [
      // настоящие ответы: служебные домены проверок, локальная сеть, приложения-исключения (идут напрямую)
      { domain: REAL_DNS_DOMAINS, action: 'route', server: 'doh' },
      { domain_suffix: LOCAL_SUFFIXES, action: 'route', server: 'doh' },
      { domain_regex: ['^[^.]+$'], action: 'route', server: 'doh' }, // имена без точки (принтер, NAS)
      ...(excl.length ? [{ process_path_regex: excl, action: 'route', server: 'doh' }] : []),
      // остальные A-запросы — мгновенный служебный адрес; короткий TTL, чтобы после отключения он быстро забывался
      { query_type: ['A'], action: 'route', server: 'fakeip', rewrite_ttl: 10 },
    ];
  }

  const experimental = {
    ...(o.fakeIp && o.cacheFile ? { cache_file: { enabled: true, path: o.cacheFile, store_fakeip: true } } : {}),
    ...(o.api ? { clash_api: { external_controller: `127.0.0.1:${o.api.port}`, secret: o.api.secret } } : {}),
  };
  return {
    log: { level: o.logLevel || 'info', timestamp: true },
    dns,
    inbounds: [tun],
    outbounds: excl.length ? [proxy, { type: 'direct', tag: 'direct' }] : [proxy],
    route: {
      auto_detect_interface: true, // сокеты самого ядра привязаны к физ. адаптеру — без петли
      ...(excl.length || o.api ? { find_process: true } : {}),
      // прямой выход по имени сайта (исключения) — адрес узнаём тем же DoH через прокси
      ...(excl.length ? { default_domain_resolver: 'doh' } : {}),
      rules,
      final: 'proxy',
    },
    ...(Object.keys(experimental).length ? { experimental } : {}),
  };
}

module.exports = { buildConfig, supportsUdp, PROTOCOLS, exclusionRegexes, TUN_NAME, TUN_V4, TUN_V6, PRIVATE_RANGES, FAKEIP_V4, REAL_DNS_DOMAINS };
