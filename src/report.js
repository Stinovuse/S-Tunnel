'use strict';
// Отчёт о проблеме: журнал и состояние программы без того, что может вас выдать.
// Правило: лучше скрыть лишнее. Одинаковые значения получают один номер (IP-1, IP-2, сайт-1),
// поэтому по отчёту видно, что адреса совпали или различаются, но не видно, какие они.
const fs = require('fs');

// Служебные адреса, к которым обращается сам S Tunnel: они одинаковы у всех и нужны для разбора
const OWN_HOSTS = ['ipify.org', 'icanhazip.com', 'ipwho.is', 'ipapi.co', 'ipinfo.io', 'checkip.amazonaws.com', 'sypexgeo.net',
  'github.com', 'githubusercontent.com', 'whoami.akamai.net', 'stun.l.google.com', 'stun.cloudflare.com', 'speed.cloudflare.com', 'msftconnecttest.com'];
const OWN_IPS = /^(127\.|198\.1[89]\.|0\.0\.0\.0$|255\.|1\.1\.1\.1$|1\.0\.0\.1$|8\.8\.8\.8$|8\.8\.4\.4$|9\.9\.9\.9$|172\.31\.249\.)/;
const FILE = /\.(exe|bat|cmd|ps1|dll|sys|js|json|log|txt|lnk|zip|yml|srs|db|msc|cpl|ico|png)$/i;
const NET = /^(Ethernet|Wi-?Fi|Беспроводная сеть|Подключение по локальной сети|STunnel|vEthernet|Loopback|Bluetooth|Teredo)/i;

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

class Cleaner {
  /** @param {() => object} secrets  { host, proxyIp, port, username, password, user, computer, programs:[], adapters:[] } */
  constructor(secrets) { this.secrets = secrets; this.maps = {}; }

  label(kind, value) {
    const m = this.maps[kind] ||= new Map(), k = value.toLowerCase();
    if (!m.has(k)) m.set(k, `${kind}-${m.size + 1}`);
    return m.get(k);
  }

  line(text) {
    const s = this.secrets();
    let t = String(text);
    const hide = (v, by) => { if (v) t = t.replace(new RegExp(`(?<![\\p{L}\\p{N}])${esc(String(v))}(?![\\p{L}\\p{N}])`, 'giu'), by); };
    // пароль вырезаем где угодно, даже внутри слова
    if (s.password) for (const v of new Set([s.password, encodeURIComponent(s.password)])) t = t.split(v).join('***');
    // пути в папке пользователя — до имён, чтобы не осталось частей имени из нескольких слов
    t = t.replace(/([a-z]:[\\/]+(?:users|пользователи)[\\/]+)[^\\/\r\n"'<>|:*?]+/gi, '$1***');
    if (s.port && s.port > 0) t = t.replace(new RegExp(`(?<=[\\p{L}\\p{N}\\].]):${s.port}(?!\\d)`, 'gu'), ':порт');
    hide(s.proxyIp, 'IP прокси'); hide(s.host, /^[\d.]+$/.test(s.host || '') ? 'IP прокси' : 'адрес прокси');
    hide(s.username, 'логин');
    // тексты, в которых перечислены программы, виртуальные машины и город
    t = t.replace(/(мимо прокси: ).+$/, '$1названия скрыты')
      .replace(/(с вашим IP: ).+?(\. Чтобы|$)/, '$1названия скрыты$2')
      .replace(/(включён туннель: ).+?(\. (?:Это|Утечки|Чтобы)|$)/, '$1названия скрыты$2')
      .replace(/(шт\. )\([^)]*\)/, '$1(названия скрыты)')
      .replace(/(Закрыто приложение ).+?(:|$)/, '$1программа$2')
      .replace(/(как у прокси|из прошлого подключения) — [^)]+?(?=\)|, сверяю|$)/, '$1')
      .replace(/ — [^—]+?(?=, как у прокси)/, '');
    for (const p of s.programs || []) hide(p, this.label('программа', p));
    for (const a of s.adapters || []) if (!NET.test(a)) hide(a, this.label('адаптер', a));
    hide(s.user, 'пользователь'); hide(s.computer, 'компьютер');
    // пояс выдаёт страну
    t = t.replace(/\b(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)\/[\w+-]+(?:\/[\w+-]+)?/g, (z) => this.label('пояс', z))
      .replace(/(?:\b(?!Windows )[A-Z][\w.]*(?: \([^)]+\))? )+Standard Time(?: \d+| \(Mexico\))?|\bUTC[+-]\d+\b/g, (z) => this.label('пояс', z));
    t = t.replace(/\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi, 'MAC');
    t = t.replace(/(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{1,4}|\d{1,3}(?:\.\d{1,3}){3})?(?:%\w+)?(?![\w:])/gi, (a) => (
      /^\d{1,2}:\d{2}:\d{2}$/.test(a) || a.replace(/:/g, '') === '' || a === '::1' ? a : this.label('IPv6', a)));
    t = t.replace(/(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.]*\d)/g, (a) => (OWN_IPS.test(a) ? a : this.label('IP', a)));
    t = t.replace(/(?<![\p{L}\p{N}_-])(?:[\p{L}\p{N}_-]+\.)+(?:xn--[a-z0-9-]+|\p{L}{2,24})(?![\p{L}\p{N}_-])/giu, (h) => {
      const l = h.toLowerCase();
      return FILE.test(l) || OWN_HOSTS.some((o) => l === o || l.endsWith(`.${o}`)) ? h : this.label('сайт', l);
    });
    return t.replace(/IP прокси IP прокси/g, 'IP прокси');
  }
}

const CORE_LINE = /^(\[[\d:]+\] )?(ERROR|WARN) /;
/** Журнал на диске: только уже очищенные строки. Нужен, чтобы после падения было видно, что произошло. */
class SavedLog {
  constructor(file, limit = 300) { this.file = file; this.limit = limit; this.lines = []; this.last = []; this.timer = null; this.core = 0; }
  start() { try { this.last = fs.readFileSync(this.file, 'utf8').split('\n').filter(Boolean).slice(-this.limit); } catch { this.last = []; } }
  add(line) {
    this.lines.push(line);
    // Записи ядра о неудачных соединениях идут потоком и вытесняли бы главное: их храним отдельно и меньше
    const core = CORE_LINE.test(line), own = this.lines.length - this.core;
    if (core) this.core++;
    if (core ? this.core > this.limit / 3 : own > this.limit * (2 / 3)) {
      this.lines.splice(this.lines.findIndex((l) => CORE_LINE.test(l) === core), 1);
      if (core) this.core--;
    }
    if (!this.timer) { this.timer = setTimeout(() => this.flush(), 3000); this.timer.unref?.(); }
  }
  flush() {
    clearTimeout(this.timer); this.timer = null;
    try { fs.writeFileSync(this.file, this.lines.slice(-this.limit).join('\n')); } catch { /* журнал на диске не обязателен */ }
  }
}

const STATE = { off: 'отключено', connecting: 'подключение', on: 'включён', broken: 'обрыв', error: 'ошибка' };
const yes = (v) => (v ? 'да' : 'нет');

/** Текст отчёта. Всё, кроме заранее известных слов и чисел, проходит через clean. */
function build(d, clean) {
  const c = (x) => clean.line(x);
  const s = d.settings;
  const out = [
    'Отчёт о проблеме S Tunnel',
    'IP-адреса, адрес прокси, логин, пароль, сайты, названия программ и ваш город скрыты.',
    '',
    '[Программа]',
    `S Tunnel: ${d.version}`, `Windows: ${d.windows}`,
    `Права администратора: ${d.admin === null ? 'неизвестно' : yes(d.admin)}`,
    `Сетевых адаптеров с адресом: ${d.adapters}`,
    '',
    '[Состояние]',
    `Туннель: ${STATE[d.state] || 'неизвестно'}`,
    `Прямой выход закрыт: ${d.closed === null ? 'неизвестно' : yes(d.closed)}, второй замок: ${yes(d.lock)}`,
    ...(d.lastError ? [`Последняя ошибка: ${c(d.lastError)}`] : []),
    ...(d.problems || []).map((p) => `Проблема: ${c(p)}`),
    '',
    '[Настройки]',
    `Режим: ${s.mode === 'bypass' ? 'только обход' : 'прокси и обход'}`,
    `Протокол: ${['http', 'https', 'socks5'].includes(s.protocol) ? s.protocol.toUpperCase() : 'другой'}`,
    `Адрес прокси: ${!s.host ? 'не указан' : /^[\d.]+$/.test(s.host) ? 'IP' : 'имя'}, логин ${s.username ? 'есть' : 'нет'}, пароль ${s.passwordEnc ? 'есть' : 'нет'}`,
    `DNS: ${s.dnsServer === '1.1.1.1' ? '1.1.1.1' : 'свой'}`,
    ...[['Быстрый DNS', s.fakeIp], ['Быстрый сетевой стек', s.fastStack], ['Локальная сеть мимо прокси', s.allowLan], ['Часовой пояс как у прокси', s.syncTimezone], ['Скрывать местоположение', s.hideLocation],
      ['Запуск вместе с Windows', s.autostart], ['Сразу подключать прокси', s.autoConnect], ['Обход включён', s.bypass?.enabled]].map(([n, v]) => `${n}: ${yes(v)}`),
    `Программ «Только с прокси»: ${s.guardedApps.length}, «Мимо прокси»: ${s.excludedApps.length}`,
    '',
    '[Последняя проверка защиты]',
    ...((d.results || []).length ? d.results.map((r) => `${r.ok ? '+' : '-'} ${c(r.name)}: ${c(r.detail)}`) : ['не проводилась']),
    '',
    '[Журнал]', ...(d.log.length ? d.log : ['пусто']),
  ];
  if (d.previous.length) out.push('', '[Журнал прошлого запуска]', ...d.previous);
  return out.join('\r\n');
}
module.exports = { Cleaner, SavedLog, build };
