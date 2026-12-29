'use strict';
// Отчёт о проблеме не должен содержать ничего личного.
const assert = require('assert'); const fs = require('fs'); const os = require('os'); const path = require('path');
const { Cleaner, SavedLog, build } = require('../src/report');
const sec = { host: 'my.proxy-host.net', proxyIp: '203.0.113.77', port: 24681, username: 'petrlogin', password: 'Pa$$.w+rd', user: 'Иван Петров', computer: 'DESKTOP-AB12', programs: ['Секретный Чат', 'secretchat.exe'], adapters: ['Моя сеть', 'Wi-Fi', 'Ethernet 2'] };
const c = new Cleaner(() => sec);
const lines = [
  'ERROR [1330606450 5.0s] connection: open connection to private-site.example:443 using outbound/socks[proxy]: dial tcp 203.0.113.77:24681: i/o timeout',
  'ERROR dns: exchange failed for very.secret.org. IN A: dial tcp my.proxy-host.net:24681',
  'ERROR open connection to сайт-тайна.рф:443 и xn--80ak6aa92e.com:80',
  'ERROR open connection to [2001:db8:85a3::8a2e:370:7334]:443, fe80::1%12, 2001:db8::1',
  '✔ Внешний IPv4: виден IP прокси 203.0.113.77', '✔ DNS: запросы видит резолвер 198.51.100.4 (DoH через прокси)',
  'Не удалось разрешить my.proxy-host.net (ENOTFOUND), использую сохранённый IP 203.0.113.77',
  'Часовой пояс Windows: Asia/Singapore (Singapore Standard Time), как у прокси — Сингапур, Сингапур',
  'Часовой пояс Windows: Asia/Singapore (из прошлого подключения — Казань, Татарстан), сверяю в фоне',
  '✔ Часовой пояс: Asia/Yekaterinburg — Екатеринбург, Свердловская, как у прокси',
  '✖ Часовой пояс: в Windows N. Central Asia Standard Time, а у прокси Singapore Standard Time', 'пояс UTC+12', 'Пояс прокси изменился: Europe/Moscow → America/Argentina/Buenos_Aires',
  'Закрыто приложение Секретный Чат: туннель не подключён', '✔ Исключения: напрямую, мимо прокси: Тайная Игра, Банк',
  '✖ Старые соединения мимо туннеля: УТЕЧКА: 2 шт. (hidden.exe, банк) — перезапустите эти программы',
  '✔ Виртуальные машины: в режиме «Сетевой мост» выходят мимо туннеля с вашим IP: Рабочая ВМ, Дача. Чтобы скрыть IP, отключите мост',
  'Виртуальные машины Hyper-V без сети, пока включён туннель: Рабочая ВМ. Это не утечка: kill switch закрывает им выход',
  'EPERM: C:\\Users\\Иван Петров\\AppData\\Local\\x.json и C:/Users/Другой Имя/file.log', 'proxy petrlogin:Pa$$.w+rd@host и xxPa$$.w+rdxx Pa%24%24.w%2Brd',
  'Обход TCP (Моя сеть, IPv4): заблокировано, адаптер 00:1A:2B:3C:4D:5E, DESKTOP-AB12',
];
const all = lines.map((l) => c.line(l)).join('\n');
for (const bad of ['private-site', 'very.secret', 'тайна', 'xn--', '2001', 'fe80', '203.0.113', '198.51', 'proxy-host', '24681', 'Сингапур', 'Singapore', 'Казань', 'Татарстан', 'Екатеринбург', 'Yekaterinburg', 'Свердловская', 'Central Asia', 'UTC+12', 'Moscow', 'Buenos', 'Секретный', 'Тайная', 'Банк', 'hidden', 'Рабочая', 'Дача', 'Иван', 'Петров', 'Другой Имя', 'petrlogin', 'w+rd', 'w%2B', 'Моя сеть', '00:1A', 'DESKTOP']) assert.ok(!all.includes(bad), `в отчёт попало «${bad}»:\n${all}`);
// полезное остаётся, одинаковые значения узнаваемы
for (const ok of ['i/o timeout', 'IP прокси', '5.0s', 'перезапустите эти программы', 'x.json', 'Обход TCP']) assert.ok(all.includes(ok), `пропало «${ok}»`);
assert.strictEqual(c.line('[10:44:25] ядро 1.13.19, ipapi.co:443, api.ipify.org, 1.1.1.1:80, 127.0.0.1, general.bat, 198.18.0.5'), '[10:44:25] ядро 1.13.19, ipapi.co:443, api.ipify.org, 1.1.1.1:80, 127.0.0.1, general.bat, 198.18.0.5');
assert.strictEqual(c.line('192.0.2.5 192.0.2.6 192.0.2.5').replace(/\d+(?= |$)/g, (n) => n).split(' ')[0], c.line('192.0.2.5')); assert.notStrictEqual(c.line('192.0.2.5'), c.line('192.0.2.6'));
// поток ошибок ядра не вытесняет главное
{ const l = new SavedLog(path.join(os.tmpdir(), 'st-none', 'x'), 300); l.add('[10:00:00] Блокировка возвращена'); for (let i = 0; i < 2000; i++) l.add(`[10:00:01] ERROR ${i}`); clearTimeout(l.timer);
  assert.strictEqual(l.lines.length, 101); assert.match(l.lines[0], /возвращена/); assert.match(l.lines[100], /1999/); for (let i = 0; i < 500; i++) l.add(`своя ${i}`); clearTimeout(l.timer); assert.strictEqual(l.lines.length, 300); assert.match(l.lines[299], /499/); }
// отчёт целиком
const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'st-')), 'log.txt'); const a = new SavedLog(f); for (const l of lines) a.add(c.line(l)); a.flush();
const b = new SavedLog(f); b.start(); assert.strictEqual(b.last.length, lines.length);
const text = build({ version: '1', windows: 'Windows 11 Pro', admin: true, closed: null, adapters: 3, state: 'error', lastError: `не удалось: ${sec.host}`, problems: [], results: [{ ok: true, name: 'DNS', detail: 'резолвер 198.51.100.4' }], log: b.last, previous: [],
  settings: { mode: 'full', protocol: 'socks5', host: sec.host, username: sec.username, passwordEnc: 'QUJD', dnsServer: '198.51.100.9', guardedApps: [{ name: 'Секретный Чат' }], excludedApps: [], bypass: {} } }, c);
for (const bad of [sec.host, sec.username, 'QUJD', '198.51', 'Секретный', sec.password]) assert.ok(!text.includes(bad), `в отчёте «${bad}»`);
assert.ok(text.includes('пароль есть') && text.includes('SOCKS5'));
console.log('отчёт о проблеме без личных данных: OK');
