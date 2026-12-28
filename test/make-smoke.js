'use strict';
// Копия собранного приложения для проверки запуска в сборке. На серверах GitHub права администратора устроены
// не так, как на обычном компьютере: программа с пометкой «запускать от администратора» не может создать там
// свои изолированные процессы (так же ведёт себя любая версия). Поэтому в копии пометка снята, сами права есть.
const fs = require('fs');
fs.cpSync('dist/win-unpacked', 'dist/smoke', { recursive: true });
const exe = 'dist/smoke/S Tunnel.exe', b = fs.readFileSync(exe), from = 'requireAdministrator"', i = b.indexOf(from);
if (i < 0) throw new Error('в сборке нет пометки requireAdministrator');
b.write('asInvoker"'.padEnd(from.length), i, 'latin1');
fs.writeFileSync(exe, b);
