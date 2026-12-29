'use strict';
// Инструкция собрана из текущего текста, а список чужих компонентов совпадает с тем, что входит в установщик.
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const read = (...p) => fs.readFileSync(path.join(root, ...p), 'utf8').replace(/\r\n/g, '\n');

assert.strictEqual(read('docs', 'instruction.html'), require('../build/docs').build(), 'запустите node build/docs.js');
console.log(' ok  страница инструкции не отстала от текста');

const core = read('.github', 'workflows', 'build.yml').match(/SING_BOX_VERSION: '?([\d.]+)/)[1];
assert.ok(read('docs', 'licenses', 'README.txt').includes(`sing-box/tree/v${core}`), `в лицензиях не sing-box ${core}`);
const list = read('docs', 'licenses', 'npm-packages.txt');
for (const [k, p] of Object.entries(JSON.parse(read('package-lock.json')).packages)) {
  if (k && !p.dev && !p.devOptional && !p.optional) assert.ok(list.includes(`\n${k.split('node_modules/').pop()} ${p.version} (`), `нет лицензии: ${k} ${p.version}`);
}
console.log(' ok  лицензии совпадают с составом установщика');
