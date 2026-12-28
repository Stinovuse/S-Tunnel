'use strict';
// Настоящая Windows: скачать утилиты обхода с GitHub, сверить суммы, поставить их в закрытую папку.
// Запускается в сборке; локально — только на ненужной машине.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { Bypass, BASE, TG_EXE, ZAPRET_DIR } = require('../src/bypass');
const protect = require('../src/protect');
(async () => {
  let cfg = { zapretVersion: '1.0', tgVersion: '1.0' };
  const b = new Bypass({ getCfg: () => cfg, setCfg: (p) => { cfg = { ...cfg, ...p }; }, log: (l) => console.log('    ', l), tunnelState: () => 'off', hasExclusions: () => false });
  // папка прежней версии: открыта, внутри свой список и чужой файл
  fs.mkdirSync(path.join(ZAPRET_DIR, 'lists'), { recursive: true });
  fs.writeFileSync(path.join(ZAPRET_DIR, 'lists', 'list-general-user.txt'), 'my-site.example\r\n');
  fs.writeFileSync(path.join(ZAPRET_DIR, 'service.bat'), 'evil');
  await b.secure();
  assert.ok(!fs.existsSync(ZAPRET_DIR)); assert.strictEqual(cfg.zapretVersion, '');
  await b.installZapret(true); await b.installTg(true);
  assert.strictEqual(await protect.check(BASE), 'ok');
  assert.ok(fs.statSync(path.join(ZAPRET_DIR, 'service.bat')).size > 100);
  assert.match(fs.readFileSync(path.join(ZAPRET_DIR, 'lists', 'list-general-user.txt'), 'utf8'), /my-site/);
  console.log(' ok  утилиты скачаны, суммы совпали, список сохранён', cfg, fs.statSync(TG_EXE).size);
  await b.startTgNow();
  await new Promise((r) => setTimeout(r, 8000));
  await b.refresh();
  const run = path.join(BASE, '_run');
  console.log(`     TG WS Proxy работает: ${b.status.tg}; распаковался в закрытую папку: ${fs.readdirSync(run).join(', ')}`);
  assert.ok(b.status.tg);
  await b.stopAll();
  await protect.recreate(BASE); fs.rmSync(BASE, { recursive: true, force: true });
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
