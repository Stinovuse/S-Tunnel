'use strict';
// Сторож блокировки: замечает выключенный и сброшенный брандмауэр, чинит только когда нужно.
const assert = require('assert');
const { FirewallWatch, problem } = require('../src/fwwatch');
const K = 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy';
const prof = (n, on = 1, out = 1) => `\r\n${K}\\${n}\r\n    EnableFirewall    REG_DWORD    0x${on}\r\n    DefaultOutboundAction    REG_DWORD    0x${out}\r\n\r\n${K}\\${n}\\Logging\r\n    LogFileSize    REG_DWORD    0x1000\r\n`;
const rule = (id, a, ours, act = 'TRUE', dir = 'Out') => `    ${id}    REG_SZ    v2.33|Action=${a}|Active=${act}|Dir=${dir}|Protocol=6|Name=x|${ours ? 'EmbedCtxt=STunnel|' : ''}\r\n`;
const reg = ({ on = 1, out = 1, rules = rule('{1}', 'Allow', 1) + rule('{2}', 'Block', 1) } = {}) => `${prof('DomainProfile')}${prof('PublicProfile', on, out)}${prof('StandardProfile')}\r\n${K}\\FirewallRules\r\n${rules}`;
assert.strictEqual(problem(reg(), false), null);
assert.strictEqual(problem(reg({ on: 0 }), false).kind, 'off');
assert.strictEqual(problem(reg({ out: 0 }), false).kind, 'rules');
assert.strictEqual(problem(reg({ rules: rule('{9}', 'Allow') }), false).kind, 'rules');
assert.strictEqual(problem(reg({ rules: rule('{1}', 'Allow', 1) + rule('{2}', 'Block', 1, 'FALSE') }), false).kind, 'rules');
assert.strictEqual(problem(reg({ rules: rule('{1}', 'Allow', 1) + rule('{2}', 'Block', 1) + rule('{3}', 'Allow') }), false), null, 'при запрещающих правилах чужие не важны');
assert.strictEqual(problem(reg({ rules: rule('{1}', 'Allow', 1) + rule('{3}', 'Allow') }), true).kind, 'foreign');
// правила изоляции самой Windows лежат в разделе с таким же именем: из-за них блокировка зря перестраивалась раз в минуту
assert.strictEqual(problem(reg({ rules: rule('{1}', 'Allow', 1) }) + `\r\n${K}\\RestrictedServices\\AppIso\\FirewallRules\r\n${rule('{4}', 'Allow')}`, true), null);
assert.strictEqual(problem(reg({ rules: rule('{1}', 'Allow', 1) + rule('{3}', 'Allow', 0, 'FALSE') + rule('{4}', 'Allow', 0, 'TRUE', 'In') }), true), null);
assert.strictEqual(problem('мусор', false), null);
(async () => {
  let text = reg({ on: 0 }), fixed = 0, on = 0, told = 0, ok = true;
  const t = { gen: 1, fwParams: {}, guarded: () => ok, log() {}, repairKillSwitch: async () => { fixed++; return true; } };
  const w = new FirewallWatch({ tunnel: t, onFix: () => told++ }); w.read = async () => text; w.turnOn = async () => { on++; }; let shut = 0; w.shut = async () => { shut++; };
  assert.strictEqual(await w.tick(), true); assert.deepStrictEqual([fixed, on, told], [1, 1, 1]);
  await w.tick(); await w.tick(); assert.strictEqual(fixed, 3); await w.tick(); assert.strictEqual(fixed, 3, 'не чаще раза в 10 секунд, если ломают снова и снова'); assert.strictEqual(told, 1);
  assert.strictEqual(shut, 0); text = reg({ rules: '' }); w.fixes = []; await w.tick(); assert.deepStrictEqual([fixed, shut], [4, 1]); fixed = 3;
  text = reg(); w.fixes = []; await w.tick(); assert.strictEqual(fixed, 3);
  // пока читали реестр, нажали «Отключить»: чинить уже нельзя, иначе интернет остался бы закрытым
  text = reg({ on: 0 }); w.read = async () => { t.gen++; return text; }; await w.tick(); assert.strictEqual(fixed, 3);
  w.read = async () => { ok = false; return text; }; await w.tick(); assert.strictEqual(fixed, 3);
  console.log('сторож блокировки: OK');
})().catch((e) => { console.error(e); process.exit(1); });
