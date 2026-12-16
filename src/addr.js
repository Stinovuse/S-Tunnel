'use strict';
// Диапазоны адресов «всё, кроме …» для правил брандмауэра Windows
// (правило принимает список диапазонов вида a-b через запятую).
const net = require('net');

function v4ToBig(ip) { return BigInt(ip.split('.').reduce((n, o) => n * 256 + (+o), 0)); }
function bigToV4(n) { return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.'); }

function v6ToBig(ip) {
  let [head, tail] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : null;
  const parts = t === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return parts.reduce((n, p) => (n << 16n) + BigInt(parseInt(p || '0', 16)), 0n);
}
function bigToV6(n) {
  const parts = [];
  for (let i = 7; i >= 0; i--) parts.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  return parts.join(':');
}

/** CIDR или одиночный адрес -> [start, end] (BigInt) и семейство. */
function toRange(spec) {
  const [ip, bits] = String(spec).split('/');
  const fam = net.isIP(ip);
  if (!fam) throw new Error(`не адрес: ${spec}`);
  const width = fam === 4 ? 32n : 128n;
  const b = bits === undefined ? width : BigInt(bits);
  const base = fam === 4 ? v4ToBig(ip) : v6ToBig(ip);
  const size = 1n << (width - b);
  const start = (base / size) * size;
  return { fam, start, end: start + size - 1n };
}

/**
 * Дополнение: все адреса семейства fam, КРОМЕ перечисленных.
 * @param {4|6} fam
 * @param {string[]} except CIDR/адреса (адреса другого семейства игнорируются)
 * @returns {string[]} диапазоны «a-b» (или одиночные адреса)
 */
function complement(fam, except) {
  const max = fam === 4 ? (1n << 32n) - 1n : (1n << 128n) - 1n;
  const fmt = fam === 4 ? bigToV4 : bigToV6;
  const ranges = except.map(toRange).filter((r) => r.fam === fam).sort((a, b) => (a.start < b.start ? -1 : 1));
  const out = [];
  let cur = 0n;
  for (const r of ranges) {
    if (r.start > cur) out.push([cur, r.start - 1n]);
    if (r.end + 1n > cur) cur = r.end + 1n;
  }
  if (cur <= max) out.push([cur, max]);
  return out.map(([a, b]) => (a === b ? fmt(a) : `${fmt(a)}-${fmt(b)}`));
}

module.exports = { complement, toRange };
