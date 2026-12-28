'use strict';
// Место по IP: какому сервису верить. Размеры окна: какой вид при каком размере.
const assert = require('assert');
const { pickPlace } = require('../src/timezone');
const { windowKind, planLayout } = require('../renderer/layout');

const msk = { lat: 55.75, lon: 37.62 }, kzn = { lat: 55.79, lon: 49.12 };
assert.strictEqual(pickPlace([]), null);
assert.strictEqual(pickPlace([{ ...msk, city: '', weight: 3 }]), null, 'центр страны без города — не место');
assert.strictEqual(pickPlace([{ ...msk, city: undefined, weight: 1 }, { ...kzn, city: 'Казань', weight: 2 }, null]).city, 'Казань');
assert.strictEqual(pickPlace([{ ...msk, city: 'Москва', weight: 3 }, { ...kzn, city: 'Казань', weight: 2 }, { lat: 55.82, lon: 49.05, city: 'Kazan', weight: 2 }]).city, 'Казань', 'две базы сошлись — верим им');
assert.strictEqual(pickPlace([{ ...msk, city: 'Москва', weight: 3 }, { ...kzn, city: 'Казань', weight: 2 }]).city, 'Москва', 'все разошлись — верим самой точной');

const kinds = { '264x56': 'strip', '360x170': 'card', '700x360': 'card', '200x200': 'square', '200x340': 'tower', '320x700': 'tower', '460x720': 'win', '700x500': 'win', '820x560': 'desk', '1920x1040': 'desk' };
for (const [k, want] of Object.entries(kinds)) assert.strictEqual(windowKind(...k.split('x').map(Number)), want, k);
// ни при каком размере в расчётах не появляется NaN или отрицательный радиус
for (let w = 200; w <= 2600; w += 60) for (let h = 56; h <= 1500; h += 36) for (const open of [false, true]) {
  const { scene, box } = planLayout(w, h, open, 1);
  for (const [k, v] of Object.entries({ ...scene, ...box })) assert.ok(Number.isFinite(v), `${w}x${h} ${k}`);
  assert.ok(box.near > 0 && box.far > 0 && box.near >= box.far && scene.Q > 0, `${w}x${h}`);
}
console.log('место по IP и размеры окна: OK');
