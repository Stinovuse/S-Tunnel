'use strict';
// Планета из сот: рисует canvas, ничего не знает о туннеле. Данные приходят из app.js и widget.js
// через setState (состояние) и updateView (откуда и куда ведёт линия).
// Одна ячейка = один город или регион (данные Natural Earth): смещение номера, буква населения (a — мало, j — десятки миллионов), название
const CLOCK = {}, timeAt = (i) => { const z = ZONES[parseInt(ZONE.substr(i * 2, 2), 36)]; try { const f = CLOCK[z] || (CLOCK[z] = new Intl.DateTimeFormat('ru-RU', { timeZone: z, hour: '2-digit', minute: '2-digit', weekday: 'long' })), p = Object.fromEntries(f.formatToParts(new Date()).map((x) => [x.type, x.value])); return `${p.hour}:${p.minute}, ${p.weekday}`; } catch (e) { return ''; } };
const RAD = Math.PI / 180, INK = '#0a1020', DIST = 3, NEARZ = 1 / DIST; // DIST — камера на расстоянии 3 радиусов: ближнее крупнее, край уходит за горизонт
// Размеры сцены: задаёт setScene (обычное окно, весь экран, виджеты). от VL до VW — часть окна, не занятая меню и разделом
let W = 460, H = 460, HC = 720, FAR = 202, TOP = 58, CX = 230, FADE = 120, VW = 460, X0 = 34, X1 = 426, Q = 2, TAG = 13, FPS = 30, VL = 0, GLOW = 330;
function setScene(s) { ({ W, H, HC, FAR, TOP, CX, FADE, VW, X0, X1, Q, TAG, FPS, VL, GLOW } = s); }
const lim = (v, a, b) => Math.max(a, Math.min(b, v));
const vec = (lon, lat) => { const c = Math.cos(lat * RAD); return [c * Math.sin(lon * RAD), Math.sin(lat * RAD), c * Math.cos(lon * RAD)]; };
const geo = ([x, y, z]) => [Math.atan2(x, z) / RAD, Math.asin(lim(y, -1, 1)) / RAD];
const dot3 = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
// Сетка сот: икосаэдр, каждая грань поделена на N частей; соседние ячейки стыкуются по всей планете
function honey(N) {
  const f = (1 + Math.sqrt(5)) / 2, one = (v) => { const l = Math.hypot(...v); return v.map((x) => x / l); }, th = Math.atan(2);
  const I = [[-1, f, 0], [1, f, 0], [-1, -f, 0], [1, -f, 0], [0, -1, f], [0, 1, f], [0, -1, -f], [0, 1, -f], [f, 0, -1], [f, 0, 1], [-f, 0, -1], [-f, 0, 1]].map(one);
  const F = [[0, 11, 5], [0, 5, 1], [0, 1, 7], [0, 7, 10], [0, 10, 11], [1, 5, 9], [5, 11, 4], [11, 10, 2], [10, 7, 6], [7, 1, 8], [3, 9, 4], [3, 4, 2], [3, 2, 6], [3, 6, 8], [3, 8, 9], [4, 9, 5], [2, 4, 11], [6, 2, 10], [8, 6, 7], [9, 8, 1]];
  const V = [], ring = [], seen = new Map();
  for (const [a, b, c] of F) {
    const at = (i, j) => {
      const w = [N - i - j, i, j].map((k) => Math.sin(k / N * th)), v = one([0, 1, 2].map((d) => I[a][d] * w[0] + I[b][d] * w[1] + I[c][d] * w[2]));
      const key = v.map((x) => Math.round(x * 1e4) + 0).join(); let n = seen.get(key); if (n === undefined) { n = V.push(v) - 1; ring.push([]); seen.set(key, n); } return n;
    };
    const tri = (...t) => { const m = one([0, 1, 2].map((d) => V[t[0]][d] + V[t[1]][d] + V[t[2]][d])); t.forEach((n) => ring[n].push(m)); };
    for (let i = 0; i < N; i++) for (let j = 0; j < N - i; j++) { tri(at(i, j), at(i + 1, j), at(i, j + 1)); if (i + j < N - 1) tri(at(i + 1, j), at(i + 1, j + 1), at(i, j + 1)); }
  }
  const cells = V.map((v, n) => {
    const e = one(Math.hypot(v[0], v[2]) < 1e-6 ? [1, 0, 0] : [v[2], 0, -v[0]]), u = [v[1] * e[2] - v[2] * e[1], v[2] * e[0] - v[0] * e[2], v[0] * e[1] - v[1] * e[0]];
    const ang = (p) => Math.atan2(p[0] * u[0] + p[1] * u[1] + p[2] * u[2], p[0] * e[0] + p[1] * e[1] + p[2] * e[2]);
    return ring[n].sort((p, q) => ang(p) - ang(q));
  });
  return { V, cells };
}
const GRID = honey(26), DOTS = [], CELLS = [], FEET = [], TITLE = [], PEOPLE = [];
{ let at = 0; NAMES.split('|').forEach((x) => {
  const n = parseInt(x, 10), k = String(n).length, lv = x.charCodeAt(k) - 97; at += n;
  const v = [...GRID.V[at]], cell = GRID.cells[at].map((c) => v.map((o, i) => o + (c[i] - o) * 0.9)); v.h = 0.007 + 0.042 * (lv / 9) ** 2; // чем больше людей, тем выше сота
  DOTS.push(v); PEOPLE.push(lv / 9); TITLE.push(x.slice(k + 1)); FEET.push(cell); CELLS.push(cell.map((c) => c.map((o) => o * (1 + v.h))));
}); }
// свет слева сверху; палитра от тени к свету
const SUN = (() => { const v = [-0.62, 0.55, 0.56], l = Math.hypot(...v); return v.map((x) => x / l); })();
const TONE = [[0, 17, 27, 74], [0.3, 40, 60, 146], [0.62, 92, 124, 226], [0.85, 160, 184, 255], [1, 226, 234, 255]];
const tone = (t) => { let i = 1; while (i < TONE.length - 1 && t > TONE[i][0]) i++; const a = TONE[i - 1], b = TONE[i], k = Math.max(0, Math.min(1, (t - a[0]) / (b[0] - a[0]))); return [1, 2, 3].map((j) => a[j] + (b[j] - a[j]) * k); };
const rgb = (c) => `rgb(${c[0] | 0},${c[1] | 0},${c[2] | 0})`;
const FACE = Array.from({ length: 101 }, (_, i) => rgb(tone(i / 100))), SIDE = Array.from({ length: 101 }, (_, i) => rgb(tone(i / 100 * 0.55).map((x) => x * 0.72)));
const cellOf = (v) => { let n = 0, m = -2; DOTS.forEach((d, i) => { const k = dot3(d, v); if (k > m) { m = k; n = i; } }); return [n, m]; };
// Города, где стоят крупные дата-центры: Ашберн, Орегон, Сан-Хосе, Даллас, Чикаго, Монреаль, Сан-Паулу, Дублин, Лондон, Париж, Амстердам,
// Франкфурт, Стокгольм, Варшава, Милан, Мадрид, Дубай, Мумбаи, Сингапур, Гонконг, Сеул, Токио, Сидней, Йоханнесбург, Хельсинки, Стамбул
// Популярные направления мирового трафика: крупные узлы обмена и подводные кабели между ними
const WORLD = (() => {
  const C = { ny: [-74, 40.7], ash: [-77.5, 39], mia: [-80.2, 25.8], chi: [-87.6, 41.9], dal: [-96.8, 32.8], la: [-118.2, 34], sj: [-121.9, 37.3], sea: [-122.3, 47.6], tor: [-79.4, 43.7], mex: [-99.1, 19.4], bog: [-74.1, 4.6], sp: [-46.6, -23.5], ba: [-58.4, -34.6], scl: [-70.7, -33.5], lon: [-0.1, 51.5], dub: [-6.3, 53.3], par: [2.35, 48.9], mrs: [5.4, 43.3], mad: [-3.7, 40.4], fra: [8.7, 50.1], sto: [18.1, 59.3], hel: [24.9, 60.2], waw: [21, 52.2], mil: [9.2, 45.5], msk: [37.6, 55.8], ist: [28.9, 41], cai: [31.2, 30], dxb: [55.3, 25.2], bom: [72.9, 19.1], maa: [80.3, 13.1], del: [77.2, 28.6], ala: [76.9, 43.2], sin: [103.8, 1.35], jak: [106.8, -6.2], hk: [114.2, 22.3], sha: [121.5, 31.2], sel: [127, 37.6], tyo: [139.7, 35.7], syd: [151.2, -33.9], per: [115.9, -32], lag: [3.4, 6.5], nbo: [36.8, -1.3], jnb: [28, -26.2], cpt: [18.4, -33.9] };
  return 'lon-ny par-ny dub-ny mad-ash lon-fra lon-par par-fra fra-waw fra-mil fra-sto sto-hel hel-msk msk-fra msk-sto msk-ala waw-msk ist-fra ist-msk mil-ist mrs-cai mad-par lon-mad mrs-dxb cai-dxb dxb-bom dxb-fra dxb-ist ala-del bom-sin maa-sin del-dxb hk-sin sin-jak sin-tyo hk-tyo sha-tyo sel-tyo hk-sha del-hk msk-sha sin-per syd-per syd-sin syd-tyo tyo-sea ny-chi ny-mia chi-sea ash-dal dal-la la-sj sea-sj tor-ny mex-dal mia-bog mia-sp sp-ba ba-scl bog-scl sp-lag mad-sp lag-lon lag-cpt jnb-cpt jnb-nbo nbo-dxb nbo-bom cai-nbo'.split(' ')
    .map((x) => x.split('-').map((k) => cellOf(vec(...C[k]))[0])).filter(([a, b]) => a !== b);
})();
const SERVERS = [...new Set([[-77.5, 39], [-121.2, 45.6], [-121.9, 37.3], [-96.8, 32.8], [-87.6, 41.9], [-73.6, 45.5], [-46.6, -23.5], [-6.3, 53.3], [-0.1, 51.5], [2.35, 48.9], [4.9, 52.4], [8.7, 50.1], [18.1, 59.3], [21, 52.2], [9.2, 45.5], [-3.7, 40.4], [55.3, 25.2], [72.9, 19.1], [103.8, 1.35], [114.2, 22.3], [127, 37.6], [139.7, 35.7], [151.2, -33.9], [28, -26.2], [24.9, 60.2], [28.9, 41]].map((c) => cellOf(vec(...c))[0]))];
function slerp(a, b, t) {
  const w = Math.acos(lim(dot3(a, b), -1, 1)), s = Math.sin(w) || 1e-6, p = Math.sin((1 - t) * w) / s, q = Math.sin(t * w) / s;
  return [a[0] * p + b[0] * q, a[1] * p + b[1] * q, a[2] * p + b[2] * q];
}
const out = (x) => 1 - Math.pow(1 - lim(x, 0, 1), 3);
class Globe {
  constructor(canvas) {
    this.cv = canvas; this.ph = 0.3; this.leak = null; this.last = 0; this.pulseAt = -1e9; this.flashAt = -1e9; this.heat = 0;
    this.vel = { lon: 0, lat: 0, p: 0, amb: 0, r: 0, sw: 0, gap: 0, flow: 0, top: 0, h: 0, low: 0, cx: 0 };
    this.tint = null; this.zoom = 208; this.spin = { lon: 0, lat: 0 }; this.demo = -1; this.links = []; this.over = null; this.live = true;
    this.state = { planet: false, held: false, ping: 0 }; this.apps = []; this.tags = true;
    const media = matchMedia('(prefers-reduced-motion: reduce)'); this.calm = media.matches;
    media.addEventListener('change', () => { this.calm = media.matches; this.dirty = true; this.wake(); });
    document.addEventListener('visibilitychange', () => { if (!document.hidden) this.wake(); });
    canvas.parentElement.addEventListener('wheel', (e) => { if (!this.state.planet) return; e.preventDefault(); this.zoomBy(Math.exp(-lim(e.deltaY, -120, 120) * 0.0016)); }, { passive: false });
  }
  // Новая цель камеры. st: off | connecting | on | warn | fail | lost; a, b — номера сот «Вы» и прокси
  updateView(v) {
    const { ai, bi, p, box, planet } = v, st = v.st === 'stuck' ? 'warn' : v.st, a = DOTS[ai], b = DOTS[bi], off = st === 'off', up = !!v.up;
    this.view = { a, b, ai, bi, st: st === 'warn' ? 'on' : st, city: v.city, warn: st === 'warn', guess: v.guess }; this.litRGB = v.lit; this.state.planet = planet;
    const [lon, lat] = off ? geo(a) : geo(slerp(a, b, 0.5));
    this.goal = { lon, lat: lim(lat - v.tilt, -36, 44), p, amb: off ? 1 : 0, r: box.near, low: 0, cx: planet ? W / 2 : CX, sw: 0, gap: st === 'lost' ? 1 : 0, top: box.top, h: up ? v.upH : H, flow: st !== 'on' && st !== 'warn' ? 0 : v.busy ? 1 : 0.35 };
    if (!off) Object.assign(this.goal, this.frame(a, b, lon, lat, box));
    if (!this.cur) this.cur = { ...this.goal };
    if (planet) Object.assign(this.goal, { lon: this.cur.lon, lat: this.cur.lat, r: this.zoom, top: v.py - this.zoom, h: v.ph });
    this.wake();
  }
  resize() { this.cv.width = Math.round(W * Q); this.cv.height = Math.round(HC * Q); this.layKey = ''; this.fk = ''; this.dirty = true; if (this.cur && this.view) this.paint(performance.now()); this.wake(); }
  jump() { if (this.goal) { this.cur = { ...this.goal }; for (const k in this.vel) this.vel[k] = 0; this.dirty = true; } }
  zoomBy(k) { const [lo, hi] = this.zooms || [190, 560]; this.zoom = lim(this.zoom * k, lo, hi); if (this.onZoom) this.onZoom(); }
  openPlanet(z) { this.zoom = z; this.spin = { lon: 0, lat: 0 }; this.over = null; }
  at(e) { const r = this.cv.getBoundingClientRect(), k = r.width / W; return [(e.clientX - r.left) / k, (e.clientY - r.top) / k]; }
  move(e) { if (this.drag) return; this.over = this.at(e); this.dirty = true; this.wake(); }
  leave() { this.over = null; this.dirty = true; this.wake(); }
  grab(e, held) {
    if (e.button > 0) return;
    let last = this.at(e), t0 = performance.now(); this.drag = true; this.spin = { lon: 0, lat: 0 }; held(true);
    const turn = (ev) => {
      const p = this.at(ev), now = performance.now(), dt = Math.max(8, now - t0) / 1000, k = 1 / (this.cur.r * Math.sqrt((DIST + 1) / (DIST - 1)) * RAD), dx = p[0] - last[0], dy = p[1] - last[1];
      const dlon = -dx * k / Math.max(0.35, Math.cos(this.cur.lat * RAD)), dlat = dy * k; this.cur.lon += dlon; this.cur.lat = lim(this.cur.lat + dlat, -78, 78);
      this.spin = this.calm ? { lon: 0, lat: 0 } : { lon: this.spin.lon * 0.6 + dlon / dt * 0.4, lat: this.spin.lat * 0.6 + dlat / dt * 0.4 }; last = p; t0 = now; this.over = p; this.dirty = true; this.wake();
    };
    const drop = () => { window.removeEventListener('pointermove', turn); window.removeEventListener('pointerup', drop); window.removeEventListener('pointercancel', drop); if (performance.now() - t0 > 90) this.spin = { lon: 0, lat: 0 }; this.drag = false; held(false); };
    window.addEventListener('pointermove', turn); window.addEventListener('pointerup', drop); window.addEventListener('pointercancel', drop);
  }
  key(e) {
    const d = { ArrowLeft: [-40, 0], ArrowRight: [40, 0], ArrowUp: [0, 32], ArrowDown: [0, -32] }[e.key];
    if (e.key === '+' || e.key === '=') this.zoomBy(1.2); else if (e.key === '-') this.zoomBy(1 / 1.2);
    else if (d) { if (this.calm) { this.cur.lon += d[0] / 3; this.cur.lat = lim(this.cur.lat + d[1] / 3, -78, 78); this.dirty = true; } else this.spin = { lon: d[0], lat: d[1] }; this.wake(); e.preventDefault(); }
  }
  // Программа пытается выйти мимо прокси, kill switch её останавливает
  tryLeak(t, app) {
    const { a } = this.view, P = this.P || this.project(), o = P(a), far = SERVERS.filter((n) => { const w = dot3(DOTS[n], a); return w < 0.97 && w > 0.2 && P(DOTS[n])[2] > 0.1; });
    if (!far.length || !o || document.hidden) return; far.sort((x, y) => Math.abs(P(DOTS[x])[0] - this.cur.cx) - Math.abs(P(DOTS[y])[0] - this.cur.cx));
    this.leak = { t, to: far[Math.min(1, far.length - 1)], app }; this.wake();
  }
  // Сигнал по линии = настоящая проверка защиты
  pulse() { if (this.calm || !this.view || this.view.st !== 'on') return; this.pulseAt = performance.now(); this.wake(); }
  // Линии бегают всё время, пока окно видно. Свёрнутое или спрятанное окно не рисует ни одного кадра.
  wake() {
    if (this.raf || !this.view || document.hidden) return;
    this.last = 0;
    const tick = (now) => {
      if (!this.cv || document.hidden) { this.raf = 0; return; }
      const c = this.cur, g = this.goal, w = this.vel, off = this.view.st === 'off', on = this.view.st === 'on';
      if (this.live) g.amb = (off || (on && this.closed)) && !this.calm ? 1 : 0;
      if (this.live) g.sw = this.calm || this.state.planet ? 0 : off ? 8 : on && this.closed ? 2 : 0; if (this.live && this.calm) this.closed = on;
      if (this.view.st === 'on' && c.p > 0.985 && c.gap < 0.03 && !this.closed) { this.closed = true; this.flashAt = now; }
      if (this.view.st !== 'on') this.closed = false;
      const idle = this.live && !this.calm && (off || on || this.view.st === 'lost' || now - this.pulseAt < 2600 || now - this.flashAt < 1500);
      if (this.state.planet) { g.lon = c.lon; g.lat = c.lat; }
      const turn = ((g.lon - c.lon + 540) % 360 + 360) % 360 - 180;
      const moving = Math.abs(turn) > 0.05 || Math.abs(g.lat - c.lat) > 0.05 || Math.abs(g.p - c.p) > 0.002 || Math.abs(g.gap - c.gap) > 0.002 || Math.abs(g.h - c.h) > 0.5 || Math.abs(g.top - c.top) > 0.2 || this.drag || Math.abs(this.spin.lon) + Math.abs(this.spin.lat) > 0.6 || Math.abs(g.amb - c.amb) > 0.01 || Math.abs(g.r - c.r) > 0.2 || Math.abs(w.lon) + Math.abs(w.lat) > 0.3 || Math.abs(w.p) > 0.01;
      this.raf = requestAnimationFrame(tick);
      if (!moving && !this.dirty && this.last && now - this.last < 1000 / FPS - 3) return; // в покое 30 кадров в секунду, в виджете меньше
      const dt = this.last ? Math.min(64, now - this.last) / 1000 : 0; this.last = now; this.dirty = false;
      if (this.state.planet && !this.drag && dt) { // после броска планета докручивается по инерции
        c.lon += this.spin.lon * dt; c.lat = lim(c.lat + this.spin.lat * dt, -78, 78); const k = Math.exp(-dt * 2.4); this.spin.lon *= k; this.spin.lat *= k;
      }
      if (this.state.planet) { g.lon = c.lon; g.lat = c.lat; w.lon = w.lat = 0; }
      if (this.calm) { Object.assign(c, g); for (const k in w) w[k] = 0; }
      else { // пружина без отскока: при новой цели движение продолжается с текущей скоростью
        const far = { lon: c.lon + turn, lat: g.lat, p: g.p, amb: g.amb, r: g.r, sw: g.sw, gap: g.gap, flow: g.flow, top: g.top, h: g.h, low: g.low, cx: g.cx }, n = Math.max(1, Math.ceil(dt / 0.008)), h = dt / n;
        for (const k in far) { const o = 2 * Math.PI / (k === 'p' ? 0.95 : k === 'amb' ? 0.8 : k === 'gap' ? 0.6 : k === 'low' ? 0.5 : k === 'sw' ? 2.4 : 1.25); for (let i = 0; i < n; i++) { w[k] += (o * o * (far[k] - c[k]) - 2 * o * w[k]) * h; c[k] += w[k] * h; } }
        c.p = lim(c.p, 0, 1); c.gap = lim(c.gap, 0, 1); c.flow = lim(c.flow, 0, 1); this.ph += dt * (0.22 + 0.75 * c.flow);
      }
      this.heat = lim(Math.max(this.heat * Math.exp(-dt * 3.2), Math.abs(w.p) * 1.5), 0, 1);
      if (!moving && !idle) { Object.assign(c, { lat: g.lat, p: g.p, amb: g.amb, r: g.r, sw: g.sw, gap: g.gap, top: g.top, h: g.h, low: g.low, cx: g.cx }); this.heat = 0; }
      this.paint(this.live && !this.calm ? now : 5200);
      if (!moving && !idle) { cancelAnimationFrame(this.raf); this.raf = 0; }
    };
    this.raf = requestAnimationFrame(tick);
  }
  project(sway = 0, nod = 0) {
    const R = this.cur.r, CY = (this.cur.top ?? TOP) + R, f = R * Math.sqrt(DIST * DIST - 1);
    const a = (this.cur.lon + sway) * RAD, b = (this.cur.lat + nod) * RAD, ca = Math.cos(a), sa = Math.sin(a), cb = Math.cos(b), sb = Math.sin(b);
    return (v, h = 1 + (v.h || 0)) => {
      const x = (v[0] * ca - v[2] * sa) * h, z1 = v[0] * sa + v[2] * ca, y = (v[1] * cb - z1 * sb) * h, z = (v[1] * sb + z1 * cb) * h, k = f / (DIST - z);
      return [this.cur.cx + x * k, CY - y * k, (z - NEARZ) / (1 - NEARZ), (x * x + y * y) * k * k / (R * R), x, y, z];
    };
  }
  // Неподвижные слои: сияние атмосферы с океаном (под сотами) и дымка с тенью (поверх). Считаются один раз для каждого масштаба.
  layers() {
    const R = this.cur.r, top = this.cur.top, see = lim((this.cur.h - H) / 340, 0, 1), key = R.toFixed(1) + '/' + top.toFixed(1) + '/' + see.toFixed(2) + '/' + this.cur.cx.toFixed(1); if (this.layKey === key) return; this.layKey = key;
    const CY = top + R, k = R / FAR, make = (n) => { const c = this[n] || (this[n] = document.createElement('canvas')); c.width = W * Q; c.height = HC * Q; const g = c.getContext('2d'); g.setTransform(Q, 0, 0, Q, 0, 0); return g; };
    const ball = (g, x, y, r0, r1, stops) => { const q = g.createRadialGradient(x, y, r0, x, y, r1); stops.forEach(([t, c]) => q.addColorStop(t, c)); g.fillStyle = q; };
    let g = make('under');
    ball(g, this.cur.cx - 30 * k, CY - 26 * k, R * 0.9, R * 1.42, [[0, 'rgba(96,132,255,.5)'], [0.16, 'rgba(84,116,246,.36)'], [0.34, 'rgba(66,92,220,.18)'], [0.62, 'rgba(52,72,190,.06)'], [1, 'rgba(40,60,160,0)']]); g.fillRect(0, 0, W, HC);
    ball(g, this.cur.cx - 5 * k, CY - 5 * k, R * 0.985, R * 1.06, [[0, 'rgba(190,210,255,.95)'], [0.25, 'rgba(140,170,255,.5)'], [1, 'rgba(110,140,255,0)']]); g.fillRect(0, 0, W, HC); // тонкая яркая кромка
    g.beginPath(); g.arc(this.cur.cx, CY, R, 0, 7); g.save(); g.clip();
    ball(g, this.cur.cx + 40 * k, CY + 46 * k, R * 0.1, R * 1.32, [[0, '#050920'], [0.5, '#081032'], [0.78, '#101c5a'], [0.92, '#2540a8'], [1, '#6f93ff']]); g.fillRect(0, 0, W, HC);
    ball(g, this.cur.cx + SUN[0] * R * 0.72, CY - SUN[1] * R * 0.95, 0, R * 0.62, [[0, 'rgba(120,150,255,.34)'], [0.4, 'rgba(84,112,240,.14)'], [1, 'rgba(60,90,220,0)']]); g.fillRect(0, 0, W, HC); // блик на воде
    g.restore();
    g = make('above');
    g.beginPath(); g.arc(this.cur.cx, CY, R + 1, 0, 7); g.save(); g.clip();
    ball(g, this.cur.cx + 12 * k, CY + 14 * k, R * 0.74, R * 1.09, [[0, 'rgba(96,130,255,0)'], [0.45, 'rgba(100,134,255,.1)'], [0.8, 'rgba(124,156,255,.36)'], [1, 'rgba(176,198,255,.72)']]); g.fillRect(0, 0, W, HC); // воздух у горизонта
    ball(g, this.cur.cx + SUN[0] * R * 0.75, CY - SUN[1] * R * 1.05, R * 0.45, R * 1.65, [[0, 'rgba(5,8,26,0)'], [0.45, `rgba(5,8,26,${0.22 - 0.14 * see})`], [1, `rgba(5,8,26,${0.72 - 0.42 * see})`]]); g.fillRect(0, 0, W, HC); // тень справа
    g.restore();
  }
  sphere(g, P, now) {
    const { a, b, st } = this.view, c = this.cur, on = st === 'on', span = Math.acos(lim(dot3(a, b), -1, 1)), nrm = [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]], nl = Math.hypot(...nrm) || 1;
    const front = c.p * span + 0.04, heat = st === 'fail' ? 0 : this.heat, fl = (now - this.flashAt) / 1100, list = [];
    this.layers(); g.drawImage(this.under, 0, 0, W, HC);
    DOTS.forEach((v, i) => {
      const p = P(v, 1); if (p[2] < 0.035 || p[1] > Math.min(HC, this.cur.h) + 14 || p[0] < -16 || p[0] > W + 16) return;
      let e = 0, ok = false; // волна света идёт от вас к прокси вместе с линией и приподнимает соты
      if (heat > 0.02 && st !== 'off') { const d = Math.acos(lim(dot3(v, a), -1, 1)) - front, side = dot3(v, nrm) / nl / 0.3; e = heat * 0.95 * Math.exp(-side * side) * Math.exp(-(d > 0 ? d * d / 0.006 : d * d / 0.09)); }
      if (on && fl > 0 && fl < 1) { const d = (Math.acos(lim(dot3(v, b), -1, 1)) - 0.5 * out(fl)) / 0.085, f = (1 - fl) * 0.95 * Math.exp(-d * d); if (f > e) { e = f; ok = true; } }
      list.push([p[2], i, Math.max(0, p[4] * SUN[0] + p[5] * SUN[1] + p[6] * SUN[2]), e < 0.03 ? 0 : e, ok]);
    });
    list.sort((x, y) => x[0] - y[0]); // дальние сначала
    for (const [z, i, lit, e, ok] of list) {
      const low = lim((z - 0.06) / 0.2, 0, 1), hh = DOTS[i].h, up = (1 + hh * low) / (1 + hh) + e * 0.05, F = FEET[i], /* у горизонта соты прижаты к поверхности */ n = F.length, foot = F.map((q) => P(q, 1)), top = CELLS[i].map((q) => P(q, up));
      const t = Math.round(100 * lim((0.12 + 0.24 * lim((c.h - H) / 340, 0, 1) * (1 - lit) + 0.62 * lit) * (0.78 + 0.22 * PEOPLE[i]) + 0.32 * PEOPLE[i] * PEOPLE[i], 0, 1));
      g.globalAlpha = lim((z - 0.03) / 0.12, 0, 1); g.fillStyle = low < 0.5 ? FACE[t] : SIDE[t]; g.beginPath(); // видимые боковые грани
      for (let j = 0; j < n; j++) { const A = foot[j], B = foot[(j + 1) % n], C = top[(j + 1) % n], D = top[j]; if ((B[0] - A[0]) * (D[1] - A[1]) - (B[1] - A[1]) * (D[0] - A[0]) > 0) continue; g.moveTo(A[0], A[1]); g.lineTo(B[0], B[1]); g.lineTo(C[0], C[1]); g.lineTo(D[0], D[1]); g.closePath(); }
      g.fill();
      if (e) { const q = tone(t / 100), w = ok ? [126, 240, 150] : [240, 196, 255]; g.fillStyle = rgb(q.map((x, j) => x + (w[j] - x) * e)); } else g.fillStyle = FACE[t];
      g.beginPath(); top.forEach((q, j) => { if (j) g.lineTo(q[0], q[1]); else g.moveTo(q[0], q[1]); }); g.closePath(); g.fill();
    }
    g.globalAlpha = 1; g.drawImage(this.above, 0, 0, W, HC);
  }
  shape(g, P, cell) { g.beginPath(); cell.forEach((v, j) => { const q = P(v); if (j) g.lineTo(q[0], q[1]); else g.moveTo(q[0], q[1]); }); g.closePath(); }
  // Соединения с серверами: по миру между крупными узлами и ваши собственные. Выключено: программы идут от вас напрямую. Включено: наружу их ведёт прокси.
  // Каждое живёт как настоящее: запрос, ответ сервера, обмен пакетами, закрытие.
  connect(g, P, now, mine, wcol, from) {
    const seen = (n) => { const q = P(DOTS[n]); return q[2] > 0.14 && q[1] < this.cur.h - 62 && q[0] > (this.state.planet ? 0 : VL) + 8 && q[0] < (this.state.planet ? W : VW) - 8; };
    this.links = this.links.filter((l) => now - l.t < l.life && (l.world || l.from === from));
    if (this.nextLink === undefined || now - this.nextLink > 4000) this.nextLink = now;
    if (now >= this.nextLink && this.cur.amb > 0.5) {
      const own = this.links.filter((l) => !l.world).length, wide = this.links.length - own;
      // две трети линий идут по миру, остальные ваши
      if (wide < 8 && (wide < own * 2 + 2 || own >= 4)) {
        const free = WORLD.filter(([x, y]) => x !== from && y !== from && seen(x) && seen(y) && !this.links.some((l) => (l.from === x && l.to === y) || (l.from === y && l.to === x)));
        if (free.length) { const r = free[Math.floor(Math.random() * free.length)], flip = Math.random() < 0.5; this.links.push({ world: true, from: r[flip ? 1 : 0], to: r[flip ? 0 : 1], t: now, life: 3800 + Math.random() * 3400 }); }
      } else if (own < 4) {
        const free = SERVERS.filter((n) => n !== from && seen(n) && !this.links.some((l) => l.to === n));
        if (free.length) { const idle = this.view.st === 'on' ? this.apps.filter((x) => !this.links.some((l) => l.app === x)) : []; this.links.push({ from, to: free[Math.floor(Math.random() * free.length)], app: idle[Math.floor(Math.random() * idle.length)], t: now, life: 5200 + Math.random() * 3600 }); }
      }
      this.nextLink = now + 240 + Math.random() * 380;
    }
    for (const l of this.links) {
      const A = DOTS[l.from], B = DOTS[l.to], t = now - l.t, left = l.life - t, w = Math.acos(lim(dot3(A, B), -1, 1)), up = 0.04 + 0.15 * w, go = 380 + 420 * w;
      const col = l.world ? wcol : mine, p = P(A), e = P(B), k = g.createLinearGradient(p[0], p[1], e[0], e[1]), dim = this.cur.amb * lim(left / 420, 0, 1);
      k.addColorStop(0, col[0]); k.addColorStop(1, col[1]); g.strokeStyle = k; g.lineWidth = 1.5;
      g.globalAlpha = dim * 0.34; g.strokeStyle = '#04071a'; g.lineWidth = 2.4; this.arc(g, P, A, B, 0, out(t / go), 0.004); // тень на земле
      g.strokeStyle = k; g.lineWidth = 1.6; g.globalAlpha = dim * 0.92; this.arc(g, P, A, B, 0, out(t / go), up);
      if (l.world && p[2] > 0.03) { g.globalAlpha = dim * 0.6; g.fillStyle = col[0]; this.shape(g, P, CELLS[l.from]); g.fill(); }
      if (t > go) { // сервер ответил
        const r = (t - go) / 520; g.globalAlpha = dim; g.fillStyle = col[1]; if (e[2] > 0.03) { this.shape(g, P, CELLS[l.to]); g.globalAlpha = dim * (r < 1 ? 1 : 0.62); g.fill(); }
        for (let i = 0; i < 3; i++) { // пакеты: ответ, запрос, ответ
          const q = ((t - go) / (go * 1.25) - i * 0.62) % 1.9; if (q < 0 || q > 1) continue;
          const x = i % 2 ? q : 1 - q, c = P(slerp(A, B, x), 1 + A.h * (1 - x) + B.h * x + up * Math.sin(Math.PI * x)); if (c[2] < 0 && c[3] < 1) continue;
          g.globalAlpha = dim; g.fillStyle = '#fff'; g.beginPath(); g.arc(c[0], c[1], 1.7, 0, 7); g.fill();
        }
      }
    }
    g.globalAlpha = 1;
  }
  arc(g, P, a, b, t0, t1, lift) {
    const n = Math.max(6, Math.ceil(70 * (t1 - t0))); let pen = false, end = null; g.beginPath();
    for (let i = 0; i <= n; i++) {
      const t = t0 + (t1 - t0) * i / n, q = P(slerp(a, b, t), 1 + (a.h || 0) * (1 - t) + (b.h || 0) * t + lift * Math.sin(Math.PI * t));
      if (q[2] < 0 && q[3] < 1) { pen = false; continue; }
      if (pen) g.lineTo(q[0], q[1]); else g.moveTo(q[0], q[1]); pen = true; end = q;
    }
    g.stroke(); return end;
  }
  paint(now) {
    if (!this.cv || !this.view) return;
    const g = this.cv.getContext('2d'), { a, b, st, city, warn } = this.view, live = st !== 'off', c = this.cur;
    const P = this.P = this.project(c.sw * Math.sin(now / 4600), c.sw * 0.3 * Math.sin(now / 3300)); // планета медленно поворачивается туда и обратно
    g.setTransform(Q, 0, 0, Q, 0, 0); g.globalAlpha = 1; g.shadowBlur = 0; g.clearRect(0, 0, W, HC); g.lineCap = 'round';
    this.sphere(g, P, now);
    if (c.amb > 0.02) this.connect(g, P, now, st === 'on' ? ['#56d364', '#a5f0b4'] : ['#8b6cff', '#ff8fd2'], st === 'on' ? ['#7f9cff', '#cdd8ff'] : ['#8b6cff', '#ff8fd2'], this.view[st === 'on' ? 'bi' : 'ai']);
    const fade = g.createLinearGradient(0, c.h - FADE, 0, c.h);
    fade.addColorStop(0, 'rgba(10,16,32,0)'); fade.addColorStop(0.62, 'rgba(10,16,32,.8)'); fade.addColorStop(1, INK);
    if (c.h - FADE < HC && !this.clear) { g.fillStyle = fade; g.fillRect(0, c.h - FADE, W, HC); }
    if (this.tags) this.ground(g);
    const on = st === 'on', lost = st === 'lost', bad = st === 'fail', qa = P(a), qb = P(b), w = Math.acos(lim(dot3(a, b), -1, 1)), lift = 0.06 + 0.19 * w, end = on && !warn ? '#56d364' : warn || bad || lost ? '#ffb86b' : '#ff8fd2';
    if (c.p > 0.004) {
      const k = g.createLinearGradient(qa[0], qa[1], qb[0], qb[1]);
      k.addColorStop(0, warn ? '#8a6a55' : on ? '#2f9e58' : bad ? '#8a6a55' : lost ? '#ffb86b' : '#8b6cff'); k.addColorStop(1, end); const thick = 2.6 + (on ? 2 * c.flow : 0), cutA = 0.5 - 0.16 * c.gap, cutB = 0.5 + 0.16 * c.gap;
      g.shadowColor = on && !warn ? 'rgba(86,211,100,.75)' : lost || warn ? 'rgba(255,184,107,.6)' : 'rgba(230,130,240,.8)'; g.shadowBlur = bad ? 0 : 26; if (bad) g.setLineDash([5, 6]); g.strokeStyle = k; g.lineWidth = 2.6;
      const ink = g.strokeStyle, sb = g.shadowBlur; g.shadowBlur = 0; g.strokeStyle = 'rgba(4,7,26,.45)'; g.lineWidth = 3.4; if (c.gap < 0.02) this.arc(g, P, a, b, 0, c.p, 0.004); g.strokeStyle = ink; g.shadowBlur = sb; g.lineWidth = thick;
      let head = null;
      if (c.gap < 0.01) head = this.arc(g, P, a, b, 0, c.p, lift);
      else { this.arc(g, P, a, b, 0, cutA, lift); g.globalAlpha = 1 - 0.5 * c.gap; this.arc(g, P, a, b, cutB, 1, lift); g.globalAlpha = 1; }
      g.shadowBlur = 0; g.setLineDash([]);
      if (bad && head) { g.strokeStyle = '#ffb86b'; g.lineWidth = 2.4; g.beginPath(); for (const s of [-1, 1]) { g.moveTo(head[0] - 5, head[1] - 5 * s); g.lineTo(head[0] + 5, head[1] + 5 * s); } g.stroke(); }
      if (st === 'connecting' && head) { g.fillStyle = '#fff'; g.shadowColor = '#ff8fd2'; g.shadowBlur = 30; g.beginPath(); g.arc(head[0], head[1], 3.6, 0, 7); g.fill(); g.shadowBlur = 0; }
      const spot = (x, r, al, col) => { const q = P(slerp(a, b, x), 1 + a.h * (1 - x) + b.h * x + lift * Math.sin(Math.PI * x)); if (al <= 0 || (q[2] < 0 && q[3] < 1)) return; g.globalAlpha = al; g.fillStyle = col; g.beginPath(); g.arc(q[0], q[1], r, 0, 7); g.fill(); g.globalAlpha = 1; };
      if (lost) { const s = ((this.live ? now : 700) % 1200) / 1000; if (s < 1) spot(s * cutA, 2.8, 1 - s * s * 0.6, '#fff'); } // попытки восстановить связь
      if (on && c.p > 0.97 && c.gap < 0.02) for (let i = 0; i < 16; i++) { // данные идут по туннелю: чем больше трафика, тем больше пакетов
        const inbound = i % 4 !== 0, x = (i * 0.618 + this.ph * (inbound ? 1 : 0.7)) % 1, al = lim(3 + 13 * c.flow - i, 0, 1) * lim(Math.min(x, 1 - x) * 12, 0, 1);
        spot(inbound ? 1 - x : x, inbound ? 2.1 : 1.7, al, inbound ? '#f2fff5' : '#a8ffbd');
      }
      if (on && c.p > 0.97) { // сигнал бежит по туннелю
        const s = (now - this.pulseAt) / 1500; if (s >= 0 && s < 1.12) { g.strokeStyle = '#e9fff0'; g.lineWidth = thick; this.arc(g, P, a, b, lim(s - 0.12, 0, 1), lim(s, 0, 1), lift); }
      }
    }
    const node = (n, col) => { const q = P(DOTS[n]); if (q[2] < 0.02) return; // горит сама ячейка города
      g.shadowColor = col; g.shadowBlur = 20; g.fillStyle = col; this.shape(g, P, CELLS[n]); g.fill(); g.shadowBlur = 0;
      g.strokeStyle = '#fff'; g.lineWidth = 1.6; g.lineJoin = 'round'; g.stroke(); };
    const big = TAG > 13, busy = [], tag = (q, text, col, up, soft) => { if (q[2] < 0 || !this.tags) return; g.font = `600 ${TAG}px Inter, 'Segoe UI', sans-serif`; const tw = g.measureText(text).width + (big ? 18 : 14), hh = big ? 12.5 : 10.5;
      const x = lim(q[0], (this.state.planet ? 0 : VL) + tw / 2 + 10, (this.state.planet ? W : VW) - tw / 2 - 10), y = up ? q[1] - (big ? 30 : 23) : q[1] + (big ? 30 : 23);
      if (soft && (y < 58 || busy.some((o) => Math.abs(o[0] - x) < (o[2] + tw) / 2 + 4 && Math.abs(o[1] - y) < 24))) return; busy.push([x, y, tw]);
      g.fillStyle = 'rgba(9,14,34,.86)'; g.beginPath(); g.roundRect(x - tw / 2, y - hh, tw, hh * 2, big ? 7 : 6); g.fill();
      g.fillStyle = col; g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillText(text, x, y + 0.5); };
    const above = (q, t) => q[1] > c.h - (big ? 80 : 59) || (P(slerp(a, b, t), 1 + lift * Math.sin(Math.PI * t))[1] > q[1] && q[1] > 84);
    this.shield(g, P, now);
    if (live) node(this.view.bi, warn ? '#ffb86b' : on ? '#56d364' : bad || lost ? '#8b97b8' : '#ff8fd2');
    node(this.view.ai, '#6f8dff');
    if (live) tag(qb, city, warn ? '#ffd9ae' : on ? '#8ff0a4' : '#ffffff', above(qb, 0.92));
    const hitNow = this.leak && now - this.leak.t > 280 && now - this.leak.t < 2700;
    tag(qa, hitNow ? `${this.leak.app}: прямой выход закрыт` : (on && !warn) || lost ? 'Вы (скрыто)' : this.view.guess ? this.view.guess : 'Вы', hitNow ? '#ffb3b3' : '#ffffff', !live || above(qa, 0.08));
    if (this.over || this.demo >= 0) this.hover(g, P, tag);
    else if (c.amb > 0.5) { // имя программы у сервера, к которому она только что подключилась
      const mine = this.links.filter((l) => l.app && now - l.t > 700 && now - l.t < 3400).sort((x, y) => y.t - x.t).slice(0, this.live ? 2 : 3);
      for (const l of mine) { const q = P(DOTS[l.to]); if (q[2] > 0.08) tag(q, l.app, on ? '#c9f7d3' : '#ffd3ec', true, true); }
    }
  }
  // Свет планеты на окно
  ground(g) {
    const c = this.cur, want = this.litRGB, t = this.tint = !this.tint || this.calm || !this.live ? [...want] : this.tint.map((x, i) => x + (want[i] - x) * 0.06), col = (a) => `rgba(${t[0] | 0},${t[1] | 0},${t[2] | 0},${a})`;
    if (c.h < HC) { const q = g.createRadialGradient(this.cur.cx, c.h - 70, 0, this.cur.cx, c.h - 70, GLOW); q.addColorStop(0, col(0.15)); q.addColorStop(0.5, col(0.06)); q.addColorStop(1, col(0)); g.fillStyle = q; g.fillRect(0, 0, W, HC); }
  }
  shield(g, P, now) {
    const L = this.leak; if (!L) return; const t = now - L.t; if (t > 2900 || t < 0) { if (t > 2900) this.leak = null; return; }
    const A = this.view.a, B = DOTS[L.to], w = Math.acos(lim(dot3(A, B), -1, 1)), stop = 0.2 / w, x = stop * out(t / 300), hit = slerp(A, B, stop), al = lim((2900 - t) / 600, 0, 1);
    if (t > 240) DOTS.forEach((v, i) => { const d = Math.acos(lim(dot3(v, A), -1, 1)); if (d < 0.17 || d > 0.245) return; const q = P(v); if (q[2] < 0.03) return; // купол из сот вокруг вас
      const near = Math.exp(-((Math.acos(lim(dot3(v, hit), -1, 1)) / 0.16) ** 2)), k = lim((t - 240) / 160, 0, 1) * al * (0.28 + 0.72 * near); g.globalAlpha = k * 0.75; g.fillStyle = '#ff5d5d'; this.shape(g, P, CELLS[i]); g.fill(); });
    g.globalAlpha = al; g.strokeStyle = '#ff7a7a'; g.lineWidth = 2.6; this.arc(g, P, A, B, 0, x, 0.1);
    const q = P(hit, 1 + 0.1 * Math.sin(Math.PI * stop) + 0.01);
    if (t > 280) { g.lineWidth = 2.6; g.strokeStyle = '#fff'; g.beginPath(); for (const s of [-1, 1]) { g.moveTo(q[0] - 4.5, q[1] - 4.5 * s); g.lineTo(q[0] + 4.5, q[1] + 4.5 * s); } g.stroke(); }
    g.globalAlpha = 1;
  }
  // Камера: самый близкий вид, при котором весь маршрут виден между заголовком окна и кнопкой
  frame(a, b, lon, lat, box) {
    const key = [...a, ...b, box.top, box.near, box.hi, CX, X0, X1].join(); if (key === this.fk) return this.fv;
    const keep = this.cur, pts = Array.from({ length: 13 }, (_, i) => slerp(a, b, i / 12)), lift = 0.06 + 0.19 * Math.acos(lim(dot3(a, b), -1, 1));
    let best = null;
    for (let r = box.near; r >= box.far && !best; r -= 9) {
      for (let t = -60; t <= 60; t += 2) {
        this.cur = { lon, lat: t, r, top: box.top }; const P = this.project(), q = pts.map((v, i) => P(v, 1 + lift * Math.sin(Math.PI * i / 12)));
        const A = q[0], B = q[12], ys = q.map((v) => v[1]), lo = Math.min(...ys), hi = Math.max(A[1], B[1]);
        if (Math.min(A[2], B[2]) < 0.05 || lo < box.lo || Math.min(A[1], B[1]) < box.min || hi > box.hi || q.some((v) => v[0] < X0 || v[0] > X1)) continue;
        const cost = Math.abs((lo + hi) / 2 - box.mid); if (!best || cost < best.cost) best = { cost, lat: t, r };
      }
    }
    if (!best) { // почти противоположные точки Земли
      best = { lat: lim(lat - 26, -30, 34), r: box.far, top: box.top };
      for (let i = 0; i < 40; i++) {
        this.cur = { lon, ...best }; const P = this.project(), A = P(a), B = P(b);
        if (Math.max(A[1], B[1]) > box.hi && Math.min(A[1], B[1]) > box.min && Math.min(A[2], B[2]) > 0.16) best.lat -= 1; else break;
      }
    }
    this.cur = keep; this.fk = key; return (this.fv = { lat: best.lat, r: best.r, top: box.top });
  }
  // Наведение: какой город или регион под курсором
  pick(P = this.P || this.project()) { if (!this.over) return -1; let n = -1, m = 1e9; DOTS.forEach((v, i) => { const q = P(v); if (q[2] < 0.06) return; const d = (q[0] - this.over[0]) ** 2 + (q[1] - this.over[1]) ** 2; if (d < m) { m = d; n = i; } }); return m < (0.047 * this.cur.r) ** 2 ? n : -1; }
  hover(g, P, tag) {
    const { st, ai, bi } = this.view, planet = this.state.planet; let n = this.demo >= 0 ? this.demo : planet ? this.pick(P) : -1;
    if (!planet) for (const x of [...this.links.filter((l) => l.app).map((l) => l.to), ...(st === 'off' ? [] : [bi]), ai]) { const q = P(DOTS[x]); if (q[2] > 0 && Math.hypot(q[0] - this.over[0], q[1] - this.over[1]) < 18) n = x; }
    if (n < 0) return;
    const l = this.links.find((x) => x.app && x.to === n), q = P(DOTS[n]);
    if (planet) { // режим осмотра: регион и его местное время
      g.fillStyle = 'rgba(255,255,255,.6)'; this.shape(g, P, CELLS[n]); g.fill(); g.strokeStyle = '#fff'; g.lineWidth = 1.6; g.stroke();
      const name = TITLE[n], time = timeAt(n), who = n === ai ? (st === 'on' ? 'Ваш настоящий IP' : this.view.guess ? 'Место примерное' : 'Ваш IP') : st !== 'off' && n === bi ? 'Прокси' : l ? l.app : '';
      g.font = "600 15px Inter, 'Segoe UI', sans-serif"; const w1 = g.measureText(name).width; g.font = "500 13px Inter, 'Segoe UI', sans-serif"; const line = who ? `${time}  ·  ${who}` : time, tw = Math.max(w1, g.measureText(line).width) + 24;
      const x = lim(q[0], (this.state.planet ? 0 : VL) + tw / 2 + 10, (this.state.planet ? W : VW) - tw / 2 - 10), y = q[1] > 128 ? q[1] - 46 : q[1] + 46;
      g.shadowColor = 'rgba(0,0,0,.45)'; g.shadowBlur = 14; g.shadowOffsetY = 8; g.fillStyle = 'rgba(12,19,44,.96)'; g.beginPath(); g.roundRect(x - tw / 2, y - 25, tw, 50, 9); g.fill(); g.shadowBlur = 0; g.shadowOffsetY = 0;
      g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillStyle = '#fff'; g.font = "600 15px Inter, 'Segoe UI', sans-serif"; g.fillText(name, x, y - 9); g.fillStyle = '#b9c5e2'; g.font = "500 13px Inter, 'Segoe UI', sans-serif"; g.fillText(line, x, y + 11); return;
    }
    if (n === ai) return tag(q, this.view.guess ? 'Место по часовому поясу, не по IP' : `${TITLE[n]}, по вашему IP`, '#ffffff', true);
    if (st === 'on' && n === bi && this.state.ping) return tag(q, `Пинг ${this.state.ping} мс`, '#8ff0a4', true);
    if (l) { g.strokeStyle = '#fff'; g.lineWidth = 1.4; this.shape(g, P, CELLS[n]); g.stroke(); tag(q, `${l.app}, ${TITLE[n]}`, '#ffffff', true); }
  }
}

// Город или регион по координатам; самый населённый регион часового пояса — если координат нет
const cellAt = (p) => cellOf(vec(p.lon, p.lat))[0];
function cellOfZone(zone) {
  let n = -1; const z = ZONES.indexOf(zone);
  if (z >= 0) DOTS.forEach((v, i) => { if (parseInt(ZONE.substr(i * 2, 2), 36) === z && (n < 0 || PEOPLE[i] > PEOPLE[n])) n = i; });
  return n >= 0 ? n : cellAt({ lon: 37.6, lat: 55.8 });
}
