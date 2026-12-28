'use strict';
// Как выглядит окно при таком размере. Считается заново при каждом изменении размера, поэтому
// интерфейс перестраивается прямо под рукой, пока окно тянут за край.
//   strip  — полоска, card — горизонтальный виджет, square — квадратный, tower — вертикальный,
//   win    — обычное окно с разделами внизу, desk — компьютерный вид: меню слева, раздел справа
const NAV = 188, clampN = (v, a, b) => Math.max(a, Math.min(b, v));
function windowKind(w, h) {
  if (h < 104) return 'strip';
  if (w >= 340 && h >= 400) return w >= 820 && h >= 480 ? 'desk' : 'win';
  if (w >= h * 1.45) return 'card';
  return h >= w * 1.35 ? 'tower' : 'square';
}
/** Размеры для вёрстки и сцена для планеты. open — открыт раздел, dpr — чёткость экрана. */
function planLayout(w, h, open, dpr) {
  const kind = windowKind(w, h), mini = !['win', 'desk'].includes(kind), q = Math.min(2, Math.max(1, dpr), Math.sqrt(3.6e6 / (w * h)));
  if (kind === 'desk') {
    const panel = open ? clampN(Math.round(w * 0.3), 350, 440) : 0, sw = w - NAV - panel, cx = NAV + sw / 2, k = Math.min(sw / 880, h / 800);
    return { kind, mini, w, h, panel, u: 1, r0: Math.min(w, h) * 0.4, py: h / 2, ph: h + 340, tilt: 15,
      scene: { W: w, H: h - 60, HC: h, FAR: 330 * k, TOP: 84 * k, CX: cx, FADE: Math.min(230, h * 0.36), VL: NAV, VW: w - panel, X0: NAV + 44, X1: w - panel - 44, Q: q, TAG: 13, FPS: 30, GLOW: 480 * k },
      box: { near: 500 * k, far: 330 * k, top: Math.max(56, 84 * k), lo: 50, min: 84, hi: h - 170, mid: (h - 120) / 2 } };
  }
  if (kind === 'win') {
    const room = h - 258, k = Math.min(w / 460, room / 462), sheet = Math.round(clampN(h * 0.32, 124, 232)), z = Math.min(sheet / 232, w / 460);
    return { kind, mini, w, h, u: 1, sheet, r0: Math.min(w * 0.45, h * 0.4), py: h * 0.478, ph: h + 140, tilt: open ? 24 : 18, upH: sheet + 30,
      scene: { W: w, H: room - 2, HC: h, FAR: 202 * k, TOP: 58, CX: w / 2, FADE: 120, VL: 0, VW: w, X0: 34, X1: w - 34, Q: Math.max(q, Math.min(2, 1.5)), TAG: 13, FPS: 30, GLOW: 330 },
      box: open ? { near: 188 * z, far: 84 * z, top: 40, lo: 40, min: 48, hi: sheet - 78, mid: 104 * z } : { near: 318 * k, far: 205 * k, top: Math.max(46, 58 * k), lo: 48, min: 66, hi: 318 * k, mid: 200 * k } };
  }
  // виджеты: сцена крупнее самого окна, чтобы соты и линии на маленькой планете оставались тонкими
  const z = 1.76, base = { VL: 0, TAG: 13, FPS: 15, GLOW: 200 }, sc = (o, cw) => ({ ...base, ...o, VW: o.W, Q: Math.max(0.6, cw / o.W * Math.min(2, Math.max(1.5, dpr))) });
  if (kind === 'strip') return { kind, mini, w, h, u: clampN(h / 56, 1, 1.7), left: h, cv: h, tilt: 20, scene: sc({ W: 200, H: 400, HC: 200, FAR: 60, TOP: 14, CX: 100, FADE: 60, X0: 12, X1: 188 }, h), box: { near: 86, far: 60, top: 14, lo: 2, min: 10, hi: 190, mid: 100 } };
  if (kind === 'card') {
    const H = h * z, k = H / 300, left = Math.round(Math.min(h * 1.15, w - 164));
    return { kind, mini, w, h, u: clampN(Math.min(h / 170, w / 330), 0.72, 1.9), left, tilt: 20, scene: sc({ W: w * z, H: H + 30, HC: H, FAR: 116 * k, TOP: 30 * k, CX: left * z * 0.5, FADE: H / 2, X0: 24, X1: left * z * 0.98 }, w), box: { near: 186 * k, far: 100 * k, top: 30 * k, lo: 14, min: 34 * k, hi: 250 * k, mid: 140 * k } };
  }
  const W = w * z, HC = h * z, k = W / 300, tall = kind === 'tower', u = tall ? clampN(Math.min(w / 180, h / 290), 0.8, 1.6) : clampN(Math.min(w, h) / 170, 0.8, 1.9), H = tall ? HC - u * 150 * z : HC - 24 * k;
  return { kind, mini, w, h, u, left: 0, tilt: 20, scene: sc({ W, H, HC, FAR: 100 * k, TOP: 34 * k, CX: W / 2, FADE: H * 0.5, X0: 22, X1: W - 22 }, w), box: { near: 176 * k, far: 100 * k, top: 34 * k, lo: 14, min: 40, hi: tall ? H * 0.72 : 172 * k, mid: tall ? H * 0.45 : 108 * k } };
}
if (typeof module !== 'undefined') module.exports = { windowKind, planLayout };
