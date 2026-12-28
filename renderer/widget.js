'use strict';
// Виджет на рабочем столе: статус, кнопка и планета. Перетаскивается мышью за любое место.
(() => {
  const api = window.stunnel, size = new URLSearchParams(location.search).get('size') || 'm';
  const SCENE = {
    m: { css: [360, 170], W: 635, H: 330, HC: 300, FAR: 116, TOP: 30, CX: 172, FADE: 150, VW: 635, X0: 30, X1: 320, box: { near: 186, far: 116, top: 30, lo: 16, min: 42, hi: 250, mid: 140 } },
    s: { css: [170, 170], W: 300, H: 276, HC: 300, FAR: 112, TOP: 34, CX: 150, FADE: 150, VW: 300, X0: 26, X1: 274, box: { near: 176, far: 112, top: 34, lo: 18, min: 44, hi: 172, mid: 108 } },
    mini: { css: [56, 56], W: 200, H: 400, HC: 200, FAR: 60, TOP: 14, CX: 100, FADE: 60, VW: 200, X0: 12, X1: 188, box: { near: 86, far: 60, top: 14, lo: 2, min: 10, hi: 190, mid: 100 } },
  }[size];
  const render = mountView(document.getElementById(`w-${size}`), document.getElementById('root'));
  const s = { tunnel: 'off', health: null, phase: 0, left: false, places: { zone: Intl.DateTimeFormat().resolvedOptions().timeZone }, mode: 'full', byp: null, wait: false };
  let globe;
  function draw() {
    const now = readStatus(s), { st, step } = now, only = s.mode === 'bypass', byp = !!s.byp?.cfg?.enabled, place = readPlaces(s.places);
    const lit = only ? LIT[byp ? 'bypassOn' : 'bypassOff'] : LIT[st];
    render({ lit: `rgb(${lit.join(', ')})`, ...shutter(now, only, byp), globeLabel: 'Планета', hint: 'S Tunnel. Перетащите в удобное место',
      short: only ? (byp ? 'Обход включён' : 'Обход выключен') : { off: 'Отключено', connecting: 'Включаю', on: 'Защищено', warn: 'Проблема', fail: 'Нет связи', lost: 'Нет связи' }[st],
      place: only ? 'IP не скрыт' : st === 'on' ? place.city : st === 'connecting' ? `Шаг ${step + 1} из 3` : st === 'warn' ? 'Откройте S Tunnel' : st === 'off' ? 'IP не скрыт' : 'Интернет закрыт',
      guard: only ? '' : { off: 'Защита выключена', connecting: 'Интернет закрыт', on: 'Утечек нет', warn: '', fail: 'IP не раскрыт', lost: 'IP не раскрыт' }[st],
      powerLabel: only ? (byp ? 'Выключить обход' : 'Включить обход') : st === 'off' ? 'Подключить' : 'Отключить',
      toggle: async () => {
        if (s.wait) return; s.wait = true;
        try {
          if (only) await api.bypassSet({ enabled: !byp });
          else if (s.tunnel === 'off' && !s.left) { if (!s.host) await api.openMain(); await api.connect(); } else { s.left = false; await api.disconnect(); }
        } catch { api.openMain(); } finally { s.wait = false; }
      } });
    if (!globe) {
      const { box, css, ...scene } = SCENE, cv = document.getElementById('globe');
      setScene({ ...scene, Q: css[0] / scene.W * Math.min(2, Math.max(1.5, devicePixelRatio)), TAG: 13, FPS: 15 });
      globe = new Globe(cv); globe.tags = false; globe.clear = size === 'mini';
    }
    globe.updateView({ st: only ? 'off' : st, ai: place.ai, bi: place.bi, city: '', p: st === 'off' || only ? 0 : st === 'fail' ? 0.56 : st === 'connecting' ? [0.3, 0.64, 0.9][step] : 1, box: SCENE.box, lit, tilt: 20 });
    if (!draw.sized) { draw.sized = true; globe.resize(); }
  }
  const set = (o) => { Object.assign(s, o); draw(); };
  api.onState((d) => set({ tunnel: d.state, left: false })); api.onHealth((health) => set({ health })); api.onPhase((phase) => set({ phase }));
  api.onPlaces((places) => set({ places })); api.onSettings((c) => set({ mode: c.mode, host: c.host })); api.onBypass((byp) => set({ byp }));
  api.init().then(async (d) => set({ tunnel: d.status.state, phase: d.phase, places: d.places, mode: d.settings.mode, host: d.settings.host, left: d.killSwitchLeft, health: await api.health().catch(() => null), byp: await api.bypassStatus().catch(() => null) }));
})();
