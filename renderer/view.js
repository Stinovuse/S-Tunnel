'use strict';
// Маленький движок разметки: берёт <template>, подставляет {{ значения }}, понимает x-if и x-for,
// при каждом render() меняет в документе только то, что изменилось. Код из строк не выполняется.
//   data-if="ключ", data-each="список" data-as="имя", data-style="…", data-on-click="функция",
//   data-value / data-checked / data-disabled — свойства полей
const HOLE = /\{\{ ([\w.]+) \}\}/g;
const look = (scope, key) => { let v = scope; for (const k of key.split('.')) { if (v === undefined || v === null) return undefined; v = v[k]; } return v; };
const fill = (text, scope) => text.replace(HOLE, (_, k) => { const v = look(scope, k); return v === undefined || v === null ? '' : v; });
const holes = (text) => text.includes('{{ ');

// Узел шаблона -> функция, создающая живой узел: { nodes, update(scope) }
function compile(node) {
  if (node.nodeType === Node.TEXT_NODE) {
    const text = node.data;
    if (!holes(text)) return () => { const n = document.createTextNode(text); return { nodes: () => [n], update() {} }; };
    return () => { const n = document.createTextNode(''); return { nodes: () => [n], update(s) { const t = fill(text, s); if (n.data !== t) n.data = t; } }; };
  }
  if (node.nodeType !== Node.ELEMENT_NODE) return null;
  const tag = node.localName;
  if (tag === 'x-if' || tag === 'x-for') return compileBlock(node, tag);
  const kids = compileKids(node), attrs = [], fixed = [], events = [], props = [];
  for (const { name, value } of node.attributes) {
    if (name.startsWith('data-on-')) events.push([name.slice(8), value]);
    else if (name === 'data-checked' || name === 'data-disabled' || name === 'data-value') props.push([name.slice(5), value]);
    else (holes(value) ? attrs : fixed).push([name === 'data-style' ? 'style' : name, value]);
  }
  return () => {
    const el = document.createElementNS(node.namespaceURI, tag), hands = {}, last = {}, live = kids();
    const set = (name, v) => { if (name === 'style') el.style.cssText = v; else el.setAttribute(name, v); };
    fixed.forEach(([n, v]) => set(n, v));
    events.forEach(([type]) => el.addEventListener(type, (e) => { if (hands[type]) hands[type](e); }));
    live.mount(el);
    return { nodes: () => [el], update(s) {
      for (const [n, v] of attrs) { const t = fill(v, s); if (last[n] !== t) { last[n] = t; set(n, t); } }
      for (const [type, key] of events) hands[type] = look(s, key);
      live.update(s);
      for (const [p, key] of props) { const v = look(s, key), want = p === 'value' ? String(v ?? '') : !!v; if (el[p] !== want) el[p] = want; }
    } };
  };
}
function compileKids(node) {
  const makers = [...node.childNodes].map(compile).filter(Boolean);
  return () => {
    const list = makers.map((m) => m());
    return { mount(parent, before = null) { list.forEach((c) => c.nodes().forEach((n) => parent.insertBefore(n, before))); }, update(s) { list.forEach((c) => c.update(s)); }, nodes: () => list.flatMap((c) => c.nodes()) };
  };
}
function compileBlock(node, tag) {
  const kids = compileKids(node), key = tag === 'x-if' ? node.dataset?.if ?? node.getAttribute('data-if') : node.getAttribute('data-each'), as = node.getAttribute('data-as');
  return () => {
    const mark = document.createComment(''), items = [];
    return { nodes: () => [...items.flatMap((c) => c.nodes()), mark], update(s) {
      const v = look(s, key), list = tag === 'x-if' ? (v ? [s] : []) : (v || []).map((x) => Object.assign(Object.create(s), { [as]: x }));
      while (items.length > list.length) items.pop().nodes().forEach((n) => n.remove());
      while (items.length < list.length) { const c = kids(); c.update(list[items.length]); if (mark.parentNode) c.mount(mark.parentNode, mark); items.push(c); }
      items.forEach((c, i) => c.update(list[i]));
    } };
  };
}
function mountView(template, root) { const view = compileKids(template.content)(); view.mount(root); return (scope) => view.update(scope); }
