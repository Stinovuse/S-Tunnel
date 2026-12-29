'use strict';
// Собирает docs/instruction.html из docs/instruction.md: файл кладётся рядом с программой и открывается без интернета.
// Запуск: node build/docs.js. Тест test/docs.test.js проверяет, что страница не отстала от текста.
const fs = require('fs');
const path = require('path');

const DOCS = path.join(__dirname, '..', 'docs');
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const inline = (s) => esc(s)
  .replace(/`([^`]+)`/g, '<code>$1</code>')
  .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
  .replace(/\[([^\]]+)\]\((https:[^)"]+)\)/g, '<a href="$2">$1</a>');

function render(md) {
  const body = md.replace(/\r\n/g, '\n').trim().split(/\n{2,}/).map((b) => {
    const h = b.match(/^(#{1,2}) (.+)$/);
    if (h) return `<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`;
    const lines = b.split('\n');
    for (const [rx, tag] of [[/^- /, 'ul'], [/^\d+\. /, 'ol']]) {
      if (lines.every((l) => rx.test(l))) return `<${tag}>\n${lines.map((l) => `<li>${inline(l.replace(rx, ''))}</li>`).join('\n')}\n</${tag}>`;
    }
    return `<p>${inline(b)}</p>`;
  }).join('\n');
  return `<!doctype html>
<html lang="ru">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>S Tunnel: инструкция</title>
<style>
:root{color-scheme:light dark}
body{margin:0 auto;padding:40px 20px 72px;max-width:680px;font:17px/1.6 "Segoe UI",system-ui,sans-serif;color:#1b2338;background:#f6f7fb}
h1{font-size:32px;line-height:1.2;margin:0 0 16px}
h2{font-size:22px;line-height:1.3;margin:40px 0 8px}
p{margin:0 0 12px}ul,ol{margin:0 0 12px;padding-left:24px}li{margin:6px 0}
code{font:.9em Consolas,monospace;overflow-wrap:anywhere;background:#e6e9f3;border-radius:4px;padding:1px 5px}
a{color:#2450c8}
@media (prefers-color-scheme:dark){body{color:#dfe5f5;background:#10162a}code{background:#222b48}a{color:#8fb0ff}}
</style>
${body}
</html>
`;
}

const build = () => render(fs.readFileSync(path.join(DOCS, 'instruction.md'), 'utf8'));
module.exports = { build };
if (require.main === module) fs.writeFileSync(path.join(DOCS, 'instruction.html'), build());
