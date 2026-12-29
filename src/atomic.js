'use strict';
// Запись файла целиком: сначала рядом во временный, потом замена. Если питание пропадёт посреди записи,
// останется прежний файл, а не пустой: пустой список программ снял бы с них защиту.
const fs = require('fs');

const pause = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function writeAtomic(file, data) {
  const tmp = `${file}.new`;
  const fd = fs.openSync(tmp, 'w');
  try { fs.writeFileSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  for (let i = 0; ; i++) {
    try { fs.renameSync(tmp, file); return; } catch (e) {
      // файл на мгновение открыт другой программой (сторож, антивирус)
      if (i < 5) { pause(30); continue; }
      fs.writeFileSync(file, data); try { fs.rmSync(tmp, { force: true }); } catch {}
      return;
    }
  }
}

/** Сохранить JSON и его копию: копию читаем, если основной файл повреждён. */
function saveJson(file, value) {
  const text = JSON.stringify(value, null, 2);
  writeAtomic(file, text);
  try { writeAtomic(`${file}.bak`, text); } catch {}
}

/** Прочитать JSON; повреждён — берём копию; нет ни того ни другого — null. */
function readJson(file) {
  for (const f of [file, `${file}.bak`]) {
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch (e) { if (f === file && e.code === 'ENOENT') return null; continue; }
    try { const v = JSON.parse(text); if (v && typeof v === 'object') return v; } catch {}
  }
  return null;
}

module.exports = { writeAtomic, saveJson, readJson };
