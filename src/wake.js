'use strict';
// После сна соединение с прокси обычно мертво, а сеть появляется не сразу. Ждём сеть, проверяем туннель
// и, если он не отвечает, подключаемся заново. Kill switch всё это время включён: прямого выхода нет.
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

class WakeGuard {
  /**
   * @param {object} o
   * @param {object} o.tunnel
   * @param {() => boolean} o.hasNetwork   есть ли у компьютера сеть
   * @param {() => Promise<any>} o.probe   запрос через туннель; ошибка — туннель не отвечает
   * @param {() => Promise<any>} o.reconnect
   * @param {() => any} o.verify           полная проверка защиты
   * @param {number} [o.step]              пауза между попытками, мс
   */
  constructor(o) { Object.assign(this, { step: 1000 }, o); this.turn = 0; }

  sleep() { this.turn += 1; } // заснули снова посреди восстановления

  async wake() {
    const turn = ++this.turn, t = this.tunnel;
    // error — туннель включали, но он не поднялся и интернет закрыт; off и connecting не трогаем
    const wanted = () => turn === this.turn && ['on', 'broken', 'error'].includes(t.state);
    if (!wanted()) return 'skip';
    t.log('Компьютер проснулся — проверяю туннель');
    for (let i = 0; i < 90 && wanted() && !this.hasNetwork(); i++) await wait(this.step);
    if (!wanted()) return 'skip';
    if (t.state === 'on') {
      for (let i = 0; i < 2 && wanted(); i++) {
        try { await this.probe(); if (!wanted()) return 'skip'; t.log('Туннель после сна работает'); this.verify(); return 'alive'; }
        catch { await wait(this.step); }
      }
    }
    for (let i = 0; i < 5 && wanted(); i++) {
      t.log(`Туннель после сна не отвечает — подключаюсь заново${i ? ` (попытка ${i + 1})` : ''}. Интернет закрыт, утечки нет`);
      await this.reconnect().catch(() => {});
      if (turn !== this.turn || t.state === 'off') return 'skip';
      if (t.state === 'on') return 'reconnected';
      await wait(this.step * 5 * (i + 1));
    }
    return t.state === 'on' ? 'reconnected' : 'failed';
  }
}
module.exports = { WakeGuard };
