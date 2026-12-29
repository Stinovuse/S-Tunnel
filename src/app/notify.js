'use strict';
// Уведомление Windows. Если они недоступны, просто ничего не показываем.
const { Notification } = require('electron');
const { asset } = require('./paths');

module.exports = function notify(title, body, onClick) {
  if (!Notification.isSupported()) return;
  const n = new Notification({ title, body, icon: asset('icon.png') });
  if (onClick) n.on('click', onClick);
  n.show();
};
