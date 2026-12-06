// menu.js: the "Save / Export" menu and printing.
// The menu itself is a plain <details> element, so it opens without this file.
// This file adds: the Print button (it needs JavaScript), closing the menu when
// you click elsewhere or press Escape, and opening every folded section while
// printing so the printout is complete.
(function () {
  'use strict';
  var menus = document.querySelectorAll('details.export-menu');

  function closeAll(except) {
    menus.forEach(function (d) { if (d !== except) d.removeAttribute('open'); });
  }

  document.querySelectorAll('[data-print-item]').forEach(function (li) { li.hidden = false; });
  document.querySelectorAll('[data-print]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      closeAll();
      window.print();
    });
  });

  document.addEventListener('click', function (e) {
    menus.forEach(function (d) { if (d.open && !d.contains(e.target)) d.removeAttribute('open'); });
  });
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    menus.forEach(function (d) {
      if (d.open) {
        d.removeAttribute('open');
        d.querySelector('summary').focus();
      }
    });
  });

  // Printing (from the menu or with Ctrl+P): open all folded sections first,
  // then fold them back afterwards.
  var opened = [];
  window.addEventListener('beforeprint', function () {
    closeAll();
    opened = [];
    document.querySelectorAll('details:not([open])').forEach(function (d) {
      if (d.classList.contains('export-menu')) return;
      d.setAttribute('open', '');
      opened.push(d);
    });
  });
  window.addEventListener('afterprint', function () {
    opened.forEach(function (d) { d.removeAttribute('open'); });
    opened = [];
  });
})();
