// terms.js: the hover explanations for underlined words (glossary.py).
// Each word carries its meaning in a title="" attribute, so the browser's own
// tooltip works even without this file. This file replaces it with a nicer
// tooltip that also appears on tap (phones) and with the Tab key, and that is
// never cut off by a scrolling table. Loaded from a file because the strict
// Content-Security-Policy blocks inline scripts.
(function () {
  'use strict';
  var terms = document.querySelectorAll('.term[title]');
  if (!terms.length) return;

  var tip = document.createElement('div');
  tip.id = 'term-tip';
  tip.className = 'term-tip';
  tip.setAttribute('role', 'tooltip');
  tip.hidden = true;
  document.body.appendChild(tip);
  var current = null;

  function place(el) {
    var r = el.getBoundingClientRect();
    tip.style.left = '0px';
    tip.style.top = '0px';
    var w = tip.offsetWidth, h = tip.offsetHeight;
    var left = Math.max(8, Math.min(r.left, window.innerWidth - w - 8));
    var top = r.bottom + 8;
    if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 8);   // no room below: show above
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  }

  function show(el) {
    current = el;
    tip.textContent = el.getAttribute('data-tip');
    tip.hidden = false;
    place(el);
  }

  function hide() {
    current = null;
    tip.hidden = true;
  }

  terms.forEach(function (el) {
    el.setAttribute('data-tip', el.getAttribute('title'));
    el.removeAttribute('title');                       // avoid two tooltips at once
    el.setAttribute('aria-describedby', 'term-tip');
    el.addEventListener('mouseenter', function () { show(el); });
    el.addEventListener('mouseleave', function () { if (document.activeElement !== el) hide(); });
    el.addEventListener('focus', function () { show(el); });
    el.addEventListener('blur', hide);
    el.addEventListener('click', function () { show(el); });
  });

  document.addEventListener('click', function (e) {
    if (current && !current.contains(e.target)) hide();
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') hide(); });
  window.addEventListener('scroll', function () { if (current) place(current); }, true);
  window.addEventListener('resize', hide);
})();
