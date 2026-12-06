// table.js: sort tables by clicking a column name, and filter findings by
// risk level (All / High / Medium / Low). Without this file the tables and
// lists simply show everything in the original order.
(function () {
  'use strict';

  // ---------------- sorting: <table class="sortable"> ----------------
  // A cell can give its own sort value in data-sort (bytes for "1.2 MB",
  // the score for "High 80/100", a padded IP), otherwise its text is used.
  var NUMBER = /^-?\d+(\.\d+)?$/;

  function valueOf(row, col) {
    var cell = row.cells[col];
    if (!cell) return '';
    var v = cell.getAttribute('data-sort');
    return (v !== null ? v : cell.textContent).trim();
  }

  function sortTable(table, col, th) {
    var body = table.tBodies[0];
    if (!body) return;
    var rows = Array.prototype.slice.call(body.rows);
    var values = rows.map(function (r) { return valueOf(r, col); });
    var numeric = values.every(function (v) { return v === '' || NUMBER.test(v.replace(/,/g, '')); });

    // First click: biggest number first, or A to Z for text. Next click reverses.
    var now = th.getAttribute('aria-sort');
    var dir = now ? (now === 'ascending' ? 'descending' : 'ascending')
                  : (numeric ? 'descending' : 'ascending');
    Array.prototype.forEach.call(th.parentNode.cells, function (h) { h.removeAttribute('aria-sort'); });
    th.setAttribute('aria-sort', dir);

    var keyed = rows.map(function (r, i) {
      var v = values[i];
      return { row: r, i: i, v: numeric ? (v === '' ? -Infinity : parseFloat(v.replace(/,/g, ''))) : v.toLowerCase() };
    });
    keyed.sort(function (a, b) {
      var c = a.v < b.v ? -1 : a.v > b.v ? 1 : 0;
      if (dir === 'descending') c = -c;
      return c || a.i - b.i;                         // equal values keep their order
    });
    keyed.forEach(function (k) { body.appendChild(k.row); });
  }

  document.querySelectorAll('table.sortable').forEach(function (table) {
    if (!table.tHead || !table.tHead.rows.length) return;
    Array.prototype.forEach.call(table.tHead.rows[0].cells, function (th, col) {
      if (th.hasAttribute('data-nosort')) return;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sort-btn';
      while (th.firstChild) btn.appendChild(th.firstChild);
      var arrow = document.createElement('span');
      arrow.className = 'sort-arrow';
      arrow.setAttribute('aria-hidden', 'true');
      btn.appendChild(arrow);
      btn.title = 'Sort by this column';
      th.appendChild(btn);
      btn.addEventListener('click', function () { sortTable(table, col, th); });
    });
  });

  // ---------------- filter: <div class="filter-bar" data-filter-for="id"> ----------------
  // Items to filter are the elements with data-level="high|medium|..." inside
  // the target. The bar only appears when there is more than one level.
  var ORDER = ['critical', 'high', 'medium', 'low'];
  var NAMES = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };

  document.querySelectorAll('.filter-bar[data-filter-for]').forEach(function (bar) {
    var target = document.getElementById(bar.getAttribute('data-filter-for'));
    if (!target) return;
    var items = Array.prototype.slice.call(target.querySelectorAll('[data-level]'));
    var counts = {};
    items.forEach(function (it) {
      var l = it.getAttribute('data-level');
      counts[l] = (counts[l] || 0) + 1;
    });
    var levels = ORDER.filter(function (l) { return counts[l]; });
    if (levels.length < 2) return;

    var what = bar.getAttribute('data-what') || 'items';
    var label = document.createElement('span');
    label.className = 'filter-label';
    label.textContent = 'Show:';
    bar.appendChild(label);
    var status = document.createElement('span');
    status.className = 'sr';
    status.setAttribute('role', 'status');

    function apply(level, pressed) {
      var shown = 0;
      items.forEach(function (it) {
        var keep = level === 'all' || it.getAttribute('data-level') === level;
        it.hidden = !keep;
        if (keep) shown += 1;
      });
      bar.querySelectorAll('button').forEach(function (b) {
        b.setAttribute('aria-pressed', b === pressed ? 'true' : 'false');
      });
      status.textContent = 'Showing ' + shown + ' of ' + items.length + ' ' + what + '.';
    }

    ['all'].concat(levels).forEach(function (level) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'filter-btn' + (level === 'all' ? '' : ' lvl-' + level);
      b.textContent = (level === 'all' ? 'All' : NAMES[level]) + ' (' +
        (level === 'all' ? items.length : counts[level]) + ')';
      b.setAttribute('aria-pressed', level === 'all' ? 'true' : 'false');
      b.addEventListener('click', function () { apply(level, b); });
      bar.appendChild(b);
    });
    bar.appendChild(status);
    bar.setAttribute('role', 'group');
    bar.setAttribute('aria-label', 'Filter ' + what + ' by risk level');
    bar.hidden = false;
  });
})();
