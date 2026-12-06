// traffic.js: draws the world map and the network picture on the traffic report.
// No libraries. All text goes in with textContent (never innerHTML), so names
// taken from a capture can't inject HTML.
(function () {
  'use strict';
  var dataEl = document.getElementById('traffic-data');
  if (!dataEl) return;
  var data = JSON.parse(dataEl.textContent);
  var NS = 'http://www.w3.org/2000/svg';

  function el(name, attrs, text) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }
  function human(n) {
    var units = ['bytes', 'KB', 'MB', 'GB'], i = 0;
    while (n >= 1024 && i < 3) { n /= 1024; i++; }
    return i === 0 ? Math.round(n) + ' bytes' : n.toFixed(1) + ' ' + units[i];
  }

  // Tooltip that follows the mouse inside a wrapper.
  function tooltip(wrap, tip) {
    return {
      show: function (evt, lines) {
        tip.textContent = '';
        lines.forEach(function (l, i) {
          var p = document.createElement(i === 0 ? 'strong' : 'span');
          p.textContent = l;
          tip.appendChild(p);
        });
        tip.hidden = false;
        var box = wrap.getBoundingClientRect();
        var x = evt.clientX - box.left + 14, y = evt.clientY - box.top + 14;
        if (x + tip.offsetWidth > box.width) x = evt.clientX - box.left - tip.offsetWidth - 14;
        tip.style.left = Math.max(0, x) + 'px';
        tip.style.top = y + 'px';
      },
      hide: function () { tip.hidden = true; }
    };
  }

  // ---------- score bars (CSP blocks inline styles, so widths are set here)
  Array.prototype.forEach.call(document.querySelectorAll('.meter-fill'), function (m) {
    m.style.width = Math.max(0, Math.min(100, +m.getAttribute('data-w'))) + '%';
  });

  // ---------- world map: one blue hue, darker = more data (5 steps, log scale)
  var RAMP = ['#cde2fb', '#86b6ef', '#3987e5', '#1c5cab', '#0d366b'];
  var EMPTY = '#dfe5e9';
  var mapSvg = document.getElementById('world-map');
  if (mapSvg) {
    var byCc = {}, max = 0;
    data.countries.forEach(function (c) {
      if (!c.cc) return;
      var b = c.up + c.down;
      byCc[c.cc] = c;
      if (b > max) max = b;
    });
    function step(bytes) {
      if (!bytes || !max) return -1;
      var r = Math.log(1 + bytes) / Math.log(1 + max);   // 0..1
      return Math.min(RAMP.length - 1, Math.floor(r * RAMP.length));
    }
    var mapTip = tooltip(mapSvg.parentNode, document.getElementById('map-tip'));
    fetch(data.map_url).then(function (r) { return r.json(); }).then(function (world) {
      var g = el('g', {});
      world.countries.forEach(function (c) {
        var info = byCc[c.cc];
        var s = info ? step(info.up + info.down) : -1;
        var path = el('path', {
          d: c.d, fill: s < 0 ? EMPTY : RAMP[s], stroke: '#fbfcfc', 'stroke-width': 0.6,
          'class': info ? 'country has-data' : 'country'
        });
        path.addEventListener('mousemove', function (evt) {
          mapTip.show(evt, info
            ? [info.name, human(info.up + info.down) + ' (' + human(info.up) + ' sent, ' + human(info.down) + ' received)',
               info.connections + ' connection(s): ' + info.sites.slice(0, 4).join(', ') + (info.sites.length > 4 ? ' ...' : '')]
            : [c.name, 'No traffic']);
        });
        path.addEventListener('mouseleave', mapTip.hide);
        g.appendChild(path);
      });
      mapSvg.appendChild(g);

      // Legend: the five steps, from least to most data.
      var legend = document.getElementById('map-legend');
      var label = document.createElement('span');
      label.textContent = 'Less data';
      legend.appendChild(label);
      RAMP.forEach(function (col) {
        var sw = document.createElement('span');
        sw.className = 'swatch';
        sw.style.background = col;
        legend.appendChild(sw);
      });
      var label2 = document.createElement('span');
      label2.textContent = 'More data (' + human(max) + ')';
      legend.appendChild(label2);
    }).catch(function () {
      mapSvg.appendChild(el('text', { x: 500, y: 235, 'text-anchor': 'middle', fill: '#55656f' },
        'The map could not be loaded. The table below has the same numbers.'));
    });
  }

  // ---------- network picture: devices in the middle, sites on a ring
  var COLORS = { device: '#14212b', site: '#8a99a3', other: '#c5ced4', tracker: '#fab219',
                 insecure: '#ec835a', random: '#ec835a', threat: '#d03b3b' };
  var NOTE = { tracker: 'Tracker', insecure: 'Not encrypted', random: 'Random-looking name',
               threat: 'BLOCKLISTED', site: '', other: '', device: 'Your device' };
  var svg = document.getElementById('net-graph');
  if (svg && data.graph.nodes.length) {
    var W = 900, H = 620, cx = W / 2, cy = H / 2;
    var devices = data.graph.nodes.filter(function (n) { return n.kind === 'device'; });
    var sites = data.graph.nodes.filter(function (n) { return n.kind !== 'device'; })
      .sort(function (a, b) { return b.bytes - a.bytes; });
    var maxB = Math.max.apply(null, sites.map(function (n) { return n.bytes; }).concat([1]));
    var maxL = Math.max.apply(null, data.graph.links.map(function (l) { return l.bytes; }).concat([1]));
    var pos = {};
    devices.forEach(function (d, i) {   // devices side by side in the centre
      pos[d.id] = { x: cx + (i - (devices.length - 1) / 2) * 110, y: cy, r: 16 };
    });
    var R = 245;
    sites.forEach(function (n, i) {
      var a = -Math.PI / 2 + ((i + 0.5) / sites.length) * Math.PI * 2;
      var r = 6 + 16 * Math.sqrt(n.bytes / maxB);
      pos[n.id] = { x: cx + Math.cos(a) * R * 1.12, y: cy + Math.sin(a) * R * 1.05, r: r, a: a };
    });
    var netTip = tooltip(svg.parentNode, document.getElementById('net-tip'));

    var gl = el('g', {});
    data.graph.links.forEach(function (l) {
      var s = pos[l.source], t = pos[l.target];
      if (!s || !t) return;
      gl.appendChild(el('line', { x1: s.x, y1: s.y, x2: t.x, y2: t.y, stroke: '#9fb0ba',
        'stroke-opacity': 0.55, 'stroke-width': (1 + 5 * Math.sqrt(l.bytes / maxL)).toFixed(1),
        'stroke-linecap': 'round' }));
    });
    svg.appendChild(gl);

    data.graph.nodes.forEach(function (n) {
      var p = pos[n.id];
      if (!p) return;
      var g = el('g', { 'class': 'node', tabindex: 0 });
      g.appendChild(el('circle', { cx: p.x, cy: p.y, r: p.r.toFixed(1), fill: COLORS[n.kind] || COLORS.site,
        stroke: '#fbfcfc', 'stroke-width': 2 }));
      var label = n.label.length > 24 ? n.label.slice(0, 23) + '…' : n.label;
      if (n.kind === 'device') {
        g.appendChild(el('text', { x: p.x, y: p.y + p.r + 16, 'text-anchor': 'middle', 'class': 'node-label strong' }, label));
      } else {
        var right = Math.cos(p.a) >= 0;
        g.appendChild(el('text', { x: p.x + (right ? p.r + 6 : -p.r - 6), y: p.y + 4,
          'text-anchor': right ? 'start' : 'end', 'class': 'node-label' },
          (n.kind === 'threat' || n.kind === 'random' || n.kind === 'insecure' ? '⚠ ' : n.kind === 'tracker' ? '◉ ' : '') + label));
      }
      function show(evt) {
        var lines = [n.label];
        if (NOTE[n.kind]) lines.push(NOTE[n.kind]);
        if (n.kind !== 'device') lines.push(human(n.bytes) + ' in total');
        if (evt.clientX === undefined) {   // keyboard focus: place near the node
          var box = svg.getBoundingClientRect(), scale = box.width / W;
          evt = { clientX: box.left + p.x * scale, clientY: box.top + p.y * scale };
        }
        netTip.show(evt, lines);
      }
      g.addEventListener('mousemove', show);
      g.addEventListener('focus', show);
      g.addEventListener('mouseleave', netTip.hide);
      g.addEventListener('blur', netTip.hide);
      svg.appendChild(g);
    });
  }
})();
