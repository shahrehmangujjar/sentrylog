(function () {
  'use strict';
  var dataEl = document.getElementById('replay-data');
  if (!dataEl) return;
  var data = JSON.parse(dataEl.textContent);
  var steps = data.steps, n = steps.length;
  if (!n) return;

  var NS = 'http://www.w3.org/2000/svg';
  var PALETTE = ['#b8301f', '#1b4f7c', '#9a6200', '#0e7a74', '#7a4eab', '#4d5b66', '#b0407a', '#5a7d1e'];
  var W = 960, H = 340, M = { l: 62, r: 18, t: 14, b: 34 };
  var svg = document.getElementById('replay-plot');

  var colorOf = {};
  data.summary.ips.forEach(function (o, i) { colorOf[o.ip] = PALETTE[i % PALETTE.length]; });

  function svgEl(name, attrs, text) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }
  function pad(v) { return v < 10 ? '0' + v : '' + v; }

  // Axis ranges. Ports use a log scale so a sweep of 20-119 and a brute force on 22 both read clearly.
  var pMin = Infinity, pMax = 0;
  steps.forEach(function (s) {
    if (s.port === null) return;
    if (s.port < pMin) pMin = s.port;
    if (s.port > pMax) pMax = s.port;
  });
  if (pMax === 0) { pMin = 1; pMax = 1024; }
  pMin = Math.max(1, pMin);
  var lo = Math.log10(pMin) - 0.12, hi = Math.log10(pMax) + 0.12;
  if (hi - lo < 0.5) { lo -= 0.25; hi += 0.25; }
  var dur = Math.max(1, data.summary.duration_s);
  var t0 = new Date(steps[0].time).getTime();

  function xOf(t) { return M.l + (t / dur) * (W - M.l - M.r); }
  function yOf(p) { return M.t + (1 - (Math.log10(Math.max(1, p)) - lo) / (hi - lo)) * (H - M.t - M.b); }
  function clockAt(sec) {
    if (isNaN(t0)) return '';
    var d = new Date(t0 + sec * 1000);
    return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  // Grid and axes
  [1, 22, 80, 443, 1024, 3389, 10000, 65535].forEach(function (p) {
    if (p < pMin * 0.8 || p > pMax * 1.25) return;
    var y = yOf(p);
    svg.appendChild(svgEl('line', { class: 'grid', x1: M.l, x2: W - M.r, y1: y, y2: y }));
    svg.appendChild(svgEl('text', { x: M.l - 8, y: y + 4, 'text-anchor': 'end' }, String(p)));
  });
  for (var i = 0; i <= 4; i++) {
    var sec = (dur * i) / 4, x = xOf(sec);
    svg.appendChild(svgEl('line', { class: 'grid', x1: x, x2: x, y1: M.t, y2: H - M.b }));
    svg.appendChild(svgEl('text', { x: x, y: H - 12, 'text-anchor': i === 0 ? 'start' : i === 4 ? 'end' : 'middle' }, clockAt(sec)));
  }
  svg.appendChild(svgEl('line', { class: 'axis', x1: M.l, x2: W - M.r, y1: H - M.b, y2: H - M.b }));
  svg.appendChild(svgEl('line', { class: 'axis', x1: M.l, x2: M.l, y1: M.t, y2: H - M.b }));
  svg.appendChild(svgEl('text', { x: 14, y: M.t + (H - M.t - M.b) / 2, 'text-anchor': 'middle', transform: 'rotate(-90 14 ' + (M.t + (H - M.t - M.b) / 2) + ')' }, 'Destination port (log scale)'));

  // Points (all created once, shown or hidden by position)
  var pts = steps.map(function (s) {
    var cx = xOf(s.offset_s), cy = s.port === null ? H - M.b - 6 : yOf(s.port), color = colorOf[s.ip], shape;
    if (s.attack_type === 'brute_force') {
      shape = svgEl('rect', { x: cx - 3.5, y: cy - 3.5, width: 7, height: 7, fill: color });
    } else {
      shape = svgEl('circle', { cx: cx, cy: cy, r: 4, fill: color });
    }
    shape.setAttribute('class', 'pt off');
    shape.appendChild(svgEl('title', {}, s.ip + ', port ' + s.port + ', ' + s.clock));
    svg.appendChild(shape);
    return shape;
  });

  // Legend
  var legend = document.getElementById('legend');
  data.summary.ips.forEach(function (o) {
    var li = document.createElement('li'), sw = document.createElement('span'), t = document.createElement('span');
    sw.className = 'swatch ' + (o.attack_type === 'brute_force' ? 'sq' : 'ci');
    sw.style.background = colorOf[o.ip];
    t.textContent = o.ip + ' (' + o.label + ')';
    li.appendChild(sw); li.appendChild(t); legend.appendChild(li);
  });

  // State and rendering
  var feed = document.getElementById('feed'), clock = document.getElementById('clock');
  var scrub = document.getElementById('scrub'), playBtn = document.getElementById('play'), speed = document.getElementById('speed');
  var pos = 0, shown = 0, cur = null, playing = false, last = 0, acc = 0;

  function renderFeed() {
    feed.textContent = '';
    for (var i = pos - 1; i >= Math.max(0, pos - 6); i--) {
      var s = steps[i], li = document.createElement('li'), sw = document.createElement('span');
      sw.className = 'swatch ' + (s.attack_type === 'brute_force' ? 'sq' : 'ci');
      sw.style.background = colorOf[s.ip];
      var t = document.createElement('time'); t.textContent = s.clock;
      var b = document.createElement('strong'); b.textContent = s.ip;
      var note = document.createElement('span'); note.textContent = s.note;
      li.appendChild(sw); li.appendChild(t); li.appendChild(b); li.appendChild(note);
      feed.appendChild(li);
    }
  }
  function setBtn() {
    playBtn.textContent = playing ? 'Pause' : (pos > 0 && pos < n ? 'Resume' : 'Replay');
  }
  function setPos(p) {
    var j;
    pos = p;
    if (p > shown) { for (j = shown; j < p; j++) pts[j].classList.remove('off'); }
    else { for (j = p; j < shown; j++) pts[j].classList.add('off'); }
    shown = p;
    if (cur) cur.classList.remove('cur');
    cur = p > 0 ? pts[p - 1] : null;
    if (cur) cur.classList.add('cur');
    scrub.value = p;
    clock.value = p === 0 ? 'Before the first event' : steps[p - 1].clock + ', event ' + p + ' of ' + n;
    renderFeed();
    setBtn();
  }

  function tick(ts) {
    if (!playing) return;
    acc += ((ts - last) / 1000) * 4 * Number(speed.value);
    last = ts;
    var whole = Math.floor(acc);
    if (whole > 0) { acc -= whole; setPos(Math.min(n, pos + whole)); }
    if (pos >= n) { playing = false; setBtn(); return; }
    requestAnimationFrame(tick);
  }
  function play() {
    if (pos >= n) setPos(0);
    playing = true; acc = 0; last = performance.now(); setBtn();
    requestAnimationFrame(tick);
  }
  function pause() { playing = false; setBtn(); }

  playBtn.addEventListener('click', function () { playing ? pause() : play(); });
  scrub.addEventListener('input', function () { playing = false; setPos(Number(scrub.value)); });

  setPos(n); // start fully drawn so the page is useful before anyone presses Replay
})();
