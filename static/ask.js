// ask.js: the "Ask about this result" box. Sends the question to /ask/<id>
// and shows the answer. Answers are always added as plain text (textContent),
// never as HTML, because an AI answer could repeat text from an attacker's
// log line.
(function () {
  'use strict';
  var box = document.querySelector('.ask-box[data-ask-url]');
  if (!box) return;
  var form = box.querySelector('.ask-form');
  var input = box.querySelector('#ask-q');
  var button = form.querySelector('button');
  var log = box.querySelector('.ask-log');
  var chips = box.querySelector('.ask-chips');
  form.hidden = false;
  chips.hidden = false;

  function add(cls, text, small) {
    var item = document.createElement('div');
    item.className = 'ask-msg ' + cls;
    var p = document.createElement('p');
    p.textContent = text;
    item.appendChild(p);
    if (small) {
      small.forEach(function (s) {
        if (!s.text) return;
        var note = document.createElement('p');
        note.className = 'ask-note' + (s.warn ? ' warn' : '');
        note.textContent = s.text;
        item.appendChild(note);
      });
    }
    log.appendChild(item);
    while (log.children.length > 20) log.removeChild(log.firstChild);   // keep the last 10 questions
    item.scrollIntoView({ block: 'nearest' });
    return item;
  }

  function send(question) {
    question = question.trim();
    if (!question || button.disabled) return;
    add('q', question);
    var waiting = add('a waiting', 'Thinking…');
    button.disabled = true;
    fetch(box.getAttribute('data-ask-url'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: question })
    }).then(function (r) {
      return r.json().catch(function () { return { error: 'The result is no longer available. Upload the file again.' }; });
    }).then(function (d) {
      waiting.remove();
      if (d.error) { add('a error', d.error); return; }
      add('a ' + (d.source === 'none' ? 'none' : d.source === 'built-in' ? 'builtin' : 'ai'), d.answer, [
        { text: (d.topic ? 'Topic: ' + d.topic + '. ' : '') + d.source_label },
        { text: d.warning, warn: true }
      ]);
    }).catch(function () {
      waiting.remove();
      add('a error', 'Could not reach SentryLog. Is the app still running?');
    }).then(function () {
      button.disabled = false;
      input.focus();
    });
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    send(input.value);
    input.value = '';
  });
  chips.querySelectorAll('.ask-chip').forEach(function (c) {
    c.addEventListener('click', function () { send(c.textContent); });
  });
})();
