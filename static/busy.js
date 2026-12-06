// busy.js: while an upload or sample is being analyzed, show a message and
// disable the buttons, so the user knows the page is working and does not
// click twice. Loaded from a file (not inline) so the strict CSP allows it.
(function () {
  'use strict';
  document.querySelectorAll('form[method="post"]').forEach(function (form) {
    form.addEventListener('submit', function () {
      // Disable every submit button after this tick, so the click still submits.
      setTimeout(function () {
        document.querySelectorAll('form button[type="submit"]').forEach(function (b) {
          b.disabled = true;
        });
      }, 0);
      var note = document.createElement('p');
      note.className = 'busy-note';
      note.setAttribute('role', 'status');
      form.appendChild(note);
      // Text is added after the live region exists, so screen readers announce it.
      setTimeout(function () {
        note.textContent = 'Analyzing… this can take up to a minute when the AI is writing ' +
          'explanations. Please keep this page open.';
      }, 50);
    });
  });

  // Coming back with the browser's Back button can restore the page exactly as
  // it was left (buttons disabled, message shown): undo that.
  window.addEventListener('pageshow', function (e) {
    if (!e.persisted) return;
    document.querySelectorAll('form button[type="submit"]').forEach(function (b) { b.disabled = false; });
    document.querySelectorAll('.busy-note').forEach(function (n) { n.remove(); });
  });
})();
