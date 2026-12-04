// Digest pages: theme toggle and "Copy as Markdown" (for pasting into Slack, Teams, email).
(function () {
  var themeBtn = document.getElementById('theme-btn');
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem('dsw-theme', next); } catch (e) { /* ignore */ }
    });
  }
  var copyBtn = document.getElementById('copy-md');
  if (copyBtn && navigator.clipboard) {
    copyBtn.addEventListener('click', function () {
      fetch(copyBtn.dataset.src, { cache: 'no-cache' })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.text(); })
        .then(function (text) { return navigator.clipboard.writeText(text); })
        .then(function () { copyBtn.textContent = 'Copied ✓'; })
        .catch(function () { copyBtn.textContent = 'Copy failed: use View Markdown'; })
        .finally(function () { setTimeout(function () { copyBtn.textContent = 'Copy as Markdown'; }, 2500); });
    });
  } else if (copyBtn) {
    copyBtn.hidden = true;
  }
})();
