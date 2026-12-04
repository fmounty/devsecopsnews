// Runs before paint to avoid a flash of the wrong theme.
(function () {
  var t = null;
  try { t = localStorage.getItem('dsw-theme'); } catch (e) {}
  if (t !== 'light' && t !== 'dark') {
    t = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.dataset.theme = t;
})();
