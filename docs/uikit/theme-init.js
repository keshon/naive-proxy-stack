/* Big M UI — include in <head> before the stylesheets to avoid a flash of the wrong theme. */
(function () {
  var t = null;
  try { t = localStorage.getItem('bm-theme'); } catch (e) {}
  if (!t) t = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  document.documentElement.dataset.theme = t;
})();
