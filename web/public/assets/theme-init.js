(function () {
  var mode = 'light';
  try {
    var saved = window.localStorage.getItem('honeynet_theme');
    if (saved === 'dark' || saved === 'light') {
      mode = saved;
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      mode = 'dark';
    }
  } catch (_) {
    mode = 'light';
  }
  var root = document.documentElement;
  root.dataset.theme = mode;
  root.style.colorScheme = mode;
})();
