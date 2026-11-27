/* Bitcoin Machine Code (bmc) Documentation Site JS */
(function () {
  // Theme persistence
  var root = document.documentElement;
  var saved = localStorage.getItem('bmc-theme');
  if (saved) root.setAttribute('data-theme', saved);

  var themeBtn = document.getElementById('theme-toggle');
  function syncThemeLabel() {
    if (!themeBtn) return;
    var isLight = root.getAttribute('data-theme') === 'light';
    themeBtn.textContent = isLight ? 'Dark' : 'Light';
  }
  syncThemeLabel();
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      root.setAttribute('data-theme', next);
      localStorage.setItem('bmc-theme', next);
      syncThemeLabel();
    });
  }

  // Mobile sidebar toggle
  var menuBtn = document.getElementById('menu-toggle');
  var sidebar = document.getElementById('sidebar');
  if (menuBtn && sidebar) {
    menuBtn.addEventListener('click', function () {
      sidebar.classList.toggle('open');
    });
    document.addEventListener('click', function (e) {
      if (sidebar.classList.contains('open') && !sidebar.contains(e.target) && e.target !== menuBtn) {
        sidebar.classList.remove('open');
      }
    });
  }

  // Copy buttons for <pre> blocks
  document.querySelectorAll('pre').forEach(function (pre) {
    var btn = document.createElement('button');
    btn.className = 'copy-btn';
    btn.type = 'button';
    btn.textContent = 'Copy';
    btn.addEventListener('click', function () {
      var code = pre.querySelector('code');
      var text = code ? code.innerText : pre.innerText;
      navigator.clipboard.writeText(text).then(function () {
        btn.textContent = 'Copied';
        setTimeout(function () { btn.textContent = 'Copy'; }, 1400);
      });
    });
    pre.appendChild(btn);
  });

  // Table search & severity pill filters
  document.querySelectorAll('[data-filter-table]').forEach(function (wrap) {
    var tableId = wrap.getAttribute('data-filter-table');
    var table = document.getElementById(tableId);
    if (!table) return;
    var input = wrap.querySelector('.filter-input');
    var pills = wrap.querySelectorAll('.filter-pill');
    var activeTag = 'all';

    function applyFilter() {
      var q = input ? input.value.trim().toLowerCase() : '';
      var rows = table.querySelectorAll('tbody tr');
      var shown = 0;
      rows.forEach(function (tr) {
        var tag = (tr.getAttribute('data-sev') || '').toLowerCase();
        var txt = tr.innerText.toLowerCase();
        var okTag = activeTag === 'all' || tag === activeTag;
        var okTxt = !q || txt.indexOf(q) !== -1;
        tr.style.display = (okTag && okTxt) ? '' : 'none';
        if (okTag && okTxt) shown++;
      });
      var cnt = wrap.querySelector('.filter-count');
      if (cnt) cnt.textContent = shown + ' shown';
    }

    if (input) input.addEventListener('input', applyFilter);
    pills.forEach(function (pill) {
      pill.addEventListener('click', function () {
        pills.forEach(function (p) { p.classList.remove('active'); });
        pill.classList.add('active');
        activeTag = pill.getAttribute('data-tag') || 'all';
        applyFilter();
      });
    });
    applyFilter();
  });
})();
