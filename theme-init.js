(function () {
  try {
    var t = localStorage.getItem('atlas-theme');
    if (t !== 'light' && t !== 'dark') {
      t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
    }
    document.documentElement.setAttribute('data-theme', t);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
  /* Early language: ?lang= -> stored 'atlas-lang' -> navigator ja -> en.
     Sets html lang/data-lang before first paint; i18n.js reads data-lang. */
  try {
    var lang = 'en';
    var q = new URLSearchParams(location.search).get('lang');
    if (q === 'ja' || q === 'en') { lang = q; try { localStorage.setItem('atlas-lang', q); } catch (e) {} }
    else {
      var s = null; try { s = localStorage.getItem('atlas-lang'); } catch (e) {}
      if (s === 'ja' || s === 'en') lang = s;
      else if ((navigator.language || '').toLowerCase().indexOf('ja') === 0) lang = 'ja';
    }
    document.documentElement.setAttribute('lang', lang);
    document.documentElement.setAttribute('data-lang', lang);
  } catch (e) { /* keep en */ }
  function bind() {
    var b = document.getElementById('atlasThemeToggle');
    if (!b) return;
    function sync() {
      var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
      b.setAttribute('aria-pressed', cur === 'light' ? 'true' : 'false');
      var ja = document.documentElement.getAttribute('data-lang') === 'ja';
      var curLabel = ja ? (cur === 'light' ? 'ライト' : 'ダーク') : cur;
      var label = 'Theme: ' + cur + '. Activate to switch theme.';
      if (window.AtlasI18n) label = window.AtlasI18n.t('common.themeState', { cur: curLabel });
      else if (ja) label = 'テーマ：' + curLabel + '。テーマを切り替えるには実行してください。';
      b.setAttribute('aria-label', label);
    }
    document.addEventListener('atlas:langchange', sync);
    b.addEventListener('click', function () {
      var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next);
      try { localStorage.setItem('atlas-theme', next); } catch (e) {}
      sync();
    });
    sync();
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
})();

/* Atlas workshop visit registration.
   All Atlas demos share the beingcrazyasalways.github.io origin, so this
   records the visit in the hub's localStorage ('atlas-workshops': JSON array
   of slugs, 'atlas-domains': JSON array, 'atlas-badges': JSON array) exactly
   as the hub's seeWork() writes them. Direct/shared-link visits therefore
   count on the hub HUD and VISITED stamps, not only hub Live-Demo clicks.
   Fully defensive: any storage failure is ignored. */
(function () {
  try {
    var slug = 'soc-log-triage', domain = 'cyber';
    function jread(key) {
      try { var v = JSON.parse(localStorage.getItem(key) || '[]'); return Array.isArray(v) ? v : []; }
      catch (e) { return []; }
    }
    function jwrite(key, arr) { try { localStorage.setItem(key, JSON.stringify(arr)); } catch (e) {} }
    var workshops = jread('atlas-workshops');
    if (workshops.indexOf(slug) < 0) { workshops.push(slug); jwrite('atlas-workshops', workshops); }
    var domains = jread('atlas-domains');
    if (domains.indexOf(domain) < 0) { domains.push(domain); jwrite('atlas-domains', domains); }
    var badges = jread('atlas-badges'), changed = false;
    if (badges.indexOf('Workshop Visitor') < 0) { badges.push('Workshop Visitor'); changed = true; }
    if (domains.length >= 4 && badges.indexOf('All Domains') < 0) { badges.push('All Domains'); changed = true; }
    if (changed) jwrite('atlas-badges', badges);
  } catch (e) { /* storage unavailable: demo unaffected */ }
})();
