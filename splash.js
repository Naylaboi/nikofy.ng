/* Nikofy welcome splash: plays on EVERY page load and refresh, for at least 1.5 seconds.
   Add as the first line inside <head> of app.html (and admin.html):  <script src="splash.js"></script> */
(function () {
  var theme = 'dark';
  try {
    var a = JSON.parse(localStorage.getItem('nikofy_ng_state_v1') || 'null');
    if (a && a.theme) theme = a.theme;
    if (/admin/.test(location.pathname)) {
      var t = localStorage.getItem('nikofy_admin_theme');
      if (t) theme = t;
    }
  } catch (e) {}
  var light = theme === 'light';
  var bg = light ? '#f8fafc' : '#080d16';
  var muted = light ? '#475569' : '#94a3b8';
  var line = light ? 'rgba(15,23,42,.1)' : 'rgba(255,255,255,.09)';
  var accent = light ? '#059669' : '#10b981';

  var css =
    '#nk-splash{position:fixed;inset:0;z-index:2147483000;display:grid;place-items:center;background:' + bg + ';transition:opacity .45s ease,visibility .45s;font-family:Inter,system-ui,-apple-system,sans-serif}' +
    '#nk-splash.out{opacity:0;visibility:hidden}' +
    '#nk-splash .in{display:flex;flex-direction:column;align-items:center;gap:20px;text-align:center}' +
    '#nk-splash .ring{position:relative;width:150px;height:150px;display:grid;place-items:center}' +
    '#nk-splash .ring::before{content:"";position:absolute;inset:0;border-radius:50%;border:3px solid transparent;border-top-color:' + accent + ';border-right-color:' + accent + ';animation:nksSpin 1s linear infinite}' +
    '#nk-splash img{width:96px;height:auto;border-radius:16px;animation:nksPop .7s cubic-bezier(.2,.8,.2,1) both}' +
    '#nk-splash .bar{width:170px;height:4px;border-radius:4px;background:' + line + ';overflow:hidden}' +
    '#nk-splash .bar span{display:block;height:100%;width:0;border-radius:4px;background:' + accent + ';animation:nksFill 1.5s ease-out forwards}' +
    '#nk-splash p{margin:0;color:' + muted + ';font-size:.8rem;font-weight:600;letter-spacing:.14em;text-transform:uppercase;animation:nksRise .6s .3s both}' +
    '@keyframes nksSpin{to{transform:rotate(360deg)}}' +
    '@keyframes nksPop{from{opacity:0;transform:scale(.7)}}' +
    '@keyframes nksFill{to{width:100%}}' +
    '@keyframes nksRise{from{opacity:0;transform:translateY(8px)}}' +
    '@media (prefers-reduced-motion:reduce){#nk-splash .ring::before,#nk-splash img,#nk-splash p{animation:none}#nk-splash .bar span{animation:none;width:100%}}';

  var st = document.createElement('style');
  st.textContent = css;
  var el = document.createElement('div');
  el.id = 'nk-splash';
  el.setAttribute('aria-hidden', 'true');
  el.innerHTML =
    '<div class="in"><div class="ring"><img src="assets/logo-' + (light ? 'light' : 'dark') + '.jpg" alt="" onerror="this.style.display=\'none\'"></div>' +
    '<div class="bar"><span></span></div><p>Fast &bull; Secure &bull; Smart</p></div>';

  var root = document.documentElement;
  (document.head || root).appendChild(st);
  root.appendChild(el);

  var gone = false;
  function hide() {
    if (gone) return;
    gone = true;
    el.classList.add('out');
    setTimeout(function () { el.remove(); st.remove(); }, 600);
  }
  function arm() { setTimeout(hide, Math.max(0, 1500 - performance.now())); }
  if (document.readyState === 'complete') arm();
  else window.addEventListener('load', arm);
  setTimeout(hide, 5000); // safety net: never block the page
})();
