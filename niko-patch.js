/* Oga Niko patch. Load it AFTER app-upgrades.js (last line before </body> in app.html).
   1) Oga Niko only shows once the user is signed in and inside the app (never on sign-in / sign-up).
   2) New icon: a mature Yoruba uncle in an agbada and fila. */
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);

  const avatar = (k) => `<svg viewBox="0 0 64 64" width="100%" height="100%" aria-hidden="true">
<defs><linearGradient id="nkg-bg-${k}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#064e3b"/><stop offset="1" stop-color="#0f766e"/></linearGradient>
<clipPath id="nkg-c-${k}"><circle cx="32" cy="32" r="32"/></clipPath></defs>
<g clip-path="url(#nkg-c-${k})">
<circle cx="32" cy="32" r="32" fill="url(#nkg-bg-${k})"/>
<!-- agbada -->
<path d="M0 64C1 51 12 45.5 32 45.5S63 51 64 64Z" fill="#1d4ed8"/>
<path d="M0 64C0.5 53 7 47.5 17.5 45.5C14 52 10.5 58 9 64Z" fill="#1e3a8a"/>
<path d="M64 64C63.5 53 57 47.5 46.5 45.5C50 52 53.5 58 55 64Z" fill="#1e3a8a"/>
<path d="M17.5 45.5C14 52 10.5 58 9 64" fill="none" stroke="#fbbf24" stroke-width="1.3" stroke-linecap="round"/>
<path d="M46.5 45.5C50 52 53.5 58 55 64" fill="none" stroke="#fbbf24" stroke-width="1.3" stroke-linecap="round"/>
<path d="M22.5 45.5L32 63L41.5 45.5Z" fill="#fef3c7"/>
<path d="M22.5 45.5L32 63L41.5 45.5" fill="none" stroke="#f59e0b" stroke-width="1.5" stroke-linejoin="round"/>
<path d="M25.5 49Q32 54 38.5 49" fill="none" stroke="#fbbf24" stroke-width="1.2" stroke-linecap="round"/>
<circle cx="29" cy="57" r="1" fill="#fbbf24"/><circle cx="32" cy="59.5" r="1" fill="#fbbf24"/><circle cx="35" cy="57" r="1" fill="#fbbf24"/>
<!-- neck -->
<path d="M27 40h10v7.5Q32 51 27 47.5Z" fill="#5f361e"/>
<!-- ears -->
<ellipse cx="19.6" cy="31.5" rx="2.1" ry="3.3" fill="#6b3e26"/><ellipse cx="44.4" cy="31.5" rx="2.1" ry="3.3" fill="#6b3e26"/>
<!-- face -->
<ellipse cx="32" cy="30.5" rx="12.2" ry="14" fill="#7a4a2b"/>
<ellipse cx="32" cy="26" rx="8" ry="4" fill="#8a5636" opacity=".55"/>
<!-- grey temples -->
<path d="M19.8 25.5Q19 31 21.2 34L22.6 27Z" fill="#d1d5db"/><path d="M44.2 25.5Q45 31 42.8 34L41.4 27Z" fill="#d1d5db"/>
<!-- fila cap -->
<path d="M19 26C18.5 17.5 24 15.5 32 15.5S45.5 17.5 45 26C40.5 23.5 23.5 23.5 19 26Z" fill="#1e40af"/>
<path d="M37 16.5C47.5 15.5 54.5 25 52 37C50.5 31 46.5 26.5 41 23.5Z" fill="#2563eb"/>
<path d="M19.2 25.2C24 22.6 40 22.6 44.8 25.2" fill="none" stroke="#fbbf24" stroke-width="1.4" stroke-linecap="round"/>
<!-- brows, eyes, spectacles -->
<path d="M24.8 27.6Q27.6 26 30.4 27.6" fill="none" stroke="#d1d5db" stroke-width="1.5" stroke-linecap="round"/>
<path d="M33.6 27.6Q36.4 26 39.2 27.6" fill="none" stroke="#d1d5db" stroke-width="1.5" stroke-linecap="round"/>
<ellipse cx="27.6" cy="31" rx="1.4" ry="1.6" fill="#111827"/><ellipse cx="36.4" cy="31" rx="1.4" ry="1.6" fill="#111827"/>
<circle cx="27.6" cy="31" r="4" fill="none" stroke="#fbbf24" stroke-width="1"/><circle cx="36.4" cy="31" r="4" fill="none" stroke="#fbbf24" stroke-width="1"/>
<path d="M31.6 30.6H32.4" stroke="#fbbf24" stroke-width="1"/>
<!-- nose -->
<path d="M30.6 36Q32 37.4 33.4 36" fill="none" stroke="#4a2916" stroke-width="1.2" stroke-linecap="round"/>
<!-- beard, moustache, smile -->
<path d="M21 33.5Q21.4 46.5 32 47.5Q42.6 46.5 43 33.5Q40 41.8 32 41.8Q24 41.8 21 33.5Z" fill="#e5e7eb"/>
<path d="M25.4 38.6Q29 36.2 32 37.6Q35 36.2 38.6 38.6Q35 39.8 32 39Q29 39.8 25.4 38.6Z" fill="#f3f4f6"/>
<path d="M28.4 40.6Q32 43 35.6 40.6" fill="none" stroke="#7f1d1d" stroke-width="1.2" stroke-linecap="round"/>
</g></svg>
`;

  const orb = $('.nk-niko-orb');
  if (orb) orb.innerHTML = avatar('a');
  const headAvatar = $('.nk-niko-hd-avatar');
  if (headAvatar) headAvatar.innerHTML = avatar('b');

  const fab = $('.nk-niko-fab');
  const drawer = $('.nk-niko-drawer');
  const shell = $('#app-shell');

  function sync() {
    const inApp = !!shell && !shell.classList.contains('hidden') && !!appState.authenticated && !!appState.authToken;
    if (fab) {
      fab.style.display = inApp ? '' : 'none';
      if (!inApp) fab.setAttribute('aria-expanded', 'false');
    }
    if (drawer) {
      if (!inApp) drawer.classList.remove('is-open'); // always closed when signed out
      drawer.style.display = inApp ? '' : 'none';
    }
  }
  sync();
  if (shell) new MutationObserver(sync).observe(shell, { attributes: true, attributeFilter: ['class'] });
  setInterval(sync, 1000); // safety net
})();
