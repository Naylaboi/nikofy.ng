/* Nikofy app upgrades: load AFTER the main script in app.html */
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (s) => escapeHtmlText(s);

  /* ---------- styles ---------- */
  const st = document.createElement('style');
  st.textContent = `
  #auth-screen img{height:54px!important;max-width:210px!important}
  #app-shell header img{height:46px!important;max-width:170px!important}
  #header-kyc-status-badge{font-size:8px!important;padding:1px 6px!important;line-height:1.4}
  .nk-who{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
  .nk-who b{font-size:13px;font-weight:800}
  .nk-chip{font-size:10px;font-weight:700;padding:1px 8px;border-radius:99px;background:rgba(16,185,129,.15);color:#059669;border:1px solid rgba(16,185,129,.3)}
  .nk-icon-btn{position:relative;width:36px;height:36px;border-radius:12px;display:inline-grid;place-items:center;font-size:16px;color:inherit;border:1px solid rgba(148,163,184,.35);background:rgba(148,163,184,.12)}
  .nk-dot{position:absolute;top:-5px;right:-5px;min-width:16px;height:16px;border-radius:9px;background:#e11d48;color:#fff;font-size:9px;font-weight:800;display:grid;place-items:center;padding:0 3px}
  .nk-panel{position:fixed;top:72px;right:12px;left:12px;max-width:380px;margin-left:auto;max-height:70vh;overflow:auto;z-index:60;border-radius:18px;padding:10px;background:#fff;color:#0f172a;border:1px solid #e2e8f0;box-shadow:0 20px 50px rgba(0,0,0,.35)}
  .dark .nk-panel{background:#111827;color:#fff;border-color:#1e293b}
  .nk-n{padding:10px;border-radius:12px;font-size:12px;cursor:pointer}
  .nk-n.unread{background:rgba(16,185,129,.12)}
  .nk-n small{display:block;opacity:.65;margin-top:2px}
  .nk-hero{position:relative;overflow:hidden;border-radius:24px;padding:18px 20px;color:#fff;background:linear-gradient(135deg,#064E3B,#1E3A8A)}
  .nk-hero:before,.nk-hero:after{content:"";position:absolute;border-radius:50%;filter:blur(30px);opacity:.5;animation:nkf 9s ease-in-out infinite}
  .nk-hero:before{width:150px;height:150px;background:#10b981;top:-50px;right:-30px}
  .nk-hero:after{width:120px;height:120px;background:#60a5fa;bottom:-50px;left:20%;animation-delay:-4s}
  .nk-hero>*{position:relative;z-index:1}
  @keyframes nkf{50%{transform:translate(-20px,15px)}}
  .nk-eye{position:absolute;right:8px;top:50%;transform:translateY(-50%);background:none;border:0;padding:6px;opacity:.7;color:inherit}
  .nk-ok{color:#059669}.nk-bad{color:#e11d48}
  @media (prefers-reduced-motion:reduce){.nk-hero:before,.nk-hero:after{animation:none}}`;
  document.head.appendChild(st);

  /* ---------- compact theme toggle ---------- */
  window.applyTheme = function () {
    const d = appState.theme === 'dark';
    document.documentElement.classList.toggle('dark', d);
    $$('.theme-label').forEach((e) => (e.textContent = d ? '☀️' : '🌙'));
  };
  $$('button[onclick="toggleTheme()"]').forEach((b) => {
    b.className = 'nk-icon-btn';
    b.setAttribute('aria-label', 'Switch light or dark theme');
  });
  applyTheme();

  /* ---------- hero card + neat username/tier ---------- */
  const hero = document.createElement('div');
  hero.className = 'nk-hero';
  hero.innerHTML = '<p style="font-size:11px;opacity:.8;font-weight:700;letter-spacing:.08em;text-transform:uppercase">Fast • Secure • Smart</p><h2 id="nk-hello" style="font-size:20px;font-weight:800;margin-top:4px"></h2><p style="font-size:12px;opacity:.85;margin-top:2px">Pay bills, trade crypto and top up games in seconds.</p>';
  $('#view-home').prepend(hero);

  const NAMES = { USDT: 'Tether', BTC: 'Bitcoin', ETH: 'Ethereum', BNB: 'BNB', SOL: 'Solana' };
  function decorate() {
    const u = appState.user;
    const tier = (KYC_LIMITS[u.kycTier] || {}).name || '';
    $('#header-user-sub').innerHTML = `<span class="nk-who"><b>${esc(u.username)}</b><span class="nk-chip">${esc(tier)}</span></span>`;
    $('#nk-hello').textContent = 'Welcome back, ' + u.username;
    // crypto pickers: coin names only, no prices
    $$('#trade-asset option').forEach((o) => (o.textContent = `${NAMES[o.value] || o.value} (${o.value})`));
  }
  const _sync = window.syncAllUI;
  window.syncAllUI = function () { _sync.apply(this, arguments); try { decorate(); } catch (e) {} };

  /* ---------- invoice date & time ---------- */
  const _inv = window.openInvoiceModal;
  window.openInvoiceModal = function (tx) {
    _inv.call(this, tx);
    const when = new Date(tx.createdAt || Date.now()).toLocaleString('en-NG', { timeZone: 'Africa/Lagos', dateStyle: 'medium', timeStyle: 'medium' });
    const first = $('#invoice-body').firstElementChild;
    if (first) first.insertAdjacentHTML('afterend', `<div class="flex justify-between"><span class="text-slate-500 dark:text-slate-400">Date &amp; Time</span><span class="font-semibold text-slate-900 dark:text-white text-right">${esc(when)}</span></div>`);
  };

  /* ---------- notification bell ---------- */
  const themeBtn = $('#app-shell header button[onclick="toggleTheme()"]');
  const bell = document.createElement('button');
  bell.type = 'button';
  bell.className = 'nk-icon-btn';
  bell.setAttribute('aria-label', 'Notifications');
  bell.innerHTML = '🔔<span class="nk-dot" style="display:none">0</span>';
  themeBtn.parentNode.insertBefore(bell, themeBtn);
  const panel = document.createElement('div');
  panel.className = 'nk-panel';
  panel.style.display = 'none';
  document.body.appendChild(panel);

  async function api(path, opt = {}) {
    const r = await fetch(API_BASE_URL + path, { ...opt, headers: getNikofyAuthHeaders() });
    return r.json().catch(() => ({}));
  }
  async function loadNotes() {
    if (!appState.authToken) return;
    const d = await api('/api/notifications?limit=30');
    if (!d.ok) return;
    const n = d.unreadCount || 0;
    const dot = $('.nk-dot', bell);
    dot.textContent = n > 9 ? '9+' : n;
    dot.style.display = n ? 'grid' : 'none';
    const rows = (d.notifications || []).map((x) =>
      `<div class="nk-n ${x.is_read ? '' : 'unread'}" data-id="${x.id}"><b>${esc(x.title)}</b><div>${esc(x.message)}</div><small>${new Date(x.created_at).toLocaleString('en-NG', { timeZone: 'Africa/Lagos' })}</small></div>`).join('');
    panel.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;padding:4px 6px 8px"><b style="font-size:13px">Notifications</b><button type="button" id="nk-readall" style="font-size:11px;font-weight:700;color:#059669">Mark all read</button></div>${rows || '<p style="padding:12px;font-size:12px;opacity:.7">No notifications yet.</p>'}`;
  }
  bell.onclick = () => {
    const open = panel.style.display === 'none';
    panel.style.display = open ? 'block' : 'none';
    if (open) loadNotes();
  };
  panel.addEventListener('click', async (e) => {
    if (e.target.id === 'nk-readall') { await api('/api/notifications/read-all', { method: 'PATCH' }); return loadNotes(); }
    const n = e.target.closest('.nk-n');
    if (n && n.classList.contains('unread')) { await api('/api/notifications/' + n.dataset.id + '/read', { method: 'PATCH' }); loadNotes(); }
  });
  document.addEventListener('click', (e) => { if (!panel.contains(e.target) && !bell.contains(e.target)) panel.style.display = 'none'; });
  setInterval(loadNotes, 60000);
  setTimeout(loadNotes, 1500);

  /* ---------- sign-up: legal name, DOB, location, confirm password ---------- */
  const IN = 'w-full bg-white dark:bg-nikofy-darkBg border border-slate-300 dark:border-nikofy-darkBorder focus:border-nikofy-green rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white outline-none transition';
  const LB = 'block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1';
  $('#form-signup').children[0].insertAdjacentHTML('afterend',
    `<div><label class="${LB}" for="signup-fullname">Full Legal Name (as on your ID)</label><input id="signup-fullname" required autocomplete="name" placeholder="e.g. Adaeze Chioma Okafor" class="${IN}"></div>
     <div><label class="${LB}" for="signup-dob">Date of Birth (18+)</label><input id="signup-dob" type="date" required class="${IN}"></div>
     <div><label class="${LB}" for="signup-country">Country</label><input id="signup-country" required value="Nigeria" class="${IN}"></div>
     <div class="grid grid-cols-2 gap-2"><div><label class="${LB}" for="signup-state">State</label><input id="signup-state" required class="${IN}"></div><div><label class="${LB}" for="signup-city">City</label><input id="signup-city" required class="${IN}"></div></div>`);
  $('#signup-dob').max = new Date().toISOString().split('T')[0];
  $('#signup-password').closest('div').insertAdjacentHTML('afterend',
    `<div><label class="${LB}" for="signup-password2">Confirm Password</label><input id="signup-password2" type="password" required minlength="6" placeholder="Re-enter your password" class="${IN}"><p id="nk-match" class="text-[11px] mt-1 h-4 font-semibold"></p></div>`);
  function checkMatch() {
    const a = $('#signup-password').value, b = $('#signup-password2').value, m = $('#nk-match');
    if (!b) { m.textContent = ''; return; }
    const ok = a === b;
    m.textContent = ok ? '✓ Passwords match' : '✗ Passwords do not match';
    m.className = 'text-[11px] mt-1 h-4 font-semibold ' + (ok ? 'nk-ok' : 'nk-bad');
  }
  $('#signup-password').addEventListener('input', checkMatch);
  $('#signup-password2').addEventListener('input', checkMatch);

  const _su = window.handleSignUpInitiate;
  window.handleSignUpInitiate = function (e) {
    e.preventDefault();
    const v = (id) => ($('#' + id).value || '').trim();
    if ($('#signup-password').value !== $('#signup-password2').value) return showToast('Passwords do not match.', 'error');
    if (v('signup-fullname').split(/\s+/).length < 2) return showToast('Enter your full legal name (first and last name).', 'error');
    if (!isAtLeastEighteen(v('signup-dob'))) return showToast('You must be at least 18 years old to sign up.', 'error');
    if (!v('signup-country') || !v('signup-state') || !v('signup-city')) return showToast('Enter your country, state and city.', 'error');
    window.__nkSignup = { fullName: v('signup-fullname'), dateOfBirth: v('signup-dob'), country: v('signup-country'), state: v('signup-state'), city: v('signup-city') };
    return _su.call(this, e);
  };

  /* ---------- show / hide password eye ---------- */
  const SVG = (p) => `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
  const EYE = SVG('<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>');
  const EYEOFF = SVG('<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><path d="M1 1l22 22"/>');
  $$('input[type=password]').forEach((inp) => {
    const w = document.createElement('div');
    w.style.position = 'relative';
    inp.parentNode.insertBefore(w, inp);
    w.appendChild(inp);
    inp.style.paddingRight = '2.6rem';
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'nk-eye';
    b.setAttribute('aria-label', 'Show or hide password');
    b.innerHTML = EYE;
    b.onclick = () => { const show = inp.type === 'password'; inp.type = show ? 'text' : 'password'; b.innerHTML = show ? EYEOFF : EYE; };
    w.appendChild(b);
  });

  /* ---------- idempotency keys + sign-up extras on requests ---------- */
  const MONEY = /\/api\/(p2p\/(send|transfer)|withdrawals|ngn\/withdraw|bank\/withdraw|crypto\/(external\/send|withdraw)|trade\/|bills\/pay|gaming\/topup)/;
  const newKey = () => (crypto.randomUUID ? crypto.randomUUID() : Date.now() + '-' + Math.random());
  const _auth = window.authorizeTransactionWithPasscode;
  window.authorizeTransactionWithPasscode = function (summary, cb) {
    const key = newKey(); // one key per user action, shared by any double-tap or retry of it
    return _auth.call(this, summary, function (pin) {
      window.__nkIdem = key;
      setTimeout(() => { if (window.__nkIdem === key) window.__nkIdem = null; }, 120000);
      return cb(pin);
    });
  };
  const _f = window.fetch.bind(window);
  window.fetch = function (url, opt) {
    opt = opt || {};
    try {
      const u = String(url);
      if (opt.method === 'POST') {
        if (/\/api\/auth\/register\/initiate/.test(u) && window.__nkSignup && typeof opt.body === 'string') {
          opt = { ...opt, body: JSON.stringify({ ...JSON.parse(opt.body), ...window.__nkSignup }) };
        }
        if (MONEY.test(u) && window.__nkIdem) {
          opt = { ...opt, headers: { ...(opt.headers || {}), 'Idempotency-Key': window.__nkIdem } };
        }
      }
    } catch (e) {}
    return _f(url, opt);
  };

  if (appState.authenticated) syncAllUI();
})();
