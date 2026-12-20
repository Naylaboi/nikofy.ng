/* Nikofy app upgrades: load AFTER the main script in app.html */
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (s) => escapeHtmlText(s);

  const IDLE_LIMIT_MS = 5 * 60 * 1000;
  let lastActivityAt = Date.now();
  let hiddenAt = null;
  let handlingSessionExpiry = false;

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
  .nk-vpn-banner{border-radius:16px;padding:12px 14px;font-size:12px;line-height:1.45;background:rgba(225,29,72,.12);border:1px solid rgba(225,29,72,.35);color:#be123c}
  .dark .nk-vpn-banner{background:rgba(244,63,94,.16);border-color:rgba(244,63,94,.4);color:#fda4af}
  .nk-succ{position:fixed;inset:0;z-index:120;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;background:rgba(6,14,26,.94);backdrop-filter:blur(6px);color:#fff;text-align:center;padding:24px;animation:nkin .25s ease}
  .nk-succ.out{opacity:0;transition:opacity .25s}
  @keyframes nkin{from{opacity:0}}
  .nk-sky{position:relative;width:210px;height:160px}
  .nk-plane{position:absolute;left:30px;bottom:10px;animation:nkfly 1.7s cubic-bezier(.45,0,.25,1) forwards;filter:drop-shadow(0 8px 14px rgba(16,185,129,.5))}
  @keyframes nkfly{0%{transform:translate(-20px,30px) rotate(-8deg) scale(.7);opacity:0}15%{opacity:1}45%{transform:translate(0,0) rotate(-12deg) scale(1)}100%{transform:translate(170px,-190px) rotate(-30deg) scale(.45);opacity:0}}
  .nk-trail{position:absolute;left:44px;bottom:34px;height:3px;width:0;border-radius:3px;background:linear-gradient(90deg,transparent,#10b981);transform-origin:left;transform:rotate(-48deg);animation:nktrail 1.4s .35s ease-out forwards}
  @keyframes nktrail{0%{width:0;opacity:1}70%{width:210px;opacity:1}100%{width:210px;opacity:0}}
  .nk-check{position:relative;width:96px;height:96px;margin-bottom:8px}
  .nk-ring{position:absolute;inset:0;border-radius:50%;border:2px solid #10b981;opacity:0;animation:nkring 1.6s .4s ease-out infinite}
  .nk-ring.r2{animation-delay:.9s}
  @keyframes nkring{0%{transform:scale(.8);opacity:.7}100%{transform:scale(1.9);opacity:0}}
  .nk-circ{stroke-dasharray:145;stroke-dashoffset:145;animation:nkdraw .6s ease forwards}
  .nk-tick{stroke-dasharray:50;stroke-dashoffset:50;animation:nkdraw .4s .5s ease forwards}
  @keyframes nkdraw{to{stroke-dashoffset:0}}
  .nk-succ-t{font-size:24px;font-weight:800;animation:nkrise .5s .9s both}
  .nk-succ-s{font-size:20px;font-weight:800;color:#34d399;animation:nkrise .5s 1.05s both}
  .nk-succ-s2{font-size:12px;opacity:.75;animation:nkrise .5s 1.2s both}
  @keyframes nkrise{from{opacity:0;transform:translateY(12px)}}
  @media (prefers-reduced-motion:reduce){.nk-hero:before,.nk-hero:after,.nk-ring,.nk-trail,.nk-succ-t,.nk-succ-s,.nk-succ-s2{animation:none}.nk-plane{animation:none;left:70px;bottom:50px}.nk-circ,.nk-tick{animation:none;stroke-dashoffset:0}}`;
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
  $('#view-home')?.prepend(hero);

  const NAMES = {
    USDT: 'Tether',
    BTC: 'Bitcoin',
    ETH: 'Ethereum',
    USDC: 'USD Coin',
    BNB: 'BNB',
    SOL: 'Solana',
    TRX: 'Tron',
    LTC: 'Litecoin',
    DOGE: 'Dogecoin',
  };
  function decorate() {
    const u = appState.user || {};
    const tier = (KYC_LIMITS[u.kycTier] || {}).name || '';
    const sub = $('#header-user-sub');
    if (sub) sub.innerHTML = `<span class="nk-who"><b>${esc(u.username || '')}</b><span class="nk-chip">${esc(tier)}</span></span>`;
    const hello = $('#nk-hello');
    if (hello) hello.textContent = 'Welcome back, ' + (u.username || '');
    const tradeSel = $('#trade-asset');
    if (tradeSel) {
      ['TRX', 'LTC', 'DOGE'].forEach((sym) => {
        if (![...tradeSel.options].some((o) => o.value === sym)) {
          const opt = document.createElement('option');
          opt.value = sym;
          opt.textContent = `${NAMES[sym]} (${sym})`;
          tradeSel.appendChild(opt);
        }
      });
      $$('#trade-asset option').forEach((o) => (o.textContent = `${NAMES[o.value] || o.value} (${o.value})`));
    }
  }

  /* ---------- invoice date & time ---------- */
  const _inv = window.openInvoiceModal;
  window.openInvoiceModal = function (tx) {
    _inv.call(this, tx);
    const when = new Date(tx.createdAt || Date.now()).toLocaleString('en-NG', { timeZone: 'Africa/Lagos', dateStyle: 'medium', timeStyle: 'medium' });
    const first = $('#invoice-body')?.firstElementChild;
    if (first) first.insertAdjacentHTML('afterend', `<div class="flex justify-between"><span class="text-slate-500 dark:text-slate-400">Date &amp; Time</span><span class="font-semibold text-slate-900 dark:text-white text-right">${esc(when)}</span></div>`);
  };

  /* ---------- notification bell ---------- */
  const themeBtn = $('#app-shell header button[onclick="toggleTheme()"]');
  const bell = document.createElement('button');
  bell.type = 'button';
  bell.className = 'nk-icon-btn';
  bell.setAttribute('aria-label', 'Notifications');
  bell.innerHTML = '🔔<span class="nk-dot" style="display:none">0</span>';
  themeBtn?.parentNode?.insertBefore(bell, themeBtn);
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
    if (dot) {
      dot.textContent = n > 9 ? '9+' : n;
      dot.style.display = n ? 'grid' : 'none';
    }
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
  const signupForm = $('#form-signup');
  if (signupForm?.children[0]) {
    signupForm.children[0].insertAdjacentHTML('afterend',
      `<div><label class="${LB}" for="signup-fullname">Full Legal Name (as on your ID)</label><input id="signup-fullname" required autocomplete="name" placeholder="e.g. Adaeze Chioma Okafor" class="${IN}"></div>
       <div><label class="${LB}" for="signup-dob">Date of Birth (18+)</label><input id="signup-dob" type="date" required class="${IN}"></div>
       <div><label class="${LB}" for="signup-country">Country</label><input id="signup-country" required value="Nigeria" class="${IN}"></div>
       <div class="grid grid-cols-2 gap-2"><div><label class="${LB}" for="signup-state">State</label><input id="signup-state" required class="${IN}"></div><div><label class="${LB}" for="signup-city">City</label><input id="signup-city" required class="${IN}"></div></div>`);
  }
  const dobInput = $('#signup-dob');
  if (dobInput) dobInput.max = new Date().toISOString().split('T')[0];
  $('#signup-password')?.closest('div')?.insertAdjacentHTML('afterend',
    `<div><label class="${LB}" for="signup-password2">Confirm Password</label><input id="signup-password2" type="password" required minlength="6" placeholder="Re-enter your password" class="${IN}"><p id="nk-match" class="text-[11px] mt-1 h-4 font-semibold"></p></div>`);
  function checkMatch() {
    const a = $('#signup-password')?.value || '', b = $('#signup-password2')?.value || '', m = $('#nk-match');
    if (!m) return;
    if (!b) { m.textContent = ''; return; }
    const ok = a === b;
    m.textContent = ok ? '✓ Passwords match' : '✗ Passwords do not match';
    m.className = 'text-[11px] mt-1 h-4 font-semibold ' + (ok ? 'nk-ok' : 'nk-bad');
  }
  $('#signup-password')?.addEventListener('input', checkMatch);
  $('#signup-password2')?.addEventListener('input', checkMatch);

  const _su = window.handleSignUpInitiate;
  window.handleSignUpInitiate = function (e) {
    e.preventDefault();
    const v = (id) => ($('#' + id)?.value || '').trim();
    if ($('#signup-password')?.value !== $('#signup-password2')?.value) return showToast('Passwords do not match.', 'error');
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
  const addEye = (inp) => {
    if (!inp?.parentNode || inp.dataset.nkEye) return;
    inp.dataset.nkEye = '1';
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
  };
  $$('input[type=password]').forEach(addEye);

  /* ---------- VPN / insecure connection login banner ---------- */
  const signInFormEl = $('#form-signin');
  let vpnBanner = $('#nk-vpn-banner');
  if (signInFormEl && !vpnBanner) {
    vpnBanner = document.createElement('div');
    vpnBanner.id = 'nk-vpn-banner';
    vpnBanner.className = 'nk-vpn-banner hidden';
    signInFormEl.prepend(vpnBanner);
    signInFormEl.insertAdjacentHTML(
      'beforeend',
      '<p class="text-[11px] text-slate-500 dark:text-slate-400 text-center">🛡️ For your security, sign-in is blocked over VPNs, proxies, and Tor.</p>'
    );
  }
  function showVpnBlockNotice(data) {
    const baseMsg =
      data?.error ||
      'For your security, Nikofy does not allow sign-in over a VPN, proxy, Tor, or suspicious network. Please turn off your VPN and try again.';
    const fullMsg = data?.incidentId ? `${baseMsg} (Ref: ${data.incidentId})` : baseMsg;
    if (vpnBanner) {
      vpnBanner.innerHTML = `<strong>Connection Blocked:</strong> ${esc(fullMsg)}`;
      vpnBanner.classList.remove('hidden');
    }
    if (typeof showToast === 'function') showToast(fullMsg, 'error');
  }

  /* ---------- session revocation + 5-min idle logout ---------- */
  function clearLocalSession(keepTheme) {
    const theme = keepTheme || appState.theme;
    appState.authenticated = false;
    appState.authToken = '';
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ theme }));
      sessionStorage.removeItem('nikofy_sales_admin_token');
    } catch (e) {}
  }

  function forceSessionLogout(reason, revokeOnServer = false) {
    if (handlingSessionExpiry) return;
    handlingSessionExpiry = true;
    const token = appState.authToken;
    try { stopP2pQrCamera(); } catch (e) {}
    if (revokeOnServer && token && typeof API_BASE_URL === 'string') {
      _f(`${API_BASE_URL}/api/auth/logout`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
        keepalive: true,
      }).catch(() => {});
    }
    clearLocalSession(appState.theme);
    try { sessionStorage.setItem('nk_logout_reason', reason || 'Session ended.'); } catch (e) {}
    location.replace('index.html');
  }

  ['click', 'keydown', 'touchstart', 'scroll'].forEach((evt) => {
    document.addEventListener(evt, () => { lastActivityAt = Date.now(); }, { passive: true });
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      hiddenAt = Date.now();
    } else if (hiddenAt && appState.authenticated && appState.authToken) {
      const awayMs = Date.now() - hiddenAt;
      hiddenAt = null;
      if (awayMs > IDLE_LIMIT_MS) {
        forceSessionLogout('Session expired after 5 minutes away from the app.', true);
      }
    }
  });
  setInterval(() => {
    if (appState.authenticated && appState.authToken && Date.now() - lastActivityAt > IDLE_LIMIT_MS) {
      forceSessionLogout('Session expired after 5 minutes of inactivity.', true);
    }
  }, 15000);

  window.signOutUser = function () {
    forceSessionLogout('Signed out.', true);
  };

  /* ---------- idempotency keys + sign-up extras + 401/403 guards ---------- */
  const DEPOSIT = /\/api\/(deposits\/ngn\/paystack\/verify|ngn\/deposit\/verify)/;
  const MONEY = /\/api\/(p2p\/(send|transfer)|withdrawals|ngn\/withdraw|bank\/withdraw|crypto\/(external\/send|withdraw)|trade\/|bills\/pay|gaming\/topup)/;
  const newKey = () => (crypto.randomUUID ? crypto.randomUUID() : Date.now() + '-' + Math.random());
  const _auth = window.authorizeTransactionWithPasscode;
  window.authorizeTransactionWithPasscode = function (summary, cb) {
    const key = newKey();
    return _auth.call(this, summary, function (pin) {
      window.__nkIdem = key;
      setTimeout(() => { if (window.__nkIdem === key) window.__nkIdem = null; }, 120000);
      return cb(pin);
    });
  };
  const _f = window.fetch.bind(window);
  window.fetch = function (url, opt) {
    opt = opt || {};
    const method = String(opt.method || 'GET').toUpperCase();
    const su = String(url);
    try {
      if (method === 'POST') {
        const hdrs = new Headers(opt.headers || {});
        if (/\/api\/auth\/register\/initiate/.test(su) && window.__nkSignup && typeof opt.body === 'string') {
          opt = { ...opt, body: JSON.stringify({ ...JSON.parse(opt.body), ...window.__nkSignup }) };
        }
        if (MONEY.test(su) && window.__nkIdem && !hdrs.has('Idempotency-Key')) {
          hdrs.set('Idempotency-Key', window.__nkIdem);
        }
        opt = { ...opt, headers: hdrs };
      }
    } catch (e) {}

    const p = _f(url, opt);
    const isAuthApi = su.startsWith(API_BASE_URL) && !/\/api\/auth\/(login|register|otp|password)/.test(su) && !/\/api\/admin\/unlock/.test(su);

    const handleAuthGuards = (res) => {
      if (res.status === 403 && /\/api\/auth\/login/.test(su)) {
        res.clone().json().then((d) => {
          if (d?.code === 'INSECURE_CONNECTION_BLOCKED') {
            showVpnBlockNotice(d);
          }
        }).catch(() => {});
      }
      if (res.status === 401 && isAuthApi && appState.authToken) {
        res.clone().json().then((d) => {
          if (d?.code === 'SESSION_REVOKED' || d?.code === 'SESSION_IDLE_TIMEOUT') {
            forceSessionLogout(d.error || 'Your session expired. Please sign in again.', false);
          }
        }).catch(() => {});
      }
    };

    if (!(method === 'POST' && (MONEY.test(su) || DEPOSIT.test(su)))) {
      return p.then((res) => { handleAuthGuards(res); return res; });
    }
    return p.then(
      (res) => {
        handleAuthGuards(res);
        const t = { at: Date.now(), ok: false };
        t.done = res.clone().json().then((d) => { t.ok = res.ok && d.ok !== false; if (!t.ok) t.error = d.error || d.message; }).catch(() => {});
        window.__nkTx = t;
        return res;
      },
      (err) => {
        window.__nkTx = { at: Date.now(), ok: false, network: true, done: Promise.resolve() };
        throw err;
      }
    );
  };

  /* ---------- success animations (only after the server confirms) ---------- */
  const TRANSFER_TYPES = ['P2P_FREE', 'NGN_WITHDRAW', 'EXTERNAL_CRYPTO_SEND'];
  function playSuccess(kind, entry) {
    return new Promise((resolve) => {
      const plane = kind === 'transfer';
      const o = document.createElement('div');
      o.className = 'nk-succ';
      o.innerHTML = (plane
        ? '<div class="nk-sky"><svg class="nk-plane" width="84" height="84" viewBox="0 0 24 24" fill="#10b981" stroke="#fff" stroke-width="1.2" stroke-linejoin="round"><path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/></svg><span class="nk-trail"></span></div>'
        : '<div class="nk-check"><span class="nk-ring"></span><span class="nk-ring r2"></span><svg width="96" height="96" viewBox="0 0 52 52"><circle class="nk-circ" cx="26" cy="26" r="23" fill="none" stroke="#10b981" stroke-width="3"/><path class="nk-tick" d="M15 27l8 8 15-17" fill="none" stroke="#10b981" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg></div>')
        + `<h2 class="nk-succ-t">${plane ? 'Transfer Successful' : 'Payment Successful'}</h2><p class="nk-succ-s">${esc(entry.amountText || '')}</p><p class="nk-succ-s2">${esc(entry.title || '')}</p>`;
      document.body.appendChild(o);
      if (navigator.vibrate) navigator.vibrate(40);
      const done = () => { if (!o.isConnected) return; o.classList.add('out'); setTimeout(() => { o.remove(); resolve(); }, 250); };
      o.addEventListener('click', done);
      setTimeout(done, matchMedia('(prefers-reduced-motion: reduce)').matches ? 1400 : 2800);
    });
  }
  const SERVER_TYPES = ['P2P_FREE', 'NGN_WITHDRAW', 'EXTERNAL_CRYPTO_SEND', 'BILL_PAY', 'GAMING_TOPUP', 'CRYPTO_BUY', 'CRYPTO_SELL', 'NGN_DEPOSIT'];
  function blockFailed(entry, why, unsure) {
    const box = document.getElementById('toast-container');
    if (box) box.innerHTML = '';
    const msg = entry.type === 'NGN_DEPOSIT'
      ? 'We could not confirm your Paystack payment yet. Do not pay again. Email support@nikofy.ng with reference ' + (entry.id || '') + '.'
      : why + (unsure ? ' Check your Ledger before trying again.' : '');
    showToast(msg, 'error');
    return syncBackendWalletSnapshot();
  }
  const _rec = window.recordAndOpenInvoice;
  window.recordAndOpenInvoice = function (entry) {
    const t = window.__nkTx;
    window.__nkTx = null;
    if (!appState.authToken || !SERVER_TYPES.includes(entry.type)) return _rec.call(this, entry);
    if (!t || Date.now() - t.at > 180000) return blockFailed(entry, 'We could not confirm this transaction with the server.', true);
    return t.done.then(() => {
      if (!t.ok) return blockFailed(entry, t.error || 'The transaction was not completed.', !!t.network);
      return playSuccess(TRANSFER_TYPES.includes(entry.type) ? 'transfer' : 'payment', entry).then(() => _rec.call(this, entry));
    });
  };
  window.creditApprovedGiftCard = () => showToast('Your wallet is credited automatically once we redeem your card, and you will get a notification.', 'info');

  /* ---------- forgot password: 6-digit email code, then new password ---------- */
  const BTN = 'w-full py-3.5 px-5 rounded-2xl bg-nikofy-green hover:bg-nikofy-greenLight text-white font-extrabold text-sm transition';
  const fp = document.createElement('div');
  fp.id = 'nk-forgot';
  fp.className = 'hidden space-y-4';
  fp.innerHTML = `
    <button type="button" id="nk-fp-back" class="text-xs font-semibold text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white">&larr; Back to Sign In</button>
    <div><h1 class="text-xl font-extrabold text-slate-900 dark:text-white">Reset your password 🔑</h1>
      <p id="nk-fp-sub" class="text-xs text-slate-500 dark:text-slate-400 mt-1">Enter your account email and we will send you a 6-digit code.</p></div>
    <form id="nk-fp-step1" class="space-y-3">
      <div><label class="${LB}" for="nk-fp-email">Email Address</label><input id="nk-fp-email" type="email" required placeholder="you@example.com" class="${IN}"></div>
      <button id="nk-fp-send" type="submit" class="${BTN}">Send 6-Digit Code</button>
    </form>
    <form id="nk-fp-step2" class="hidden space-y-3">
      <div><label class="${LB}" for="nk-fp-code">6-Digit Code</label><input id="nk-fp-code" inputmode="numeric" maxlength="6" pattern="[0-9]{6}" required placeholder="000000" class="${IN} text-center text-2xl font-extrabold tracking-[0.45em] tabular-nums"></div>
      <div><label class="${LB}" for="nk-fp-pw">New Password</label><input id="nk-fp-pw" type="password" minlength="6" required placeholder="At least 6 characters" class="${IN}"></div>
      <div><label class="${LB}" for="nk-fp-pw2">Confirm New Password</label><input id="nk-fp-pw2" type="password" minlength="6" required placeholder="Re-enter new password" class="${IN}"><p id="nk-fp-match" class="text-[11px] mt-1 h-4 font-semibold"></p></div>
      <button id="nk-fp-reset" type="submit" class="${BTN}">Change Password</button>
      <button id="nk-fp-resend" type="button" class="w-full text-xs font-bold text-nikofy-green dark:text-emerald-400 disabled:opacity-50">Resend code</button>
    </form>`;
  const signInForm = $('#form-signin');
  signInForm?.parentNode?.appendChild(fp);
  $('#signin-password')?.parentNode?.insertAdjacentHTML('afterend', '<div class="text-right"><button type="button" id="nk-fp-open" class="text-xs font-bold text-nikofy-green dark:text-emerald-400 hover:underline">Forgot password?</button></div>');
  $$('#nk-forgot input[type=password]').forEach(addEye);

  const flip = (el, on) => el?.classList.toggle('hidden', !on);
  const fpOpen = $('#nk-fp-open');
  if (fpOpen) {
    fpOpen.onclick = () => {
      flip(signInForm, false); flip(fp, true);
      const id = ($('#signin-identifier')?.value || '').trim();
      if (id.includes('@')) $('#nk-fp-email').value = id;
    };
  }
  const fpBack = $('#nk-fp-back');
  if (fpBack) {
    fpBack.onclick = () => {
      flip(fp, false); flip(signInForm, true);
      flip($('#nk-fp-step1'), true); flip($('#nk-fp-step2'), false);
      $('#nk-fp-sub').textContent = 'Enter your account email and we will send you a 6-digit code.';
    };
  }
  const _tab = window.switchAuthTab;
  window.switchAuthTab = function (t) { flip(fp, false); flip($('#nk-fp-step1'), true); flip($('#nk-fp-step2'), false); return _tab.call(this, t); };

  async function postJson(path, body) {
    const r = await _f(API_BASE_URL + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || d.ok === false) throw new Error(d.error || 'Something went wrong. Please try again.');
    return d;
  }
  let cool;
  function cooldown() {
    const b = $('#nk-fp-resend');
    if (!b) return;
    let n = 30;
    b.disabled = true; b.textContent = 'Resend code in 30s';
    clearInterval(cool);
    cool = setInterval(() => {
      n -= 1;
      if (n <= 0) { clearInterval(cool); b.disabled = false; b.textContent = 'Resend code'; }
      else b.textContent = `Resend code in ${n}s`;
    }, 1000);
  }
  const fpStep1 = $('#nk-fp-step1');
  if (fpStep1) {
    fpStep1.onsubmit = async (e) => {
      e.preventDefault();
      const email = $('#nk-fp-email').value.trim().toLowerCase();
      const btn = $('#nk-fp-send');
      btn.disabled = true; btn.textContent = 'Sending code...';
      try {
        await postJson('/api/auth/password/forgot', { email });
        flip(fpStep1, false); flip($('#nk-fp-step2'), true);
        $('#nk-fp-sub').textContent = `If an account exists for ${email}, a 6-digit code is on its way. It expires in 10 minutes.`;
        cooldown();
        showToast('Check your inbox (and spam) for the 6-digit code.', 'success');
      } catch (err) { showToast(err.message, 'error'); }
      finally { btn.disabled = false; btn.textContent = 'Send 6-Digit Code'; }
    };
  }
  const fpResend = $('#nk-fp-resend');
  if (fpResend) {
    fpResend.onclick = async () => {
      try { await postJson('/api/auth/password/forgot', { email: $('#nk-fp-email').value.trim().toLowerCase() }); cooldown(); showToast('A new code has been sent if the account exists.', 'success'); }
      catch (err) { showToast(err.message, 'error'); }
    };
  }
  const fpMatch = () => {
    const a = $('#nk-fp-pw')?.value || '', b = $('#nk-fp-pw2')?.value || '', m = $('#nk-fp-match');
    if (!m) return;
    if (!b) { m.textContent = ''; return; }
    m.textContent = a === b ? '✓ Passwords match' : '✗ Passwords do not match';
    m.className = 'text-[11px] mt-1 h-4 font-semibold ' + (a === b ? 'nk-ok' : 'nk-bad');
  };
  $('#nk-fp-pw')?.addEventListener('input', fpMatch);
  $('#nk-fp-pw2')?.addEventListener('input', fpMatch);
  const fpStep2 = $('#nk-fp-step2');
  if (fpStep2) {
    fpStep2.onsubmit = async (e) => {
      e.preventDefault();
      if ($('#nk-fp-pw').value !== $('#nk-fp-pw2').value) return showToast('Passwords do not match.', 'error');
      const email = $('#nk-fp-email').value.trim().toLowerCase();
      const btn = $('#nk-fp-reset');
      btn.disabled = true; btn.textContent = 'Changing password...';
      try {
        await postJson('/api/auth/password/reset', { email, code: $('#nk-fp-code').value.trim(), newPassword: $('#nk-fp-pw').value });
        ['nk-fp-code', 'nk-fp-pw', 'nk-fp-pw2'].forEach((id) => { const el = $('#' + id); if (el) el.value = ''; });
        fpBack?.click();
        if ($('#signin-identifier')) $('#signin-identifier').value = email;
        if ($('#signin-password')) $('#signin-password').value = '';
        showToast('Password changed. Sign in with your new password.', 'success');
      } catch (err) { showToast(err.message, 'error'); }
      finally { btn.disabled = false; btn.textContent = 'Change Password'; }
    };
  }

  /* ---------- game coin prices (live base + ₦13 service fee) ---------- */
  const SERVICE_FEE_NGN = 13;
  const P = (code, name, livePrice) => ({
    code,
    name,
    liveNgn: livePrice,
    feeNgn: SERVICE_FEE_NGN,
    baseNgn: Number((livePrice + SERVICE_FEE_NGN).toFixed(2)),
  });
  if (window.GAMING_CATALOG) {
    GAMING_CATALOG.CODM.packs = [
      P('codm-30-cp', '30 COD Points (CP)', 660),
      P('codm-80-cp', '80 COD Points (CP)', 1650),
      P('codm-420-cp', '400–420 COD Points (CP)', 8200),
      P('codm-880-cp', '880 COD Points (CP)', 16500),
      P('codm-2400-cp', '2,400 COD Points (CP)', 41000),
      P('codm-5000-cp', '5,000 COD Points (CP)', 82520),
    ];
    GAMING_CATALOG.FREE_FIRE.packs = [
      P('ff-100-dia', '100 Diamonds', 1602),
      P('ff-210-dia', '210 Diamonds', 3203),
      P('ff-530-dia', '530 Diamonds', 8007),
      P('ff-1080-dia', '1,080 Diamonds', 16013),
      P('ff-2200-dia', '2,200 Diamonds', 32026),
    ];
    GAMING_CATALOG.EFOOTBALL.packs = [
      P('ef-105-coins', '105 eFootball Coins', 1520),
      P('ef-315-coins', '315 eFootball Coins', 4530),
      P('ef-525-coins', '525 eFootball Coins', 7520),
      P('ef-1050-coins', '1,050 eFootball Coins', 15010),
      P('ef-2100-coins', '2,100 eFootball Coins', 29020),
      P('ef-3150-coins', '3,150 eFootball Coins', 41030),
      P('ef-5250-coins', '5,250 eFootball Coins', 65920),
      P('ef-10500-coins', '10,500 eFootball Coins', 130050),
    ];
  }
  const fmtN = (n) => '₦' + Number(n).toLocaleString('en-NG');
  const FROM = {
    CODM: fmtN(660 + SERVICE_FEE_NGN),
    FREE_FIRE: fmtN(1602 + SERVICE_FEE_NGN),
    EFOOTBALL: fmtN(1520 + SERVICE_FEE_NGN),
  };
  $$('.game-showcase-card').forEach((card) => {
    const f = FROM[card.dataset.showcaseGame];
    const el = [...card.querySelectorAll('div')].find((d) => d.textContent.trim().startsWith('From ₦'));
    if (f && el) el.textContent = 'From ' + f;
  });
  if (typeof handleGameTitleChange === 'function') handleGameTitleChange();

  /* ---------- Assets tab: all crypto lives here ---------- */
  const st2 = document.createElement('style');
  st2.textContent = `
  .nk-row{display:flex;align-items:center;gap:12px;width:100%;padding:12px 14px;border-radius:18px;border:1px solid rgba(148,163,184,.25);background:rgba(148,163,184,.08);transition:transform .2s,border-color .2s;color:inherit}
  .nk-row:hover{transform:translateY(-2px);border-color:#10b981}
  .nk-row.nk-in{animation:nkrow .5s both}
  @keyframes nkrow{from{opacity:0;transform:translateY(12px)}}
  .nk-coin{width:42px;height:42px;border-radius:50%;display:grid;place-items:center;font-weight:800;font-size:18px;flex:none}
  .nk-chip2{padding:8px 16px;border-radius:999px;font-size:12px;font-weight:800;border:1px solid rgba(148,163,184,.3);color:inherit}
  .nk-chip2.on{background:rgba(16,185,129,.15);color:#059669;border-color:rgba(16,185,129,.4)}
  .dark .nk-chip2.on{color:#34d399}
  .nk-act{display:flex;flex-direction:column;align-items:center;gap:8px;padding:14px 8px;border-radius:18px;border:1px solid rgba(148,163,184,.25);background:rgba(148,163,184,.08);font-size:12px;font-weight:800;transition:transform .2s,border-color .2s;color:inherit}
  .nk-act:hover,.nk-act:active{transform:translateY(-2px);border-color:#10b981}
  .nk-act i{width:46px;height:46px;border-radius:50%;display:grid;place-items:center;background:rgba(16,185,129,.15);color:#059669}
  .dark .nk-act i{color:#34d399}
  .nk-pnl{display:inline-flex;align-items:center;gap:6px;padding:6px 14px;border-radius:12px;font-size:12px;font-weight:800;background:rgba(16,185,129,.1)}
  .nk-pnl.down{background:rgba(244,63,94,.1)}
  @media (prefers-reduced-motion:reduce){.nk-row.nk-in{animation:none}}`;
  document.head.appendChild(st2);

  const ASSET_COINS = {
    BTC:  { name: 'Bitcoin',  glyph: '₿', color: '#f59e0b', fallbackPrice: 152000000 },
    ETH:  { name: 'Ethereum', glyph: 'Ξ', color: '#6366f1', fallbackPrice: 5440000 },
    USDT: { name: 'Tether',   glyph: '₮', color: '#10b981', fallbackPrice: 1600 },
    USDC: { name: 'USD Coin', glyph: '$', color: '#38bdf8', fallbackPrice: 1600 },
    BNB:  { name: 'BNB',      glyph: 'B', color: '#eab308', fallbackPrice: 1088000 },
    SOL:  { name: 'Solana',   glyph: '◎', color: '#a855f7', fallbackPrice: 336000 },
    TRX:  { name: 'Tron',     glyph: 'T', color: '#ef4444', fallbackPrice: 400 },
    LTC:  { name: 'Litecoin', glyph: 'Ł', color: '#64748b', fallbackPrice: 168000 },
    DOGE: { name: 'Dogecoin', glyph: 'Ð', color: '#d97706', fallbackPrice: 560 },
  };
  const SIX_DEC = new Set(['BTC', 'ETH', 'BNB', 'SOL', 'TRX', 'LTC']);
  if (typeof SIX_DECIMAL_ASSETS !== 'undefined') {
    SIX_DECIMAL_ASSETS.add('TRX');
    SIX_DECIMAL_ASSETS.add('LTC');
  }
  const mk = (sym) => MARKET_COINS?.[sym] || { price: ASSET_COINS[sym]?.fallbackPrice || 0, change: '0.00' };
  const qtyDec = (sym) => (SIX_DEC.has(sym) || (typeof SIX_DECIMAL_ASSETS !== 'undefined' && SIX_DECIMAL_ASSETS.has(sym)) ? 6 : 2);
  function holdings() {
    return Object.keys(ASSET_COINS).map((sym) => {
      const qty = Number(appState.balances?.[sym] || 0);
      const price = Number(mk(sym).price || ASSET_COINS[sym].fallbackPrice || 0);
      return { sym, qty, value: qty * price, chg: parseFloat(mk(sym).change) || 0, ...ASSET_COINS[sym] };
    });
  }

  let syncStarterQuotes = async function () {
    try {
      const d = await api('/api/markets/quotes');
      if (!d?.ok || !d.quotes || typeof MARKET_COINS === 'undefined') return;
      for (const [sym, q] of Object.entries(d.quotes)) {
        if (!MARKET_COINS[sym]) {
          MARKET_COINS[sym] = { price: Number(q.ngn) || 0, change: '0.00' };
        } else if (Number(q.ngn) > 0) {
          MARKET_COINS[sym].price = Number(q.ngn);
        }
      }
      refreshAssets(false);
    } catch (_) {}
  };

  const ICON = (p) => `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
  const CARD = 'bg-slate-50 dark:bg-nikofy-darkCard border border-slate-200 dark:border-nikofy-darkBorder rounded-3xl';
  const assetView = document.createElement('section');
  assetView.id = 'view-assets';
  assetView.className = 'app-view hidden space-y-5';
  assetView.innerHTML = `
    <div class="max-w-xl mx-auto space-y-5">
      <div class="${CARD} p-5 sm:p-6">
        <div class="relative mx-auto w-64 h-64 sm:w-72 sm:h-72">
          <svg id="nk-ring" viewBox="0 0 200 200" class="w-full h-full -rotate-90 text-slate-900 dark:text-white" aria-hidden="true"></svg>
          <div class="absolute inset-0 flex flex-col items-center justify-center text-center px-12">
            <div class="flex items-center gap-1.5 text-[11px] font-semibold text-slate-500 dark:text-slate-400">Total Crypto Portfolio
              <button type="button" id="nk-eye-total" onclick="toggleBalancePrivacy()" aria-label="Show or hide balances" class="text-sm">👁️</button></div>
            <div id="nk-total" class="text-xl sm:text-2xl font-extrabold tabular-nums mt-1 text-slate-900 dark:text-white break-all"></div>
          </div>
        </div>
        <div class="flex justify-center mt-2"><span id="nk-pnl" class="nk-pnl"></span></div>
        <div class="grid grid-cols-3 gap-2.5 mt-5">
          <button type="button" class="nk-act" onclick="openTradeTab('buy')"><i>${ICON('<path d="M12 3v12m0 0l-4-4m4 4l4-4"/><path d="M4 20h16"/>')}</i>Buy</button>
          <button type="button" class="nk-act" onclick="openTradeTab('sell')"><i>${ICON('<path d="M12 21V9m0 0l-4 4m4-4l4 4"/><path d="M4 4h16"/>')}</i>Sell</button>
          <button type="button" class="nk-act" onclick="openTransferTab('p2p')"><i>${ICON('<path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/>')}</i>Send</button>
        </div>
      </div>
      <div class="flex items-center gap-2">
        <input id="nk-asset-q" type="search" placeholder="Search coins" class="min-w-0 flex-1 bg-white dark:bg-nikofy-darkBg border border-slate-300 dark:border-nikofy-darkBorder focus:border-nikofy-green rounded-full px-4 py-2.5 text-sm text-slate-900 dark:text-white outline-none" />
        <button type="button" class="nk-chip2 on" data-f="mine">My Assets</button>
        <button type="button" class="nk-chip2" data-f="all">All Tokens</button>
      </div>
      <div id="nk-asset-list" class="space-y-2.5"></div>
    </div>`;
  $('main')?.appendChild(assetView);

  const WALLET = '<path d="M3 7a2 2 0 0 1 2-2h13v4"/><path d="M3 7v11a2 2 0 0 0 2 2h15V9H5a2 2 0 0 1-2-2z"/><circle cx="16.5" cy="14.5" r="1"/>';
  const dHome = $('.nav-pill[data-nav="home"]');
  if (dHome) {
    const dBtn = document.createElement('button');
    dBtn.type = 'button'; dBtn.dataset.nav = 'assets';
    dBtn.className = 'nav-pill px-2.5 py-1.5 rounded-xl text-xs font-bold text-slate-600 dark:text-slate-400 flex flex-col items-center gap-0.5';
    dBtn.setAttribute('onclick', "navigateTo('assets')");
    dBtn.innerHTML = `<svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">${WALLET}</svg><span>Assets</span>`;
    dHome.insertAdjacentElement('afterend', dBtn);
  }
  const mHome = $('.mobile-nav-btn[data-nav="home"]');
  if (mHome) {
    const mBtn = document.createElement('button');
    mBtn.type = 'button'; mBtn.dataset.nav = 'assets';
    mBtn.className = 'mobile-nav-btn py-1 rounded-xl text-[9px] font-bold text-slate-500 dark:text-slate-400 flex flex-col items-center gap-0.5';
    mBtn.setAttribute('onclick', "navigateTo('assets')");
    mBtn.innerHTML = `<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">${WALLET}</svg><span>Assets</span>`;
    mHome.insertAdjacentElement('afterend', mBtn);
    mHome.parentNode?.classList.replace('grid-cols-7', 'grid-cols-8');
  }

  const balUsdt = $('#bal-usdt');
  const balBtc = $('#bal-btc');
  [balUsdt, balBtc].forEach((el) => { const c = el && el.closest('.rounded-3xl'); if (c) c.style.display = 'none'; });
  const homeGrid = balUsdt?.closest('.grid');
  if (homeGrid) {
    const mini = document.createElement('div');
    mini.className = `${CARD} p-5 sm:col-span-2 flex flex-col justify-between gap-3`;
    mini.innerHTML = `
      <div class="flex items-center justify-between"><span class="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">Crypto Assets</span><span class="text-xs font-extrabold px-2 py-0.5 rounded-lg bg-amber-500/15 text-amber-600 dark:text-amber-400">CRYPTO</span></div>
      <div><div id="nk-home-total" class="text-2xl sm:text-3xl font-extrabold tabular-nums text-slate-900 dark:text-white"></div><p id="nk-home-pnl" class="text-xs font-bold mt-1"></p></div>
      <div class="flex items-center justify-between gap-2"><div id="nk-home-dots" class="flex -space-x-1.5"></div>
        <button type="button" onclick="navigateTo('assets')" class="px-3.5 py-2 rounded-xl bg-nikofy-green hover:bg-nikofy-greenLight text-white text-xs font-extrabold transition">View Assets &rarr;</button></div>`;
    homeGrid.appendChild(mini);
  }

  let assetFilter = 'mine';
  let assetQuery = '';
  function renderRing(list, total, animate) {
    const R = 80, C = 2 * Math.PI * R;
    let acc = 0;
    let html = `<circle cx="100" cy="100" r="${R}" fill="none" stroke="currentColor" stroke-opacity=".1" stroke-width="16"/>`;
    if (total > 0) {
      list.filter((h) => h.value > 0).forEach((h) => {
        const frac = h.value / total;
        const len = Math.max(frac * C - 4, 1);
        html += `<circle class="nk-seg" cx="100" cy="100" r="${R}" fill="none" stroke="${h.color}" stroke-width="16" data-len="${len}" stroke-dasharray="${animate ? 0 : len} ${C}" style="stroke-dashoffset:${-acc * C}"/>`;
        acc += frac;
      });
    }
    const svg = $('#nk-ring');
    if (!svg) return;
    svg.innerHTML = html;
    if (animate && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
      requestAnimationFrame(() => requestAnimationFrame(() => $$('.nk-seg', svg).forEach((c) => {
        c.style.transition = 'stroke-dasharray 1s cubic-bezier(.2,.7,.2,1)';
        c.setAttribute('stroke-dasharray', `${c.dataset.len} ${C}`);
      })));
    } else {
      $$('.nk-seg', svg).forEach((c) => c.setAttribute('stroke-dasharray', `${c.dataset.len} ${C}`));
    }
  }
  function rowHtml(h, i, animate) {
    const qty = isBalanceHidden ? '••••' : h.qty.toFixed(qtyDec(h.sym));
    const val = isBalanceHidden ? '••••••' : formatNgn(h.value);
    const up = h.chg >= 0;
    return `<button type="button" class="nk-row ${animate ? 'nk-in' : ''}" style="animation-delay:${i * 60}ms" data-sym="${h.sym}">
      <span class="nk-coin" style="background:${h.color}26;color:${h.color}">${h.glyph}</span>
      <span class="min-w-0 flex-1 text-left"><span class="block text-sm font-extrabold text-slate-900 dark:text-white truncate">${esc(h.name)} <span class="text-slate-500 dark:text-slate-400 font-bold">${h.sym}</span></span><span class="block text-xs text-slate-500 dark:text-slate-400 tabular-nums">${val}</span></span>
      <span class="text-right shrink-0"><span class="block text-sm font-extrabold tabular-nums text-slate-900 dark:text-white">${qty}</span><span class="block text-xs font-bold tabular-nums ${up ? 'text-emerald-500' : 'text-rose-500'}">${up ? '+' : ''}${h.chg.toFixed(2)}%</span></span>
    </button>`;
  }
  function renderAssetList(list, animate) {
    const q = assetQuery.trim().toLowerCase();
    let rows = list.filter((h) => h.sym !== 'USDC' || h.qty > 0);
    if (assetFilter === 'mine') rows = rows.filter((h) => h.qty > 0);
    if (q) rows = rows.filter((h) => (h.name + ' ' + h.sym).toLowerCase().includes(q));
    rows.sort((a, b) => b.value - a.value);
    const container = $('#nk-asset-list');
    if (!container) return;
    container.innerHTML = rows.length
      ? rows.map((h, i) => rowHtml(h, i, animate)).join('')
      : `<div class="text-center py-10 text-sm text-slate-500 dark:text-slate-400">${assetFilter === 'mine' && !q ? 'You do not hold any crypto yet.<br><button type="button" onclick="openTradeTab(\'buy\')" class="mt-3 px-4 py-2 rounded-xl bg-nikofy-green text-white text-xs font-extrabold">Buy your first coin</button>' : 'No assets match your search.'}</div>`;
  }
  function refreshAssets(animate) {
    const list = holdings();
    const total = list.reduce((a, h) => a + h.value, 0);
    const pnl = list.reduce((a, h) => a + (h.value * (h.chg / 100)) / (1 + h.chg / 100), 0);
    const up = pnl >= 0;
    const pnlTxt = isBalanceHidden ? '••••' : `${up ? '+' : '-'}${formatNgn(Math.abs(pnl))}`;
    const totalTxt = isBalanceHidden ? '*******' : formatNgn(total);
    if ($('#nk-home-total')) $('#nk-home-total').textContent = totalTxt;
    const hp = $('#nk-home-pnl');
    if (hp) { hp.textContent = `24h ${pnlTxt}`; hp.className = 'text-xs font-bold mt-1 ' + (up ? 'text-emerald-500' : 'text-rose-500'); }
    if ($('#nk-home-dots')) {
      $('#nk-home-dots').innerHTML = list.filter((h) => h.qty > 0).slice(0, 5)
        .map((h) => `<span class="w-7 h-7 rounded-full grid place-items-center text-[11px] font-extrabold text-white ring-2 ring-slate-50 dark:ring-nikofy-darkCard" style="background:${h.color}">${h.glyph}</span>`).join('')
        || '<span class="text-[11px] text-slate-500 dark:text-slate-400">No crypto yet</span>';
    }
    if ($('#nk-total')) $('#nk-total').textContent = totalTxt;
    if ($('#nk-eye-total')) $('#nk-eye-total').textContent = isBalanceHidden ? '🙈' : '👁️';
    const pill = $('#nk-pnl');
    if (pill) {
      pill.className = 'nk-pnl' + (up ? '' : ' down');
      pill.innerHTML = `<span class="${up ? 'text-emerald-500' : 'text-rose-500'}">24h PNL ${pnlTxt} ${up ? '↗' : '↘'}</span>`;
    }
    renderRing(list, total, animate);
    renderAssetList(list, animate);
  }
  $$('.nk-chip2').forEach((b) => (b.onclick = () => {
    assetFilter = b.dataset.f;
    $$('.nk-chip2').forEach((x) => x.classList.toggle('on', x === b));
    refreshAssets(false);
  }));
  $('#nk-asset-q')?.addEventListener('input', (e) => { assetQuery = e.target.value; refreshAssets(false); });
  $('#nk-asset-list')?.addEventListener('click', (e) => {
    const r = e.target.closest('.nk-row');
    if (!r) return;
    openTradeTab('buy');
    const sel = $('#trade-asset');
    if (sel && [...sel.options].some((o) => o.value === r.dataset.sym)) { sel.value = r.dataset.sym; updateTradeQuote(); }
  });

  const _navTo = window.navigateTo;
  window.navigateTo = function (tab) {
    _navTo.call(this, tab);
    if (tab === 'assets') {
      appState.ui.activeTab = 'home';
      saveState();
      refreshAssets(true);
      syncStarterQuotes();
      window.scrollTo({ top: 0 });
    }
  };

  /* ---------- Profile (view only) inside Settings ---------- */
  const initial = (u) => {
    const words = String(u?.fullName || '').trim().split(/\s+/).filter(Boolean);
    if (words.length) return (words[0][0] + (words[1] ? words[1][0] : '')).toUpperCase();
    return String(u?.username || '?').replace(/^@+/, '').slice(0, 1).toUpperCase();
  };
  const settingsWrap = $('#view-settings > div');
  if (settingsWrap) {
    const pfCard = document.createElement('div');
    pfCard.className = `${CARD} p-5 flex items-center justify-between gap-3`;
    pfCard.innerHTML = `<div class="flex items-center gap-3 min-w-0"><div id="nk-avatar-s" class="w-12 h-12 rounded-full bg-nikofy-green text-white grid place-items-center font-extrabold shrink-0"></div><div class="min-w-0"><h3 class="text-base font-extrabold text-slate-900 dark:text-white">My Profile</h3><p class="text-xs text-slate-500 dark:text-slate-400 truncate">Your personal details (view only)</p></div></div><button type="button" id="nk-open-profile" class="px-4 py-2.5 rounded-xl bg-nikofy-green hover:bg-nikofy-greenLight text-white text-xs font-extrabold transition shrink-0">View Profile</button>`;
    settingsWrap.prepend(pfCard);
  }
  function paintAvatar() { const el = $('#nk-avatar-s'); if (el) el.textContent = initial(appState.user); }

  const _sync = window.syncAllUI;
  window.syncAllUI = function () {
    _sync.apply(this, arguments);
    try { decorate(); } catch (e) {}
    try { refreshAssets(false); paintAvatar(); } catch (e) {}
  };
  const _mkt = window.renderMarketChart;
  window.renderMarketChart = function () { _mkt.apply(this, arguments); try { refreshAssets(false); } catch (e) {} };

  const pm = document.createElement('div');
  pm.id = 'modal-profile';
  pm.className = 'hidden fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4';
  pm.innerHTML = `<div class="bg-white dark:bg-nikofy-darkCard border border-slate-200 dark:border-nikofy-darkBorder rounded-3xl max-w-sm w-full p-6 space-y-4 shadow-2xl max-h-[90vh] overflow-y-auto">
    <div class="flex items-center justify-between"><span class="text-xs font-extrabold uppercase tracking-wider text-nikofy-green dark:text-emerald-400">My Profile</span><button type="button" onclick="closeModal('modal-profile')" class="text-xs font-bold text-slate-500 hover:text-slate-900 dark:hover:text-white">Close</button></div>
    <div class="flex items-center gap-3"><div id="nk-avatar" class="w-14 h-14 rounded-full bg-nikofy-green text-white grid place-items-center text-lg font-extrabold shrink-0"></div><div class="min-w-0"><p id="nk-pf-name" class="text-base font-extrabold text-slate-900 dark:text-white truncate"></p><p id="nk-pf-user" class="text-xs text-slate-500 dark:text-slate-400 truncate"></p></div></div>
    <div id="nk-pf-rows" class="bg-slate-50 dark:bg-nikofy-darkBg border border-slate-200 dark:border-nikofy-darkBorder rounded-2xl divide-y divide-slate-200 dark:divide-nikofy-darkBorder text-xs"></div>
    <p class="text-[11px] text-slate-500 dark:text-slate-400">🔒 These details cannot be changed in the app. To correct them, email <a class="font-bold text-nikofy-green dark:text-emerald-400" href="mailto:support@nikofy.ng">support@nikofy.ng</a>.</p>
  </div>`;
  document.body.appendChild(pm);
  pm.addEventListener('click', (e) => { if (e.target === pm) closeModal('modal-profile'); });

  const fmtDate = (v, tz) => { const d = new Date(v); return v && !isNaN(d) ? d.toLocaleDateString('en-NG', { dateStyle: 'long', timeZone: tz || 'UTC' }) : '—'; };
  function fillProfile(u) {
    const handle = u.username ? '@' + String(u.username).replace(/^@+/, '') : '';
    const tier = (KYC_LIMITS[u.kycTier] || {}).name || u.kycTier || '';
    const rows = [
      ['Full legal name', u.fullName],
      ['Username', handle],
      ['Email', u.email],
      ['Phone', u.phone],
      ['Date of birth', u.dateOfBirth ? fmtDate(u.dateOfBirth) : ''],
      ['Location', [u.city, u.state, u.country].filter(Boolean).join(', ')],
      ['Verification', [tier, u.kycStatus].filter(Boolean).join(' • ')],
      ['Member since', u.createdAt ? fmtDate(u.createdAt, 'Africa/Lagos') : ''],
    ];
    $('#nk-avatar').textContent = initial(u);
    $('#nk-pf-name').textContent = u.fullName || handle;
    $('#nk-pf-user').textContent = handle;
    $('#nk-pf-rows').innerHTML = rows.map(([k, v]) => `<div class="flex justify-between gap-4 px-4 py-3"><span class="text-slate-500 dark:text-slate-400 shrink-0">${k}</span><span class="font-semibold text-slate-900 dark:text-white text-right break-all">${v ? esc(v) : '—'}</span></div>`).join('');
  }
  const openProfileBtn = $('#nk-open-profile');
  if (openProfileBtn) {
    openProfileBtn.onclick = async () => {
      fillProfile(appState.user);
      pm.classList.remove('hidden');
      const d = await api('/api/me').catch(() => ({}));
      if (d && d.ok && d.user) fillProfile(d.user);
    };
  }

  /* ---------- Oga Niko floating AI support widget ---------- */
  const NIKO_AVATAR_SVG = `<svg viewBox="0 0 64 64" width="100%" height="100%" aria-hidden="true">
    <defs>
      <linearGradient id="nkChiefBg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#064e3b"/>
        <stop offset="100%" stop-color="#1e3a8a"/>
      </linearGradient>
    </defs>
    <circle cx="32" cy="32" r="32" fill="url(#nkChiefBg)"/>
    <path d="M12 62c2-13 10-19 20-19s18 6 20 19" fill="#991b1b"/>
    <path d="M22 44l10 14 10-14" fill="#f59e0b" opacity=".92"/>
    <circle cx="24" cy="54" r="2.2" fill="#fde68a"/>
    <circle cx="40" cy="54" r="2.2" fill="#fde68a"/>
    <path d="M21 44c3 5 19 5 22 0" fill="none" stroke="#ea580c" stroke-width="3.2" stroke-linecap="round"/>
    <ellipse cx="32" cy="33" rx="11.5" ry="13" fill="#6b3e26"/>
    <circle cx="27.8" cy="32.5" r="1.5" fill="#111827"/>
    <circle cx="36.2" cy="32.5" r="1.5" fill="#111827"/>
    <path d="M28 38.5q4 3.5 8 0" fill="none" stroke="#fde68a" stroke-width="1.8" stroke-linecap="round"/>
    <path d="M19 25c2-11 24-11 26 0z" fill="#b91c1c" stroke="#fbbf24" stroke-width="1.6"/>
    <rect x="20" y="23" width="24" height="4.5" rx="2" fill="#f59e0b"/>
    <path d="M17 34a15 15 0 0 1 30 0" fill="none" stroke="#34d399" stroke-width="2.2"/>
    <rect x="14.5" y="31" width="4.5" height="9" rx="2.2" fill="#10b981"/>
    <rect x="45" y="31" width="4.5" height="9" rx="2.2" fill="#10b981"/>
  </svg>`;

  const nikoStyle = document.createElement('style');
  nikoStyle.textContent = `
  .nk-niko-fab{position:fixed;right:14px;bottom:calc(82px + env(safe-area-inset-bottom,0px));z-index:55;display:inline-flex;align-items:center;gap:9px;padding:6px 13px 6px 6px;border-radius:999px;border:1px solid rgba(251,191,36,.55);background:linear-gradient(135deg,#064e3b,#0f766e 55%,#1e3a8a);color:#fff;box-shadow:0 14px 30px rgba(6,78,59,.42);cursor:pointer;transition:transform .2s ease}
  .nk-niko-fab:hover{transform:translateY(-2px)}
  .nk-niko-orb{width:38px;height:38px;border-radius:50%;overflow:hidden;flex:none;border:2px solid #fbbf24;box-shadow:0 2px 8px rgba(0,0,0,.3)}
  .nk-niko-copy{text-align:left;line-height:1.08}
  .nk-niko-copy strong{display:block;font-size:12px;font-weight:800}
  .nk-niko-copy small{font-size:10px;opacity:.88}
  .nk-niko-dot{width:8px;height:8px;border-radius:50%;background:#34d399;box-shadow:0 0 0 3px rgba(52,211,153,.28)}
  .nk-niko-drawer{display:none;position:fixed;right:14px;left:14px;bottom:calc(138px + env(safe-area-inset-bottom,0px));max-width:390px;margin-left:auto;z-index:70;border-radius:22px;overflow:hidden;background:#fff;color:#0f172a;border:1px solid #cbd5e1;box-shadow:0 24px 60px rgba(0,0,0,.45);flex-direction:column;max-height:70vh}
  .nk-niko-drawer.is-open{display:flex}
  .dark .nk-niko-drawer{background:#0f172a;color:#f8fafc;border-color:#1e293b}
  .nk-niko-hd{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:11px 14px;background:linear-gradient(135deg,#064e3b,#1e3a8a);color:#fff}
  .nk-niko-hd-left{display:flex;align-items:center;gap:10px;min-width:0}
  .nk-niko-hd-avatar{width:36px;height:36px;border-radius:50%;overflow:hidden;flex:none;border:1.5px solid #fbbf24}
  .nk-niko-msgs{flex:1;overflow-y:auto;padding:12px;display:flex;flex-direction:column;gap:8px;font-size:12.5px}
  .nk-niko-msg{max-width:88%;padding:9px 12px;border-radius:16px;line-height:1.45;white-space:pre-line;word-break:break-word}
  .nk-niko-msg.bot{align-self:flex-start;background:rgba(16,185,129,.12);border:1px solid rgba(16,185,129,.28)}
  .dark .nk-niko-msg.bot{background:rgba(16,185,129,.16)}
  .nk-niko-msg.user{align-self:flex-end;background:#059669;color:#fff}
  .nk-niko-chips{display:flex;flex-wrap:wrap;gap:6px;padding:0 12px 8px}
  .nk-niko-chip{font-size:11px;font-weight:700;padding:5px 10px;border-radius:999px;border:1px solid rgba(148,163,184,.35);background:transparent;color:inherit;cursor:pointer}
  .nk-niko-ticket{margin:0 12px 8px;padding:9px 11px;border-radius:14px;font-size:11.5px;background:rgba(245,158,11,.14);border:1px solid rgba(245,158,11,.4);display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
  .nk-niko-ticket.is-hidden{display:none}
  .nk-niko-ft{display:flex;gap:6px;padding:10px 12px;border-top:1px solid rgba(148,163,184,.25)}
  @media (min-width:768px){.nk-niko-fab{bottom:22px;right:22px}.nk-niko-drawer{bottom:86px;right:22px}}`;
  document.head.appendChild(nikoStyle);

  const nikoFab = document.createElement('button');
  nikoFab.type = 'button';
  nikoFab.className = 'nk-niko-fab';
  nikoFab.setAttribute('aria-label', 'Chat with Oga Niko support');
  nikoFab.setAttribute('aria-expanded', 'false');
  nikoFab.innerHTML = `<span class="nk-niko-orb">${NIKO_AVATAR_SVG}</span><span class="nk-niko-copy"><strong>Oga Niko</strong><small>24/7 Help</small></span><span class="nk-niko-dot" aria-hidden="true"></span>`;
  document.body.appendChild(nikoFab);

  const nikoDrawer = document.createElement('section');
  nikoDrawer.className = 'nk-niko-drawer';
  nikoDrawer.setAttribute('aria-label', 'Oga Niko AI Support');
  nikoDrawer.innerHTML = `
    <div class="nk-niko-hd">
      <div class="nk-niko-hd-left">
        <span class="nk-niko-hd-avatar">${NIKO_AVATAR_SVG}</span>
        <div><strong style="font-size:13px;display:block">Oga Niko • Nikofy Support</strong><span style="font-size:10.5px;opacity:.85">No PIN, password, or OTP asked</span></div>
      </div>
      <button type="button" id="nk-niko-close" style="font-size:12px;font-weight:800;padding:5px 10px;border-radius:10px;background:rgba(255,255,255,.18);cursor:pointer">Close</button>
    </div>
    <div id="nk-niko-msgs" class="nk-niko-msgs"></div>
    <div class="nk-niko-chips">
      <button type="button" class="nk-niko-chip" data-q="My deposit or transfer is pending">Pending tx</button>
      <button type="button" class="nk-niko-chip" data-q="NEPA token or data never drop">Bill / Token</button>
      <button type="button" class="nk-niko-chip" data-q="How do I stay safe from scammers?">Scam safety</button>
      <button type="button" class="nk-niko-chip" data-q="Open a support ticket for me">Get Ticket ID</button>
    </div>
    <div id="nk-niko-ticket" class="nk-niko-ticket is-hidden"></div>
    <form id="nk-niko-form" class="nk-niko-ft">
      <input id="nk-niko-ref" type="text" placeholder="Ref (optional)" style="width:92px;padding:8px;border-radius:12px;border:1px solid rgba(148,163,184,.35);background:transparent;font-size:11.5px;color:inherit" />
      <input id="nk-niko-input" type="text" required placeholder="Ask Oga Niko..." style="flex:1;min-width:0;padding:8px 10px;border-radius:12px;border:1px solid rgba(148,163,184,.35);background:transparent;font-size:12px;color:inherit" />
      <button type="submit" id="nk-niko-send" style="padding:8px 12px;border-radius:12px;background:#059669;color:#fff;font-size:12px;font-weight:800;cursor:pointer">Send</button>
    </form>`;
  document.body.appendChild(nikoDrawer);

  const nikoHistory = [
    {
      role: 'assistant',
      text: 'Hello my oga! 👋 I be Oga Niko for Nikofy.ng. Tell me wetin happen—bills, gaming top-up, pending tx, or VPN block. Never share password, PIN, or OTP.',
    },
  ];
  let lastTicket = null;

  function setNikoOpen(open) {
    nikoDrawer.classList.toggle('is-open', open);
    nikoFab.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) renderNikoMessages();
  }

  function renderNikoMessages() {
    const box = $('#nk-niko-msgs');
    if (!box) return;
    box.innerHTML = nikoHistory.map((m) => `<div class="nk-niko-msg ${m.role === 'user' ? 'user' : 'bot'}">${esc(m.text)}</div>`).join('');
    box.scrollTop = box.scrollHeight;
  }

  function renderNikoTicket(ticketId, summary) {
    const el = $('#nk-niko-ticket');
    if (!el) return;
    if (!ticketId) { el.classList.add('is-hidden'); return; }
    lastTicket = { ticketId, summary: summary || '' };
    const subject = encodeURIComponent(`Nikofy Support Ticket ${ticketId}`);
    const body = encodeURIComponent(`Ticket ID: ${ticketId}\n\n${summary || ''}`);
    el.innerHTML = `<span><strong>Ticket:</strong> ${esc(ticketId)}</span>
      <span style="display:flex;gap:6px">
        <button type="button" id="nk-niko-copy" style="font-weight:800;text-decoration:underline;cursor:pointer">Copy</button>
        <a href="mailto:support@nikofy.ng?subject=${subject}&body=${body}" style="font-weight:800;color:#059669;text-decoration:underline">Email Support</a>
      </span>`;
    el.classList.remove('is-hidden');
  }

  renderNikoMessages();
  nikoFab.onclick = () => setNikoOpen(!nikoDrawer.classList.contains('is-open'));
  $('#nk-niko-close')?.addEventListener('click', (e) => {
    e.stopPropagation();
    setNikoOpen(false);
  });
  $('#nk-niko-ticket')?.addEventListener('click', (e) => {
    if (e.target.id === 'nk-niko-copy' && lastTicket?.ticketId) {
      navigator.clipboard?.writeText(lastTicket.ticketId).catch(() => {});
      if (typeof showToast === 'function') showToast(`Copied ${lastTicket.ticketId}`, 'success');
    }
  });

  async function sendToOgaNiko(message, forceTicket = false) {
    const clean = String(message || '').trim();
    if (!clean) return;
    nikoHistory.push({ role: 'user', text: clean });
    renderNikoMessages();
    const btn = $('#nk-niko-send');
    if (btn) { btn.disabled = true; btn.textContent = '...'; }
    try {
      const refCode = ($('#nk-niko-ref')?.value || '').trim();
      const headers = { 'Content-Type': 'application/json' };
      if (appState.authToken) headers.Authorization = `Bearer ${appState.authToken}`;
      const resp = await _f(`${API_BASE_URL}/api/support/chat`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          message: clean,
          messages: nikoHistory.slice(-10),
          createTicket: forceTicket,
          referenceCode: refCode,
          email: appState.user?.email || '',
        }),
      });
      const data = await resp.json().catch(() => ({}));
      nikoHistory.push({ role: 'assistant', text: data.reply || 'Abeg try again in a moment.' });
      renderNikoMessages();
      if (data.ticketId) renderNikoTicket(data.ticketId, data.aiSummary);
    } catch (_) {
      nikoHistory.push({ role: 'assistant', text: 'Network dey shake. You fit email support@nikofy.ng directly.' });
      renderNikoMessages();
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Send'; }
    }
  }

  $$('.nk-niko-chip', nikoDrawer).forEach((b) => {
    b.onclick = () => sendToOgaNiko(b.dataset.q, b.dataset.q === 'Open a support ticket for me');
  });
  $('#nk-niko-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const inp = $('#nk-niko-input');
    const val = inp?.value || '';
    if (inp) inp.value = '';
    sendToOgaNiko(val, false);
  });

  /* ---------- hide developer / demo parts from customers ---------- */
  ['nikofy-api-status', 'bill-api-diagnostic', 'bills-api-badge', 'bill-variations-status'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.remove();
  });
  const demoBtn = $('button[onclick="fillDemoCredentials()"]');
  if (demoBtn && demoBtn.parentNode) demoBtn.parentNode.remove();
  const kycId = $('#kyc-id-number');
  if (kycId) { kycId.value = ''; kycId.placeholder = '11-digit BVN / NIN'; }

  /* ---------- clean address bar: nikofy.ng/app instead of nikofy.ng/app.html?mode=... ---------- */
  const mode = new URLSearchParams(location.search).get('mode');
  if (mode === 'signup' && !appState.authenticated) switchAuthTab('signup');
  if (/\/app\.html$/.test(location.pathname)) {
    _f('/app').then((r) => r.ok ? r.text() : '').then((t) => {
      if (t.includes('id="auth-screen"')) history.replaceState(null, '', location.pathname.replace(/app\.html$/, 'app'));
    }).catch(() => {});
  }

  /* ---------- Home Live Crypto Market: TRX, LTC, DOGE live prices + charts ---------- */
  const EXTRA_MARKET_COINS = ['TRX', 'LTC', 'DOGE'];
  const EXTRA_CG_IDS = { TRX: 'tron', LTC: 'litecoin', DOGE: 'dogecoin' };
  const EXTRA_META = {
    TRX:  { name: 'Tron (TRX / NGN)',      price: 400,    points: [392, 395, 398, 396, 401, 399, 400] },
    LTC:  { name: 'Litecoin (LTC / NGN)',  price: 168000, points: [164500, 165800, 165200, 167000, 166400, 167800, 168000] },
    DOGE: { name: 'Dogecoin (DOGE / NGN)', price: 560,    points: [542, 548, 545, 554, 551, 558, 560] },
  };
  const chartHistoryFetchedAt = {};

  function seedExtraMarketCoins() {
    if (typeof MARKET_COINS === 'undefined') return;
    EXTRA_MARKET_COINS.forEach((sym) => {
      const meta = EXTRA_META[sym];
      if (!MARKET_COINS[sym]) {
        MARKET_COINS[sym] = {
          name: meta.name,
          price: meta.price,
          change: '+0.00%',
          positive: true,
          points: [...meta.points],
        };
      } else {
        if (!MARKET_COINS[sym].name) MARKET_COINS[sym].name = meta.name;
        if (!Array.isArray(MARKET_COINS[sym].points) || MARKET_COINS[sym].points.length < 2) {
          const p = Number(MARKET_COINS[sym].price) || meta.price;
          MARKET_COINS[sym].points = [p * 0.98, p * 0.99, p * 0.985, p * 0.995, p * 0.992, p * 0.998, p];
        }
      }
      if (typeof COINGECKO_IDS !== 'undefined' && !COINGECKO_IDS[sym]) {
        COINGECKO_IDS[sym] = EXTRA_CG_IDS[sym];
      }
    });
  }

  function ensureMarketCoinButtons() {
    seedExtraMarketCoins();
    const host =
      document.getElementById('market-coin-tabs') ||
      $$('#view-home button').find((b) => b.textContent.trim() === 'SOL')?.parentElement;
    if (!host) return;

    EXTRA_MARKET_COINS.forEach((sym) => {
      if ([...host.children].some((el) => (el.dataset.coin || el.textContent.trim()) === sym)) return;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.dataset.coin = sym;
      btn.textContent = sym;
      btn.className =
        host.firstElementChild?.className ||
        'market-coin-btn px-3 py-1.5 rounded-xl text-xs font-extrabold bg-white dark:bg-nikofy-blue text-slate-700 dark:text-slate-300';
      btn.addEventListener('click', () => {
        if (typeof selectMarketCoin === 'function') selectMarketCoin(sym);
        fetchCoinChartSeries(sym);
        refreshExtraMarketPrices();
      });
      host.appendChild(btn);
    });
  }

  async function fetchCoinChartSeries(sym) {
    const cgId = EXTRA_CG_IDS[sym];
    if (!cgId || typeof MARKET_COINS === 'undefined') return;
    const now = Date.now();
    if (chartHistoryFetchedAt[sym] && now - chartHistoryFetchedAt[sym] < 120000) return;
    chartHistoryFetchedAt[sym] = now;

    try {
      const res = await _f(
        `https://api.coingecko.com/api/v3/coins/${encodeURIComponent(cgId)}/market_chart?vs_currency=ngn&days=1`
      );
      if (!res.ok) return;
      const data = await res.json();
      const prices = Array.isArray(data?.prices) ? data.prices : [];
      if (prices.length < 2) return;

      const step = Math.max(1, Math.floor(prices.length / 12));
      const sampled = [];
      for (let i = 0; i < prices.length; i += step) {
        const val = Number(prices[i][1]);
        if (Number.isFinite(val) && val > 0) sampled.push(val);
      }
      const lastVal = Number(prices[prices.length - 1][1]);
      if (Number.isFinite(lastVal) && lastVal > 0) sampled.push(lastVal);

      if (sampled.length >= 2 && MARKET_COINS[sym]) {
        MARKET_COINS[sym].points = sampled;
        MARKET_COINS[sym].price = Number(lastVal.toFixed(2));
        if ((appState?.ui?.marketCoin || 'BTC') === sym && typeof _mkt === 'function') {
          _mkt.call(window, sym);
        }
      }
    } catch (_) {}
  }

  async function refreshExtraMarketPrices() {
    seedExtraMarketCoins();
    try {
      const ids = Object.values(EXTRA_CG_IDS).join(',');
      const res = await _f(
        `https://api.coingecko.com/api/v3/simple/price?ids=${encodeURIComponent(ids)}&vs_currencies=usd,ngn&include_24hr_change=true`
      );
      if (!res.ok) return;
      const data = await res.json();
      const usdtNgn =
        Number(MARKET_COINS?.USDT?.price) ||
        Number(ASSET_COINS?.USDT?.fallbackPrice) ||
        1600;

      EXTRA_MARKET_COINS.forEach((sym) => {
        const entry = data?.[EXTRA_CG_IDS[sym]];
        const coin = MARKET_COINS?.[sym];
        if (!entry || !coin) return;

        const ngnPrice =
          Number(entry.ngn) || (Number(entry.usd) > 0 ? Number(entry.usd) * usdtNgn : 0);
        if (ngnPrice > 0) {
          coin.price = Number(ngnPrice.toFixed(2));
          const basePts = Array.isArray(coin.points) && coin.points.length >= 2
            ? coin.points.slice(1)
            : [ngnPrice * 0.99, ngnPrice * 0.995, ngnPrice * 0.992, ngnPrice * 0.998, ngnPrice * 0.997, ngnPrice];
          coin.points = [...basePts, coin.price];
        }

        const chg = Number(entry.usd_24h_change);
        if (Number.isFinite(chg)) {
          coin.change = `${chg >= 0 ? '+' : ''}${chg.toFixed(2)}%`;
          coin.positive = chg >= 0;
        }
      });

      const active = appState?.ui?.marketCoin || 'BTC';
      if (typeof renderMarketChart === 'function') renderMarketChart(active);
      if (typeof updateTradeQuote === 'function') updateTradeQuote();
      refreshAssets(false);
    } catch (_) {}
  }

  window.renderMarketChart = function (coinKey) {
    seedExtraMarketCoins();
    const active = coinKey || appState?.ui?.marketCoin || 'BTC';
    _mkt.call(this, active);
    ensureMarketCoinButtons();
    if (EXTRA_CG_IDS[active]) fetchCoinChartSeries(active);
    $$('#market-coin-tabs .market-coin-btn').forEach((btn) => {
      const isActive = (btn.dataset.coin || btn.textContent.trim()) === active;
      btn.className = isActive
        ? 'market-coin-btn px-3 py-1.5 rounded-xl text-xs font-extrabold bg-nikofy-green text-white'
        : 'market-coin-btn px-3 py-1.5 rounded-xl text-xs font-extrabold bg-white dark:bg-nikofy-blue text-slate-700 dark:text-slate-300';
    });
    try { refreshAssets(false); } catch (e) {}
  };

  const _origSyncStarterQuotes = syncStarterQuotes;
  syncStarterQuotes = async function () {
    await _origSyncStarterQuotes();
    ensureMarketCoinButtons();
    await refreshExtraMarketPrices();
    try {
      const d = await api('/api/markets/tickers');
      if (d?.ok && d.tickers && typeof MARKET_COINS !== 'undefined') {
        for (const [sym, t] of Object.entries(d.tickers)) {
          if (!MARKET_COINS[sym]) continue;
          if (Number(t.ngn) > 0) MARKET_COINS[sym].price = Number(t.ngn);
          if (t.change24h !== undefined) {
            const n = Number(t.change24h);
            MARKET_COINS[sym].change = Number.isFinite(n) ? `${n >= 0 ? '+' : ''}${n.toFixed(2)}%` : String(t.change24h);
            if (Number.isFinite(n)) MARKET_COINS[sym].positive = n >= 0;
          }
        }
        refreshAssets(false);
      }
    } catch (_) {}
  };

  ensureMarketCoinButtons();
  refreshExtraMarketPrices();
  setInterval(refreshExtraMarketPrices, 60000);

  if (appState.authenticated) {
    syncAllUI();
    syncStarterQuotes();
  }
})();
