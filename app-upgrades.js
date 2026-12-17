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
  const addEye = (inp) => {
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

  /* ---------- idempotency keys + sign-up extras on requests ---------- */
  const DEPOSIT = /\/api\/(deposits\/ngn\/paystack\/verify|ngn\/deposit\/verify)/;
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
    const p = _f(url, opt);
    const su = String(url);
    if (!(opt.method === 'POST' && (MONEY.test(su) || DEPOSIT.test(su)))) return p;
    return p.then(
      (res) => {
        // remember whether the SERVER confirmed this money action (it only replies OK after the database commit)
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
  // The server did not confirm: show NO invoice and NO fake balance, and restore the real balances.
  function blockFailed(entry, why, unsure) {
    const box = document.getElementById('toast-container');
    if (box) box.innerHTML = ''; // clear any "success" toast the original code just showed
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
  // Users must not be able to credit their own wallet from the app: the team credits redeemed gift cards.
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
  $('#form-signin').parentNode.appendChild(fp);
  $('#signin-password').parentNode.insertAdjacentHTML('afterend', '<div class="text-right"><button type="button" id="nk-fp-open" class="text-xs font-bold text-nikofy-green dark:text-emerald-400 hover:underline">Forgot password?</button></div>');
  $$('#nk-forgot input[type=password]').forEach(addEye);

  const flip = (el, on) => el.classList.toggle('hidden', !on);
  $('#nk-fp-open').onclick = () => {
    flip($('#form-signin'), false); flip(fp, true);
    const id = $('#signin-identifier').value.trim();
    if (id.includes('@')) $('#nk-fp-email').value = id;
  };
  $('#nk-fp-back').onclick = () => {
    flip(fp, false); flip($('#form-signin'), true);
    flip($('#nk-fp-step1'), true); flip($('#nk-fp-step2'), false);
    $('#nk-fp-sub').textContent = 'Enter your account email and we will send you a 6-digit code.';
  };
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
    let n = 30;
    b.disabled = true; b.textContent = 'Resend code in 30s';
    clearInterval(cool);
    cool = setInterval(() => {
      n -= 1;
      if (n <= 0) { clearInterval(cool); b.disabled = false; b.textContent = 'Resend code'; }
      else b.textContent = `Resend code in ${n}s`;
    }, 1000);
  }
  $('#nk-fp-step1').onsubmit = async (e) => {
    e.preventDefault();
    const email = $('#nk-fp-email').value.trim().toLowerCase();
    const btn = $('#nk-fp-send');
    btn.disabled = true; btn.textContent = 'Sending code...';
    try {
      await postJson('/api/auth/password/forgot', { email });
      flip($('#nk-fp-step1'), false); flip($('#nk-fp-step2'), true);
      $('#nk-fp-sub').textContent = `If an account exists for ${email}, a 6-digit code is on its way. It expires in 10 minutes.`;
      cooldown();
      showToast('Check your inbox (and spam) for the 6-digit code.', 'success');
    } catch (err) { showToast(err.message, 'error'); }
    finally { btn.disabled = false; btn.textContent = 'Send 6-Digit Code'; }
  };
  $('#nk-fp-resend').onclick = async () => {
    try { await postJson('/api/auth/password/forgot', { email: $('#nk-fp-email').value.trim().toLowerCase() }); cooldown(); showToast('A new code has been sent if the account exists.', 'success'); }
    catch (err) { showToast(err.message, 'error'); }
  };
  const fpMatch = () => {
    const a = $('#nk-fp-pw').value, b = $('#nk-fp-pw2').value, m = $('#nk-fp-match');
    if (!b) { m.textContent = ''; return; }
    m.textContent = a === b ? '✓ Passwords match' : '✗ Passwords do not match';
    m.className = 'text-[11px] mt-1 h-4 font-semibold ' + (a === b ? 'nk-ok' : 'nk-bad');
  };
  $('#nk-fp-pw').addEventListener('input', fpMatch);
  $('#nk-fp-pw2').addEventListener('input', fpMatch);
  $('#nk-fp-step2').onsubmit = async (e) => {
    e.preventDefault();
    if ($('#nk-fp-pw').value !== $('#nk-fp-pw2').value) return showToast('Passwords do not match.', 'error');
    const email = $('#nk-fp-email').value.trim().toLowerCase();
    const btn = $('#nk-fp-reset');
    btn.disabled = true; btn.textContent = 'Changing password...';
    try {
      await postJson('/api/auth/password/reset', { email, code: $('#nk-fp-code').value.trim(), newPassword: $('#nk-fp-pw').value });
      ['nk-fp-code', 'nk-fp-pw', 'nk-fp-pw2'].forEach((id) => ($('#' + id).value = ''));
      $('#nk-fp-back').click();
      $('#signin-identifier').value = email;
      $('#signin-password').value = '';
      showToast('Password changed. Sign in with your new password.', 'success');
    } catch (err) { showToast(err.message, 'error'); }
    finally { btn.disabled = false; btn.textContent = 'Change Password'; }
  };

  /* ---------- game coin prices (users pay exactly these prices) ---------- */
  // The app adds 10% on top of baseNgn, so baseNgn is set to price / 1.1 to land on the exact listed price.
  const P = (code, name, price) => ({ code, name, baseNgn: Number((price / 1.1).toFixed(2)) });
  GAMING_CATALOG.CODM.packs = [
    P('codm-30-cp', '30 COD Points (CP)', 680),
    P('codm-80-cp', '80 COD Points (CP)', 1680),
    P('codm-420-cp', '400–420 COD Points (CP)', 8250),
    P('codm-880-cp', '880 COD Points (CP)', 16510),
    P('codm-2400-cp', '2,400 COD Points (CP)', 41010),
    P('codm-5000-cp', '5,000 COD Points (CP)', 82520),
  ];
  GAMING_CATALOG.FREE_FIRE.packs = [
    P('ff-100-dia', '100 Diamonds', 1590),
    P('ff-210-dia', '210 Diamonds', 3180),
    P('ff-530-dia', '530 Diamonds', 7940),
    P('ff-1080-dia', '1,080 Diamonds', 15870),
    P('ff-2200-dia', '2,200 Diamonds', 31730),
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
  const FROM = { CODM: '₦680', FREE_FIRE: '₦1,590', EFOOTBALL: '₦1,520' };
  $$('.game-showcase-card').forEach((card) => {
    const f = FROM[card.dataset.showcaseGame];
    const el = [...card.querySelectorAll('div')].find((d) => d.textContent.trim().startsWith('From ₦'));
    if (f && el) el.textContent = 'From ' + f;
  });
  handleGameTitleChange();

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
    // only shorten the address if this host really serves the app at /app (so a refresh never breaks)
    _f('/app').then((r) => r.ok ? r.text() : '').then((t) => {
      if (t.includes('id="auth-screen"')) history.replaceState(null, '', location.pathname.replace(/app\.html$/, 'app'));
    }).catch(() => {});
  }

  if (appState.authenticated) syncAllUI();
})();
