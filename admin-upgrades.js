/* Nikofy admin design upgrades: load AFTER the main script in admin.html. Your logic is untouched. */
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const root = document.documentElement;

  /* ---------- font + styles ---------- */
  document.head.insertAdjacentHTML('beforeend', '<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">');
  const st = document.createElement('style');
  st.textContent = String.raw`
  body.font-sans{font-family:Inter,system-ui,-apple-system,sans-serif!important;background-image:radial-gradient(circle at 12% -8%,rgba(16,185,129,.14),transparent 42%)}
  input:focus{box-shadow:0 0 0 3px rgba(16,185,129,.22)}
  header,#admin-passcode-gate,#admin-panel>section{border-radius:24px!important;box-shadow:0 14px 34px -22px rgba(0,0,0,.55)}
  header{position:sticky;top:8px;z-index:30;backdrop-filter:blur(10px);background-color:rgba(17,24,39,.86)!important}
  #admin-panel>section>div:first-child h2::before{content:"";display:inline-block;width:4px;height:16px;border-radius:2px;background:#10b981;margin-right:8px;vertical-align:-2px}
  #admin-passcode-gate>div:first-child h2::before{display:none}
  .nk-brand{display:flex;align-items:center;gap:12px;min-width:0}
  .nk-brand img{height:40px;width:auto;max-width:140px;object-fit:contain;border-radius:10px}
  .nk-icon-btn{width:38px;height:38px;border-radius:12px;display:inline-grid;place-items:center;font-size:16px;color:inherit;border:1px solid rgba(148,163,184,.35);background:rgba(148,163,184,.12);transition:transform .2s}
  .nk-icon-btn:active{transform:scale(.9) rotate(15deg)}
  .nk-lock{width:52px;height:52px;border-radius:50%;display:grid;place-items:center;font-size:24px;margin:0 auto 4px;background:rgba(16,185,129,.15);animation:nkpulse 2.6s ease-in-out infinite}
  @keyframes nkpulse{50%{box-shadow:0 0 0 10px rgba(16,185,129,0)}0%{box-shadow:0 0 0 0 rgba(16,185,129,.35)}}
  #admin-panel>section:first-child>div{transition:transform .2s,border-color .2s}
  #admin-panel>section:first-child>div:hover{transform:translateY(-3px);border-color:#10b981}
  #admin-panel>section:first-child>div:first-child{background:linear-gradient(135deg,#064E3B,#0F172A)!important}
  #admin-panel>section:first-child>div:first-child *{color:#fff!important}
  #admin-panel>section:first-child>div:first-child .text-slate-400{color:#a7f3d0!important}
  #admin-daily-ledger-tbody tr{transition:background .2s}
  #admin-daily-ledger-tbody tr:hover{background:rgba(16,185,129,.09)}
  thead th{position:sticky;top:0}
  #admin-users-list>div{transition:background .2s;border-radius:14px}
  #admin-users-list>div:hover{background:rgba(148,163,184,.08)}
  .nk-av{width:38px;height:38px;border-radius:50%;display:grid;place-items:center;font-weight:800;font-size:14px;color:#fff;background:linear-gradient(135deg,#064E3B,#1E3A8A);flex:none;margin-right:12px}
  .nk-chip{margin-left:8px;font-size:10px;font-weight:800;padding:1px 8px;border-radius:99px;vertical-align:1px}
  .nk-chip.ok{background:rgba(16,185,129,.15);color:#059669}
  .nk-chip.bad{background:rgba(244,63,94,.15);color:#e11d48}
  #btn-refresh-admin.nk-spin::after{content:"";display:inline-block;width:12px;height:12px;margin-left:8px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:nkrot .7s linear infinite;vertical-align:-2px}
  @keyframes nkrot{to{transform:rotate(360deg)}}
  @keyframes nkup{from{opacity:0;transform:translateY(14px)}}
  @keyframes nkdown{from{opacity:0;transform:translateY(-10px)}}
  header{animation:nkdown .5s both}
  #admin-passcode-gate:not(.hidden){animation:nkup .5s both}
  #admin-panel:not(.hidden)>section{animation:nkup .55s cubic-bezier(.2,.7,.2,1) both}
  #admin-panel:not(.hidden)>section:nth-child(2){animation-delay:.06s}
  #admin-panel:not(.hidden)>section:nth-child(3){animation-delay:.12s}
  #admin-panel:not(.hidden)>section:nth-child(4){animation-delay:.18s}
  #admin-panel:not(.hidden)>section:nth-child(5){animation-delay:.24s}
  #admin-panel:not(.hidden)>section:nth-child(n+6){animation-delay:.3s}
  #invoice-lookup-result:not(.hidden){animation:nkup .4s both}
  #nk-toasts{position:fixed;top:14px;left:50%;transform:translateX(-50%);z-index:100;width:92%;max-width:420px;display:flex;flex-direction:column;gap:8px;pointer-events:none}
  .nk-toast{pointer-events:auto;padding:12px 16px;border-radius:16px;font-size:12px;font-weight:600;background:#0F172A;color:#fff;border:1px solid #1E293B;box-shadow:0 14px 34px -14px rgba(0,0,0,.6);animation:nkdown .35s both}
  #admin-passcode-gate form input{min-width:0}
  #admin-passcode-gate form button{flex:none}
  .nk-who{font-size:11px;margin-top:2px;opacity:.75}
  @media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}

  /* light theme (the console was dark-only) */
  html:not(.dark) body.font-sans{background-color:#f8fafc;background-image:radial-gradient(circle at 12% -8%,rgba(16,185,129,.12),transparent 42%)}
  html:not(.dark) .text-white{color:#0f172a!important}
  html:not(.dark) header{background-color:rgba(255,255,255,.88)!important}
  html:not(.dark) .bg-nikofy-darkCard,html:not(.dark) .bg-nikofy-blue{background:#fff!important}
  html:not(.dark) .bg-nikofy-darkBg{background:#f1f5f9!important}
  html:not(.dark) .border-nikofy-darkBorder{border-color:#e2e8f0!important}
  html:not(.dark) .divide-nikofy-darkBorder>:not([hidden])~:not([hidden]){border-color:#e2e8f0!important}
  html:not(.dark) .bg-slate-800{background:#e2e8f0!important}
  html:not(.dark) .hover\:bg-slate-700:hover{background:#cbd5e1!important}
  html:not(.dark) .text-slate-400{color:#64748b!important}
  html:not(.dark) .text-slate-300,html:not(.dark) .text-slate-200{color:#475569!important}
  html:not(.dark) .text-emerald-400,html:not(.dark) .text-emerald-300,html:not(.dark) .text-emerald-200{color:#047857!important}
  html:not(.dark) .text-sky-400,html:not(.dark) .text-sky-300{color:#0369a1!important}
  html:not(.dark) .text-amber-300{color:#b45309!important}
  html:not(.dark) .text-rose-400,html:not(.dark) .text-rose-300,html:not(.dark) .text-rose-200{color:#be123c!important}
  html:not(.dark) .bg-rose-950\/40,html:not(.dark) .bg-rose-950\/60{background:#fff1f2!important}
  html:not(.dark) .bg-emerald-950\/30,html:not(.dark) .bg-emerald-950\/25{background:#ecfdf5!important}
  html:not(.dark) button.bg-nikofy-green,html:not(.dark) button.bg-rose-600,html:not(.dark) button.bg-rose-700,html:not(.dark) button.bg-emerald-600,html:not(.dark) .nk-av{color:#fff!important}
  html:not(.dark) .nk-toast{background:#fff;color:#0f172a;border-color:#e2e8f0}`;
  document.head.appendChild(st);

  /* ---------- theme toggle (remembered) ---------- */
  const KEY = 'nikofy_admin_theme';
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) {}
  if (!saved) { const a = getSavedAppState(); saved = a && a.theme; }
  root.classList.toggle('dark', saved !== 'light');

  const header = $('header');
  const brand = document.createElement('div');
  brand.className = 'nk-brand';
  brand.innerHTML = '<img src="./assets/logo-light.jpg" alt="Nikofy" class="block dark:hidden" onerror="this.style.display=\'none\'"><img src="./assets/logo-dark.jpg" alt="Nikofy" class="hidden dark:block" onerror="this.style.display=\'none\'">';
  const titleBlock = header.firstElementChild;
  header.insertBefore(brand, titleBlock);
  brand.appendChild(titleBlock);

  const tb = document.createElement('button');
  tb.type = 'button';
  tb.className = 'nk-icon-btn';
  tb.setAttribute('aria-label', 'Switch light or dark theme');
  const paint = () => { tb.textContent = root.classList.contains('dark') ? '☀️' : '🌙'; };
  tb.onclick = () => {
    root.classList.toggle('dark');
    try { localStorage.setItem(KEY, root.classList.contains('dark') ? 'dark' : 'light'); } catch (e) {}
    paint();
  };
  paint();
  header.lastElementChild.appendChild(tb);

  /* ---------- sign-in gate icon ---------- */
  const gate = $('#admin-passcode-gate');
  gate.insertAdjacentHTML('afterbegin', '<div class="nk-lock" aria-hidden="true">🔐</div>');
  // show which account is signed in, so you can see which email must be an approved admin
  gate.insertAdjacentHTML('beforeend', '<p id="nk-whoami" class="nk-who hidden"></p>');
  if (getSavedToken()) {
    fetch(`${API_BASE_URL}/api/me`, { headers: baseAuthHeaders() })
      .then((r) => r.json())
      .then((d) => {
        if (d && d.ok && d.user) {
          const w = $('#nk-whoami');
          w.textContent = `Signed in as ${d.user.email}. Only approved admin accounts can unlock this console.`;
          w.classList.remove('hidden');
        }
      })
      .catch(() => {});
  }

  /* ---------- toasts instead of browser alert() ---------- */
  const tbox = document.createElement('div');
  tbox.id = 'nk-toasts';
  document.body.appendChild(tbox);
  window.alert = (msg) => {
    const t = document.createElement('div');
    t.className = 'nk-toast';
    t.textContent = String(msg);
    tbox.appendChild(t);
    setTimeout(() => t.remove(), 4200);
  };

  /* ---------- refresh button spinner ---------- */
  const _load = window.loadAdminDashboard;
  window.loadAdminDashboard = async function () {
    const b = $('#btn-refresh-admin');
    b.classList.add('nk-spin');
    try { return await _load.apply(this, arguments); }
    finally { b.classList.remove('nk-spin'); }
  };

  /* ---------- user rows: avatar + status chip ---------- */
  const _ru = window.renderAdminUsers;
  window.renderAdminUsers = function () {
    _ru.apply(this, arguments);
    $$('#admin-users-list > div').forEach((row) => {
      const info = row.firstElementChild;
      const nameEl = info && info.querySelector('.font-bold');
      const btn = row.querySelector('button');
      if (!nameEl || !btn) return;
      const label = ((nameEl.childNodes[0] && nameEl.childNodes[0].textContent) || '?').trim();
      const frozen = /unfreeze/i.test(btn.textContent);
      const av = document.createElement('div');
      av.className = 'nk-av';
      av.textContent = (label[0] || '?').toUpperCase();
      const chip = document.createElement('span');
      chip.className = 'nk-chip ' + (frozen ? 'bad' : 'ok');
      chip.textContent = frozen ? 'Frozen' : 'Active';
      row.insertBefore(av, info);
      nameEl.appendChild(chip);
    });
  };
  renderAdminUsers();

  /* ---------- real earnings + daily ledger from the server (no browser guesses) ---------- */
  const note = document.createElement('p');
  note.id = 'nk-earn-note';
  note.className = 'text-[11px] text-slate-400';
  $('#earn-overall-total').closest('section').appendChild(note);
  window.renderCompanyEarnings = function (analytics, earn) {
    const o = (earn && earn.overall) || {};
    const d = (earn && earn.rolling24h) || {};
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = fmtNgnAdmin(v); };
    set('earn-overall-total', o.total_profit_ngn); set('earn-overall-gc', o.gift_card_profit_ngn);
    set('earn-overall-crypto', o.crypto_fee_ngn); set('earn-overall-wdr', o.withdrawal_fee_ngn);
    set('earn-24h-total', d.total_profit_ngn); set('earn-24h-gc', d.gift_card_profit_ngn);
    set('earn-24h-crypto', d.crypto_fee_ngn); set('earn-24h-wdr', d.withdrawal_fee_ngn);
    note.textContent = earn && earn.ok
      ? `Real fee income from the database: 0.5% crypto spread and ₦30 per bank withdrawal. Gift card profit uses a ${Number(earn.giftCardMarginPct || 0)}% margin set on the server.`
      : 'Could not load earnings from the server.';
  };
  let dailyRows = [];
  window.getAdminDailyRows = function () { return dailyRows; };
  const _rl = window.renderAdminDailyLedger;
  let seq = 0;
  window.renderAdminDailyLedger = async function () {
    const from = $('#ledger-from-date').value;
    const to = $('#ledger-to-date').value;
    if (from && to) {
      const mine = ++seq;
      try {
        const r = await fetch(`${API_BASE_URL}/api/admin/ledger/daily?from=${from}&to=${to}&_t=${Date.now()}`, { headers: adminHeaders(), cache: 'no-store' });
        const d = await r.json();
        if (mine === seq && r.ok && d.ok) {
          dailyRows = d.rows.map((x) => ({ date: x.date, count: Number(x.count), volumeNgn: Number(x.volume_ngn), netProfitNgn: Number(x.net_profit_ngn) }));
        }
      } catch (e) {}
    }
    return _rl.call(this);
  };

  /* ---------- numbers ease up when they change ---------- */
  const IDS = ['stat-users', 'stat-frozen', 'stat-kyc', 'earn-overall-total', 'earn-overall-gc', 'earn-overall-crypto', 'earn-overall-wdr',
    'earn-24h-total', 'earn-24h-gc', 'earn-24h-crypto', 'earn-24h-wdr', 'vol-overall-total', 'vol-24h-total', 'vol-24h-deposits',
    'vol-24h-withdrawals', 'vol-24h-trades', 'date-stat-total', 'date-stat-deposits', 'date-stat-withdrawals', 'date-stat-count',
    'ledger-period-volume', 'ledger-period-profit', 'ledger-period-days', 'insp-trading-vol', 'insp-deposit-count', 'insp-deposited-ngn'];
  const parse = (t) => { const m = String(t).replace(/,/g, '').match(/-?\d+(\.\d+)?/); return m ? parseFloat(m[0]) : NaN; };
  function ease(el) {
    if (el.dataset.nkBusy) return;
    const finalText = el.textContent;
    const to = parse(finalText);
    const from = Number(el.dataset.nkVal || 0);
    if (Number.isNaN(to) || to === from || reduce) { el.dataset.nkVal = Number.isNaN(to) ? 0 : to; return; }
    const ngn = finalText.trim().startsWith('₦');
    el.dataset.nkBusy = '1';
    const t0 = performance.now();
    const step = (now) => {
      const p = Math.min((now - t0) / 700, 1);
      const v = from + (to - from) * (1 - Math.pow(1 - p, 3));
      if (p < 1) {
        el.textContent = ngn ? fmtNgnAdmin(v) : String(Math.round(v));
        requestAnimationFrame(step);
      } else {
        el.textContent = finalText;
        el.dataset.nkVal = to;
        delete el.dataset.nkBusy;
      }
    };
    requestAnimationFrame(step);
  }
  const mo = new MutationObserver((list) => {
    new Set(list.map((m) => m.target.nodeType === 3 ? m.target.parentNode : m.target)).forEach((el) => { if (el && el.id) ease(el); });
  });
  IDS.forEach((id) => { const el = document.getElementById(id); if (el) mo.observe(el, { childList: true, characterData: true, subtree: true }); });
})();
