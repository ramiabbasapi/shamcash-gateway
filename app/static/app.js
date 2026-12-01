(() => {
'use strict';
/* ------------------------------------------------------------ helpers */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ICONS = {
  home:'<path d="M3 11l9-8 9 8"/><path d="M5 10v10h14V10"/>', user:'<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>',
  wallet:'<path d="M3 7h16a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2V7z"/><path d="M3 7l12-4v4"/><circle cx="17" cy="13.5" r="1"/>',
  folder:'<path d="M3 6a2 2 0 012-2h4l2 2h8a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2V6z"/>', list:'<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/>',
  book:'<path d="M4 4h12a4 4 0 014 4v12H8a4 4 0 01-4-4V4z"/><path d="M4 16a4 4 0 014-4h12"/>', help:'<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 114 2c-1 .8-1.5 1.2-1.5 2.5"/><path d="M12 17h.01"/>',
  gear:'<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2"/>', shield:'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
  key:'<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/>', menu:'<path d="M4 6h16M4 12h16M4 18h16"/>', x:'<path d="M6 6l12 12M18 6L6 18"/>',
  copy:'<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 012-2h9"/>', moon:'<path d="M20 14.5A8 8 0 019.5 4 8 8 0 1020 14.5z"/>',
  sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4 12H2M22 12h-2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>', alert:'<path d="M12 3l10 18H2L12 3z"/><path d="M12 10v5M12 18h.01"/>', check:'<path d="M5 12l5 5 9-10"/>',
  plus:'<path d="M12 5v14M5 12h14"/>', download:'<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>', logout:'<path d="M9 4H5a2 2 0 00-2 2v12a2 2 0 002 2h4M16 8l4 4-4 4M20 12H9"/>',
  refresh:'<path d="M20 11a8 8 0 00-14-4L4 9M4 4v5h5M4 13a8 8 0 0014 4l2-2M20 20v-5h-5"/>', code:'<path d="M8 8l-5 4 5 4M16 8l5 4-5 4M14 5l-4 14"/>',
  users:'<circle cx="9" cy="8" r="3.5"/><path d="M2 20c0-3.5 3-5.5 7-5.5s7 2 7 5.5"/><path d="M16 5a3.5 3.5 0 010 6.5M22 20c0-2.5-1.5-4-4-5"/>',
  bolt:'<path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z"/>', lock:'<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/>',
  trash:'<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>', edit:'<path d="M4 20h4L19 9l-4-4L4 16v4z"/>', chart:'<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>'
};
const ic = n => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${ICONS[n] || ''}</svg>`;
const nf = new Intl.NumberFormat('en');
const dtf = new Intl.DateTimeFormat('ar-u-nu-latn', {dateStyle: 'medium', timeStyle: 'short'});
const fmtDate = v => { if (!v) return '—'; const d = new Date(v); return isNaN(d) ? '—' : dtf.format(d); };
const fmtNum = v => v == null || v === '' ? '—' : nf.format(Number(v));
const TYPES = {telegram_bot: 'بوت تلغرام', store: 'متجر إلكتروني', website: 'موقع إلكتروني', mobile_app: 'تطبيق جوال', other: 'أخرى'};
const SCOPES = {'wallet:read': ['قراءة بيانات المحفظة', 'GET /v1/public/wallet'], 'balances:read': ['قراءة الرصيد', 'GET /v1/public/balance'], 'transactions:read': ['قراءة العمليات', 'GET /v1/public/transactions']};
const DIR = {in: 'وارد', out: 'صادر', incoming: 'وارد', outgoing: 'صادر', credit: 'وارد', debit: 'صادر'};
const STATUS = {active: ['نشط', 'ok'], suspended: ['موقوف', 'warn'], closed: ['مغلق', 'bad'], revoked: ['ملغى', 'bad'], paused: ['متوقف', 'warn'], open: ['مفتوحة', 'info'], in_progress: ['قيد المعالجة', 'warn'], resolved: ['تم الحل', 'ok'], linked: ['مرتبطة', 'ok'], not_linked: ['غير مرتبطة', 'plain'], disabled: ['معطّل', 'warn']};
const badge = s => { const [t, k] = STATUS[s] || [s || '—', 'plain']; return `<span class="badge ${k}">${esc(t)}</span>`; };

const ERR = {UNAUTHORIZED: 'انتهت الجلسة. سجّل الدخول من جديد.', ACCOUNT_RESTRICTED: 'حسابك مقيّد حالياً. تواصل مع الدعم الفني.', RATE_LIMITED: 'عدد الطلبات كبير. انتظر قليلاً ثم أعد المحاولة.',
  VALIDATION_ERROR: 'تحقق من البيانات المدخلة وأعد المحاولة.', LIMIT_REACHED: 'وصلت إلى الحد الأقصى المسموح به.', PROVIDER_NOT_CONFIGURED: 'هذه الميزة بانتظار تفعيل مزوّد مصرّح به، وهي غير متاحة حالياً.',
  NOT_FOUND: 'العنصر المطلوب غير موجود.', FORBIDDEN: 'ليست لديك صلاحية لهذه العملية.', CONFLICT: 'هذا العنصر موجود مسبقاً.', SERVICE_UNAVAILABLE: 'الخدمة غير متاحة مؤقتاً. حاول لاحقاً.', UPSTREAM_ERROR: 'الخدمة غير متاحة مؤقتاً. حاول لاحقاً.', PAYLOAD_TOO_LARGE: 'حجم الطلب كبير جداً.', SIGNUPS_CLOSED: 'التسجيل مغلق حالياً ويتم بدعوة من الإدارة فقط.', INVITE_FAILED: 'تعذّر إرسال الدعوة. قد يكون البريد مسجلاً مسبقاً.'};
function authMsg(e) {
  const m = (e && e.message || '').toLowerCase();
  if (m.includes('invalid login')) return 'البريد الإلكتروني أو كلمة المرور غير صحيحة.';
  if (m.includes('not confirmed')) return 'يرجى تأكيد بريدك الإلكتروني أولاً من الرسالة التي وصلتك.';
  if (m.includes('already registered')) return 'هذا البريد مسجّل مسبقاً. جرّب تسجيل الدخول.';
  if (m.includes('at least') || m.includes('weak')) return 'كلمة المرور ضعيفة. استخدم 8 أحرف على الأقل.';
  if (m.includes('rate') || m.includes('too many') || m.includes('seconds')) return 'محاولات كثيرة. انتظر قليلاً ثم أعد المحاولة.';
  if (m.includes('same password')) return 'اختر كلمة مرور مختلفة عن الحالية.';
  if (m.includes('provider') && m.includes('enabled')) return 'تسجيل الدخول عبر Google غير مفعّل بعد.';
  if (m.includes('fetch') || m.includes('network')) return 'تعذّر الاتصال. تحقق من الإنترنت.';
  return 'تعذّر إتمام العملية. أعد المحاولة.';
}

const S = {cfg: {allow_signups: true}, sb: null, session: null, me: null, integ: null, nav: false, token: 0, dirs: new Set(), txq: {}, recovering: false};
const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } }, set(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } } };
function applyTheme(t) { document.documentElement.dataset.theme = t; store.set('sg-theme', t); }
applyTheme(store.get('sg-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));

function toast(msg, kind = '') {
  const el = document.createElement('div'); el.className = 'toast ' + kind; el.textContent = msg; $('#toasts').append(el); setTimeout(() => el.remove(), 5000);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); } catch { const t = document.createElement('textarea'); t.value = text; document.body.append(t); t.select(); try { document.execCommand('copy'); } catch { /* ignore */ } t.remove(); }
  toast('تم النسخ', 'ok');
}
function busy(btn, on) { if (!btn) return; if (on) { btn.dataset.l = btn.innerHTML; btn.disabled = true; btn.innerHTML = '<span class="spinner sm"></span>'; } else { btn.disabled = false; if (btn.dataset.l) btn.innerHTML = btn.dataset.l; } }

async function api(path, opts = {}, raw = false) {
  if (!S.session) throw Object.assign(new Error('x'), {code: 'UNAUTHORIZED'});
  let r;
  try { r = await fetch(path, {...opts, headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + S.session.access_token, ...(opts.headers || {})}}); }
  catch { throw Object.assign(new Error('network'), {code: 'UPSTREAM_ERROR'}); }
  if (raw && r.ok) return r;
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const code = j.code || 'ERROR';
    if (r.status === 401) { await S.sb.auth.signOut(); }
    throw Object.assign(new Error(j.detail || 'error'), {code, status: r.status});
  }
  return j;
}
const errText = e => ERR[e.code] || 'تعذّر تنفيذ الطلب. أعد المحاولة.';

/* -------------------------------------------------------------- modal */
let lastFocus = null;
function openModal({title, body, footer = '', wide = false, onClose}) {
  lastFocus = document.activeElement;
  const root = $('#modal-root');
  root.innerHTML = `<div class="overlay" data-act="overlay"><div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true" aria-label="${esc(title)}">
    <div class="hd"><h3>${esc(title)}</h3><button class="btn ghost icon-btn" data-act="close-modal" aria-label="إغلاق">${ic('x')}</button></div>
    <div class="bd">${body}</div>${footer ? `<div class="ft">${footer}</div>` : ''}</div></div>`;
  root._onClose = onClose;
  const f = $('input,select,textarea', root); if (f) f.focus(); else $('.modal .btn', root)?.focus();
  return root;
}
function closeModal() { const root = $('#modal-root'); root.innerHTML = ''; const cb = root._onClose; root._onClose = null; if (lastFocus && lastFocus.focus) lastFocus.focus(); if (cb) cb(); }
function confirmDialog({title, msg, ok = 'تأكيد', danger = false}) {
  return new Promise(res => {
    openModal({title, body: `<p>${esc(msg)}</p>`, footer: `<button class="btn ${danger ? 'solid-danger' : 'primary'}" data-act="confirm-yes">${esc(ok)}</button><button class="btn" data-act="confirm-no">إلغاء</button>`});
    const root = $('#modal-root'); root._confirm = v => { root._confirm = null; closeModal(); res(v); }; root._onClose = () => { if (root._confirm) { const f = root._confirm; root._confirm = null; res(false); } };
  });
}

/* --------------------------------------------------------------- shell */
const NAV = [
  ['dashboard', 'لوحة التحكم', 'home'], ['account', 'حسابي', 'user'], ['wallet', 'ربط المحفظة', 'wallet'], ['projects', 'المشاريع', 'folder'],
  ['transactions', 'سجل العمليات', 'list'], ['docs', 'توثيق API', 'book'], ['support', 'الدعم الفني', 'help'], ['settings', 'إعدادات الحساب', 'gear']];
const TITLES = Object.fromEntries([...NAV.map(n => [n[0], n[1]]), ['admin', 'لوحة الإدارة']]);

function shell(route, inner) {
  const items = NAV.map(([id, t, i]) => `<a href="#/${id}" data-nav="${id}" ${route === id ? 'aria-current="page"' : ''}>${ic(i)}<span>${t}</span></a>`).join('');
  const admin = S.me?.is_admin ? `<div class="grp">الإدارة</div><a href="#/admin" ${route === 'admin' ? 'aria-current="page"' : ''}>${ic('shield')}<span>لوحة الإدارة</span></a>` : '';
  const dark = document.documentElement.dataset.theme === 'dark';
  return `<div class="shell">
  <aside class="side" id="side"><a class="logo" href="#/dashboard"><span class="mark">${ic('bolt')}</span><span>ShamCash Gateway<small>بوابة API للمحافظ</small></span></a>
    <nav class="nav" aria-label="القائمة الرئيسية">${items}${admin}<div class="grp">أدوات المطوّر</div><a href="/manage">${ic('bolt')}<span>الاشتراك وWebhooks</span></a><a href="/sandbox">${ic('bolt')}<span>بيئة Sandbox</span></a></nav>
    <div class="foot"><div class="small muted ltr">${esc(S.me?.user.email || '')}</div><button class="btn ghost sm" data-act="logout">${ic('logout')} تسجيل الخروج</button></div></aside>
  <div class="main"><header class="topbar"><button class="btn ghost icon-btn menu-btn" data-act="toggle-nav" aria-label="القائمة">${ic('menu')}</button><h1 class="grow">${esc(TITLES[route] || 'ShamCash Gateway')}</h1>
    <button class="btn ghost icon-btn" data-act="theme" aria-label="تبديل الوضع الداكن">${ic(dark ? 'sun' : 'moon')}</button></header>
  <main class="content" id="view">${inner}</main></div></div>`;
}
const skeleton = () => '<div class="card"><div class="bd"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div></div>';
const empty = (t, p, btn = '') => `<div class="empty"><h4>${t}</h4><p>${p}</p>${btn}</div>`;
const alertBox = (kind, icon, title, text) => `<div class="alert ${kind}">${ic(icon)}<div class="txt"><b>${title}</b>${text}</div></div>`;
const pageHead = (t, p, act = '') => `<div class="page-head"><div><h2>${t}</h2><p>${p || ''}</p></div><div>${act}</div></div>`;

/* ------------------------------------------------------------- public */
function sampleHtml() {
  return `<div class="sample"><div class="bar"><span>GET /v1/public/project</span><span>HTTP 200</span></div>
<pre><span class="c"># تحقق من مفتاحك في أي لغة</span>
curl <span class="s">${esc(location.origin)}/v1/public/project</span> \\
  -H <span class="s">"X-API-Key: sc_live_••••••••"</span>

{
  <span class="k">"success"</span>: true,
  <span class="k">"data"</span>: {
    <span class="k">"project_id"</span>: <span class="s">"7c1e…"</span>,
    <span class="k">"scopes"</span>: [<span class="s">"wallet:read"</span>, <span class="s">"transactions:read"</span>]
  },
  <span class="k">"error"</span>: null,
  <span class="k">"request_id"</span>: <span class="s">"req_9f3a…"</span>
}</pre><div class="note">شكل الاستجابة الموحّد لكل نقاط الوصول العامة.</div></div>`;
}
function landing() {
  const feats = [['key', 'مفتاح مستقل لكل مشروع', 'أنشئ مشاريع متعددة، ولكل مشروع مفاتيحه وصلاحياته. ألغِ أي مفتاح فوراً دون التأثير على غيره.'],
    ['lock', 'أمان على مستوى الخادم', 'تُحفظ المفاتيح مجزّأة ولا تظهر إلا مرة واحدة. بيانات كل عميل معزولة تماماً عن غيره.'],
    ['list', 'سجل عمليات واضح', 'ابحث وصفّح حسب التاريخ والنوع، وصدّر النتائج إلى ملف CSV.'],
    ['code', 'واجهة موحّدة وموثّقة', 'استجابات بصيغة ثابتة ورموز أخطاء مفهومة، مع أمثلة cURL وPython وJavaScript.'],
    ['help', 'دعم داخل المنصة', 'افتح تذكرة وتابع رد الفريق من نفس لوحة التحكم.'], ['chart', 'حدود استخدام عادلة', 'تحديد معدل الطلبات لكل مفتاح لحماية خدمتك من الإساءة.']];
  return `<div class="pub"><section class="hero"><div class="pub-nav"><a class="logo" href="#/"><span class="mark">${ic('bolt')}</span><span>ShamCash Gateway<small>بوابة API للمحافظ</small></span></a><span class="grow"></span>
    <a class="btn ghost" href="#/login">تسجيل الدخول</a>${S.cfg.allow_signups ? '<a class="btn primary" href="#/signup">إنشاء حساب</a>' : ''}</div>
    <div class="hero-in"><div><h1>مفتاح API مستقل لكل مشروع من مشاريعك</h1><p class="lead">بوت تلغرام، متجر، موقع أو تطبيق — أدِر مشاريعك ومفاتيحك وسجل عملياتك من لوحة واحدة، واربطها بمحفظتك عبر واجهة واحدة واضحة.</p>
    <div class="row-btns">${S.cfg.allow_signups ? '<a class="btn primary lg" href="#/signup">ابدأ مجاناً</a> <a class="btn out lg" href="#/login">لدي حساب</a>' : '<a class="btn primary lg" href="#/login">تسجيل الدخول</a>'}</div>${S.cfg.allow_signups ? '' : '<p class="note-invite">التسجيل متاح حالياً بدعوة من الإدارة فقط.</p>'}</div>${sampleHtml()}</div></section>
  <section class="sect"><h2>ما الذي تحصل عليه</h2><p class="sub">أدوات إدارة كاملة للمطوّر وصاحب المشروع، بواجهة عربية تعمل على الحاسوب والجوال.</p>
    <div class="grid g3">${feats.map(f => `<div class="card feat"><div class="ico">${ic(f[0])}</div><h3>${f[1]}</h3><p>${f[2]}</p></div>`).join('')}</div></section>
  <section class="honest"><div class="sect"><h2>ماذا يعمل اليوم، وماذا ينتظر؟</h2><p class="sub">لا نعرض أرصدة أو عمليات تجريبية على أنها حقيقية. الميزات المالية تُفعَّل فقط عبر مزوّد مصرّح به.</p>
    <div class="grid g2"><div class="card"><div class="hd"><h3>متاح الآن</h3><span class="badge ok">يعمل</span></div><div class="bd"><ul class="list-plain"><li>حسابات العملاء وتأكيد البريد واستعادة كلمة المرور</li><li>المشاريع ومفاتيح API (إنشاء، إلغاء، إعادة إصدار)</li><li>سجل العمليات مع البحث والتصدير</li><li>الدعم الفني ولوحة الإدارة</li></ul></div></div>
    <div class="card"><div class="hd"><h3>بانتظار مزوّد مصرّح</h3><span class="badge warn">غير مفعّل</span></div><div class="bd"><ul class="list-plain"><li>ربط المحفظة عبر رمز QR</li><li>قراءة الرصيد والحوالات الواردة</li><li>إرسال الحوالات</li><li>إشعارات Webhooks للعمليات</li></ul></div></div></div></div></section>
  <section class="sect"><h2>ابدأ في أربع خطوات</h2><p class="sub"></p><ol class="steps"><li><b>أنشئ حساباً</b><p class="muted small">بالبريد الإلكتروني أو حساب Google.</p></li><li><b>أنشئ مشروعاً</b><p class="muted small">سمِّه واختر نوعه.</p></li><li><b>احصل على مفتاح</b><p class="muted small">يظهر مرة واحدة، فاحفظه.</p></li><li><b>استخدم الواجهة</b><p class="muted small">أرسل الطلبات من أي لغة برمجة.</p></li></ol></section>
  <footer class="pub-foot">© ${new Date().getFullYear()} ShamCash Gateway</footer></div>`;
}
function authLayout(inner) {
  return `<div class="auth-wrap"><div class="auth-art"><a class="logo" href="#/"><span class="mark">${ic('bolt')}</span><span>ShamCash Gateway<small>بوابة API للمحافظ</small></span></a>
  <div><h2>أدِر مشاريعك ومفاتيحك من مكان واحد</h2><ul><li>${ic('check')}<span>مفتاح API مستقل لكل مشروع</span></li><li>${ic('check')}<span>بيانات معزولة وآمنة لكل عميل</span></li><li>${ic('check')}<span>سجل عمليات قابل للبحث والتصدير</span></li></ul></div><div class="small">© ${new Date().getFullYear()} ShamCash Gateway</div></div>
  <div class="auth-form"><div class="auth-box">${inner}</div></div></div>`;
}
const passField = (id, label, auto) => `<div class="field"><label for="${id}">${label}</label><input class="input ltr" id="${id}" name="${id}" type="password" autocomplete="${auto}" required minlength="8"></div>`;
const emailField = `<div class="field"><label for="email">البريد الإلكتروني</label><input class="input ltr" id="email" name="email" type="email" autocomplete="email" required placeholder="name@example.com"></div>`;
const googleBtn = `<button class="btn block" type="button" data-act="google"><svg class="i" viewBox="0 0 24 24"><path d="M21 12.2c0-.7-.1-1.3-.2-1.9H12v3.6h5a4.300 4.300 0 01-1.900 2.800v2.300h3A9 9 0 0021 12.200z" fill="#4285F4" stroke="none"/><path d="M12 21c2.500 0 4.600-.8 6.100-2.300l-3-2.300c-.8.600-1.900.9-3.100.9-2.400 0-4.400-1.600-5.200-3.800H3.700v2.400A9 9 0 0012 21z" fill="#34A853" stroke="none"/><path d="M6.800 13.500a5.400 5.400 0 010-3.400V7.700H3.700a9 9 0 000 8.200l3.100-2.400z" fill="#FBBC05" stroke="none"/><path d="M12 6.600c1.400 0 2.600.5 3.600 1.400l2.700-2.700A9 9 0 003.700 7.700l3.100 2.400C7.600 8.200 9.600 6.600 12 6.600z" fill="#EA4335" stroke="none"/></svg>المتابعة باستخدام Google</button>`;
const AUTH = {
  login: () => authLayout(`<h1>تسجيل الدخول</h1><p class="sub">أهلاً بعودتك.</p><form data-form="login" novalidate>${emailField}${passField('password', 'كلمة المرور', 'current-password')}<div class="form-error" id="ferr" role="alert"></div><button class="btn primary block lg" type="submit">تسجيل الدخول</button></form><div class="divider">أو</div>${googleBtn}<div class="auth-links"><a href="#/forgot">نسيت كلمة المرور؟</a>${S.cfg.allow_signups ? '<a href="#/signup">إنشاء حساب</a>' : '<span class="small muted">التسجيل بدعوة فقط</span>'}</div>`),
  signup: () => !S.cfg.allow_signups ? authLayout(`<h1>التسجيل مغلق</h1><p class="sub">الحسابات الجديدة تُنشأ حالياً بدعوة من الإدارة فقط. إن كان لديك حساب فسجّل الدخول.</p><a class="btn primary block lg" href="#/login">تسجيل الدخول</a>`) : authLayout(`<h1>إنشاء حساب</h1><p class="sub">ابدأ بإنشاء مشروعك الأول خلال دقائق.</p><form data-form="signup" novalidate>${emailField}${passField('password', 'كلمة المرور', 'new-password')}${passField('password2', 'تأكيد كلمة المرور', 'new-password')}<div class="form-error" id="ferr" role="alert"></div><button class="btn primary block lg" type="submit">إنشاء الحساب</button></form><div class="divider">أو</div>${googleBtn}<div class="auth-links"><span>لديك حساب؟</span><a href="#/login">تسجيل الدخول</a></div>`),
  forgot: () => authLayout(`<h1>استعادة كلمة المرور</h1><p class="sub">أدخل بريدك وسنرسل لك رابط إعادة التعيين.</p><form data-form="forgot" novalidate>${emailField}<div class="form-error" id="ferr" role="alert"></div><button class="btn primary block lg" type="submit">إرسال الرابط</button></form><div class="auth-links"><a href="#/login">العودة لتسجيل الدخول</a></div>`),
  reset: () => authLayout(`<h1>كلمة مرور جديدة</h1><p class="sub">اختر كلمة مرور قوية لحسابك.</p><form data-form="reset" novalidate>${passField('password', 'كلمة المرور الجديدة', 'new-password')}${passField('password2', 'تأكيد كلمة المرور', 'new-password')}<div class="form-error" id="ferr" role="alert"></div><button class="btn primary block lg" type="submit">حفظ كلمة المرور</button></form>`),
  verify: () => authLayout(`<h1>تحقق من بريدك</h1><p class="sub">أرسلنا رسالة تأكيد إلى <b class="ltr">${esc(sessionStorage.getItem('sg-pending') || 'بريدك')}</b>. افتح الرابط فيها لتفعيل حسابك ثم سجّل الدخول.</p><p class="small muted">لم تصلك الرسالة؟ تحقق من البريد غير الهام، أو أعد الإرسال.</p><div class="form-error" id="ferr" role="alert"></div><button class="btn block" data-act="resend">إعادة إرسال رسالة التأكيد</button><div class="auth-links"><a href="#/login">العودة لتسجيل الدخول</a></div>`)
};

/* ----------------------------------------------------------- app views */
const VIEWS = {};
VIEWS.dashboard = async tk => {
  const [d, projects, integ] = await Promise.all([api('/v1/dashboard'), api('/v1/projects'), fetch('/v1/integration/status').then(r => r.json()).catch(() => null)]);
  S.integ = integ; if (tk !== S.token) return;
  const linked = d.wallet.link_status === 'linked';
  const step = (done, t, p, href) => `<div class="row"><div><div class="main-t">${done ? ic('check') + ' ' : ''}${t}</div><div class="small muted">${p}</div></div>${done ? '<span class="badge ok">تم</span>' : `<a class="btn sm" href="${href}">ابدأ</a>`}</div>`;
  const unverified = S.me.user.email_confirmed ? '' : alertBox('warn', 'alert', 'بريدك غير مؤكد', 'أكّد بريدك الإلكتروني لحماية حسابك. <button class="link-btn" data-act="resend-me">إعادة إرسال رسالة التأكيد</button>');
  $('#view').innerHTML = `${pageHead('مرحباً ' + esc(S.me.profile?.display_name || ''), 'ملخص حسابك ومشاريعك.', '<a class="btn primary" href="#/projects">' + ic('plus') + ' مشروع جديد</a>')}${unverified}
  ${integ && integ.status !== 'configured' ? alertBox('info', 'info', 'ربط المحفظة والعمليات المالية غير مفعّلة بعد', 'تتطلب هذه الميزات مزوّد خدمة مصرّح به. لن نعرض لك رصيداً أو عمليات تجريبية على أنها حقيقية، وسنفعّلها فور توفر التكامل.') : ''}
  <div class="grid g4"><div class="card stat"><div class="k">المشاريع</div><div class="v">${fmtNum(d.projects)}</div></div><div class="card stat"><div class="k">مفاتيح API الفعّالة</div><div class="v">${fmtNum(d.active_keys)}</div></div>
  <div class="card stat"><div class="k">المحفظة</div><div class="v">${linked ? 'مرتبطة' : 'غير مرتبطة'}</div><div class="s">${linked ? 'آخر مزامنة: ' + fmtDate(d.wallet.last_synced_at) : 'بانتظار تفعيل الربط'}</div></div>
  <div class="card stat"><div class="k">العمليات المسجّلة</div><div class="v">${fmtNum(d.transactions)}</div><div class="s">${d.last_api_activity ? 'آخر استخدام للـ API: ' + fmtDate(d.last_api_activity) : 'لا استخدام للـ API بعد'}</div></div></div>
  <div class="grid g-main">
    <div class="card"><div class="hd"><h3>مشاريعي</h3><a class="btn sm" href="#/projects">عرض الكل</a></div>${projects.length ? `<div class="list">${projects.slice(0, 5).map(p => `<div class="row"><div><a class="main-t" href="#/projects/${esc(p.id)}">${esc(p.name)}</a><div class="small muted">${TYPES[p.project_type] || esc(p.project_type)}</div></div>${badge(p.status)}</div>`).join('')}</div>` : empty('لا توجد مشاريع بعد', 'أنشئ مشروعك الأول لتحصل على مفتاح API.', '<a class="btn primary" href="#/projects">إنشاء مشروع</a>')}</div>
    <div class="card"><div class="hd"><h3>خطوات البدء</h3></div><div class="list">${step(d.projects > 0, 'أنشئ مشروعاً', 'مثل بوت أو متجر', '#/projects')}${step(d.active_keys > 0, 'أنشئ مفتاح API', 'من صفحة المشروع', '#/projects')}${step(false, 'اقرأ توثيق API', 'أمثلة جاهزة للنسخ', '#/docs')}</div></div></div>`;
};

VIEWS.account = async tk => {
  const w = await api('/v1/wallet'); if (tk !== S.token) return;
  const p = S.me.profile || {}, u = S.me.user, linked = w.link_status === 'linked';
  $('#view').innerHTML = `${pageHead('حسابي', 'بيانات حسابك وحالة اتصال المحفظة.')}
  <div class="grid g2"><div class="card"><div class="hd"><h3>بيانات الحساب</h3></div><div class="bd"><form data-form="profile"><div class="field"><label for="dn">الاسم</label><input class="input" id="dn" name="display_name" value="${esc(p.display_name || '')}" required minlength="2" maxlength="80"></div><div class="form-error" id="ferr" role="alert"></div><button class="btn primary" type="submit">حفظ الاسم</button></form>
    <hr class="sep"><dl class="kv"><dt>البريد الإلكتروني</dt><dd class="ltr">${esc(u.email)}</dd><dt>حالة الحساب</dt><dd>${badge(u.status)}</dd><dt>تأكيد البريد</dt><dd>${u.email_confirmed ? '<span class="badge ok">مؤكد</span>' : '<span class="badge warn">غير مؤكد</span>'}</dd><dt>تاريخ الإنشاء</dt><dd>${fmtDate(p.created_at)}</dd></dl></div></div>
  <div class="card"><div class="hd"><h3>المحفظة المرتبطة</h3>${badge(w.link_status)}</div><div class="bd">${linked ? `<dl class="kv"><dt>الاسم</dt><dd>${esc(w.display_name || '—')}</dd><dt>المعرّف</dt><dd class="mono">${esc(w.provider_address || '—')}</dd><dt>تاريخ الربط</dt><dd>${fmtDate(w.linked_at)}</dd><dt>آخر اتصال ناجح</dt><dd>${fmtDate(w.last_synced_at)}</dd></dl>` : `<p class="muted">لا توجد محفظة مرتبطة بحسابك. ربط المحفظة بانتظار تفعيل مزوّد مصرّح به.</p>`}
  <div class="actions-row"><button class="btn" data-act="recheck">${ic('refresh')} إعادة فحص الاتصال</button><a class="btn" href="#/wallet">تفاصيل الربط</a></div></div></div></div>`;
};

VIEWS.wallet = async tk => {
  const [w, integ] = await Promise.all([api('/v1/wallet'), fetch('/v1/integration/status').then(r => r.json()).catch(() => ({status: 'not_configured'}))]); if (tk !== S.token) return;
  const ready = integ.status === 'configured', linked = w.link_status === 'linked';
  const steps = ['تضغط «ربط المحفظة» لبدء جلسة ربط جديدة', 'يظهر رمز QR صادر عن المزوّد', 'تمسحه من تطبيق المحفظة وتؤكد العملية', 'تُربط المحفظة بحسابك ويمكن استخدامها في كل مشاريعك'];
  $('#view').innerHTML = `${pageHead('ربط المحفظة', 'تُربط محفظة واحدة بحسابك، ويمكن استخدامها في عدة مشاريع.')}
  ${linked ? `<div class="card"><div class="hd"><h3>المحفظة المرتبطة</h3>${badge('linked')}</div><div class="bd"><dl class="kv"><dt>الاسم</dt><dd>${esc(w.display_name || '—')}</dd><dt>المعرّف</dt><dd class="mono">${esc(w.provider_address || '—')}</dd><dt>تاريخ الربط</dt><dd>${fmtDate(w.linked_at)}</dd></dl></div></div>` :
  `${ready ? '' : alertBox('warn', 'alert', 'الربط غير متاح حالياً', 'لا يتوفر حالياً مزوّد مصرّح به لربط محفظة ShamCash. لن يُعرض رمز QR تجريبي. سيُفعَّل الربط تلقائياً عند إعداد التكامل.')}
  <div class="card"><div class="hd"><h3>كيف يعمل الربط</h3>${ready ? badge('active') : '<span class="badge warn">بانتظار التفعيل</span>'}</div><div class="bd"><div class="wallet-state"><div class="wallet-ico">${ic('wallet')}</div><div><p>${ready ? 'المزوّد جاهز. يمكنك بدء الربط الآن.' : 'سيتم الربط بمسح رمز QR صادر عن المزوّد، دون إدخال كلمة مرور محفظتك لدينا.'}</p>
  <div class="actions-row">${ready ? '<button class="btn primary" data-act="wallet-link">ربط المحفظة</button>' : ''}<button class="btn" data-act="integ-check">${ic('refresh')} فحص حالة التكامل</button></div></div></div>
  <hr class="sep"><div class="timeline">${steps.map((t, i) => `<div class="t"><div class="dot">${i + 1}</div><div>${t}</div></div>`).join('')}</div></div></div>`}`;
};

const projectRow = p => `<tr><td><a class="main-t" href="#/projects/${esc(p.id)}">${esc(p.name)}</a></td><td>${TYPES[p.project_type] || esc(p.project_type)}</td><td>${badge(p.status)}</td><td class="nowrap">${fmtDate(p.created_at)}</td><td><a class="btn sm" href="#/projects/${esc(p.id)}">إدارة</a></td></tr>`;
VIEWS.projects = async tk => {
  const list = await api('/v1/projects'); if (tk !== S.token) return;
  $('#view').innerHTML = `${pageHead('المشاريع', 'لكل مشروع مفاتيح API وصلاحيات مستقلة.', `<button class="btn primary" data-act="new-project">${ic('plus')} مشروع جديد</button>`)}
  <div class="card">${list.length ? `<div class="table-wrap"><table><thead><tr><th>المشروع</th><th>النوع</th><th>الحالة</th><th>تاريخ الإنشاء</th><th></th></tr></thead><tbody>${list.map(projectRow).join('')}</tbody></table></div>` : empty('لا توجد مشاريع بعد', 'أنشئ مشروعاً لكل بوت أو متجر أو موقع، واحصل على مفتاح خاص به.', `<button class="btn primary" data-act="new-project">${ic('plus')} إنشاء أول مشروع</button>`)}</div>`;
};

function projectForm(p = {}) {
  return `<form data-form="${p.id ? 'edit-project' : 'new-project'}" ${p.id ? `data-id="${esc(p.id)}"` : ''}><div class="field"><label for="pn">اسم المشروع</label><input class="input" id="pn" name="name" required minlength="2" maxlength="80" value="${esc(p.name || '')}" placeholder="مثال: بوت المتجر"></div>
  <div class="field"><label for="pt">نوع المشروع</label><select class="input" id="pt" name="project_type">${Object.entries(TYPES).map(([k, v]) => `<option value="${k}" ${p.project_type === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
  <div class="field"><label for="pw">رابط Webhook (اختياري)</label><input class="input ltr" id="pw" name="webhook_url" type="url" placeholder="https://example.com/webhook" value="${esc(p.webhook_url || '')}"><span class="hint">يُحفظ الرابط الآن، وسيُستخدم عند تفعيل إشعارات Webhooks. يجب أن يبدأ بـ https.</span></div>
  <div class="form-error" id="ferr" role="alert"></div><button class="btn primary" type="submit">${p.id ? 'حفظ التعديلات' : 'إنشاء المشروع'}</button></form>`;
}
const keyRow = (k, pid) => `<tr><td><b>${esc(k.label)}</b></td><td class="mono">${esc(k.key_prefix)}••••••••</td><td class="small">${(k.scopes || []).map(s => SCOPES[s] ? SCOPES[s][0] : esc(s)).join('، ')}</td><td>${badge(k.status)}</td><td class="nowrap">${k.last_used_at ? fmtDate(k.last_used_at) : 'لم يُستخدم'}</td><td class="nowrap">${fmtDate(k.created_at)}</td>
  <td class="nowrap">${k.status === 'active' ? `<button class="btn sm" data-act="rotate-key" data-pid="${esc(pid)}" data-kid="${esc(k.id)}">إعادة إصدار</button> <button class="btn sm danger" data-act="revoke-key" data-pid="${esc(pid)}" data-kid="${esc(k.id)}">إلغاء</button>` : ''}</td></tr>`;
const exCurl = (key = 'YOUR_API_KEY') => `curl ${location.origin}/v1/public/transactions?limit=20 \\\n  -H "X-API-Key: ${key}"`;
const exPy = (key = 'YOUR_API_KEY') => `import requests\n\nres = requests.get(\n    "${location.origin}/v1/public/transactions",\n    headers={"X-API-Key": "${key}"},\n    params={"limit": 20},\n    timeout=15,\n).json()\n\nif not res["success"]:\n    raise RuntimeError(res["error"]["code"])\nprint(res["data"]["items"])`;
const exJs = (key = 'YOUR_API_KEY') => `const res = await fetch("${location.origin}/v1/public/transactions?limit=20", {\n  headers: { "X-API-Key": "${key}" },\n});\nconst body = await res.json();\nif (!body.success) throw new Error(body.error.code);\nconsole.log(body.data.items);`;
function codeBox(code) { return `<div class="codebox"><button class="btn sm copy" data-act="copy-code" aria-label="نسخ">${ic('copy')} نسخ</button><pre class="code">${esc(code)}</pre></div>`; }
function langTabs(id, key) { return `<div data-langs="${id}"><div class="tabs" role="tablist"><button role="tab" aria-selected="true" data-act="lang" data-l="curl">cURL</button><button role="tab" aria-selected="false" data-act="lang" data-l="py">Python</button><button role="tab" aria-selected="false" data-act="lang" data-l="js">JavaScript</button></div><div data-p="curl">${codeBox(exCurl(key))}</div><div data-p="py" hidden>${codeBox(exPy(key))}</div><div data-p="js" hidden>${codeBox(exJs(key))}</div></div>`; }

VIEWS.project = async (tk, id) => {
  const [p, keys, use] = await Promise.all([api('/v1/projects/' + id), api(`/v1/projects/${id}/keys`), api(`/v1/projects/${id}/usage`).catch(() => null)]); if (tk !== S.token) return;
  const tab = S.ptab || 'keys';
  const panes = {
    keys: `${p.status !== 'active' ? alertBox('warn', 'alert', 'المشروع متوقف', 'مفاتيح هذا المشروع لا تعمل حالياً. تواصل مع الدعم لمعرفة السبب.') : ''}${use ? `<div class="grid g3"><div class="card stat"><div class="k">إجمالي الطلبات</div><div class="v">${fmtNum(use.total_requests)}</div></div><div class="card stat"><div class="k">آخر 24 ساعة</div><div class="v">${fmtNum(use.last_24h)}</div></div><div class="card stat"><div class="k">أخطاء آخر 24 ساعة</div><div class="v">${fmtNum(use.errors_24h)}</div></div></div>` : ''}<div class="card"><div class="hd"><h3>مفاتيح API</h3><button class="btn primary sm" data-act="new-key" data-pid="${esc(id)}">${ic('plus')} مفتاح جديد</button></div>${keys.length ? `<div class="table-wrap"><table><thead><tr><th>الاسم</th><th>المفتاح</th><th>الصلاحيات</th><th>الحالة</th><th>آخر استخدام</th><th>الإنشاء</th><th></th></tr></thead><tbody>${keys.map(k => keyRow(k, id)).join('')}</tbody></table></div>` : empty('لا توجد مفاتيح', 'أنشئ مفتاحاً لتبدأ باستخدام الواجهة من تطبيقك.', `<button class="btn primary" data-act="new-key" data-pid="${esc(id)}">إنشاء مفتاح</button>`)}</div>`,
    start: `<div class="card"><div class="hd"><h3>البدء السريع</h3></div><div class="bd"><p class="muted">أرسل المفتاح في الترويسة <span class="mono">X-API-Key</span> مع كل طلب. استبدل <span class="mono">YOUR_API_KEY</span> بمفتاح هذا المشروع.</p><br>${langTabs('qs')}</div></div>`,
    settings: `<div class="grid g2"><div class="card"><div class="hd"><h3>إعدادات المشروع</h3></div><div class="bd">${projectForm(p)}</div></div><div class="card"><div class="hd"><h3>منطقة الخطر</h3></div><div class="bd"><p class="muted">حذف المشروع يلغي مفاتيحه نهائياً ولا يمكن التراجع عنه.</p><br><button class="btn danger" data-act="delete-project" data-pid="${esc(id)}">${ic('trash')} حذف المشروع</button></div></div></div>`};
  $('#view').innerHTML = `<div class="crumbs"><a href="#/projects">المشاريع</a> / ${esc(p.name)}</div>${pageHead(esc(p.name), `${TYPES[p.project_type] || esc(p.project_type)} · أُنشئ ${fmtDate(p.created_at)}`, badge(p.status))}
  <div class="tabs" role="tablist">${[['keys', 'المفاتيح'], ['start', 'البدء السريع'], ['settings', 'الإعدادات']].map(([k, t]) => `<button role="tab" aria-selected="${tab === k}" data-act="ptab" data-t="${k}" data-pid="${esc(id)}">${t}</button>`).join('')}</div>${panes[tab]}`;
};

const txCols = t => { const party = t.sender_name || t.receiver_name || t.sender_address || t.receiver_address || '—'; return `<tr data-act="tx-detail" data-i="${esc(t.id)}" class="clickable"><td class="mono">${esc(t.provider_transaction_id || '—')}</td><td>${esc(DIR[t.direction] || t.direction || '—')}</td><td class="nowrap">${fmtNum(t.amount)}</td><td>${esc(t.currency || '—')}</td><td>${esc(party)}</td><td class="nowrap">${fmtDate(t.occurred_at)}</td></tr>`; };
VIEWS.transactions = async tk => {
  const q = S.txq; q.offset = q.offset || 0; q.limit = 25;
  const qs = new URLSearchParams({limit: q.limit, offset: q.offset}); for (const k of ['q', 'direction', 'date_from', 'date_to']) if (q[k]) qs.set(k, q[k]);
  const r = await api('/v1/transactions?' + qs); if (tk !== S.token) return;
  r.items.forEach(t => t.direction && S.dirs.add(t.direction)); S.txItems = r.items;
  const dirs = [...S.dirs];
  const from = r.total ? r.offset + 1 : 0, to = Math.min(r.offset + r.limit, r.total);
  $('#view').innerHTML = `${pageHead('سجل العمليات', 'العمليات الفعلية المسجّلة لمحفظتك فقط، دون طلبات API أو أحداث داخلية.', `<button class="btn" data-act="export">${ic('download')} تصدير CSV</button>`)}
  <div class="card"><form class="toolbar" data-form="tx-filter"><div class="field grow"><label for="fq">بحث برقم العملية</label><input class="input ltr" id="fq" name="q" value="${esc(q.q || '')}" maxlength="64"></div>
  <div class="field"><label for="fd">النوع</label><select class="input" id="fd" name="direction"><option value="">الكل</option>${dirs.map(d => `<option value="${esc(d)}" ${q.direction === d ? 'selected' : ''}>${esc(DIR[d] || d)}</option>`).join('')}</select></div>
  <div class="field"><label for="ff">من تاريخ</label><input class="input" id="ff" name="date_from" type="date" value="${esc(q.date_from || '')}"></div><div class="field"><label for="ft">إلى تاريخ</label><input class="input" id="ft" name="date_to" type="date" value="${esc(q.date_to || '')}"></div>
  <button class="btn primary" type="submit">تطبيق</button><button class="btn" type="button" data-act="tx-reset">مسح</button></form>
  ${r.items.length ? `<div class="table-wrap"><table><thead><tr><th>رقم العملية</th><th>النوع</th><th>المبلغ</th><th>العملة</th><th>الطرف الآخر</th><th>التاريخ</th></tr></thead><tbody>${r.items.map(txCols).join('')}</tbody></table></div><div class="pager"><span>${from}–${to} من ${fmtNum(r.total)}</span><span><button class="btn sm" data-act="tx-page" data-d="-1" ${r.offset <= 0 ? 'disabled' : ''}>السابق</button> <button class="btn sm" data-act="tx-page" data-d="1" ${to >= r.total ? 'disabled' : ''}>التالي</button></span></div>` :
  empty(q.q || q.direction || q.date_from || q.date_to ? 'لا نتائج مطابقة' : 'لا توجد عمليات بعد', q.q || q.direction || q.date_from || q.date_to ? 'غيّر عوامل التصفية وأعد المحاولة.' : 'ستظهر هنا العمليات الحقيقية بعد تفعيل ربط المحفظة.')}</div>`;
};

VIEWS.docs = async () => {
  const ep = [['GET', '/v1/public/project', 'أي مفتاح', 'يتحقق من المفتاح ويعيد معرّف المشروع وصلاحياته.', 'متاح'], ['GET', '/v1/public/wallet', 'wallet:read', 'بيانات المحفظة المرتبطة وحالتها.', 'متاح'],
    ['GET', '/v1/public/transactions', 'transactions:read', 'قائمة العمليات المسجّلة. المعاملات: limit (حتى 200) وoffset.', 'متاح'], ['GET', '/v1/public/balance', 'balances:read', 'رصيد المحفظة الحالي.', 'غير متاح: ينتظر المزوّد']];
  const errs = [['INVALID_API_KEY', 401, 'مفتاح مفقود أو غير صالح أو ملغى'], ['API_KEY_EXPIRED', 401, 'انتهت صلاحية المفتاح'], ['MISSING_SCOPE', 403, 'المفتاح لا يملك الصلاحية المطلوبة'], ['ACCOUNT_RESTRICTED', 403, 'الحساب مقيّد'], ['PROJECT_INACTIVE', 403, 'المشروع غير نشط'], ['VALIDATION_ERROR', 422, 'مدخلات غير صالحة'], ['RATE_LIMITED', 429, 'تجاوزت حد الطلبات، انتظر ثم أعد المحاولة'], ['PROVIDER_NOT_CONFIGURED', 503, 'الميزة تحتاج مزوّداً مصرّحاً غير مفعّل بعد']];
  $('#view').innerHTML = `${pageHead('توثيق API', 'كل ما تحتاجه لاستخدام الواجهة من تطبيقك.')}
  <div class="card"><div class="hd"><h3>المصادقة</h3></div><div class="bd"><p>أرسل مفتاح مشروعك في الترويسة <span class="mono">X-API-Key</span>. يرتبط كل مفتاح بمشروع واحد ولا يصل إلى بيانات غيره. حد الطلبات: 120 طلباً في الدقيقة لكل مفتاح.</p><br>${langTabs('docs')}</div></div><br>
  <div class="card"><div class="hd"><h3>صيغة الاستجابة</h3></div><div class="bd"><p class="muted">كل استجابة تحمل <span class="mono">request_id</span> فريداً؛ أرسله للدعم عند الإبلاغ عن مشكلة.</p><br><div class="grid g2">${codeBox('{\n  "success": true,\n  "data": { },\n  "error": null,\n  "request_id": "req_…"\n}')}${codeBox('{\n  "success": false,\n  "data": null,\n  "error": {\n    "code": "ERROR_CODE",\n    "message": "…"\n  },\n  "request_id": "req_…"\n}')}</div></div></div><br>
  <div class="card"><div class="hd"><h3>نقاط الوصول</h3></div><div class="table-wrap"><table><thead><tr><th>الطلب</th><th>الصلاحية</th><th>الوصف</th><th>الحالة</th></tr></thead><tbody>${ep.map(e => `<tr><td class="mono nowrap">${e[0]} ${e[1]}</td><td class="mono">${e[2]}</td><td>${e[3]}</td><td>${e[4] === 'متاح' ? '<span class="badge ok">متاح</span>' : '<span class="badge warn">' + e[4] + '</span>'}</td></tr>`).join('')}</tbody></table></div></div><br>
  <div class="card"><div class="hd"><h3>رموز الأخطاء</h3></div><div class="table-wrap"><table><thead><tr><th>الرمز</th><th>HTTP</th><th>المعنى</th></tr></thead><tbody>${errs.map(e => `<tr><td class="mono">${e[0]}</td><td>${e[1]}</td><td>${e[2]}</td></tr>`).join('')}</tbody></table></div></div><br>
  ${alertBox('info', 'info', 'قيد التطوير', 'إشعارات Webhooks وإرسال الحوالات وقراءة الرصيد تحتاج تكاملاً مع مزوّد مصرّح به. سنوثّقها هنا عند تفعيلها.')}`;
};

VIEWS.support = async tk => {
  const list = await api('/v1/support'); if (tk !== S.token) return;
  $('#view').innerHTML = `${pageHead('الدعم الفني', 'افتح تذكرة وسيرد عليك الفريق هنا.', `<button class="btn primary" data-act="new-ticket">${ic('plus')} تذكرة جديدة</button>`)}
  <div class="card">${list.length ? `<div class="list">${list.map(t => `<div class="row"><div><div class="main-t">${esc(t.subject)}</div><div class="small muted">${fmtDate(t.created_at)}</div><p class="small">${esc(t.message)}</p>${t.admin_reply ? `<div class="alert info"><div class="txt"><b>رد الفريق</b>${esc(t.admin_reply)}</div></div>` : ''}</div>${badge(t.status)}</div>`).join('')}</div>` : empty('لا توجد تذاكر', 'إذا واجهتك مشكلة في الحساب أو المشاريع، افتح تذكرة.', `<button class="btn primary" data-act="new-ticket">فتح تذكرة</button>`)}</div>`;
};

VIEWS.settings = async () => {
  const dark = document.documentElement.dataset.theme === 'dark';
  $('#view').innerHTML = `${pageHead('إعدادات الحساب', '')}<div class="grid g2"><div class="card"><div class="hd"><h3>تغيير كلمة المرور</h3></div><div class="bd"><form data-form="change-pass">${passField('password', 'كلمة المرور الجديدة', 'new-password')}${passField('password2', 'تأكيد كلمة المرور', 'new-password')}<div class="form-error" id="ferr" role="alert"></div><button class="btn primary" type="submit">تحديث كلمة المرور</button></form></div></div>
  <div><div class="card"><div class="hd"><h3>المظهر</h3></div><div class="bd"><button class="btn" data-act="theme">${ic(dark ? 'sun' : 'moon')} ${dark ? 'التبديل إلى الوضع الفاتح' : 'التبديل إلى الوضع الداكن'}</button></div></div><br>
  <div class="card"><div class="hd"><h3>الجلسات</h3></div><div class="bd"><p class="muted">سجّل الخروج من كل الأجهزة إذا شككت بأن أحداً وصل إلى حسابك.</p><br><button class="btn danger" data-act="logout-all">${ic('logout')} الخروج من جميع الأجهزة</button></div></div></div></div>`;
};

/* --------------------------------------------------------------- admin */
VIEWS.admin = async tk => {
  if (!S.me.is_admin) { $('#view').innerHTML = empty('غير مصرّح', 'هذه الصفحة للإدارة فقط.'); return; }
  const tab = S.atab || 'overview'; let body = '';
  if (tab === 'overview') {
    const s = await api('/v1/admin/summary'); if (tk !== S.token) return;
    const c = (k, v) => `<div class="card stat"><div class="k">${k}</div><div class="v">${fmtNum(v)}</div></div>`;
    body = `<div class="grid g4">${c('إجمالي المستخدمين', s.users)}${c('الحسابات النشطة', s.active_users)}${c('الحسابات الموقوفة', s.suspended_users)}${c('المحافظ المرتبطة', s.linked_wallets)}${c('المشاريع', s.projects)}${c('مفاتيح API الفعّالة', s.active_keys)}${c('العمليات المسجّلة', s.transactions)}${c('التذاكر المفتوحة', s.open_tickets)}${c('طلبات API', s.api_requests)}${c('مشاريع متوقفة', s.paused_projects)}</div>`;
  } else if (tab === 'users') {
    const a = await api('/v1/admin/users?q=' + encodeURIComponent(S.auq || '')); if (tk !== S.token) return;
    body = `<div class="actions-row"><button class="btn primary" data-act="invite-user">${ic('plus')} دعوة مستخدم</button></div><div class="card"><form class="toolbar" data-form="admin-search"><div class="field grow"><label for="aq">بحث بالاسم</label><input class="input" id="aq" name="q" value="${esc(S.auq || '')}"></div><button class="btn primary" type="submit">بحث</button></form>
    ${a.length ? `<div class="table-wrap"><table><thead><tr><th>المستخدم</th><th>الحالة</th><th>المحفظة</th><th>المشاريع</th><th>التسجيل</th><th></th></tr></thead><tbody>${a.map(u => `<tr><td><b>${esc(u.display_name || '—')}</b><div class="mono tiny muted">${esc(u.user_id)}</div></td><td>${badge(u.status)}</td><td>${badge(u.wallet?.link_status || 'not_linked')}</td><td>${u.project_count}</td><td class="nowrap">${fmtDate(u.created_at)}</td>
    <td class="nowrap">${u.status === 'active' ? `<button class="btn sm danger" data-act="user-status" data-id="${esc(u.user_id)}" data-s="suspended">إيقاف</button> ` : `<button class="btn sm" data-act="user-status" data-id="${esc(u.user_id)}" data-s="active">إعادة تفعيل</button> `}${u.status !== 'closed' ? `<button class="btn sm" data-act="user-status" data-id="${esc(u.user_id)}" data-s="closed">إغلاق</button>` : ''}</td></tr>`).join('')}</tbody></table></div>` : empty('لا نتائج', 'جرّب بحثاً آخر.')}</div>`;
  } else if (tab === 'projects') {
    const a = await api('/v1/admin/projects'); if (tk !== S.token) return;
    body = `<div class="card">${a.length ? `<div class="table-wrap"><table><thead><tr><th>المشروع</th><th>المالك</th><th>الحالة</th><th>المفاتيح الفعّالة</th><th>الإنشاء</th><th></th></tr></thead><tbody>${a.map(p => `<tr><td><b>${esc(p.name)}</b><div class="small muted">${TYPES[p.project_type] || esc(p.project_type)}</div></td><td class="mono tiny">${esc(p.user_id)}</td><td>${badge(p.status)}</td><td>${p.active_keys}</td><td class="nowrap">${fmtDate(p.created_at)}</td><td class="nowrap"><button class="btn sm" data-act="admin-keys" data-id="${esc(p.id)}">المفاتيح</button> ${p.status === 'paused' ? `<button class="btn sm" data-act="project-status" data-id="${esc(p.id)}" data-s="active">استئناف</button>` : `<button class="btn sm danger" data-act="project-status" data-id="${esc(p.id)}" data-s="paused">إيقاف</button>`}</td></tr>`).join('')}</tbody></table></div>` : empty('لا مشاريع', '')}</div>`;
  } else if (tab === 'tickets') {
    const a = await api('/v1/admin/tickets'); if (tk !== S.token) return; S.adminTickets = a;
    body = `<div class="card">${a.length ? `<div class="list">${a.map(t => `<div class="row"><div><div class="main-t">${esc(t.subject)}</div><div class="small muted mono">${esc(t.user_id)} · ${fmtDate(t.created_at)}</div><p class="small">${esc(t.message)}</p>${t.admin_reply ? `<p class="small"><b>الرد:</b> ${esc(t.admin_reply)}</p>` : ''}</div><div>${badge(t.status)} <button class="btn sm" data-act="reply-ticket" data-id="${esc(t.id)}">رد</button></div></div>`).join('')}</div>` : empty('لا تذاكر', '')}</div>`;
  } else {
    const a = await api('/v1/admin/audit'); if (tk !== S.token) return;
    body = `<div class="card">${a.length ? `<div class="table-wrap"><table><thead><tr><th>الإجراء</th><th>المدير</th><th>المستهدف</th><th>التفاصيل</th><th>الوقت</th></tr></thead><tbody>${a.map(x => `<tr><td><b>${esc(x.action)}</b></td><td class="mono tiny">${esc(x.admin_user_id)}</td><td class="mono tiny">${esc(x.target_user_id || '—')}</td><td class="mono tiny">${esc(JSON.stringify(x.details || {}))}</td><td class="nowrap">${fmtDate(x.created_at)}</td></tr>`).join('')}</tbody></table></div>` : empty('لا سجلات بعد', '')}</div>`;
  }
  $('#view').innerHTML = `${pageHead('لوحة الإدارة', 'إدارة المستخدمين والمشاريع والدعم، وكل إجراء يُسجَّل.')}<div class="tabs" role="tablist">${[['overview', 'نظرة عامة'], ['users', 'المستخدمون'], ['projects', 'المشاريع'], ['tickets', 'الدعم'], ['audit', 'سجل الإدارة']].map(([k, t]) => `<button role="tab" aria-selected="${tab === k}" data-act="atab" data-t="${k}">${t}</button>`).join('')}</div>${body}`;
};

/* -------------------------------------------------------------- router */
const APP_ROUTES = ['dashboard', 'account', 'wallet', 'projects', 'transactions', 'docs', 'support', 'settings', 'admin'];
const PUB_ROUTES = ['', 'login', 'signup', 'forgot', 'reset', 'verify'];
function parseRoute() { const h = location.hash.replace(/^#\/?/, ''); const [a, b] = h.split('/'); return {name: a || '', id: b || ''}; }
async function render() {
  const {name, id} = parseRoute(); const tk = ++S.token; S.nav = false;
  const app = $('#app'); $('#boot').hidden = true; app.hidden = false;
  if (!S.session || !S.me) {
    if (S.session && !S.me && name !== 'reset') { app.innerHTML = S.meFailed ? `<div class="boot"><span>تعذّر تحميل بياناتك.</span><button class="btn primary" data-act="retry-me">إعادة المحاولة</button></div>` : '<div class="boot"><div class="spinner"></div></div>'; return; }
    if (APP_ROUTES.includes(name)) { location.hash = '#/login'; return; }
    if (S.session && name === 'reset') { app.innerHTML = AUTH.reset(); return; }
    app.innerHTML = name === '' ? landing() : (AUTH[name] ? AUTH[name]() : landing()); window.scrollTo(0, 0); return;
  }
  if (name === 'reset') { app.innerHTML = AUTH.reset(); return; }
  if (!APP_ROUTES.includes(name)) { location.hash = '#/dashboard'; return; }
  app.innerHTML = shell(name, skeleton());
  try { if (name === 'projects' && id) await VIEWS.project(tk, id); else await VIEWS[name](tk, id); }
  catch (e) { if (tk === S.token && $('#view')) $('#view').innerHTML = alertBox('bad', 'alert', 'تعذّر تحميل الصفحة', esc(errText(e)) + ' <button class="link-btn" data-act="reload">إعادة المحاولة</button>'); }
}

async function loadMe() {
  S.meFailed = false;
  try { S.me = await api('/v1/me'); } catch (e) {
    S.me = null; S.meFailed = e.code !== 'UNAUTHORIZED' && e.code !== 'ACCOUNT_RESTRICTED'; if (e.code === 'ACCOUNT_RESTRICTED') { toast(ERR.ACCOUNT_RESTRICTED, 'bad'); await S.sb.auth.signOut(); } else if (e.code !== 'UNAUTHORIZED') toast(errText(e), 'bad');
  }
}

/* ------------------------------------------------------------- actions */
const err = (msg) => { const el = $('#ferr'); if (el) el.textContent = msg; };
const formData = f => Object.fromEntries(new FormData(f));
const ACT = {
  'toggle-nav'() { $('#side').classList.toggle('open'); if ($('#side').classList.contains('open')) { const s = document.createElement('div'); s.className = 'scrim'; s.dataset.act = 'toggle-nav'; document.body.append(s); } else $$('.scrim').forEach(x => x.remove()); },
  theme() { applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'); render(); },
  async logout() { await S.sb.auth.signOut(); },
  async 'logout-all'() { if (await confirmDialog({title: 'الخروج من جميع الأجهزة', msg: 'سيتم إنهاء جلساتك على كل الأجهزة، ومنها هذا الجهاز.', ok: 'تأكيد الخروج', danger: true})) await S.sb.auth.signOut({scope: 'global'}); },
  async google(el) { busy(el, true); const {error} = await S.sb.auth.signInWithOAuth({provider: 'google', options: {redirectTo: location.origin}}); if (error) { busy(el, false); err(authMsg(error)); toast(authMsg(error), 'bad'); } },
  async resend(el) { const email = sessionStorage.getItem('sg-pending'); if (!email) return; busy(el, true); const {error} = await S.sb.auth.resend({type: 'signup', email}); busy(el, false); error ? err(authMsg(error)) : toast('تم إرسال رسالة التأكيد', 'ok'); },
  async 'resend-me'() { const {error} = await S.sb.auth.resend({type: 'signup', email: S.me.user.email}); toast(error ? authMsg(error) : 'تم إرسال رسالة التأكيد', error ? 'bad' : 'ok'); },
  reload() { render(); },
  async 'retry-me'() { await loadMe(); render(); },
  'close-modal'() { closeModal(); }, overlay(el, e) { if (e.target === el) closeModal(); },
  'confirm-yes'() { $('#modal-root')._confirm?.(true); }, 'confirm-no'() { $('#modal-root')._confirm?.(false); },
  async 'copy-code'(el) { await copy($('pre', el.parentElement).textContent); },
  'copy-text'(el) { copy(el.dataset.v); },
  lang(el) { const box = el.closest('[data-langs]'); $$('[data-act=lang]', box).forEach(b => b.setAttribute('aria-selected', b === el)); $$('[data-p]', box).forEach(p => p.hidden = p.dataset.p !== el.dataset.l); },
  async recheck(el) { busy(el, true); try { await VIEWS.account(S.token); toast('تم تحديث حالة الاتصال', 'ok'); } catch (e) { busy(el, false); toast(errText(e), 'bad'); } },
  async 'integ-check'(el) { busy(el, true); await render(); toast('تم فحص حالة التكامل', 'ok'); },
  async 'wallet-link'(el) { busy(el, true); try { await api('/v1/wallet/link', {method: 'POST'}); } catch (e) { toast(errText(e), 'bad'); } busy(el, false); },
  'new-project'() { openModal({title: 'مشروع جديد', body: projectForm()}); },
  async 'delete-project'(el) { if (!await confirmDialog({title: 'حذف المشروع', msg: 'سيُحذف المشروع وتتوقف مفاتيحه عن العمل نهائياً. هل أنت متأكد؟', ok: 'حذف المشروع', danger: true})) return; try { await api('/v1/projects/' + el.dataset.pid, {method: 'DELETE'}); toast('تم حذف المشروع', 'ok'); location.hash = '#/projects'; } catch (e) { toast(errText(e), 'bad'); } },
  ptab(el) { S.ptab = el.dataset.t; render(); },
  'new-key'(el) {
    openModal({title: 'مفتاح API جديد', body: `<form data-form="new-key" data-pid="${esc(el.dataset.pid)}"><div class="field"><label for="kl">اسم المفتاح</label><input class="input" id="kl" name="label" required minlength="2" maxlength="60" value="مفتاح الإنتاج"></div>
    <div class="field"><label>الصلاحيات</label><div class="checks">${Object.entries(SCOPES).map(([k, v]) => `<label class="check"><input type="checkbox" name="scope" value="${k}" checked><span><b>${v[0]}</b><div class="tiny muted mono">${v[1]}</div></span></label>`).join('')}</div></div><div class="form-error" id="ferr" role="alert"></div><button class="btn primary" type="submit">إنشاء المفتاح</button></form>`});
  },
  async 'revoke-key'(el) { if (!await confirmDialog({title: 'إلغاء المفتاح', msg: 'سيتوقف هذا المفتاح فوراً عن العمل في كل التطبيقات التي تستخدمه.', ok: 'إلغاء المفتاح', danger: true})) return; try { await api(`/v1/projects/${el.dataset.pid}/keys/${el.dataset.kid}/revoke`, {method: 'POST'}); toast('تم إلغاء المفتاح', 'ok'); render(); } catch (e) { toast(errText(e), 'bad'); } },
  async 'rotate-key'(el) { if (!await confirmDialog({title: 'إعادة إصدار المفتاح', msg: 'سيُنشأ مفتاح جديد بنفس الصلاحيات ويُلغى المفتاح الحالي فوراً. حدّث تطبيقاتك بالمفتاح الجديد.', ok: 'إعادة الإصدار'})) return; try { const r = await api(`/v1/projects/${el.dataset.pid}/keys/${el.dataset.kid}/rotate`, {method: 'POST'}); revealKey(r.key); render(); } catch (e) { toast(errText(e), 'bad'); } },
  'tx-detail'(el) { const t = (S.txItems || []).find(x => String(x.id) === el.dataset.i); if (!t) return; const row = (k, v) => `<dt>${k}</dt><dd>${v}</dd>`; openModal({title: 'تفاصيل العملية', wide: true, body: `<dl class="kv">${row('رقم العملية', `<span class="mono">${esc(t.provider_transaction_id || '—')}</span>`)}${row('النوع', esc(DIR[t.direction] || t.direction || '—'))}${row('المبلغ', esc(fmtNum(t.amount)) + ' ' + esc(t.currency || ''))}${row('المرسل', esc(t.sender_name || '—'))}${row('عنوان المرسل', `<span class="mono">${esc(t.sender_address || '—')}</span>`)}${row('المستلم', esc(t.receiver_name || '—'))}${row('عنوان المستلم', `<span class="mono">${esc(t.receiver_address || '—')}</span>`)}${row('الملاحظة', esc(t.payment_note || '—'))}${row('التاريخ', fmtDate(t.occurred_at))}</dl>`}); },
  'tx-page'(el) { S.txq.offset = Math.max(0, (S.txq.offset || 0) + Number(el.dataset.d) * 25); render(); },
  'tx-reset'() { S.txq = {}; render(); },
  async export(el) { busy(el, true); try { const qs = new URLSearchParams(); for (const k of ['q', 'direction', 'date_from', 'date_to']) if (S.txq[k]) qs.set(k, S.txq[k]); const r = await api('/v1/transactions/export?' + qs, {}, true); const b = await r.blob(); const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = 'transactions.csv'; a.click(); URL.revokeObjectURL(a.href); } catch (e) { toast(errText(e), 'bad'); } busy(el, false); },
  'new-ticket'() { openModal({title: 'تذكرة دعم جديدة', body: `<form data-form="new-ticket"><div class="field"><label for="ts">العنوان</label><input class="input" id="ts" name="subject" required minlength="3" maxlength="120"></div><div class="field"><label for="tm">التفاصيل</label><textarea class="input" id="tm" name="message" required minlength="10" maxlength="3000"></textarea><span class="hint">اذكر ما حدث وأي رقم طلب (request_id) ظهر لك.</span></div><div class="form-error" id="ferr" role="alert"></div><button class="btn primary" type="submit">إرسال التذكرة</button></form>`}); },
  atab(el) { S.atab = el.dataset.t; render(); },
  async 'user-status'(el) { const s = el.dataset.s, L = {suspended: 'إيقاف', active: 'إعادة تفعيل', closed: 'إغلاق'}[s]; if (!await confirmDialog({title: L + ' الحساب', msg: s === 'active' ? 'سيتمكن المستخدم من الدخول واستخدام مفاتيحه من جديد.' : 'سيُمنع المستخدم ومفاتيحه من الوصول إلى الخدمة فوراً.', ok: L, danger: s !== 'active'})) return; try { const r = await api(`/v1/admin/users/${el.dataset.id}/status`, {method: 'PATCH', body: JSON.stringify({status: s})}); toast(r.auth_ban_applied ? 'تم التحديث وإنهاء إمكانية الدخول' : 'تم التحديث (لم يُطبَّق حظر الدخول على مزوّد الهوية)', r.auth_ban_applied ? 'ok' : ''); render(); } catch (e) { toast(errText(e), 'bad'); } },
  async 'admin-keys'(el) { try { const keys = await api(`/v1/admin/projects/${el.dataset.id}/keys`); openModal({title: 'مفاتيح المشروع', wide: true, body: keys.length ? `<div class="table-wrap"><table><thead><tr><th>الاسم</th><th>البادئة</th><th>الحالة</th><th>آخر استخدام</th><th></th></tr></thead><tbody>${keys.map(k => `<tr><td>${esc(k.label)}</td><td class="mono">${esc(k.key_prefix)}••••</td><td>${badge(k.status)}</td><td>${k.last_used_at ? fmtDate(k.last_used_at) : 'لم يُستخدم'}</td><td>${k.status === 'active' ? `<button class="btn sm danger" data-act="admin-revoke" data-id="${esc(k.id)}">إلغاء</button>` : ''}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">لا توجد مفاتيح.</p>'}); } catch (e) { toast(errText(e), 'bad'); } },
  async 'project-status'(el) { const s = el.dataset.s; if (!await confirmDialog({title: s === 'paused' ? 'إيقاف المشروع' : 'استئناف المشروع', msg: s === 'paused' ? 'ستتوقف كل مفاتيح المشروع عن العمل فوراً.' : 'ستعمل مفاتيح المشروع من جديد.', ok: s === 'paused' ? 'إيقاف' : 'استئناف', danger: s === 'paused'})) return; try { await api(`/v1/admin/projects/${el.dataset.id}/status`, {method: 'PATCH', body: JSON.stringify({status: s})}); toast('تم تحديث حالة المشروع', 'ok'); render(); } catch (e) { toast(errText(e), 'bad'); } },
  'invite-user'() { openModal({title: 'دعوة مستخدم', body: `<p class="muted small">سيصله بريد يدعوه لتعيين كلمة مرور. أنشئ حساباً منفصلاً لكل محفظة أو جهة (مثل حساب للبوت وآخر للمتجر).</p><br><form data-form="invite-user"><div class="field"><label for="ie">البريد الإلكتروني</label><input class="input ltr" id="ie" name="email" type="email" required></div><div class="field"><label for="in">الاسم (اختياري)</label><input class="input" id="in" name="display_name" maxlength="80"></div><div class="form-error" id="ferr" role="alert"></div><button class="btn primary" type="submit">إرسال الدعوة</button></form>`}); },
  async 'admin-revoke'(el) { try { await api(`/v1/admin/keys/${el.dataset.id}/revoke`, {method: 'POST'}); toast('تم إلغاء المفتاح', 'ok'); closeModal(); render(); } catch (e) { toast(errText(e), 'bad'); } },
  'reply-ticket'(el) { const t = (S.adminTickets || []).find(x => x.id === el.dataset.id); if (!t) return; openModal({title: 'الرد على التذكرة', body: `<p class="small">${esc(t.message)}</p><br><form data-form="reply-ticket" data-id="${esc(t.id)}"><div class="field"><label for="rr">الرد</label><textarea class="input" id="rr" name="admin_reply" maxlength="3000">${esc(t.admin_reply || '')}</textarea></div><div class="field"><label for="rs">الحالة</label><select class="input" id="rs" name="status">${['open', 'in_progress', 'resolved'].map(s => `<option value="${s}" ${t.status === s ? 'selected' : ''}>${STATUS[s][0]}</option>`).join('')}</select></div><div class="form-error" id="ferr" role="alert"></div><button class="btn primary" type="submit">حفظ</button></form>`}); }
};
function revealKey(key) {
  openModal({title: 'احفظ مفتاحك الآن', body: `${alertBox('warn', 'alert', 'لن يظهر هذا المفتاح مرة أخرى', 'انسخه واحفظه في مكان آمن. إن فقدته فأنشئ مفتاحاً جديداً.')}<div class="keybox"><span id="newkey">${esc(key)}</span><button class="btn sm" data-act="copy-text" data-v="${esc(key)}">${ic('copy')} نسخ</button></div><br>${langTabs('reveal', key)}`, footer: '<button class="btn primary" data-act="close-modal">حفظتُ المفتاح</button>', wide: true});
}

const FORMS = {
  async login(f, b) { const d = formData(f); const {data, error} = await S.sb.auth.signInWithPassword({email: d.email.trim(), password: d.password}); if (error) { err(authMsg(error)); return; } },
  async signup(f, b) { const d = formData(f); if (d.password.length < 8) return err('كلمة المرور يجب ألا تقل عن 8 أحرف.'); if (d.password !== d.password2) return err('كلمتا المرور غير متطابقتين.');
    const {data, error} = await S.sb.auth.signUp({email: d.email.trim(), password: d.password, options: {emailRedirectTo: location.origin}}); if (error) return err(authMsg(error));
    if (data.user && data.user.identities && data.user.identities.length === 0) return err('هذا البريد مسجّل مسبقاً. جرّب تسجيل الدخول.');
    if (!data.session) { sessionStorage.setItem('sg-pending', d.email.trim()); location.hash = '#/verify'; } },
  async forgot(f) { const d = formData(f); const {error} = await S.sb.auth.resetPasswordForEmail(d.email.trim(), {redirectTo: location.origin}); if (error) return err(authMsg(error)); $('.auth-box').innerHTML = '<h1>تحقق من بريدك</h1><p class="sub">إذا كان البريد مسجّلاً لدينا فستصلك رسالة تحتوي على رابط إعادة التعيين.</p><div class="auth-links"><a href="#/login">العودة لتسجيل الدخول</a></div>'; },
  async reset(f) { const d = formData(f); if (d.password.length < 8) return err('كلمة المرور يجب ألا تقل عن 8 أحرف.'); if (d.password !== d.password2) return err('كلمتا المرور غير متطابقتين.'); const {error} = await S.sb.auth.updateUser({password: d.password}); if (error) return err(authMsg(error)); S.recovering = false; toast('تم تحديث كلمة المرور', 'ok'); location.hash = '#/dashboard'; },
  async 'change-pass'(f) { const d = formData(f); if (d.password.length < 8) return err('كلمة المرور يجب ألا تقل عن 8 أحرف.'); if (d.password !== d.password2) return err('كلمتا المرور غير متطابقتين.'); const {error} = await S.sb.auth.updateUser({password: d.password}); if (error) return err(authMsg(error)); f.reset(); toast('تم تحديث كلمة المرور', 'ok'); },
  async profile(f) { try { const r = await api('/v1/me', {method: 'PATCH', body: JSON.stringify({display_name: formData(f).display_name})}); S.me.profile = {...S.me.profile, ...r}; toast('تم حفظ الاسم', 'ok'); } catch (e) { err(errText(e)); } },
  async 'new-project'(f) { const d = formData(f); try { const p = await api('/v1/projects', {method: 'POST', body: JSON.stringify({name: d.name, project_type: d.project_type, webhook_url: d.webhook_url || null})}); closeModal(); toast('تم إنشاء المشروع', 'ok'); S.ptab = 'keys'; location.hash = '#/projects/' + p.id; } catch (e) { err(errText(e)); } },
  async 'edit-project'(f) { const d = formData(f); try { await api('/v1/projects/' + f.dataset.id, {method: 'PATCH', body: JSON.stringify({name: d.name, project_type: d.project_type, webhook_url: d.webhook_url || null})}); toast('تم حفظ التعديلات', 'ok'); S.ptab = 'settings'; render(); } catch (e) { err(errText(e)); } },
  async 'new-key'(f) { const scopes = $$('input[name=scope]:checked', f).map(x => x.value); if (!scopes.length) return err('اختر صلاحية واحدة على الأقل.'); try { const r = await api(`/v1/projects/${f.dataset.pid}/keys`, {method: 'POST', body: JSON.stringify({label: formData(f).label, scopes})}); revealKey(r.key); render(); } catch (e) { err(errText(e)); } },
  'tx-filter'(f) { const d = formData(f); S.txq = {q: d.q.trim(), direction: d.direction, date_from: d.date_from, date_to: d.date_to, offset: 0}; render(); },
  async 'new-ticket'(f) { try { await api('/v1/support', {method: 'POST', body: JSON.stringify(formData(f))}); closeModal(); toast('تم إرسال التذكرة', 'ok'); render(); } catch (e) { err(errText(e)); } },
  async 'invite-user'(f) { const d = formData(f); try { await api('/v1/admin/users/invite', {method: 'POST', body: JSON.stringify({email: d.email.trim(), display_name: d.display_name})}); closeModal(); toast('تم إرسال الدعوة', 'ok'); render(); } catch (e) { err(errText(e)); } },
  'admin-search'(f) { S.auq = formData(f).q; render(); },
  async 'reply-ticket'(f) { const d = formData(f); try { await api('/v1/admin/tickets/' + f.dataset.id, {method: 'PATCH', body: JSON.stringify({status: d.status, admin_reply: d.admin_reply})}); closeModal(); toast('تم حفظ الرد', 'ok'); render(); } catch (e) { err(errText(e)); } }
};

document.addEventListener('click', e => {
  const el = e.target.closest('[data-act]'); if (!el) { if (e.target.closest('.side a')) $('#side')?.classList.remove('open'), $$('.scrim').forEach(x => x.remove()); return; }
  const fn = ACT[el.dataset.act]; if (fn) { if (el.tagName !== 'A') e.preventDefault(); fn(el, e); }
});
document.addEventListener('submit', async e => {
  const f = e.target.closest('form[data-form]'); if (!f) return; e.preventDefault();
  const fn = FORMS[f.dataset.form]; if (!fn) return; const btn = $('button[type=submit]', f); err(''); busy(btn, true);
  try { await fn(f, btn); } catch (x) { err('تعذّر إتمام العملية. أعد المحاولة.'); } finally { if (btn && btn.isConnected) busy(btn, false); }
});
document.addEventListener('keydown', e => { if (e.key === 'Escape' && $('#modal-root').firstChild) closeModal(); });
window.addEventListener('hashchange', () => { if (S.session && S.me && parseRoute().name !== 'projects') S.ptab = 'keys'; render(); });

/* ---------------------------------------------------------------- boot */
async function onAuth(event, sess) {
  const prev = S.session; S.session = sess;
  if (event === 'PASSWORD_RECOVERY') { S.recovering = true; await loadMe(); location.hash = '#/reset'; render(); return; }
  if (event === 'SIGNED_OUT' || !sess) { S.me = null; const was = location.hash; if (APP_ROUTES.includes(parseRoute().name)) location.hash = '#/login'; if (location.hash === was) render(); return; }
  if (event === 'SIGNED_IN' && !(S.me && S.me.user.id === sess.user.id)) {
    await loadMe(); const n = parseRoute().name, before = location.hash;
    if (S.me && !APP_ROUTES.includes(n) && !(n === 'reset' && S.recovering)) location.hash = '#/dashboard';
    if (location.hash === before) render();
  }
}
async function boot() {
  const h = location.hash; const fromAuthLink = /access_token|type=recovery|error_description|error_code/.test(h);
  let cfg;
  try { cfg = await (await fetch('/config')).json(); } catch { $('#boot').innerHTML = '<span>تعذّر الاتصال بالخدمة. حدّث الصفحة بعد قليل.</span>'; return; }
  S.cfg = {allow_signups: cfg.allow_signups !== false};
  if (!cfg.supabase_url || !cfg.supabase_anon_key || !window.supabase) { $('#boot').innerHTML = '<span>الخدمة غير جاهزة حالياً. حاول لاحقاً.</span>'; return; }
  if (/error_description/.test(h)) toast('الرابط غير صالح أو منتهي الصلاحية. اطلب رابطاً جديداً.', 'bad');
  S.sb = window.supabase.createClient(cfg.supabase_url, cfg.supabase_anon_key, {auth: {persistSession: true, autoRefreshToken: true, detectSessionInUrl: true}});
  S.sb.auth.onAuthStateChange((event, sess) => setTimeout(() => onAuth(event, sess), 0));  // never await supabase calls inside the callback
  const {data} = await S.sb.auth.getSession(); S.session = data.session;
  if (S.session) await loadMe();
  if (/type=invite/.test(h)) S.recovering = true;
  if (fromAuthLink && S.recovering && S.session) location.hash = '#/reset';
  else if (fromAuthLink && !S.recovering) location.hash = S.session ? '#/dashboard' : '#/login';
  render();
}
boot();
})();
