(() => {
  'use strict';
  const $ = (selector, root = document) => root.querySelector(selector);
  const state = {client: null, session: null, me: null, projects: [], project: null};
  const message = (text, error = false) => {
    const element = $('#manage-status');
    element.textContent = text;
    element.className = error ? 'form-error' : 'small muted';
  };
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
  const api = async (path, options = {}) => {
    const headers = {...(options.headers || {}), Authorization: `Bearer ${state.session.access_token}`};
    if (options.body) headers['Content-Type'] = 'application/json';
    const response = await fetch(path, {...options, headers});
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(body.detail || body.error?.message || 'تعذّر تنفيذ الطلب');
      error.code = body.code || body.error?.code || 'ERROR';
      throw error;
    }
    return body;
  };
  const key = () => globalThis.crypto?.randomUUID?.() || `idem-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const confirmAction = message => new Promise(resolve => {
    const dialog = document.createElement('dialog');
    const text = document.createElement('p');
    text.textContent = message;
    const yes = document.createElement('button');
    yes.className = 'btn solid-danger';
    yes.type = 'button';
    yes.textContent = 'تأكيد';
    const no = document.createElement('button');
    no.className = 'btn';
    no.type = 'button';
    no.textContent = 'إلغاء';
    const actions = document.createElement('div');
    actions.className = 'actions-row';
    actions.append(yes, no);
    dialog.className = 'modal sandbox-confirm';
    dialog.append(text, actions);
    document.body.append(dialog);
    const finish = result => {
      dialog.close();
      dialog.remove();
      resolve(result);
    };
    yes.addEventListener('click', () => finish(true), {once: true});
    no.addEventListener('click', () => finish(false), {once: true});
    dialog.addEventListener('cancel', event => {
      event.preventDefault();
      finish(false);
    }, {once: true});
    dialog.showModal();
  });
  const events = [
    'payment.detected', 'payment.matched', 'payment.rejected', 'payment.pending',
    'wallet.connected', 'wallet.disconnected', 'wallet.sync_failed',
    'subscription.activated', 'subscription.expired'
  ];

  async function loadProjectList(selectedId) {
    state.projects = await api('/v1/projects');
    const select = $('#project-list');
    select.replaceChildren();
    for (const project of state.projects) {
      const option = document.createElement('option');
      option.value = project.id;
      option.textContent = project.name;
      select.append(option);
    }
    state.project = state.projects.find(project => project.id === selectedId) || state.projects[0] || null;
    if (state.project) select.value = state.project.id;
    await loadProjectData();
  }

  async function loadProjectData() {
    if (!state.project) {
      $('#webhook-url-value').value = '';
      $('#deliveries').innerHTML = '<p class="empty">أنشئ مشروعاً لإدارة Webhooks.</p>';
      return;
    }
    $('#webhook-url-value').value = state.project.webhook_url || '';
    const eventConfig = await api(`/v1/projects/${state.project.id}/webhook/events`);
    $('#event-options').innerHTML = events.map(event => `<label class="check"><input type="checkbox" value="${event}" ${eventConfig.events.includes(event) ? 'checked' : ''}><span class="mono">${event}</span></label>`).join('');
    const deliveries = await api(`/v1/projects/${state.project.id}/webhook/deliveries`);
    $('#deliveries').innerHTML = deliveries.length ? `<h3>سجل التسليم</h3><div class="table-wrap"><table><thead><tr><th>الحدث</th><th>الحالة</th><th>المحاولات</th><th>آخر HTTP</th><th></th></tr></thead><tbody>${deliveries.map(item => `<tr><td class="mono">${esc(item.event_type)}</td><td>${esc(item.status)}</td><td>${esc(item.attempts)}</td><td>${esc(item.last_http_status ?? '—')}</td><td>${item.status !== 'pending' ? `<button class="btn sm" data-resend="${esc(item.id)}">إعادة إرسال</button>` : ''}</td></tr>`).join('')}</tbody></table></div>` : '<p class="small muted">لا توجد أحداث بعد.</p>';
  }

  async function loadBilling() {
    const [subscription, usage] = await Promise.all([api('/v1/account/subscription'), api('/v1/account/usage')]);
    $('#subscription').innerHTML = `<p><b>الحالة:</b> ${esc(subscription.status)}</p><p><b>الخطة:</b> ${esc(subscription.plan?.name || subscription.plan_code || '—')}</p><p><b>تنتهي في:</b> ${esc(subscription.ends_at || '—')}</p><p><b>مخوّل للخدمات المدفوعة:</b> ${subscription.entitled ? 'نعم' : 'لا'}</p>`;
    $('#usage').innerHTML = `<hr class="sep"><p><b>طلبات API خلال 30 يوماً:</b> ${esc(usage.requests_30d)}</p><p><b>الأخطاء:</b> ${esc(usage.errors_30d)}</p>`;
  }

  async function loadAdmin() {
    const summary = await api('/v1/admin/providers');
    $('#provider-status').innerHTML = `<div class="list">${summary.map(provider => `<div class="row"><b>${esc(provider.provider)}</b><span class="badge warn">${esc(provider.state)}</span></div>`).join('')}</div>`;
    const users = await api('/v1/admin/users?limit=50');
    $('#admin-users').innerHTML = `<div class="list">${users.map(user => `<div class="row"><span class="mono tiny">${esc(user.user_id)}</span><span>${esc(user.display_name || '—')} · ${esc(user.status)}</span><button class="btn sm" data-user="${esc(user.user_id)}">اختيار</button></div>`).join('')}</div>`;
    const audit = await api('/v1/admin/audit');
    $('#admin-audit').innerHTML = `<div class="table-wrap"><table><thead><tr><th>الإجراء</th><th>المستهدف</th><th>الوقت</th></tr></thead><tbody>${audit.map(row => `<tr><td>${esc(row.action)}</td><td class="mono tiny">${esc(row.target_user_id || '—')}</td><td>${esc(row.created_at)}</td></tr>`).join('')}</tbody></table></div>`;
  }

  document.addEventListener('submit', async event => {
    if (event.target.id !== 'webhook-url') return;
    event.preventDefault();
    if (!state.project) return message('لا يوجد مشروع محدد.', true);
    try {
      const form = Object.fromEntries(new FormData(event.target));
      const url = form.webhook_url;
      state.project = await api(`/v1/projects/${state.project.id}`, {
        method: 'PATCH',
        body: JSON.stringify({name: state.project.name, project_type: state.project.project_type, webhook_url: url})
      });
      await loadProjectData();
      message('تم حفظ الرابط.');
    } catch (error) { message(error.message, true); }
  });

  document.addEventListener('click', async event => {
    const button = event.target.closest('button');
    if (!button) return;
    try {
      if (button.id === 'save-events') {
        if (!state.project) throw new Error('لا يوجد مشروع محدد.');
        const selected = [...$('#event-options').querySelectorAll('input:checked')].map(input => input.value);
        const result = await api(`/v1/projects/${state.project.id}/webhook/events`, {method: 'PATCH', body: JSON.stringify({events: selected})});
        await loadProjectData();
        message(`تم حفظ ${result.events.length} حدث.`);
      } else if (button.id === 'rotate-secret') {
        if (!state.project) throw new Error('لا يوجد مشروع محدد.');
        const result = await api(`/v1/projects/${state.project.id}/webhook/secret`, {
          method: 'POST', headers: {'Idempotency-Key': key()}, body: JSON.stringify({})
        });
        $('#secret').innerHTML = `<b>احفظ السر الآن؛ لن يظهر مجدداً:</b><div class="mono">${esc(result.secret)}</div>`;
        $('#secret').hidden = false;
        message('تم إنشاء السر، وهو ظاهر مرة واحدة فقط.');
      } else if (button.id === 'test-webhook') {
        await api(`/v1/projects/${state.project.id}/webhook/test`, {method: 'POST', body: JSON.stringify({})});
        await loadProjectData();
        message('تم وضع الحدث الاختباري في قائمة الإرسال.');
      } else if (button.dataset.resend) {
        await api(`/v1/projects/${state.project.id}/webhook/deliveries/${button.dataset.resend}/resend`, {method: 'POST', body: JSON.stringify({})});
        await loadProjectData();
        message('تمت جدولة إعادة الإرسال.');
      } else if (button.id === 'save-user-status') {
        const userId = $('#admin-user-id').value.trim();
        const status = $('#admin-status').value;
        if (!userId) throw new Error('أدخل معرّف مستخدم صحيحاً.');
        if (!await confirmAction(`تأكيد تغيير حالة الحساب إلى ${status}؟`)) return;
        const result = await api(`/v1/admin/users/${encodeURIComponent(userId)}/status`, {method: 'PATCH', body: JSON.stringify({status})});
        message(result.auth_ban_applied ? 'تم تغيير الحالة وتطبيق حظر مزوّد الهوية.' : 'تم تغيير الحالة؛ حظر مزوّد الهوية لم يتأكد.');
        await loadAdmin();
      } else if (button.id === 'grant-subscription') {
        const userId = $('#admin-user-id').value.trim();
        if (!userId) throw new Error('أدخل معرّف مستخدم.');
        const result = await api(`/v1/admin/users/${encodeURIComponent(userId)}/subscription`, {
          method: 'POST', headers: {'Idempotency-Key': key()},
          body: JSON.stringify({action: $('#grant-action').value, months: Number($('#grant-months').value), free: true, note: $('#grant-note').value})
        });
        message(`تم حفظ الاشتراك: ${result.status}.`);
        await loadAdmin();
      } else if (button.id === 'record-payment') {
        const userId = $('#admin-user-id').value.trim();
        if (!userId) throw new Error('أدخل معرّف مستخدم.');
        const result = await api(`/v1/admin/users/${encodeURIComponent(userId)}/payments`, {
          method: 'POST', headers: {'Idempotency-Key': key()},
          body: JSON.stringify({
            amount_cents: Number($('#payment-amount').value),
            months: Number($('#payment-months').value),
            reference: $('#payment-reference').value,
            note: 'Manual payment recorded by administrator'
          })
        });
        message(`تم تسجيل الدفعة ${result.payment_id}.`);
        await loadAdmin();
      } else if (button.id === 'subscription-history') {
        const userId = $('#admin-user-id').value.trim();
        if (!userId) throw new Error('أدخل معرّف مستخدم.');
        const result = await api(`/v1/admin/users/${encodeURIComponent(userId)}/subscription`);
        $('#subscription-history-output').innerHTML = `<h3>الاشتراكات</h3><div class="table-wrap"><table><thead><tr><th>الحالة</th><th>البداية</th><th>النهاية</th><th>مجاني</th></tr></thead><tbody>${result.history.map(row => `<tr><td>${esc(row.status)}</td><td>${esc(row.starts_at || '—')}</td><td>${esc(row.ends_at || row.trial_ends_at || '—')}</td><td>${row.granted_free ? 'نعم' : 'لا'}</td></tr>`).join('')}</tbody></table></div><h3>الدفعات المسجلة</h3><div class="table-wrap"><table><thead><tr><th>المبلغ</th><th>العملة</th><th>المرجع</th><th>التاريخ</th></tr></thead><tbody>${result.payments.map(row => `<tr><td>${esc(row.amount_cents)}</td><td>${esc(row.currency)}</td><td>${esc(row.reference || '—')}</td><td>${esc(row.created_at)}</td></tr>`).join('')}</tbody></table></div>`;
      } else if (button.dataset.user) {
        $('#admin-user-id').value = button.dataset.user;
      } else if (button.id === 'reload-admin') {
        await loadAdmin();
        message('تم تحديث بيانات الإدارة.');
      }
    } catch (error) { message(error.message || 'تعذّر تنفيذ الإجراء.', true); }
  });

  $('#project-list').addEventListener('change', async event => {
    state.project = state.projects.find(project => project.id === event.target.value) || null;
    try { await loadProjectData(); } catch (error) { message(error.message, true); }
  });

  $('#manage-theme').addEventListener('click', event => {
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('sg-theme', root.dataset.theme);
    event.currentTarget.textContent = root.dataset.theme === 'dark' ? 'الوضع الفاتح' : 'الوضع الداكن';
  });
  $('#manage-language').addEventListener('click', event => {
    const root = document.documentElement;
    const english = root.lang === 'ar';
    root.lang = english ? 'en' : 'ar';
    root.dir = english ? 'ltr' : 'rtl';
    event.currentTarget.textContent = english ? 'العربية' : 'English';
  });

  async function boot() {
    try {
      const config = await (await fetch('/config')).json();
      if (!config.supabase_url || !config.supabase_anon_key || !window.supabase) throw new Error('الخدمة غير جاهزة.');
      state.client = window.supabase.createClient(config.supabase_url, config.supabase_anon_key, {
        auth: {persistSession: true, autoRefreshToken: true, detectSessionInUrl: true}
      });
      state.session = (await state.client.auth.getSession()).data.session;
      if (!state.session) return window.location.assign('/#/login');
      try {
        const theme = localStorage.getItem('sg-theme');
        if (theme === 'dark' || theme === 'light') document.documentElement.dataset.theme = theme;
      } catch {
        message('تعذّر تحميل تفضيلات المظهر من المتصفح.');
      }
      state.me = await api('/v1/me');
      await Promise.all([loadBilling(), loadProjectList()]);
      if (state.me.is_admin) {
        $('#admin-panel').hidden = false;
        await loadAdmin();
      }
    } catch (error) { message(error.message || 'تعذّر تحميل الصفحة.', true); }
  }
  boot();
})();
