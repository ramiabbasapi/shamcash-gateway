(() => {
  'use strict';
  const $ = (selector, root = document) => root.querySelector(selector);
  const state = {client: null, session: null, projects: [], project: null};
  const statusEl = $('#status');
  const safe = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
  const report = (message, isError = false) => {
    statusEl.textContent = message;
    statusEl.className = isError ? 'form-error' : 'small muted';
  };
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
  const requireProject = () => {
    if (!state.project) throw new Error('أنشئ مشروع Sandbox أولاً.');
    return state.project.id;
  };
  const showData = (element, html) => {
    element.innerHTML = html;
    element.hidden = false;
  };
  const idempotencyKey = () => globalThis.crypto?.randomUUID?.() || `sandbox-${Date.now()}-${Math.random().toString(36).slice(2)}`;

  async function loadProjects(selectId) {
    state.projects = await api('/v1/sandbox/projects');
    const select = $('#projects');
    select.replaceChildren();
    for (const project of state.projects) {
      const option = document.createElement('option');
      option.value = project.id;
      option.textContent = `${project.name} — بيانات تجريبية`;
      select.append(option);
    }
    state.project = state.projects.find(project => project.id === selectId) || state.projects[0] || null;
    if (state.project) select.value = state.project.id;
    await refreshAll();
  }

  async function refreshKeys() {
    const id = requireProject();
    const keys = await api(`/v1/sandbox/projects/${id}/keys`);
    $('#keys').innerHTML = keys.length ? `<div class="list">${keys.map(key => `<div class="row"><div><b>${safe(key.label)}</b><div class="mono tiny">${safe(key.key_prefix)}••••</div></div><span class="badge ${key.status === 'active' ? 'ok' : 'plain'}">${safe(key.status)}</span>${key.status === 'active' ? `<button class="btn sm danger" type="button" data-revoke="${safe(key.id)}">إلغاء</button>` : ''}</div>`).join('')}</div>` : '<p class="empty">لا توجد مفاتيح Sandbox.</p>';
  }

  async function refreshWallet() {
    if (!state.project) {
      $('#wallet-state').textContent = 'أنشئ مشروعاً تجريبياً للبدء.';
      return;
    }
    const wallet = await api(`/v1/sandbox/projects/${state.project.id}/wallet`);
    $('#wallet-state').textContent = wallet.link_status === 'linked'
      ? `مرتبطة تجريبياً عبر ${wallet.provider}. هذه ليست محفظة حقيقية.`
      : 'غير مرتبطة في Sandbox.';
  }

  async function refreshTransfers() {
    if (!state.project) {
      $('#transfers').innerHTML = '<p class="empty">أنشئ مشروع Sandbox للبدء.</p>';
      return;
    }
    const transfers = await api(`/v1/sandbox/projects/${state.project.id}/transfers`);
    $('#transfers').innerHTML = transfers.length ? `<div class="table-wrap"><table><thead><tr><th>معرّف الاختبار</th><th>المبلغ</th><th>النتيجة</th><th>تجريبي</th></tr></thead><tbody>${transfers.map(transfer => `<tr><td class="mono">${safe(transfer.provider_transaction_id)}</td><td>${safe(transfer.amount)} ${safe(transfer.currency)}</td><td><span class="badge ${transfer.match_result === 'MATCHED' ? 'ok' : 'warn'}">${safe(transfer.match_result)}</span></td><td>نعم</td></tr>`).join('')}</tbody></table></div>` : '<p class="empty">لا توجد حوالات تجريبية.</p>';
  }

  async function refreshDeliveries() {
    if (!state.project) return;
    const deliveries = await api(`/v1/sandbox/projects/${state.project.id}/webhook/deliveries`);
    $('#deliveries').innerHTML = deliveries.length ? `<h3>تسليمات Sandbox</h3><div class="list">${deliveries.map(item => `<div class="row"><span class="mono">${safe(item.event_type)}</span><span>${safe(item.status)} · ${safe(item.attempts)} محاولة</span></div>`).join('')}</div>` : '<p class="small muted">لا توجد تسليمات تجريبية بعد.</p>';
  }

  async function refreshWebhookUrl() {
    if (!state.project) return;
    $('#webhook-address').value = state.project.webhook_url || '';
  }

  async function refreshAll() {
    if (!state.project) {
      $('#keys').innerHTML = '<p class="empty">أنشئ مشروع Sandbox أولاً.</p>';
      $('#transfers').innerHTML = '<p class="empty">لا توجد حوالات تجريبية.</p>';
      return;
    }
    await Promise.all([refreshKeys(), refreshWallet(), refreshTransfers(), refreshWebhookUrl(), refreshDeliveries()]);
  }

  document.addEventListener('submit', async event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    event.preventDefault();
    try {
      if (form.id === 'create-project') {
        const data = Object.fromEntries(new FormData(form));
        const project = await api('/v1/sandbox/projects', {method: 'POST', body: JSON.stringify(data)});
        form.reset();
        await loadProjects(project.id);
        report('تم إنشاء مشروع تجريبي.');
      } else if (form.id === 'create-key') {
        const result = await api(`/v1/sandbox/projects/${requireProject()}/keys`, {
          method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(form)))
        });
        showData($('#new-key'), `<b>مفتاح تجريبي — لا يعمل على الإنتاج:</b><div class="keybox"><span>${safe(result.key)}</span><button class="btn sm" type="button" id="copy-key">نسخ</button></div>`);
        form.reset();
        await refreshKeys();
        report('تم إنشاء مفتاح Sandbox. احفظه الآن؛ لن يظهر مجدداً.');
      } else if (form.id === 'create-transfer') {
        const data = Object.fromEntries(new FormData(form));
        data.amount = Number(data.amount);
        data.expected_amount = data.expected_amount === '' ? null : Number(data.expected_amount);
        data.expected_receiver = data.expected_receiver || null;
        data.confirmed = data.confirmed === 'true';
        data.found = data.found === 'true';
        const result = await api(`/v1/sandbox/projects/${requireProject()}/transfers`, {method: 'POST', body: JSON.stringify(data)});
        showData($('#match-result'), `<b>النتيجة: ${safe(result.match_result)}</b><div>بيانات تجريبية؛ الرصيد المضاف: لا شيء.</div>`);
        await refreshTransfers();
        report('اكتمل اختبار المطابقة داخل Sandbox فقط.');
      } else if (form.id === 'webhook-url') {
        const current = state.project;
        const data = await api(`/v1/sandbox/projects/${current.id}`);
        const webhookUrl = Object.fromEntries(new FormData(form)).webhook_url || null;
        state.project = await api(`/v1/sandbox/projects/${current.id}`, {
          method: 'PATCH',
          body: JSON.stringify({name: data.name, project_type: data.project_type, webhook_url: webhookUrl})
        });
        await refreshDeliveries();
        report('تم حفظ عنوان Webhook التجريبي.');
      }
    } catch (error) {
      report(error.message || 'تعذّر تنفيذ الطلب.', true);
    }
  });

  document.addEventListener('click', async event => {
    const target = event.target.closest('button');
    if (!target) return;
    try {
      if (target.id === 'link-wallet') {
        const result = await api(`/v1/sandbox/projects/${requireProject()}/wallet/link`, {
          method: 'POST', body: JSON.stringify({provider: $('#provider').value})
        });
        $('#wallet-state').textContent = `مرتبطة تجريبياً عبر ${result.provider}. هذه ليست محفظة حقيقية.`;
      } else if (target.id === 'webhook-secret') {
        const result = await api(`/v1/sandbox/projects/${requireProject()}/webhook/secret`, {
          method: 'POST',
          headers: {'Idempotency-Key': idempotencyKey()},
          body: JSON.stringify({})
        });
        showData($('#webhook-output'), `<b>سر Webhook تجريبي:</b><div class="mono">${safe(result.secret)}</div><p>احفظه الآن؛ لا يعمل خارج Sandbox.</p>`);
      } else if (target.id === 'webhook-test') {
        await api(`/v1/sandbox/projects/${requireProject()}/webhook/test`, {method: 'POST', body: JSON.stringify({})});
        await refreshDeliveries();
        report('وُضع حدث Webhook التجريبي في قائمة الإرسال.');
      } else if (target.id === 'refresh') {
        await refreshAll();
        report('تم تحديث بيانات Sandbox.');
      } else if (target.id === 'copy-key') {
        await navigator.clipboard.writeText($('#new-key .keybox span').textContent);
        report('تم نسخ المفتاح التجريبي.');
      } else if (target.dataset.revoke) {
        await api(`/v1/sandbox/projects/${requireProject()}/keys/${target.dataset.revoke}/revoke`, {method: 'POST', body: JSON.stringify({})});
        await refreshKeys();
        report('تم إلغاء مفتاح Sandbox.');
      }
    } catch (error) {
      report(error.message || 'تعذّر تنفيذ الطلب.', true);
    }
  });

  $('#projects').addEventListener('change', async event => {
    state.project = state.projects.find(project => project.id === event.target.value) || null;
    try { await refreshAll(); } catch (error) { report(error.message, true); }
  });
  $('#theme-toggle').addEventListener('click', () => {
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('sg-theme', root.dataset.theme);
  });
  $('#language-toggle').addEventListener('click', event => {
    const root = document.documentElement;
    const english = root.lang === 'ar';
    root.lang = english ? 'en' : 'ar';
    root.dir = english ? 'ltr' : 'rtl';
    event.currentTarget.textContent = english ? 'العربية' : 'English';
  });

  async function boot() {
    try {
      const response = await fetch('/config');
      const config = await response.json();
      if (!config.supabase_url || !config.supabase_anon_key || !window.supabase) throw new Error('الخدمة غير جاهزة.');
      state.client = window.supabase.createClient(config.supabase_url, config.supabase_anon_key, {
        auth: {persistSession: true, autoRefreshToken: true, detectSessionInUrl: true}
      });
      const {data} = await state.client.auth.getSession();
      state.session = data.session;
      if (!state.session) {
        window.location.href = '/#/login';
        return;
      }
      const theme = localStorage.getItem('sg-theme');
      if (theme === 'dark' || theme === 'light') document.documentElement.dataset.theme = theme;
      await loadProjects();
    } catch (error) {
      report(error.message || 'تعذّر تحميل Sandbox.', true);
    }
  }
  boot();
})();
