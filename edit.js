// Edit mode for the map (site/edit.js). Loaded only after the admin password has decrypted
// data/admin.json on the map's lock screen. It shows owners with phone numbers, adds edit buttons
// to the villa panel, and publishes both data files through the GitHub API, like admin.html.
// Keep buildMembers() and the save rules in step with admin.html and tools/data.mjs.
(function () {
const REPO = 'NourNafea/mogawra-88', BRANCH = 'main', API = `https://api.github.com/repos/${REPO}/contents/`;
const ITER = 600000;
const AR = '٠١٢٣٤٥٦٧٨٩';
const toAr = n => String(n).replace(/[0-9]/g, d => AR[d]);
const toEn = s => String(s ?? '').replace(/[٠-٩]/g, d => AR.indexOf(d)).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const normCode = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const $ = id => document.getElementById(id);
const store = {
  get: k => { try { return localStorage.getItem(k); } catch (_) { return null; } },
  set: (k, v) => { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch (_) {} },
};

// ---------- crypto (same format as tools/data.mjs) ----------
const b64e = bytes => { let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)); return btoa(s); };
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(code, salt, iter) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(normCode(code)), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function decryptBlob(blob, code) {
  const key = await deriveKey(code, b64d(blob.salt), blob.iter);
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv) }, key, b64d(blob.ct))));
}
async function encryptBlob(obj, code) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(code, salt, ITER);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj))));
  return { v: 1, salt: b64e(salt), iv: b64e(iv), iter: ITER, ct: b64e(ct) };
}

// ---------- members view (keep in step with admin.html and tools/data.mjs) ----------
const PUBLIC_FIELDS = ['name', 'unit', 'amount', 'paid', 'union', 'date', 'notes', 'serial'];
const bySerial = rows => [...rows].sort((a, b) => (a.serial ?? 1e9) - (b.serial ?? 1e9));
function buildMembers(rows) {
  const owners = {}, unassigned = [];
  for (const r of bySerial(rows)) {
    const e = {};
    for (const k of PUBLIC_FIELDS) { const v = r[k]; if (v === undefined || v === null || v === '' || v === false) continue; e[k] = v; }
    e.paid = r.paid === true ? true : r.paid === false ? false : null;
    if (r.plot) (owners[r.plot] ||= []).push(e); else unassigned.push(e);
  }
  return { owners, unassigned };
}

// ---------- GitHub ----------
let token = store.get('m88-gh-token') || '';
const ghHeaders = () => Object.assign({ Accept: 'application/vnd.github+json' }, token ? { Authorization: 'Bearer ' + token } : {});
async function ghGet(path) {
  const r = await fetch(`${API}${path}?ref=${BRANCH}&_=${Date.now()}`, { headers: ghHeaders(), cache: 'no-store' });
  if (!r.ok) throw Object.assign(new Error('GitHub ' + r.status), { status: r.status });
  const j = await r.json();
  return { sha: j.sha, json: JSON.parse(new TextDecoder().decode(b64d(j.content.replace(/\s/g, '')))) };
}
async function ghPut(path, obj, sha, message) {
  const body = { message, branch: BRANCH, content: b64e(new TextEncoder().encode(JSON.stringify(obj))) };
  if (sha) body.sha = sha;
  const r = await fetch(API + path, { method: 'PUT', headers: Object.assign({ 'Content-Type': 'application/json' }, ghHeaders()), body: JSON.stringify(body) });
  if (!r.ok) throw Object.assign(new Error(await r.text()), { status: r.status });
  return (await r.json()).content.sha;
}

// ---------- state: the map reads window.OWNERS / window.UNASSIGNED, rebuilt in place ----------
let state = null, adminPass = '', dirty = 0;
const OWNERS = {}, UNASSIGNED = [];
function rebuild() {
  for (const k of Object.keys(OWNERS)) delete OWNERS[k];
  UNASSIGNED.length = 0;
  for (const r of bySerial(state.rows)) {
    const e = { id: r.id };
    for (const k of PUBLIC_FIELDS.concat(['phone', 'check'])) {
      const v = r[k]; if (v === undefined || v === null || v === '' || v === false || (Array.isArray(v) && !v.length)) continue; e[k] = v;
    }
    e.paid = r.paid === true ? true : r.paid === false ? false : null;
    if (r.plot) (OWNERS[r.plot] ||= []).push(e); else UNASSIGNED.push(e);
  }
}
function redraw() { if (typeof window.refresh === 'function') window.refresh(); }

const CSS = `
.edit-pill { display: inline-block; vertical-align: middle; margin-inline-start: 8px; padding: 1px 10px; border-radius: 999px; background: var(--union-soft); color: var(--union); font-size: 12px; font-weight: 700; }
.chip.save { background: var(--paid); color: #fff; border-color: var(--paid); font-weight: 700; }
.chip.save:disabled { background: var(--surface-2); color: var(--ink-3); border-color: var(--border); cursor: default; }
.chip.save .n { background: #fff; color: var(--paid); border-radius: 999px; padding: 0 7px; font-size: 12px; }
#e-msg { position: fixed; z-index: 60; top: 12px; left: 50%; transform: translateX(-50%); max-width: min(520px, calc(100vw - 24px));
  padding: 10px 16px; border-radius: 12px; font-size: 14px; box-shadow: var(--shadow); background: var(--surface); color: var(--ink); border: 1px solid var(--border); }
#e-msg.ok { background: var(--paid-soft); color: var(--paid); border-color: transparent; }
#e-msg.bad { background: var(--unpaid-soft); color: var(--unpaid); border-color: transparent; }
#e-msg.info { background: var(--union-soft); color: var(--union); border-color: transparent; }
.e-dlg { border: 0; padding: 0; border-radius: 16px; background: var(--surface); color: var(--ink); box-shadow: var(--shadow); width: min(560px, calc(100vw - 24px)); max-height: calc(100dvh - 24px); }
.e-dlg::backdrop { background: rgba(0, 0, 0, .45); }
.e-dlg form { padding: 20px 22px; display: grid; gap: 12px; }
.e-dlg h2 { margin: 0; font-size: 18px; }
.e-dlg .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.e-dlg label.f { display: grid; gap: 4px; font-size: 13px; color: var(--ink-2); }
.e-dlg .hint { font-size: 12px; color: var(--ink-3); }
.e-dlg .chk { display: flex; align-items: center; gap: 8px; font-size: 14px; color: var(--ink-2); cursor: pointer; }
.e-dlg input[type=text], .e-dlg input[type=password], .e-dlg input[type=number], .e-dlg input[type=tel], .e-dlg input[type=date], .e-dlg select, .e-dlg textarea {
  width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface-2); color: var(--ink); font: inherit; font-size: 16px; }
.e-dlg input:focus, .e-dlg select:focus, .e-dlg textarea:focus { outline: 2px solid var(--focus); outline-offset: 1px; }
.e-dlg .ltr { direction: ltr; text-align: right; }
.e-dlg .warns { font-size: 13px; color: var(--union); }
.e-dlg .acts { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 4px; }
.e-dlg .acts .sp { margin-inline-start: auto; }
.e-dlg .btn { padding: 9px 16px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface-2); color: var(--ink); font: inherit; font-weight: 600; font-size: 14px; cursor: pointer; }
.e-dlg .btn.primary { background: var(--ink); color: var(--bg); border-color: var(--ink); }
.e-dlg .btn.danger { color: var(--unpaid); }
.e-dlg .btn.danger.armed { background: var(--unpaid); color: #fff; border-color: var(--unpaid); }
.e-dlg .small { font-size: 13px; color: var(--ink-2); margin: 0; }
.e-dlg .small a { color: var(--focus); }
@media (max-width: 820px) {
  .e-dlg { width: 100vw; max-width: 100vw; margin: auto 0 0; border-radius: 18px 18px 0 0; max-height: 92dvh; }
  .e-dlg .grid2 { grid-template-columns: 1fr; }
  .chip.save { font-size: 13px; padding: 6px 10px; }
}`;

const EDIT_HTML = `
<dialog class="e-dlg" id="e-edit"><form id="e-form" method="dialog" novalidate>
  <h2 id="e-title">تعديل</h2>
  <div class="grid2">
    <label class="f">رقم الفيلا <input type="number" id="f-plot" min="1" max="337" inputmode="numeric"><span class="hint">من ١ إلى ٣٣٧. غيّره لنقل المالك إلى فيلا أخرى</span></label>
    <label class="f">الشقة <input type="text" id="f-unit" placeholder="مثال: شقة ٢"><span class="hint">للقطع المقسّمة شققًا فقط</span></label>
  </div>
  <label class="f">الاسم <input type="text" id="f-name" required></label>
  <div class="grid2">
    <label class="f">رقم الهاتف <input type="tel" id="f-phone" class="ltr" inputmode="tel" placeholder="01xxxxxxxxx"><span class="hint">لا يظهر للأعضاء</span></label>
    <label class="f">المبلغ (جنيه) <input type="number" id="f-amount" min="0" inputmode="numeric"></label>
  </div>
  <div class="grid2">
    <label class="f">الحالة <select id="f-paid"><option value="true">سدّد</option><option value="false">لم يسدّد</option><option value="null">غير معروف</option></select></label>
    <label class="f">تاريخ السداد <input type="date" id="f-date"></label>
  </div>
  <label class="chk"><input type="checkbox" id="f-union"> اتحاد ملاك</label>
  <label class="f">ملاحظات <textarea id="f-notes" rows="2"></textarea></label>
  <div class="grid2">
    <label class="f">الرقم في الدفتر <input type="number" id="f-serial" min="1" inputmode="numeric"></label>
    <label class="chk" style="margin-top:20px"><input type="checkbox" id="f-check"> تحتاج مراجعة</label>
  </div>
  <div class="warns" id="e-warn"></div>
  <div class="acts">
    <button class="btn primary" type="submit">حفظ التعديل</button>
    <button class="btn" type="button" id="e-cancel">إلغاء</button>
    <span class="sp"></span>
    <button class="btn danger" type="button" id="e-del">حذف</button>
  </div>
</form></dialog>
<dialog class="e-dlg" id="e-set"><form id="e-setform" method="dialog">
  <h2>إعدادات التعديل</h2>
  <label class="f">مفتاح GitHub (للحفظ والنشر)
    <input type="password" id="s-token" class="ltr" placeholder="github_pat_…" autocomplete="off">
  </label>
  <p class="small">مفتاح fine-grained للمستودع <b>mogawra-88</b> فقط، بصلاحية Contents: Read and write.
    <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noopener">إنشاء مفتاح</a></p>
  <label class="chk"><input type="checkbox" id="s-remember" checked> حفظ المفتاح على هذا الجهاز</label>
  <p class="small">قائمة كل الملاك، وتصدير Excel، وتغيير رمز دخول الأعضاء: من <a href="admin.html">صفحة الإدارة</a>.</p>
  <div class="acts">
    <button class="btn primary" type="submit">تم</button>
    <span class="sp"></span>
    <button class="btn" type="button" id="e-exit">خروج من وضع التعديل</button>
  </div>
</form></dialog>
<div id="e-msg" hidden role="status"></div>`;

let msgTimer = 0;
function msg(text, kind = 'info', ms = 6000) {
  const m = $('e-msg'); clearTimeout(msgTimer);
  m.hidden = !text; m.className = kind; m.textContent = text || '';
  if (text && ms) msgTimer = setTimeout(() => { m.hidden = true; }, ms);
}
function setDirty(n) {
  dirty = n;
  $('e-save').disabled = !n;
  $('e-n').hidden = !n; $('e-n').textContent = toAr(n);
}

// ---------- edit dialog ----------
let editing = null;
const F = id => $('f-' + id);
function openEdit(id, plot) {
  editing = id ? state.rows.find(r => r.id === id) : null;
  if (id && !editing) return;
  const r = editing || { plot, paid: true, amount: 5000 };
  $('e-title').textContent = editing ? `تعديل: ${editing.name || ''}` : `إضافة مالك${plot ? ' — فيلا ' + toAr(plot) : ''}`;
  F('plot').value = r.plot ?? ''; F('unit').value = r.unit || ''; F('name').value = r.name || '';
  F('phone').value = r.phone || ''; F('amount').value = r.amount ?? '';
  F('paid').value = r.paid === true ? 'true' : r.paid === false ? 'false' : 'null';
  F('date').value = r.date || ''; F('union').checked = !!r.union; F('notes').value = r.notes || '';
  F('serial').value = r.serial ?? ''; F('check').checked = !!(r.check && r.check.length);
  $('e-del').hidden = !editing; $('e-del').classList.remove('armed'); $('e-del').textContent = 'حذف';
  $('e-warn').textContent = ''; $('e-warn').dataset.sig = '';
  $('e-edit').showModal();
  if (!editing) F('name').focus();
}
function afterChange(text, plot) {
  $('e-edit').close(); setDirty(dirty + 1); rebuild(); redraw();
  // `selected` is the map script's global `let`, so it is not on window.
  const current = typeof selected === 'undefined' ? null : selected; // eslint-disable-line no-undef
  if (plot && plot !== current && typeof window.select === 'function') window.select(plot, true);
  msg(text, 'info');
}
function onSubmit(e) {
  e.preventDefault();
  const name = F('name').value.trim();
  const plotRaw = toEn(F('plot').value).trim(), plot = plotRaw ? Number(plotRaw) : null;
  const errs = [];
  if (!name) errs.push('الاسم مطلوب.');
  if (plot !== null && !(Number.isInteger(plot) && plot >= 1 && plot <= 337)) errs.push('رقم الفيلا يجب أن يكون من ١ إلى ٣٣٧.');
  if (errs.length) { $('e-warn').textContent = errs.join(' '); return; }
  const phone = toEn(F('phone').value).replace(/[^\d+]/g, '');
  const amountRaw = toEn(F('amount').value).trim();
  const unit = F('unit').value.trim();
  // Soft warnings: shown once, the second click saves anyway.
  const warns = [];
  if (phone && !/^01[0125]\d{8}$/.test(phone)) warns.push('رقم الهاتف ليس ١١ رقمًا يبدأ بـ ٠١.');
  if (plot && !unit && state.rows.some(r => r !== editing && r.plot === plot && !r.unit)) warns.push(`الفيلا ${toAr(plot)} مسجّل عليها مالك آخر.`);
  const sig = warns.join('|');
  if (warns.length && $('e-warn').dataset.sig !== sig) { $('e-warn').textContent = warns.join(' ') + ' اضغط «حفظ التعديل» مرة أخرى للتأكيد.'; $('e-warn').dataset.sig = sig; return; }
  const r = editing || { id: 'a' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6) };
  const set = (k, v) => { if (v === '' || v === null || v === undefined || v === false) delete r[k]; else r[k] = v; };
  r.name = name; r.plot = plot;
  set('unit', unit); set('phone', phone);
  r.amount = amountRaw === '' ? null : Number(amountRaw);
  r.paid = F('paid').value === 'true' ? true : F('paid').value === 'false' ? false : null;
  set('date', F('date').value); set('union', F('union').checked); set('notes', F('notes').value.trim());
  const serial = toEn(F('serial').value).trim(); set('serial', serial ? Number(serial) : null);
  if (F('check').checked) { if (!(r.check && r.check.length)) r.check = ['manual']; } else delete r.check;
  r.updated = new Date().toISOString();
  if (!editing) state.rows.push(r);
  afterChange('تم التعديل على هذا الجهاز. اضغط «حفظ ونشر» ليراه الأعضاء.', plot);
}
function onDelete() {
  const b = $('e-del');
  if (!b.classList.contains('armed')) { b.classList.add('armed'); b.textContent = 'تأكيد الحذف'; return; }
  state.rows = state.rows.filter(r => r !== editing);
  afterChange('تم الحذف على هذا الجهاز. اضغط «حفظ ونشر» لتطبيقه.', null);
}

// ---------- save & publish (same rules as admin.html) ----------
async function save() {
  if (!token) { msg('أضف مفتاح GitHub من ⚙︎ أولًا.', 'bad'); openSettings(); return; }
  const btn = $('e-save'), label = $('e-label'); btn.disabled = true; label.textContent = 'جارٍ النشر…';
  try {
    // Refuse to overwrite edits made from another device since this page loaded.
    const remote = await ghGet('data/admin.json');
    const remoteState = await decryptBlob(remote.json, adminPass);
    if (remoteState.updatedAt !== state.updatedAt) {
      msg('تم تعديل البيانات من جهاز آخر بعد فتح هذه الصفحة. دوّن تعديلاتك، ثم أعد تحميل الصفحة وطبّقها من جديد.', 'bad', 0);
      return;
    }
    const next = { v: 1, memberCode: state.memberCode, rows: state.rows, updatedAt: new Date().toISOString() };
    const members = Object.assign(buildMembers(next.rows), { updatedAt: next.updatedAt });
    if (/01[0125]\d{8}/.test(JSON.stringify(members))) throw new Error('phone leak');
    const membersFile = await ghGet('data/members.json').catch(() => ({ sha: null }));
    await ghPut('data/admin.json', await encryptBlob(next, adminPass), remote.sha, 'Update owners (map edit mode)');
    await ghPut('data/members.json', await encryptBlob(members, next.memberCode), membersFile.sha, 'Update map data (map edit mode)');
    state.updatedAt = next.updatedAt;
    setDirty(0);
    msg('تم الحفظ والنشر. يراه الأعضاء خلال دقيقة أو دقيقتين.', 'ok');
  } catch (err) {
    console.error(err);
    msg(err.status === 401 || err.status === 403 ? 'مفتاح GitHub غير صالح أو بلا صلاحية كتابة. راجع ⚙︎.'
      : err.status === 409 ? 'حدث تعارض مع تعديل آخر. أعد تحميل الصفحة.'
      : err.message === 'phone leak' ? 'لم يُنشر شيء: يبدو أن رقم هاتف كُتب في الاسم أو الملاحظات أو الشقة. انقله إلى خانة الهاتف.'
      : 'تعذّر النشر. تأكد من الاتصال وحاول مرة أخرى.', 'bad', 0);
  } finally { label.textContent = 'حفظ ونشر'; btn.disabled = !dirty; }
}

// ---------- settings ----------
function openSettings() { $('s-token').value = token; $('e-set').showModal(); }

// ---------- public API used by the lock screen and the map ----------
window.EDIT = {
  init(s, pass) {
    state = s; adminPass = pass;
    rebuild();
    window.OWNERS = OWNERS; window.UNASSIGNED = UNASSIGNED;
  },
  mount() {
    const st = document.createElement('style'); st.textContent = CSS; document.head.appendChild(st);
    document.body.insertAdjacentHTML('beforeend', EDIT_HTML);
    const h1 = document.querySelector('.brand h1'); if (h1) h1.insertAdjacentHTML('beforeend', '<span class="edit-pill">وضع التعديل</span>');
    const sub = document.querySelector('.brand p'); if (sub) sub.textContent = 'اضغط على أي فيلا لتعديل بيانات مالكها أو إضافة مالك، ثم «حفظ ونشر»';
    $('theme').insertAdjacentHTML('beforebegin',
      '<button class="chip save" id="e-save" disabled><span id="e-label">حفظ ونشر</span><span class="n" id="e-n" hidden></span></button>' +
      '<button class="icon-btn" id="e-gear" title="إعدادات التعديل" aria-label="إعدادات التعديل">⚙︎</button>');
    $('e-save').addEventListener('click', save);
    $('e-gear').addEventListener('click', openSettings);
    $('e-form').addEventListener('submit', onSubmit);
    $('e-cancel').addEventListener('click', () => $('e-edit').close());
    $('e-del').addEventListener('click', onDelete);
    $('e-setform').addEventListener('submit', e => {
      e.preventDefault();
      token = $('s-token').value.trim();
      store.set('m88-gh-token', $('s-remember').checked && token ? token : null);
      $('e-set').close();
      msg(token ? 'تم حفظ المفتاح.' : 'بدون مفتاح GitHub يمكنك التعديل لكن لا يمكنك النشر.', token ? 'ok' : 'info');
    });
    $('e-exit').addEventListener('click', () => {
      if (dirty && !confirm('لديك تعديلات غير منشورة ستضيع. هل تريد الخروج؟')) return;
      store.set('m88-admin', null); dirty = 0; location.reload();
    });
    // Escape inside a dialog closes the dialog only, not the selected villa behind it.
    for (const d of document.querySelectorAll('.e-dlg')) d.addEventListener('keydown', e => { if (e.key === 'Escape') e.stopPropagation(); });
    $('panel').addEventListener('click', e => {
      const ed = e.target.closest('[data-edit]'); if (ed) { openEdit(ed.dataset.edit); return; }
      const ad = e.target.closest('[data-add]'); if (ad) openEdit(null, Number(ad.dataset.add));
    });
    window.addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });
    setDirty(0);
    redraw();
    if (!token) msg('للنشر تحتاج مفتاح GitHub مرة واحدة على هذا الجهاز: اضغط ⚙︎.', 'info', 0);
  },
};
})();
