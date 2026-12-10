'use strict';
// 管理コンソール。値は必ず textContent で入れる（HTML として解釈させない）

const $ = (s) => document.querySelector(s);
const PAGES = { dashboard: 'ダッシュボード', devices: '端末', releases: 'リリース', selftest: '自己試験', logs: 'セキュリティログ' };
const STATUS_JA = { pending: '承認待ち', approved: '承認済み', revoked: '取り消し' };
const UPD_JA = {
  DOWNLOADING: '取得中', APPLY_REQUESTED: '適用中', APPLIED: '再起動待ち', UPDATED: '更新済み', FAILED: '失敗',
  HASH_MISMATCH: '改ざんを検知', REJECTED: '拒否', ROLLED_BACK: '切り戻し', CANCELED: '利用者が中止',
};
const EVENT_JA = {
  admin_login_succeeded: '管理者ログイン', admin_login_failed: 'ログイン失敗', admin_lockout_started: 'ログインを一時停止',
  admin_login_blocked: 'ログインを拒否（停止中）', admin_logout: 'ログアウト', admin_unauthenticated: '未ログインのアクセス',
  csrf_rejected: '別サイトからの操作を拒否', device_enrolled: '端末の登録', device_approved: '端末を承認', device_revoked: '端末を取り消し',
  device_deleted: '端末を削除', device_bulk_approved: '端末を一括承認', device_bulk_revoked: '端末を一括取り消し', device_group_changed: 'グループを変更',
  device_auth_failed: '端末の署名が不正', device_not_approved: '未承認の端末からの要求', device_enroll_rejected: '端末の登録を拒否',
  device_update_failed: '端末の更新に失敗', ota_download: 'OTA の配信', release_enabled: '配信を開始', release_disabled: '配信を停止',
  release_rollout_changed: '配信の計画を変更', release_auto_halted: '配信を自動停止', release_resumed: '配信を再開',
  rate_limited: '要求が多すぎる', connection_limit: '接続数の上限', path_rejected: '不正なパス', method_rejected: '不正なメソッド',
  tls_handshake_failed: 'TLS の失敗', client_error: '不正な要求', internal_error: '内部エラー', server_started: 'サーバ起動',
  logging_enabled: 'ログの記録を開始', logging_disabled: 'ログの記録を停止', logs_cleared: 'ログを消去',
};
const ALERT = /failed|rejected|lockout|halted|blocked|limit|error|unauthenticated|not_approved/;

let state = null;
let route = 'dashboard';
let devQuery = { q: '', status: '', group: '', page: 1 };
let devPage = null;
const selected = new Set();
let lastSelfTest = null;
let offline = false;

// ---------------- 通信 ----------------

async function api(path, body) {
  let r;
  try {
    r = await fetch(path, body === undefined ? {} : {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
  } catch (e) {
    setOffline(true);
    throw e;
  }
  setOffline(false);
  if (r.status === 401) { location.href = '/login?expired=1'; throw new Error('unauthorized'); }
  if (!r.ok) {
    let reason = '';
    try { reason = (await r.json()).reason || ''; } catch { /* 本文なし */ }
    const e = new Error(`HTTP ${r.status}`);
    e.status = r.status; e.reason = reason;
    throw e;
  }
  return r.json();
}

function setOffline(on) {
  if (offline === on) return;
  offline = on;
  $('#offline').hidden = !on;
}

// ---------------- 小物 ----------------

function el(tag, text, cls, attrs) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  if (attrs) for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}
function btn(label, onClick, cls) {
  const b = el('button', label, cls);
  b.type = 'button';
  b.addEventListener('click', onClick);
  return b;
}
function row(tbody, cells) {
  const tr = document.createElement('tr');
  for (const c of cells) {
    const td = document.createElement('td');
    if (c instanceof Node) td.appendChild(c); else td.textContent = c ?? '';
    tr.appendChild(td);
  }
  tbody.appendChild(tr);
  return tr;
}
const fmt = (s) => (s ? new Date(s).toLocaleString('ja-JP', { dateStyle: 'short', timeStyle: 'short' }) : '-');
function ago(s) {
  if (!s) return '-';
  const d = (Date.now() - Date.parse(s)) / 1000;
  if (d < 60) return 'たった今';
  if (d < 3600) return `${Math.floor(d / 60)} 分前`;
  if (d < 86400) return `${Math.floor(d / 3600)} 時間前`;
  return `${Math.floor(d / 86400)} 日前`;
}
const pill = (text, tone) => el('span', text, `pill ${tone}`);
const short = (id) => `${id.slice(0, 8)}…${id.slice(-4)}`;
function size(n) {
  if (!n) return '-';
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

let toastTimer = null;
function toast(msg, bad) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = `toast${bad ? ' bad' : ''}`;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 4000);
}

/** 確認のダイアログ（UT-S14）。body は追加の入力欄 */
function ask(title, msg, okLabel, { danger = false, body = null } = {}) {
  return new Promise((resolve) => {
    const d = $('#dlg');
    $('#dlgTitle').textContent = title;
    $('#dlgMsg').textContent = msg;
    const b = $('#dlgBody');
    b.replaceChildren();
    if (body) b.appendChild(body);
    const ok = $('#dlgOk');
    ok.textContent = okLabel;
    ok.className = danger ? 'danger-solid' : '';
    d.returnValue = '';
    d.addEventListener('close', () => resolve(d.returnValue === 'ok'), { once: true });
    d.showModal();
    (body && body.querySelector('input,select')) ? body.querySelector('input,select').focus() : ok.focus();
  });
}

async function act(path, body, okMsg) {
  try {
    const r = await api(path, body);
    if (okMsg) toast(okMsg);
    await refresh();
    return r;
  } catch (e) {
    if (e.message !== 'unauthorized') toast(explain(e), true);
    return null;
  }
}

function explain(e) {
  const R = {
    bad_percent: '割合は 0〜100 の整数で入れてください。', bad_groups: 'グループ名は 32 文字以内の文字・数字で入れてください。',
    sha256_mismatch: 'SHA-256 が製造者の公表値と一致しません。媒体のファイルが壊れているか、別のファイルです。取り込みを中止しました。',
    sha256_required: '製造者が公表した SHA-256（64 桁）を入れてください。', id_exists: '同じ ID のリリースがすでにあります。',
    invalid_id: 'ID は英数字と . _ - の 64 文字以内で入れてください。', title_required: '題名を入れてください。',
    import_in_progress: 'ほかの取り込みが進行中です。終わるか中止してからやり直してください。', insufficient_storage: 'サーバの空き容量が足りません。',
    size_out_of_range: 'ファイルの大きさが上限（8 GiB）を超えています。', not_ab_ota: 'A/B の OTA ではありません。', payload_missing: 'payload.bin がありません。',
    bad_threshold: 'しきい値は 1〜100 の整数で入れてください。', bad_min_samples: '最小件数は 1 以上の整数で入れてください。',
  };
  if (R[e.reason]) return R[e.reason];
  if (e.status === 409) return `検査に通っていないため配信できません（${e.reason}）。OTA ファイルを確かめてください。`;
  if (e.status === 403) return '操作を拒否しました。ページを読み込み直してください。';
  if (!e.status) return 'サーバに接続できません。';
  return `操作に失敗しました（${e.message}）`;
}

// ---------------- 画面の切り替え ----------------

function go() {
  route = (location.hash || '#dashboard').slice(1);
  if (!PAGES[route]) route = 'dashboard';
  for (const k of Object.keys(PAGES)) $(`#p-${k}`).hidden = k !== route;
  for (const a of document.querySelectorAll('nav a')) a.classList.toggle('on', a.dataset.page === route);
  $('#title').textContent = PAGES[route];
  document.title = `${PAGES[route]} - FOTA 管理コンソール`;
  render();
  if (route === 'devices') loadDevices();
  if (route === 'logs') loadLogs();
}

async function refresh() {
  try {
    state = await api('/api/admin/state');
  } catch {
    return;
  }
  $('#ver').textContent = `サーバ 版 ${state.version}`;
  $('#updated').textContent = `更新 ${new Date().toLocaleTimeString('ja-JP', { timeStyle: 'short' })}`;
  const pb = $('#pendingBadge');
  pb.hidden = !state.summary.pending;
  pb.textContent = state.summary.pending;
  pb.title = `承認待ち ${state.summary.pending} 台`;
  const fg = $('#fGroup');
  const cur = fg.value;
  while (fg.options.length > 2) fg.remove(2);
  for (const g of state.summary.groups) fg.add(new Option(g, g));
  fg.value = cur;
  render();
  if (route === 'devices') loadDevices();
  if (route === 'logs') loadLogs();
}

function render() {
  if (!state) return;
  if (route === 'dashboard') renderDashboard();
  if (route === 'releases') renderReleases();
}

// ---------------- ダッシュボード ----------------

function kpi(label, value, sub, tone, href) {
  const a = el('a', null, `kpi ${tone || ''}`, { href: href || '#' });
  a.appendChild(el('div', label, 'kl'));
  a.appendChild(el('div', value, 'kv'));
  if (sub) a.appendChild(el('div', sub, 'ks'));
  return a;
}

function progressBar(stats, targets) {
  const wrap = el('div', null, 'bar');
  const total = Math.max(targets, stats.total, 1);
  for (const [n, cls] of [[stats.done, 'ok'], [stats.active, 'act'], [stats.failed, 'ng']]) {
    const s = el('span', null, cls);
    s.style.width = `${(n * 100) / total}%`;
    wrap.appendChild(s);
  }
  wrap.setAttribute('role', 'img');
  wrap.setAttribute('aria-label', `成功 ${stats.done}、進行中 ${stats.active}、失敗 ${stats.failed}、対象 ${targets}`);
  return wrap;
}

function renderDashboard() {
  const s = state.summary;
  const k = $('#kpis');
  k.replaceChildren(
    kpi('登録端末', s.devices, `承認済み ${s.approved}`, '', '#devices'),
    kpi('承認待ち', s.pending, s.pending ? '確認して承認してください' : 'なし', s.pending ? 'warn' : '', '#devices'),
    kpi('24 時間以内に確認', s.seenToday, `承認済みの ${s.approved ? Math.round((s.seenToday * 100) / s.approved) : 0}%`, '', '#devices'),
    kpi('更新に失敗', s.failing, s.failing ? '原因を確認してください' : 'なし', s.failing ? 'bad' : 'good', '#devices'),
  );
  const box = $('#dashReleases');
  box.replaceChildren();
  const live = state.releases.filter((r) => r.enabled);
  if (!live.length) box.appendChild(el('p', '配信中のリリースはありません。', 'empty'));
  for (const r of live) {
    const d = el('div', null, 'drel');
    const h = el('div', null, 'drel-h');
    h.appendChild(el('b', r.title));
    h.appendChild(r.plan.halted ? pill('自動停止', 'bad') : pill(`${r.plan.percent}% に配信`, 'info'));
    d.appendChild(h);
    d.appendChild(progressBar(r.stats, r.targets));
    d.appendChild(el('div', `成功 ${r.stats.done} ・ 進行中 ${r.stats.active} ・ 失敗 ${r.stats.failed} ・ 対象 ${r.targets} 台`, 'mut'));
    if (r.plan.halted) d.appendChild(el('div', r.plan.haltReason, 'err'));
    box.appendChild(d);
  }
  const al = $('#alerts');
  al.replaceChildren();
  if (!state.recentAlerts.length) al.appendChild(el('li', '警告はありません。', 'empty'));
  for (const l of state.recentAlerts) {
    const li = el('li');
    li.appendChild(el('span', EVENT_JA[l.type] || l.type, 'at'));
    li.appendChild(el('span', ago(l.ts), 'mut'));
    al.appendChild(li);
  }
}

// ---------------- 端末 ----------------

async function loadDevices() {
  const p = new URLSearchParams(Object.entries(devQuery).filter(([, v]) => v !== '' && v !== undefined));
  try {
    devPage = await api(`/api/admin/devices?${p}`);
  } catch {
    return;
  }
  renderDevices();
}

function renderDevices() {
  const t = $('#devices tbody');
  t.replaceChildren();
  const { devices, total, page, size: n } = devPage;
  $('#devCount').textContent = `${total} 台`;
  for (const d of devices) {
    const ck = el('input', null, null, { type: 'checkbox', 'aria-label': `端末 ${short(d.id)} を選択` });
    ck.checked = selected.has(d.id);
    ck.addEventListener('change', () => { ck.checked ? selected.add(d.id) : selected.delete(d.id); syncBulk(); });
    const idc = el('code', short(d.id), null, { title: d.id });
    const st = pill(STATUS_JA[d.status] || d.status, d.status === 'approved' ? 'good' : d.status === 'pending' ? 'warn' : 'bad');
    const upd = d.lastStatus ? pill(UPD_JA[d.lastStatus] || d.lastStatus, /FAIL|REJECT|MISMATCH|ROLLED/.test(d.lastStatus) ? 'bad' : d.lastStatus === 'UPDATED' ? 'good' : 'info') : el('span', '-', 'mut');
    if (d.lastError) upd.title = d.lastError;
    const ops = el('span', null, 'ops');
    if (d.status !== 'approved') ops.appendChild(btn('承認', () => approveOne(d), 'sm'));
    const more = btn('…', (e) => menu(e.currentTarget, d), 'sm ghost');
    more.setAttribute('aria-label', `端末 ${short(d.id)} のその他の操作`);
    ops.appendChild(more);
    const tr = row(t, [ck, idc, st, d.group || '-', d.model || '-', el('span', ago(d.lastCheck), null, { title: fmt(d.lastCheck) }), upd, d.lastSelfTestSummary || '-', ops]);
    if (d.status === 'pending') tr.className = 'hl';
  }
  if (!devices.length) {
    const tr = row(t, ['']);
    tr.firstChild.colSpan = 9;
    tr.firstChild.className = 'empty';
    tr.firstChild.textContent = total === 0 && !devQuery.q && !devQuery.status && !devQuery.group ? 'まだ端末がありません。端末でアプリを開くと、ここに承認待ちとして出ます。' : '条件に合う端末はありません。';
  }
  const pages = Math.max(1, Math.ceil(total / n));
  $('#pageInfo').textContent = `${page} / ${pages} ページ`;
  $('#prev').disabled = page <= 1;
  $('#next').disabled = page >= pages;
  $('#all').checked = devices.length > 0 && devices.every((d) => selected.has(d.id));
  syncBulk();
}

function syncBulk() {
  $('#bulk').hidden = selected.size === 0;
  $('#selCount').textContent = `${selected.size} 台を選択中`;
}

async function approveOne(d) {
  const ok = await ask('端末を承認しますか？', `端末 ID ${d.id} が、端末の画面の ID と同じことを確かめてください。`, '承認する');
  if (ok) act(`/api/admin/devices/${d.id}/approve`, {}, '承認しました');
}

function menu(anchor, d) {
  document.querySelectorAll('.menu').forEach((m) => m.remove());
  const m = el('div', null, 'menu', { role: 'menu' });
  const item = (label, fn, cls) => { const b = btn(label, () => { m.remove(); fn(); }, cls); b.setAttribute('role', 'menuitem'); m.appendChild(b); };
  item('端末 ID をコピー', async () => { await navigator.clipboard.writeText(d.id); toast('コピーしました'); });
  item('グループを設定', () => setGroup([d.id], d.group));
  if (d.status !== 'revoked') item('取り消し', async () => {
    if (await ask('端末を取り消しますか？', 'この端末には更新が配られなくなり、もう一度登録もできなくなります。', '取り消す', { danger: true })) act(`/api/admin/devices/${d.id}/revoke`, {}, '取り消しました');
  }, 'danger-text');
  item('削除', async () => {
    if (await ask('端末の登録を削除しますか？', '削除した端末は、次に確認したとき「承認待ち」として登録し直されます。元に戻せません。', '削除する', { danger: true })) act(`/api/admin/devices/${d.id}/delete`, {}, '削除しました');
  }, 'danger-text');
  const r = anchor.getBoundingClientRect();
  m.style.top = `${r.bottom + window.scrollY + 4}px`;
  m.style.left = `${r.right + window.scrollX - 200}px`;
  document.body.appendChild(m);
  m.querySelector('button').focus();
  setTimeout(() => document.addEventListener('click', () => m.remove(), { once: true }), 0);
}

async function setGroup(ids, current) {
  const body = el('div');
  const inp = el('input', null, null, { type: 'text', maxlength: '32', list: 'groupList', 'aria-label': 'グループ名', placeholder: '例: 検証用' });
  inp.value = current || '';
  const dl = el('datalist', null, null, { id: 'groupList' });
  for (const g of state.summary.groups) dl.appendChild(el('option', null, null, { value: g }));
  body.append(inp, dl);
  if (!(await ask('グループを設定', `${ids.length} 台の端末のグループを設定します。空にするとグループから外します。`, '設定する', { body }))) return;
  const r = await act('/api/admin/devices/bulk', { ids, action: 'group', group: inp.value.trim() }, 'グループを設定しました');
  if (r) { selected.clear(); syncBulk(); }
}

// ---------------- リリース ----------------

function renderReleases() {
  const box = $('#relList');
  box.replaceChildren();
  if (!state.releases.length) box.appendChild(el('p', 'リリースはありません。上の「OTA を取り込む」から追加してください。', 'empty'));
  for (const r of state.releases) {
    const c = el('div', null, 'card rel');
    const h = el('div', null, 'rel-h');
    const t = el('div');
    t.appendChild(el('h2', r.title));
    const meta = el('div', null, 'pills');
    meta.appendChild(pill(r.type === 'security' ? 'セキュリティ' : '機能', r.type === 'security' ? 'warn' : 'info'));
    meta.appendChild(r.valid ? pill('検査 OK', 'good') : pill(`検査 NG: ${r.problem}`, 'bad'));
    meta.appendChild(!r.enabled ? pill('停止中', 'mute') : r.plan.halted ? pill('自動停止', 'bad') : pill('配信中', 'good'));
    t.appendChild(meta);
    h.appendChild(t);
    const acts = el('div', null, 'ops');
    if (r.enabled) {
      acts.appendChild(btn('配信を止める', async () => {
        if (await ask('配信を止めますか？', 'これから確認する端末には配られなくなります。取得中・適用中の端末はそのまま続きます。', '止める', { danger: true })) act(`/api/admin/releases/${encodeURIComponent(r.id)}/disable`, {}, '配信を止めました');
      }, 'danger'));
    } else {
      const b = btn('配信を開始', async () => {
        if (await ask('配信を開始しますか？', `対象の ${r.targets} 台（配信の割合 ${r.plan.percent}%）に配ります。`, '開始する')) act(`/api/admin/releases/${encodeURIComponent(r.id)}/enable`, {}, '配信を開始しました');
      });
      if (!r.valid) { b.disabled = true; b.title = '検査に通っていないため配信できません'; }
      acts.appendChild(b);
    }
    h.appendChild(acts);
    c.appendChild(h);

    if (r.plan.halted) {
      const ban = el('div', null, 'banner bad inline');
      ban.appendChild(el('b', '失敗が増えたため、配信を自動で止めました。'));
      ban.appendChild(el('div', `${r.plan.haltReason}（${fmt(r.plan.haltedAt)}）`));
      ban.appendChild(btn('原因を直したので再開する', async () => {
        if (await ask('配信を再開しますか？', 'これまでの失敗の記録を数えなおし、配信を再開します。', '再開する')) act(`/api/admin/releases/${encodeURIComponent(r.id)}/resume`, {}, '配信を再開しました');
      }, 'ghost'));
      c.appendChild(ban);
    }

    c.appendChild(progressBar(r.stats, r.targets));
    c.appendChild(el('div', `成功 ${r.stats.done} ・ 進行中 ${r.stats.active} ・ 失敗 ${r.stats.failed} ・ 対象 ${r.targets} 台`, 'mut'));

    // 配信の計画
    const f = el('form', null, 'plan');
    const pct = el('input', null, null, { type: 'range', min: '0', max: '100', step: '5', 'aria-label': '配信の割合' });
    pct.value = r.plan.percent;
    const pctOut = el('output', `${r.plan.percent}%`);
    pct.addEventListener('input', () => { pctOut.textContent = `${pct.value}%`; });
    const grp = el('input', null, null, { type: 'text', placeholder: 'すべての端末', 'aria-label': '対象グループ（カンマ区切り）', maxlength: '200' });
    grp.value = r.plan.groups.join(', ');
    const thr = el('input', null, null, { type: 'number', min: '1', max: '100', 'aria-label': '自動停止のしきい値（%）' });
    thr.value = r.plan.failThreshold;
    const min = el('input', null, null, { type: 'number', min: '1', max: '10000', 'aria-label': '判断に必要な最小件数' });
    min.value = r.plan.minSamples;
    const field = (label, ...nodes) => { const l = el('label', null, 'field'); l.appendChild(el('span', label)); const w = el('span', null, 'fw'); w.append(...nodes); l.appendChild(w); return l; };
    f.append(
      field('配信の割合', pct, pctOut),
      field('対象グループ', grp),
      field('自動停止のしきい値', thr, el('span', '% 以上の失敗', 'mut')),
      field('判断に必要な件数', min, el('span', '件以上の結果', 'mut')),
    );
    const save = el('button', '計画を保存');
    save.type = 'submit';
    f.appendChild(save);
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const percent = Number(pct.value);
      if (percent === 100 && r.plan.percent < 100 && r.enabled) {
        if (!(await ask('全台に広げますか？', 'すべての対象端末に配ります。少ない割合で問題が出ていないことを確かめてから広げてください。', '全台に広げる'))) return;
      }
      act(`/api/admin/releases/${encodeURIComponent(r.id)}/rollout`, {
        percent, groups: grp.value.split(',').map((x) => x.trim()).filter(Boolean), failThreshold: Number(thr.value), minSamples: Number(min.value),
      }, '配信の計画を保存しました');
    });
    c.appendChild(f);

    const det = el('details');
    det.appendChild(el('summary', '詳しい情報'));
    const dl = el('dl', null, 'kvs');
    for (const [k, v] of [['ID', r.id], ['深刻度', r.severity || '-'], ['CVE', (r.cves || []).join(', ') || '-'], ['対象機種', (r.preDevice || []).join(', ') || '-'],
      ['ビルド日時', r.postTimestamp ? new Date(r.postTimestamp * 1000).toLocaleString('ja-JP') : '-'], ['大きさ', size(r.size)], ['SHA-256', r.sha256 || '-']]) {
      dl.appendChild(el('dt', k));
      dl.appendChild(el('dd', v));
    }
    det.appendChild(dl);
    c.appendChild(det);
    box.appendChild(c);
  }
}

// ---------------- ログ ----------------

async function loadLogs() {
  let logs;
  try { ({ logs } = await api('/api/admin/logs')); } catch { return; }
  $('#logging').checked = state ? state.logging : true;
  const ft = $('#fType');
  const types = [...new Set(logs.map((l) => l.type))].sort();
  const cur = ft.value;
  while (ft.options.length > 2) ft.remove(2);
  for (const t of types) ft.add(new Option(EVENT_JA[t] ? `${EVENT_JA[t]}（${t}）` : t, t));
  ft.value = types.includes(cur) || cur === '!' ? cur : '';
  const t = $('#logs tbody');
  t.replaceChildren();
  const f = ft.value;
  const shown = logs.filter((l) => !f || (f === '!' ? ALERT.test(l.type) : l.type === f));
  for (const l of shown) {
    const { ts, type, ...rest } = l;
    const ev = pill(EVENT_JA[type] || type, ALERT.test(type) ? 'bad' : 'mute');
    ev.title = type;
    row(t, [fmt(ts), ev, Object.entries(rest).filter(([, v]) => v !== undefined).map(([k, v]) => `${k}=${v}`).join('  ')]);
  }
  if (!shown.length) { const tr = row(t, ['記録はありません。']); tr.firstChild.colSpan = 3; tr.firstChild.className = 'empty'; }
}

// ---------------- 操作のつなぎこみ ----------------

window.addEventListener('hashchange', go);
let qTimer = null;
$('#q').addEventListener('input', () => { clearTimeout(qTimer); qTimer = setTimeout(() => { devQuery = { ...devQuery, q: $('#q').value.trim(), page: 1 }; loadDevices(); }, 250); });
$('#fStatus').addEventListener('change', () => { devQuery = { ...devQuery, status: $('#fStatus').value, page: 1 }; loadDevices(); });
$('#fGroup').addEventListener('change', () => { devQuery = { ...devQuery, group: $('#fGroup').value, page: 1 }; loadDevices(); });
$('#prev').addEventListener('click', () => { devQuery.page--; loadDevices(); });
$('#next').addEventListener('click', () => { devQuery.page++; loadDevices(); });
$('#all').addEventListener('change', (e) => { for (const d of devPage.devices) e.target.checked ? selected.add(d.id) : selected.delete(d.id); renderDevices(); });
$('#bClear').addEventListener('click', () => { selected.clear(); renderDevices(); });
$('#bApprove').addEventListener('click', async () => {
  if (!(await ask(`${selected.size} 台を承認しますか？`, '承認した端末には更新が配られます。端末 ID を確かめてから承認してください。', `${selected.size} 台を承認`))) return;
  const r = await act('/api/admin/devices/bulk', { ids: [...selected], action: 'approve' });
  if (r) { toast(`${r.count} 台を承認しました`); selected.clear(); loadDevices(); }
});
$('#bRevoke').addEventListener('click', async () => {
  if (!(await ask(`${selected.size} 台を取り消しますか？`, '取り消した端末には更新が配られなくなり、もう一度登録もできなくなります。', `${selected.size} 台を取り消す`, { danger: true }))) return;
  const r = await act('/api/admin/devices/bulk', { ids: [...selected], action: 'revoke' });
  if (r) { toast(`${r.count} 台を取り消しました`); selected.clear(); loadDevices(); }
});
$('#bGroup').addEventListener('click', () => setGroup([...selected], ''));
$('#fType').addEventListener('change', loadLogs);
$('#logging').addEventListener('change', async (e) => {
  const on = e.target.checked;
  if (!on && !(await ask('ログの記録を止めますか？', '不正の兆候を後から調べられなくなります。止めた操作そのものは記録されます。', '止める', { danger: true }))) { e.target.checked = true; return; }
  act('/api/admin/logging', { enabled: on }, on ? '記録を始めました' : '記録を止めました');
});
$('#clearlogs').addEventListener('click', async () => {
  if (await ask('セキュリティログを消しますか？', '消したログは元に戻せません。消した操作は記録されます。', '消す', { danger: true })) act('/api/admin/logs/clear', {}, 'ログを消しました');
});
$('#runst').addEventListener('click', async () => {
  $('#runst').disabled = true;
  try { lastSelfTest = await api('/api/admin/selftest'); } catch { $('#runst').disabled = false; return; }
  $('#runst').disabled = false;
  $('#savest').disabled = false;
  const t = $('#selftest tbody');
  t.replaceChildren();
  const tone = { PASS: 'good', FAIL: 'bad', WARN: 'warn', INFO: 'mute' };
  const ja = { PASS: '合格', FAIL: '不合格', WARN: '警告', INFO: '情報' };
  for (const i of lastSelfTest.items) row(t, [pill(ja[i.status], tone[i.status]), el('code', i.req), i.title, i.detail]);
  const s = lastSelfTest.summary;
  $('#stSummary').textContent = `合格 ${s.PASS} ・ 不合格 ${s.FAIL} ・ 警告 ${s.WARN} ・ 情報 ${s.INFO}（${fmt(lastSelfTest.at)}）`;
});
$('#savest').addEventListener('click', () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(lastSelfTest, null, 2)], { type: 'application/json' }));
  a.download = `fota-server-selftest-${lastSelfTest.at.replace(/[:.]/g, '-')}.json`;
  a.click();
});
$('#logout').addEventListener('click', async () => { try { await api('/api/admin/logout', {}); } catch { /* そのまま移る */ } location.href = '/login'; });

// ---------------- OTA の取り込み（構築要件 C3） ----------------

let impToken = null;
let impStop = false;

function impField(label, input) {
  const f = el('label', null, 'field');
  f.append(label, input);
  return f;
}

$('#impOpen').addEventListener('click', async () => {
  const body = el('div', null, 'imp-form');
  const file = el('input', null, null, { type: 'file', accept: '.zip,application/zip' });
  const id = el('input', null, null, { type: 'text', maxlength: '64', placeholder: '例: sec-2026-12', pattern: '[A-Za-z0-9._-]{1,64}' });
  const sha = el('input', null, null, { type: 'text', maxlength: '64', placeholder: '64 桁の 16 進数', spellcheck: 'false' });
  const type = el('select');
  for (const [v, t] of [['security', 'セキュリティ更新'], ['feature', '機能更新']]) type.appendChild(el('option', t, null, { value: v }));
  const sev = el('select');
  for (const [v, t] of [['', '（なし）'], ['critical', '緊急'], ['high', '高'], ['medium', '中'], ['low', '低']]) sev.appendChild(el('option', t, null, { value: v }));
  const title = el('input', null, null, { type: 'text', maxlength: '120' });
  const notes = el('textarea', null, null, { rows: '3', maxlength: '2000' });
  const titleEn = el('input', null, null, { type: 'text', maxlength: '120' });
  const notesEn = el('textarea', null, null, { rows: '2', maxlength: '2000' });
  const cves = el('input', null, null, { type: 'text', placeholder: 'CVE-2026-0001, CVE-2026-0002' });
  file.addEventListener('change', () => { if (!id.value && file.files[0]) id.value = file.files[0].name.replace(/\.zip$/i, '').replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 64); });
  body.append(impField('OTA ファイル（zip）', file), impField('リリース ID', id), impField('製造者が公表した SHA-256', sha),
    impField('種類', type), impField('深刻度', sev), impField('題名（日本語）', title), impField('説明（日本語）', notes),
    impField('題名（英語・任意）', titleEn), impField('説明（英語・任意）', notesEn), impField('CVE（任意）', cves));
  if (!(await ask('OTA を取り込む', '取り込んだリリースは「停止中」で登録されます。配信は内容を確かめてから開始してください。', '取り込む', { body }))) return;
  const f = file.files[0];
  if (!f) return toast('ファイルを選んでください。', true);
  let st;
  try {
    st = await api('/api/admin/import/start', {
      id: id.value.trim(), size: f.size, sha256: sha.value.trim().toLowerCase(), type: type.value, severity: sev.value || null,
      title: title.value, notes: notes.value, titleEn: titleEn.value, notesEn: notesEn.value, cves: cves.value,
    });
  } catch (e) { if (e.message !== 'unauthorized') toast(explain(e), true); return; }
  impToken = st.token; impStop = false;
  await upload(f, st);
});

async function upload(f, st) {
  const { chunkMax } = await api('/api/admin/import');
  $('#impProg').hidden = false;
  $('#impOpen').disabled = true;
  let off = st.received;
  const t0 = Date.now();
  try {
    while (off < f.size && !impStop) {
      const end = Math.min(off + chunkMax, f.size);
      const r = await fetch(`/api/admin/import/${impToken}?offset=${off}`, { method: 'PUT', headers: { 'content-type': 'application/octet-stream' }, body: f.slice(off, end) });
      if (r.status === 401) { location.href = '/login?expired=1'; return; }
      const j = await r.json();
      if (r.status === 409 && j.reason === 'offset_mismatch' && Number.isSafeInteger(j.received)) { off = j.received; continue; } // 続きから
      if (!r.ok) { const e = new Error(`HTTP ${r.status}`); e.status = r.status; e.reason = j.reason; throw e; }
      off = j.received;
      const pct = Math.floor((off / f.size) * 100);
      const rate = off / Math.max(1, (Date.now() - t0) / 1000);
      $('#impBar').style.width = `${pct}%`;
      $('#impMsg').textContent = `送信中 ${pct}%（${size(off)} / ${size(f.size)}、残り約 ${Math.ceil((f.size - off) / rate / 60)} 分）`;
    }
    if (impStop) return;
    $('#impMsg').textContent = 'SHA-256 の照合と OTA の検査をしています…（数分かかることがあります）';
    $('#impCancel').disabled = true;
    const r = await api(`/api/admin/import/${impToken}/finish`, {});
    toast(`「${r.release.id}」を取り込みました。内容を確かめてから配信を開始してください。`);
    await refresh();
  } catch (e) {
    if (e.message !== 'unauthorized') toast(explain(e), true);
  } finally {
    impToken = null;
    $('#impProg').hidden = true; $('#impOpen').disabled = false; $('#impCancel').disabled = false; $('#impBar').style.width = '0';
  }
}

$('#impCancel').addEventListener('click', async () => {
  if (!impToken) return;
  impStop = true;
  try { await api(`/api/admin/import/${impToken}/cancel`, {}); toast('取り込みを中止しました'); } catch (e) { toast(explain(e), true); }
});

go();
refresh();
setInterval(refresh, 10000);
