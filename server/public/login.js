'use strict';
const MSG = {
  401: 'パスワードが違います。大文字・小文字と入力の切り替えを確かめてください。',
  429: '失敗が続いたため、ログインを 15 分間止めています。時間をおいてからもう一度お試しください。',
  503: '管理者のパスワードが未設定です。サーバで node tools/admin-setup.mjs を実行してください。',
};
const msg = document.getElementById('msg');
const go = document.getElementById('go');
if (new URLSearchParams(location.search).has('expired')) {
  msg.textContent = 'ログインの有効期限が切れました。もう一度ログインしてください。';
  msg.className = 'msg info';
}
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  msg.className = 'msg info';
  msg.textContent = '確認しています…';
  go.disabled = true;
  let r;
  try {
    r = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: document.getElementById('pw').value }),
    });
  } catch {
    msg.className = 'msg bad';
    msg.textContent = 'サーバに接続できません。サーバが動いているか確かめてください。';
    go.disabled = false;
    return;
  }
  if (r.ok) { location.href = '/admin'; return; }
  msg.className = 'msg bad';
  msg.textContent = MSG[r.status] || `ログインできません（${r.status}）`;
  go.disabled = false;
  const pw = document.getElementById('pw');
  pw.select();
  pw.focus();
});
