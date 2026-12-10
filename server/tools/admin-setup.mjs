// 管理者のパスワードを設定する（初期パスワードは無い: REQ-FOTA-S20）
//
//   node tools/admin-setup.mjs                 対話で入力（画面に表示しない）
//   node tools/admin-setup.mjs --generate FILE 試験用に乱数のパスワードを作り、FILE にだけ書く
//
// パスワードを変えると、既存のセッションは次の再起動で無効になる。
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { hashPassword, checkPasswordPolicy } from '../lib/admin.mjs';
import { SecurityLog } from '../lib/seclog.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DATA = process.env.FOTA_DATA_DIR || path.join(HERE, '..', 'data');
fs.mkdirSync(DATA, { recursive: true });

async function ask(q) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  rl._writeToOutput = (s) => { if (s.startsWith(q)) process.stdout.write(s); };
  const a = await new Promise((r) => rl.question(q, r));
  rl.close();
  process.stdout.write('\n');
  return a;
}

let pw;
const gi = process.argv.indexOf('--generate');
if (gi > 0) {
  pw = crypto.randomBytes(18).toString('base64url');
  fs.writeFileSync(process.argv[gi + 1], pw + '\n', { mode: 0o600 });
} else {
  pw = await ask('新しい管理者パスワード（12 文字以上）: ');
  if ((await ask('もう一度: ')) !== pw) { console.error('一致しない'); process.exit(1); }
}
const bad = checkPasswordPolicy(pw);
if (bad) { console.error(`使えないパスワード: ${bad}`); process.exit(1); }
fs.writeFileSync(path.join(DATA, 'admin.json'), JSON.stringify(hashPassword(pw), null, 2), { mode: 0o600 });
new SecurityLog(path.join(DATA, 'security.log')).event('admin_password_set', { actor: 'cli' }, true);
console.log('管理者のパスワードを設定した');
