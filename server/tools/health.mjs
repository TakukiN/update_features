// 稼働確認。同梱の CA でサーバ証明書を検証したうえで /health を呼ぶ。
//   node tools/health.mjs [port]   成功で終了コード 0
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DATA = process.env.FOTA_DATA_DIR || path.join(HERE, '..', 'data');
const port = Number(process.argv[2] || 8765);
const ca = fs.readFileSync(path.join(DATA, 'pki', 'ca.crt'));
https.get({ host: '127.0.0.1', port, path: '/health', ca, timeout: 3000 }, (res) => {
  process.exit(res.statusCode === 200 ? 0 : 1);
}).on('error', () => process.exit(1)).on('timeout', () => process.exit(1));
