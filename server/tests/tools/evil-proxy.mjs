// 試験専用の「悪意のある中継」（製品には含めない）。
// 端末 → 127.0.0.1:8765（この中継）→ 127.0.0.1:8766（本物のサーバ）
// 応答を書き換えて、端末アプリが自分で拒否できるかを確かめる（REQ-FOTA-C03, C20〜C23）。
//   mode: pass | foreign-ca | downgrade | wrong-device | oversize | tamper-ota
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeCert } from '../../lib/x509.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const PKI = path.join(ROOT, 'data', 'pki');
const mode = process.argv[2] || 'pass';
const LISTEN = Number(process.env.FOTA_PROXY_PORT || 8765); // 本物のサーバが 8765 を使っているときは別の番号で待ち、adb reverse で端末の 8765 をつなぐ
const UPSTREAM = 8766;
const ca = fs.readFileSync(path.join(PKI, 'ca.crt'));

let key = fs.readFileSync(path.join(PKI, 'server.key'));
let cert = fs.readFileSync(path.join(PKI, 'server.crt'));
if (mode === 'foreign-ca') {
  // 別の CA で発行した、名前（SAN）だけは正しい証明書
  const evilCa = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const leaf = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  cert = makeCert({ publicKey: leaf.publicKey, signingKey: evilCa.privateKey, subjectCN: '127.0.0.1', issuerCN: 'Evil CA', org: 'Evil', ca: false, san: ['127.0.0.1', 'localhost'], days: 30 });
  key = leaf.privateKey.export({ format: 'pem', type: 'pkcs8' });
}

https.createServer({ key, cert }, (req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const up = https.request({ host: '127.0.0.1', port: UPSTREAM, method: req.method, path: req.url, headers: { ...req.headers, host: `127.0.0.1:${UPSTREAM}` }, ca }, (ur) => {
      const out = [];
      ur.on('data', (c) => out.push(c));
      ur.on('end', () => {
        let body = Buffer.concat(out);
        const headers = { ...ur.headers };
        if (req.url === '/api/v1/check' && ur.statusCode === 200) {
          const j = JSON.parse(body);
          if (j.update) {
            if (mode === 'downgrade') j.release.postTimestamp = 1;
            if (mode === 'wrong-device') j.release.preDevice = ['other_device'];
            if (mode === 'oversize') j.release.size = 9 * 1024 ** 3;
          }
          body = Buffer.from(JSON.stringify(j));
        }
        if (req.url.startsWith('/api/v1/ota/') && mode === 'tamper-ota' && body.length > 600) {
          body[600] ^= 0xff; // payload の中の 1 バイトを書き換える
        }
        headers['content-length'] = body.length;
        res.writeHead(ur.statusCode, headers);
        res.end(body);
        console.log(`${mode}: ${req.method} ${req.url} -> ${ur.statusCode}`);
      });
    });
    up.on('error', () => { res.writeHead(502); res.end(); });
    up.end(Buffer.concat(chunks));
  });
}).listen(LISTEN, '127.0.0.1', () => console.log(`evil-proxy ${mode} listening`));
