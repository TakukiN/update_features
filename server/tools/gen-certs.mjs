// FOTA サーバ用の CA とサーバ証明書を作る（Node.js 標準機能のみ）。
//
//   node tools/gen-certs.mjs [--san 127.0.0.1,localhost] [--force]
//
// 出力（data/pki/）:
//   ca.key / ca.crt       端末に同梱して固定（ピン留め）する CA。ca.key は本来オフラインで保管する
//   server.key / server.crt
// さらに、端末アプリに同梱する CA を ../app/assets/fota-ca.pem へ書き出す。
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeCert, keyId } from '../lib/x509.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKI = path.join(process.env.FOTA_DATA_DIR || path.join(HERE, '..', 'data'), 'pki');
const APP_ASSET = path.join(HERE, '..', '..', 'app', 'assets', 'fota-ca.pem');

const args = process.argv.slice(2);
const san = (args.includes('--san') ? args[args.indexOf('--san') + 1] : '127.0.0.1,localhost').split(',');
const force = args.includes('--force');
const ORG = 'FOTA (TODO: manufacturer)';

fs.mkdirSync(PKI, { recursive: true });
const p = (f) => path.join(PKI, f);
const writeSecret = (f, data) => fs.writeFileSync(p(f), data, { mode: 0o600 });

let caKey, caCrt;
if (fs.existsSync(p('ca.key')) && !force) {
  caKey = crypto.createPrivateKey(fs.readFileSync(p('ca.key')));
  caCrt = fs.readFileSync(p('ca.crt'), 'utf8');
  console.log('既存の CA を使う（作り直すには --force。端末アプリも作り直しが必要）');
} else {
  const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  caKey = kp.privateKey;
  caCrt = makeCert({
    publicKey: kp.publicKey, signingKey: kp.privateKey, subjectCN: 'FOTA Root CA', issuerCN: 'FOTA Root CA',
    org: ORG, ca: true, days: 3650,
  });
  writeSecret('ca.key', caKey.export({ format: 'pem', type: 'pkcs8' }));
  fs.writeFileSync(p('ca.crt'), caCrt);
}

const caPub = crypto.createPublicKey(caKey);
const srv = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const srvCrt = makeCert({
  publicKey: srv.publicKey, signingKey: caKey, subjectCN: san[0], issuerCN: 'FOTA Root CA', org: ORG,
  ca: false, san, days: 397, issuerKeyId: keyId(caPub.export({ format: 'der', type: 'spki' })),
});
writeSecret('server.key', srv.privateKey.export({ format: 'pem', type: 'pkcs8' }));
fs.writeFileSync(p('server.crt'), srvCrt);

if (!args.includes('--no-app')) {
  fs.mkdirSync(path.dirname(APP_ASSET), { recursive: true });
  fs.writeFileSync(APP_ASSET, caCrt);
}

const leaf = new crypto.X509Certificate(srvCrt);
const ca = new crypto.X509Certificate(caCrt);
if (!leaf.verify(ca.publicKey)) throw new Error('サーバ証明書の署名を CA で検証できない');
console.log(`CA      : ${ca.subject.replace(/\n/g, ', ')}  SHA-256 ${ca.fingerprint256}`);
console.log(`server  : SAN ${leaf.subjectAltName}  期限 ${leaf.validTo}`);
console.log(`         SHA-256 ${leaf.fingerprint256}`);
console.log(`端末アプリ用の CA: ${APP_ASSET}`);
