// 攻撃シナリオ試験（REQ-FOTA-V03、Annex VII 6）
//   node --test tests/        （server/ で実行）
// 一時ディレクトリに試験用のサーバを 2 つ立てる:
//   A: レート制限をゆるめたもの（機能とアクセス制御の試験）
//   B: 製品と同じ設定（レート制限・接続数・ロックアウトの試験）
// 環境変数 FOTA_SERVER_EXE に Windows 版の exe（server-win\bin\FotaServer.exe）を指定すると、同じ試験を Windows 版に流す。
// 結果は ../docs/test-records/server-attack-<日時>.json に残す（技術文書の証拠）。
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'fota-test-'));
const DATA = path.join(TMP, 'data');
const RECORDS = [];
const DEVICE = 'testdev';
const POST_TS = 1900000000; // 2030 年
let CA;
const servers = {};
const EXE = process.env.FOTA_SERVER_EXE || '';

function record(id, req, title, ok, detail) {
  RECORDS.push({ id, req, title, result: ok ? 'PASS' : 'FAIL', detail });
}

async function startServer(name, port, limits) {
  const cfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
  cfg.port = port;
  if (limits) Object.assign(cfg.limits, limits);
  const cfgFile = path.join(TMP, `config-${name}.json`);
  fs.writeFileSync(cfgFile, JSON.stringify(cfg));
  const dataDir = path.join(TMP, `data-${name}`);
  fs.cpSync(DATA, dataDir, { recursive: true });
  const env = { ...process.env, FOTA_DATA_DIR: dataDir, FOTA_CONFIG: cfgFile, FOTA_RELEASES: path.join(TMP, 'releases.json') };
  const child = EXE
    ? spawn(EXE, [], { env: { ...env, FOTA_HOME: path.join(path.dirname(EXE), '..') }, stdio: ['ignore', 'pipe', 'pipe'] })
    : spawn(process.execPath, [path.join(ROOT, 'server.mjs')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let err = '';
  child.stderr.on('data', (d) => { err += d; });
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => { if (String(d).includes('listening')) resolve(); });
    child.on('exit', () => reject(new Error(`server ${name} exited: ${err}`)));
  });
  servers[name] = { child, port, dataDir };
}

before(async () => {
  fs.mkdirSync(DATA, { recursive: true });
  const env = { ...process.env, FOTA_DATA_DIR: DATA };
  execFileSync(process.execPath, [path.join(ROOT, 'tools', 'gen-certs.mjs'), '--no-app'], { env });
  execFileSync(process.execPath, [path.join(ROOT, 'tools', 'admin-setup.mjs'), '--generate', path.join(TMP, 'pw.txt')], { env });
  CA = fs.readFileSync(path.join(DATA, 'pki', 'ca.crt'));
  fs.mkdirSync(path.join(TMP, 'releases'));
  execFileSync(process.execPath, [path.join(ROOT, 'tools', 'make-dummy-ota.mjs'), path.join(TMP, 'releases', 'ota.zip'), '--device', DEVICE, '--timestamp', String(POST_TS)]);
  execFileSync(process.execPath, [path.join(ROOT, 'tools', 'make-dummy-ota.mjs'), path.join(TMP, 'releases', 'ota-re.zip'), '--device', DEVICE, '--timestamp', String(POST_TS + 500)]);
  fs.writeFileSync(path.join(TMP, 'releases.json'), JSON.stringify({ releases: [
    { id: 'sec-1', title: 'test', type: 'security', cves: ['CVE-TEST'], file: 'ota.zip', enabled: true },
    { id: 're-1', title: 'reinstall', type: 'feature', file: 'ota-re.zip', enabled: false, reinstall: true },
  ] }));
  await startServer('A', 18765, { ratePerSec: 10000, burst: 10000, maxConnectionsPerIp: 1000 });
  await startServer('B', 18766, null);
});

after(() => {
  for (const s of Object.values(servers)) s.child.kill();
  const dir = path.join(ROOT, '..', 'docs', 'test-records');
  fs.mkdirSync(dir, { recursive: true });
  const at = new Date().toISOString();
  const summary = { PASS: RECORDS.filter((r) => r.result === 'PASS').length, FAIL: RECORDS.filter((r) => r.result === 'FAIL').length };
  fs.writeFileSync(path.join(dir, `server-attack-${EXE ? 'win-' : ''}${at.replace(/[:.]/g, '-')}.json`),
    JSON.stringify({ product: EXE ? 'fota-server-windows' : 'fota-server', version: EXE ? '3.0.0' : '2.0.0', at, node: process.versions.node, summary, results: RECORDS }, null, 2));
  fs.rmSync(TMP, { recursive: true, force: true });
});

// ---------- 道具 ----------

function req(name, { method = 'GET', path: p = '/', headers = {}, body, raw = false } = {}) {
  return new Promise((resolve, reject) => {
    const r = https.request({ host: '127.0.0.1', port: servers[name].port, method, path: p, headers, ca: CA, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let j = null;
        try { j = JSON.parse(buf.toString()); } catch { /* 本文が JSON でない */ }
        resolve({ status: res.statusCode, headers: res.headers, body: raw ? buf : buf.toString(), json: j });
      });
    });
    r.on('error', reject);
    if (body !== undefined) r.write(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
    r.end();
  });
}

class Device {
  constructor() {
    const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.key = kp.privateKey;
    this.spki = kp.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    this.id = crypto.createHash('sha256').update(Buffer.from(this.spki, 'base64')).digest('hex').slice(0, 32);
  }

  headers(method, p, body, { ts = Date.now(), nonce = crypto.randomBytes(16).toString('hex'), id = this.id } = {}) {
    const b = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
    const msg = ['FOTA1', method, p, ts, nonce, crypto.createHash('sha256').update(b).digest('hex')].join('\n');
    const sig = crypto.sign('sha256', Buffer.from(msg), { key: this.key, dsaEncoding: 'der' }).toString('base64');
    return { 'content-type': 'application/json', 'x-fota-device': id, 'x-fota-timestamp': String(ts), 'x-fota-nonce': nonce, 'x-fota-signature': sig };
  }

  call(name, method, p, body, opt) {
    return req(name, { method, path: p, body, headers: this.headers(method, p, body, opt) });
  }

  enroll(name) {
    return this.call(name, 'POST', '/api/v1/enroll', { publicKey: this.spki, model: 'test', device: DEVICE, fingerprint: 'fp' });
  }
}

async function login(name) {
  const pw = fs.readFileSync(path.join(TMP, 'pw.txt'), 'utf8').trim();
  const r = await req(name, { method: 'POST', path: '/api/admin/login', body: { password: pw }, headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' } });
  assert.equal(r.status, 200);
  return r.headers['set-cookie'][0].split(';')[0];
}

const adminPost = (name, cookie, p, body = {}) => req(name, { method: 'POST', path: p, body, headers: { cookie, 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' } });

function check(id, reqId, title, cond, detail) {
  record(id, reqId, title, !!cond, detail);
  assert.ok(cond, `${id} ${title}: ${detail}`);
}

// ---------- 管理者のアクセス制御 ----------

test('S01 ログインせずに管理 API を使う → 401', async () => {
  const r = await req('A', { path: '/api/admin/state' });
  check('S01', 'REQ-FOTA-S20', 'ログインなしの管理 API', r.status === 401, `status ${r.status}`);
});

test('S03 偽造したセッション Cookie → 401', async () => {
  const r = await req('A', { path: '/api/admin/state', headers: { cookie: `__Host-fota_sid=${crypto.randomBytes(32).toString('base64url')}` } });
  check('S03', 'REQ-FOTA-S23', '偽造したセッション', r.status === 401, `status ${r.status}`);
});

test('S04 別サイトからのログイン POST（Sec-Fetch-Site: cross-site） → 403', async () => {
  const r = await req('A', { method: 'POST', path: '/api/admin/login', body: { password: 'x' }, headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' } });
  check('S04', 'REQ-FOTA-S24', 'CSRF（Sec-Fetch-Site）', r.status === 403, `status ${r.status}`);
});

test('S05 Origin が違う管理操作 → 403', async () => {
  const cookie = await login('A');
  const r = await req('A', { method: 'POST', path: '/api/admin/logs/clear', body: {}, headers: { cookie, 'content-type': 'application/json', origin: 'https://evil.example' } });
  check('S05', 'REQ-FOTA-S24', 'CSRF（Origin）', r.status === 403, `status ${r.status}`);
});

test('S19 Cookie の属性（HttpOnly / Secure / SameSite=Strict / __Host-）', async () => {
  const pw = fs.readFileSync(path.join(TMP, 'pw.txt'), 'utf8').trim();
  const r = await req('A', { method: 'POST', path: '/api/admin/login', body: { password: pw }, headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' } });
  const c = r.headers['set-cookie']?.[0] || '';
  check('S19', 'REQ-FOTA-S23', 'セッション Cookie の属性', /^__Host-fota_sid=/.test(c) && /HttpOnly/.test(c) && /Secure/.test(c) && /SameSite=Strict/.test(c), c.replace(/=[^;]+/, '=…'));
});

// ---------- 入力・攻撃面 ----------

test('S06 パストラバーサル → 400', async () => {
  const paths = ['/static/../server.mjs', '/static/%2e%2e/server.mjs', '/api/v1/ota/..%2f..%2fadmin.json', '/static\\..\\server.mjs', '/api/v1/ota/%00'];
  const res = [];
  for (const p of paths) {
    const r = await new Promise((resolve) => {
      const s = tls.connect({ host: '127.0.0.1', port: servers.A.port, ca: CA, servername: 'localhost' }, () => s.write(`GET ${p} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n`));
      let d = ''; s.on('data', (c) => { d += c; }); s.on('end', () => resolve(Number(d.split(' ')[1]))); s.on('error', () => resolve(0));
    });
    res.push(r);
  }
  check('S06', 'REQ-FOTA-S35', 'パストラバーサル', res.every((s) => s === 400), `status ${res.join(',')}`);
});

test('S07 許可していないメソッド（TRACE / PUT / DELETE） → 405', async () => {
  const st = [];
  for (const m of ['TRACE', 'PUT', 'DELETE']) st.push((await req('A', { method: m, path: '/health' })).status);
  check('S07', 'REQ-FOTA-S34', '許可していないメソッド', st.every((s) => s === 405), `status ${st.join(',')}`);
});

test('S08 大きすぎるヘッダ → 431', async () => {
  const r = await req('A', { path: '/health', headers: { 'x-big': 'a'.repeat(16000) } }).catch(() => ({ status: 'closed' }));
  check('S08', 'REQ-FOTA-S30', '大きすぎるヘッダ', r.status === 431 || r.status === 'closed', `status ${r.status}`);
});

test('S09 大きすぎる本文 → 413', async () => {
  const r = await req('A', { method: 'POST', path: '/api/admin/login', body: JSON.stringify({ password: 'a'.repeat(100000) }), headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' } });
  check('S09', 'REQ-FOTA-S30', '大きすぎる本文', r.status === 413, `status ${r.status}`);
});

test('S14 平文の HTTP で接続 → HTTP の応答を返さない', async () => {
  const got = await new Promise((resolve) => {
    const s = net.connect(servers.A.port, '127.0.0.1', () => s.write('GET /health HTTP/1.1\r\nHost: x\r\n\r\n'));
    let d = ''; s.on('data', (c) => { d += c; }); s.on('close', () => resolve(d)); s.on('error', () => resolve(d));
    setTimeout(() => s.destroy(), 3000);
  });
  check('S14', 'REQ-FOTA-B01', '平文の HTTP', !/^HTTP\/1\.[01] 200/.test(got), got ? `受信 ${got.length} バイト（HTTP 200 ではない）` : '応答なし');
});

test('S15 TLS 1.1 と弱い暗号スイート → ハンドシェイク失敗', async () => {
  const tryTls = (opt) => new Promise((resolve) => {
    let got = '';
    const s = tls.connect({ host: '127.0.0.1', port: servers.A.port, ca: CA, servername: 'localhost', ...opt }, () => s.write('GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'));
    s.on('data', (c) => { got += c; });
    s.on('close', () => resolve(/^HTTP\/1\.1 200/.test(got) ? 'connected' : 'closed_without_response'));
    s.on('error', (e) => resolve(e.code || 'error'));
  });
  const v11 = await tryTls({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1' });
  const cbc = await tryTls({ maxVersion: 'TLSv1.2', ciphers: 'ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA' });
  const good = await tryTls({ minVersion: 'TLSv1.3' });
  check('S15', 'REQ-FOTA-B01', '古い TLS と CBC の暗号スイートを拒否', v11 !== 'connected' && cbc !== 'connected' && good === 'connected', `TLS1.1=${v11} CBC=${cbc} TLS1.3=${good}`);
});

test('S16 デバッグ用のエンドポイントが無い → 404', async () => {
  const st = [];
  for (const p of ['/debug', '/api/debug', '/api/v1/debug', '/api/echo', '/ota/dummy-ota.zip', '/api/check']) st.push((await req('A', { path: p })).status);
  check('S16', 'REQ-FOTA-S34', 'デバッグ用・旧版のエンドポイント', st.every((s) => s === 404 || s === 405), `status ${st.join(',')}`);
});

test('S17 エラー応答に内部情報を出さない', async () => {
  const cookie = await login('A');
  const r = await req('A', { method: 'POST', path: '/api/admin/logging', body: '{bad', headers: { cookie, 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' } });
  check('S17', 'REQ-FOTA-S33', '壊れた JSON への応答', r.status === 400 && r.body === '{"error":"bad_request"}', r.body);
});

test('S18 すべての応答にセキュリティヘッダ', async () => {
  const miss = [];
  for (const p of ['/health', '/login', '/security-info', '/nope', '/api/admin/state']) {
    const r = await req('A', { path: p });
    for (const hd of ['content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'strict-transport-security']) {
      if (!r.headers[hd]) miss.push(`${p}:${hd}`);
    }
  }
  check('S18', 'REQ-FOTA-S36', 'セキュリティヘッダ', miss.length === 0, miss.join(' ') || 'すべてあり');
});

test('S20 security.txt とセキュリティ情報ページはログインなしで見られる', async () => {
  const t = await req('A', { path: '/.well-known/security.txt' });
  const i = await req('A', { path: '/security-info' });
  const s = await req('A', { path: '/sbom/server.cdx.json' });
  check('S20', 'REQ-FOTA-S12 / B11 / V01', 'security.txt・セキュリティ情報・SBOM', t.status === 200 && /^Contact:/m.test(t.body) && /^Expires:/m.test(t.body) && i.status === 200 && s.status === 200,
    `security.txt ${t.status}、security-info ${i.status}、SBOM ${s.status}`);
});

// ---------- 端末の認証と更新の完全性 ----------

test('F01 署名なしで更新を確認する → 401', async () => {
  const r = await req('A', { method: 'POST', path: '/api/v1/check', body: { device: DEVICE }, headers: { 'content-type': 'application/json' } });
  check('F01', 'REQ-FOTA-S10', '署名なしの確認', r.status === 401, `status ${r.status}`);
});

test('F02 公開鍵と合わない端末 ID で登録する → 401', async () => {
  const d = new Device();
  const r = await d.call('A', 'POST', '/api/v1/enroll', { publicKey: d.spki }, { id: 'f'.repeat(32) });
  check('F02', 'REQ-FOTA-C10', '他の端末 ID を名乗る', r.status === 401, `status ${r.status}`);
});

test('F03〜F05 承認前・再送・古い時刻', async () => {
  const d = new Device();
  assert.equal((await d.enroll('A')).json.status, 'pending');
  const pend = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: 0 });
  check('F03', 'REQ-FOTA-S10', '承認前の端末は更新を受け取れない', pend.status === 403, `status ${pend.status}`);
  const cookie = await login('A');
  await adminPost('A', cookie, `/api/admin/devices/${d.id}/approve`);
  const body = { device: DEVICE, buildUtc: 0 };
  const h = d.headers('POST', '/api/v1/check', body);
  const first = await req('A', { method: 'POST', path: '/api/v1/check', body, headers: h });
  const replay = await req('A', { method: 'POST', path: '/api/v1/check', body, headers: h });
  check('F04', 'REQ-FOTA-C10', '同じ要求の再送', first.status === 200 && replay.status === 401, `1 回目 ${first.status}、再送 ${replay.status}`);
  const old = await d.call('A', 'POST', '/api/v1/check', body, { ts: Date.now() - 10 * 60000 });
  check('F05', 'REQ-FOTA-C10', '10 分前の時刻の要求', old.status === 401, `status ${old.status}`);
  const tampered = d.headers('POST', '/api/v1/check', body);
  const t = await req('A', { method: 'POST', path: '/api/v1/check', body: { ...body, device: 'other' }, headers: tampered });
  check('F06', 'REQ-FOTA-C10', '署名の後に本文を書き換える', t.status === 401, `status ${t.status}`);
});

test('F07〜F09 配る版の選び方（ダウングレード・別機種）と OTA の取得', async () => {
  const d = new Device();
  await d.enroll('A');
  const cookie = await login('A');
  await adminPost('A', cookie, `/api/admin/devices/${d.id}/approve`);
  const ok = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: POST_TS - 100, fingerprint: 'fp' });
  check('F07', 'REQ-FOTA-C20 / S01', '更新の情報に SHA-256・種類・CVE が入る', ok.json?.update === true && /^[0-9a-f]{64}$/.test(ok.json.release.sha256) && ok.json.release.type === 'security' && ok.json.release.cves.length === 1, JSON.stringify(ok.json?.release && { type: ok.json.release.type, cves: ok.json.release.cves }));
  const down = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: POST_TS + 100 });
  const other = await d.call('A', 'POST', '/api/v1/check', { device: 'other_device', buildUtc: 0 });
  check('F08', 'REQ-FOTA-C21 / C22', 'ダウングレードと別機種には配らない', down.json?.update === false && other.json?.update === false, `新しい端末へ ${down.json?.update}、別機種へ ${other.json?.update}`);
  const p = ok.json.release.url;
  const unsigned = await req('A', { path: p });
  const full = await req('A', { path: p, headers: d.headers('GET', p), raw: true });
  const ranged = await req('A', { path: p, headers: { ...d.headers('GET', p), range: 'bytes=0-9' }, raw: true });
  const hash = crypto.createHash('sha256').update(full.body).digest('hex');
  check('F09', 'REQ-FOTA-S10 / C20', 'OTA は署名つき要求でだけ取得でき、SHA-256 が一致する', unsigned.status === 401 && full.status === 200 && hash === ok.json.release.sha256 && ranged.status === 206 && ranged.body.length === 10,
    `署名なし ${unsigned.status}、取得 ${full.status}、ハッシュ一致 ${hash === ok.json.release.sha256}、Range ${ranged.status}`);
  await adminPost('A', cookie, `/api/admin/devices/${d.id}/revoke`);
  const rv = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: 0 });
  check('F10', 'REQ-FOTA-S10', '取り消した端末は更新を受け取れない', rv.status === 403, `status ${rv.status}`);
});

test('F13 同じ版の入れ直し（reinstall）は、明示したリリースを版が完全に一致する端末へ 1 回だけ配る', async () => {
  const d = new Device();
  await d.enroll('A');
  const cookie = await login('A');
  await adminPost('A', cookie, `/api/admin/devices/${d.id}/approve`);
  await adminPost('A', cookie, '/api/admin/releases/re-1/enable');
  const fpOf = (ts) => `dummy/${DEVICE}/dummy:16/DUMMY/${ts}:user/release-keys`;
  const same = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: POST_TS + 500, fingerprint: fpOf(POST_TS + 500) });
  const otherFp = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: POST_TS + 500, fingerprint: 'other/fp' });
  const newer = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: POST_TS + 501, fingerprint: fpOf(POST_TS + 500) });
  // reinstall を付けていないリリース（sec-1）は、同じ版の端末に配らない
  const noFlag = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: POST_TS, fingerprint: fpOf(POST_TS) });
  await d.call('A', 'POST', '/api/v1/report', { status: 'UPDATED', releaseId: 're-1' });
  const after = await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: POST_TS + 500, fingerprint: fpOf(POST_TS + 500) });
  await adminPost('A', cookie, '/api/admin/releases/re-1/disable');
  check('F13', 'REQ-FOTA-C21', '入れ直しは明示したリリースだけ・版が完全一致・入れ終えたら配らない（古い版は配らない）',
    same.json?.update === true && same.json.release.id === 're-1' && same.json.release.reinstall === true
      && otherFp.json?.update === false && newer.json?.update === false && noFlag.json?.release?.id !== 'sec-1' && after.json?.update === false,
    `一致 ${same.json?.release?.id}、別の版 ${otherFp.json?.update}、より新しい端末 ${newer.json?.update}、フラグなしの同じ版 ${noFlag.json?.release?.id === 'sec-1' ? '配った' : '配らない'}、入れ終えた後 ${after.json?.update}`);
});

test('F11 未登録の端末からの報告 → 401', async () => {
  const d = new Device();
  const r = await d.call('A', 'POST', '/api/v1/report', { status: 'APPLIED' });
  check('F11', 'REQ-FOTA-S11', '偽の報告', r.status === 401, `status ${r.status}`);
});

test('F12 改行を混ぜた値でログを偽装できない', async () => {
  const d = new Device();
  await d.enroll('A');
  const cookie = await login('A');
  await adminPost('A', cookie, `/api/admin/devices/${d.id}/approve`);
  await d.call('A', 'POST', '/api/v1/report', { status: 'FAILED\n{"ts":"x","type":"admin_login_succeeded"}', error: 'a\r\nb' });
  const lines = fs.readFileSync(path.join(servers.A.dataDir, 'security.log'), 'utf8').trim().split('\n');
  const parsed = lines.map((l) => { try { return JSON.parse(l); } catch { return null; } });
  const forged = parsed.some((x) => x && x.ts === 'x');
  check('F12', 'REQ-FOTA-S41', 'ログの偽装', parsed.every(Boolean) && !forged, `${lines.length} 行、すべて JSON として読める、偽の行 ${forged ? 'あり' : 'なし'}`);
});

// ---------- 段階配信・自動停止・一括操作（F-S01〜S06、UT-S02〜S07, S10） ----------

async function approvedDevices(n, cookie) {
  const ds = [];
  for (let i = 0; i < n; i++) { const d = new Device(); await d.enroll('A'); ds.push(d); }
  const r = await adminPost('A', cookie, '/api/admin/devices/bulk', { ids: ds.map((d) => d.id), action: 'approve' });
  return { ds, r };
}

test('R01〜R06 段階配信・グループ・自動停止・再開・一括承認・検索', async () => {
  const cookie = await login('A');
  const { ds, r } = await approvedDevices(12, cookie);
  check('R01', 'F-S04', '一括承認', r.status === 200 && r.json.count === 12, `status ${r.status}、${r.json?.count} 台`);
  const has = async (d) => (await d.call('A', 'POST', '/api/v1/check', { device: DEVICE, buildUtc: 0 })).json?.update === true;
  // 0% では誰にも配らない。50% では一部だけ
  await adminPost('A', cookie, '/api/admin/releases/sec-1/rollout', { percent: 0 });
  const zero = (await Promise.all(ds.map(has))).filter(Boolean).length;
  await adminPost('A', cookie, '/api/admin/releases/sec-1/rollout', { percent: 50 });
  const half = (await Promise.all(ds.map(has))).filter(Boolean).length;
  check('R02', 'F-S01', '配信の割合（0% → 0 台、50% → 一部）', zero === 0 && half > 0 && half < 12, `0%: ${zero} 台、50%: ${half}/12 台`);
  // グループで絞る
  await adminPost('A', cookie, '/api/admin/devices/bulk', { ids: [ds[0].id], action: 'group', group: '検証用' });
  await adminPost('A', cookie, '/api/admin/releases/sec-1/rollout', { percent: 100, groups: ['検証用'] });
  const g = await Promise.all(ds.slice(0, 3).map(has));
  check('R03', 'F-S03', '対象グループの端末だけに配る', g[0] === true && !g[1] && !g[2], JSON.stringify(g));
  const bad = await adminPost('A', cookie, '/api/admin/releases/sec-1/rollout', { percent: 150 });
  check('R04', 'F-S01', '範囲外の割合は拒否する', bad.status === 400, `status ${bad.status}`);
  // 自動停止: 3 件中 3 件失敗（しきい値 20%）
  await adminPost('A', cookie, '/api/admin/releases/sec-1/rollout', { percent: 100, groups: [], failThreshold: 20, minSamples: 3 });
  for (const d of ds.slice(0, 3)) await d.call('A', 'POST', '/api/v1/report', { status: 'FAILED', releaseId: 'sec-1', error: 'x' });
  const st = await req('A', { path: '/api/admin/state', headers: { cookie } });
  const rel = st.json.releases.find((x) => x.id === 'sec-1');
  const after = await has(ds[5]);
  const log = fs.readFileSync(path.join(servers.A.dataDir, 'security.log'), 'utf8');
  check('R05', 'F-S02', '失敗が増えたら自動で止め、記録する', rel.plan.halted === true && after === false && /release_auto_halted/.test(log), `halted ${rel.plan.halted}、配信 ${after}、ログ ${/release_auto_halted/.test(log)}`);
  await adminPost('A', cookie, '/api/admin/releases/sec-1/resume');
  check('R06', 'F-S02', '再開すると配信に戻る', await has(ds[5]), 'resume 後');
  const q = await req('A', { path: `/api/admin/devices?q=${ds[0].id.slice(0, 10)}`, headers: { cookie } });
  const pend = await req('A', { path: '/api/admin/devices?status=revoked&page=1', headers: { cookie } });
  check('R07', 'F-S06', '端末の検索と絞り込み', q.json.total === 1 && q.json.devices[0].id === ds[0].id && pend.json.devices.every((d) => d.status === 'revoked') && q.json.devices[0].publicKey === undefined,
    `検索 ${q.json.total} 件、取り消しの絞り込み ${pend.json.total} 件`);
});

// ---------- OTA の取り込み（構築要件 C3） ----------

test('I01〜I06 管理画面からの OTA の取り込み（SHA-256 の照合・検査・続きから・拒否）', async () => {
  const cookie = await login('A');
  const H = { cookie, 'sec-fetch-site': 'same-origin' };
  const file = path.join(TMP, 'import-src.zip');
  execFileSync(process.execPath, [path.join(ROOT, 'tools', 'make-dummy-ota.mjs'), file, '--device', DEVICE, '--timestamp', String(POST_TS + 900)]);
  const buf = fs.readFileSync(file);
  const sha = crypto.createHash('sha256').update(buf).digest('hex');
  const start = (body) => adminPost('A', cookie, '/api/admin/import/start', body);
  const put = (tok, off, b, ct = 'application/octet-stream') => req('A', { method: 'PUT', path: `/api/admin/import/${tok}?offset=${off}`, body: b, headers: { ...H, 'content-type': ct } });
  const meta = { id: 'imp-1', size: buf.length, sha256: sha, type: 'security', severity: 'high', title: '取り込み試験', titleEn: 'Import test', cves: 'CVE-2026-0001 bogus' };

  // I01 正しいファイルを 2 回に分けて送り、続きの位置がずれたら 409 で受け取り済みの位置を返す
  const s1 = await start(meta);
  const half = Math.floor(buf.length / 2);
  const p1 = await put(s1.json.token, 0, buf.subarray(0, half));
  const dup = await put(s1.json.token, 0, buf.subarray(0, half)); // 同じ所をもう一度
  const p2 = await put(s1.json.token, half, buf.subarray(half));
  const fin = await adminPost('A', cookie, `/api/admin/import/${s1.json.token}/finish`);
  const st = await req('A', { path: '/api/admin/state', headers: { cookie } });
  const rel = st.json.releases.find((x) => x.id === 'imp-1');
  check('I01', 'F-S07', '分けて送った OTA を照合・検査して「停止中」で登録する（重複送信は 409 と続きの位置）',
    s1.status === 200 && p1.status === 200 && dup.status === 409 && dup.json.received === half && p2.status === 200 && fin.status === 200
      && rel && rel.valid === true && rel.enabled === false && rel.severity === 'high' && rel.cves.join() === 'CVE-2026-0001',
    `start ${s1.status}、送信 ${p1.status}/${dup.status}(${dup.json?.received})/${p2.status}、finish ${fin.status}、登録 ${rel?.valid}/${rel?.enabled}`);

  // I02 製造者の公表値と違う SHA-256 → 422 で消す
  const s2 = await start({ ...meta, id: 'imp-2', sha256: 'a'.repeat(64) });
  await put(s2.json.token, 0, buf);
  const f2 = await adminPost('A', cookie, `/api/admin/import/${s2.json.token}/finish`);
  const left2 = fs.existsSync(path.join(TMP, 'releases', 'imp-2.zip'));
  check('I02', 'F-S07', 'SHA-256 が公表値と違うものは取り込まない', f2.status === 422 && f2.json.reason === 'sha256_mismatch' && !left2, `finish ${f2.status} ${f2.json?.reason}、残骸 ${left2}`);

  // I03 OTA でないファイル（SHA-256 は一致）→ 検査で 422、登録しない
  const junk = crypto.randomBytes(4096);
  const s3 = await start({ ...meta, id: 'imp-3', size: junk.length, sha256: crypto.createHash('sha256').update(junk).digest('hex') });
  await put(s3.json.token, 0, junk);
  const f3 = await adminPost('A', cookie, `/api/admin/import/${s3.json.token}/finish`);
  const st3 = await req('A', { path: '/api/admin/state', headers: { cookie } });
  check('I03', 'F-S07', 'OTA の検査に通らないものは登録しない', f3.status === 422 && !st3.json.releases.some((x) => x.id === 'imp-3') && !fs.existsSync(path.join(TMP, 'releases', 'imp-3.zip')),
    `finish ${f3.status} ${f3.json?.reason}`);

  // I04 ID でのパス操作・公表値なし・既存 ID・上限超え → 400/409
  const bads = await Promise.all([
    start({ ...meta, id: '../../evil' }), start({ ...meta, id: 'imp-4', sha256: '' }), start({ ...meta }), start({ ...meta, id: 'imp-4', size: 9 * 1024 ** 3 }),
  ]);
  check('I04', 'REQ-FOTA-S35', '不正な ID・公表値なし・既存 ID・上限超えを拒否', bads.map((r) => r.status).join() === '400,400,409,400',
    bads.map((r) => `${r.status}:${r.json?.reason}`).join(' '));

  // I05 ログインなし・別サイトから・種類違いの本文
  const s5 = await start({ ...meta, id: 'imp-5' });
  const noLogin = await req('A', { method: 'PUT', path: `/api/admin/import/${s5.json.token}?offset=0`, body: buf, headers: { 'content-type': 'application/octet-stream' } });
  const csrf = await req('A', { method: 'PUT', path: `/api/admin/import/${s5.json.token}?offset=0`, body: buf, headers: { cookie, 'sec-fetch-site': 'cross-site', 'content-type': 'application/octet-stream' } });
  const ct = await put(s5.json.token, 0, buf, 'application/json');
  const busy = await start({ ...meta, id: 'imp-6' });
  const cancel = await adminPost('A', cookie, `/api/admin/import/${s5.json.token}/cancel`);
  check('I05', 'REQ-FOTA-S24', 'ログインなし 401・別サイト 403・本文の種類違い 415・同時の取り込みは 409・中止できる',
    noLogin.status === 401 && csrf.status === 403 && ct.status === 415 && busy.status === 409 && cancel.status === 200,
    `${noLogin.status}/${csrf.status}/${ct.status}/${busy.status}/${cancel.status}`);

  // I06 取り込みはセキュリティログに残る
  const log = fs.readFileSync(path.join(servers.A.dataDir, 'security.log'), 'utf8');
  check('I06', 'REQ-FOTA-S40', '取り込みの開始・成功・失敗を記録する', /release_import_started/.test(log) && /release_imported/.test(log) && /sha256_mismatch/.test(log),
    'security.log');
});

// ---------- 製品と同じ設定（B） ----------

test('S02 パスワードを間違え続ける → ブロック（429）と記録', async () => {
  const st = [];
  for (let i = 0; i < 11; i++) {
    st.push((await req('B', { method: 'POST', path: '/api/admin/login', body: { password: `wrong-password-${i}` }, headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' } })).status);
  }
  const log = fs.readFileSync(path.join(servers.B.dataDir, 'security.log'), 'utf8');
  check('S02', 'REQ-FOTA-S22 / S25', '総当たり', st.slice(0, 10).every((s) => s === 401) && st[10] === 429 && log.includes('admin_lockout_started'), `status ${st.join(',')}`);
});

test('S10 短時間の大量の要求 → 429', async () => {
  // 同時に開くと接続数の上限（S13）が先に効くので、順番に送る
  await new Promise((r) => setTimeout(r, 1500));
  const st = [];
  for (let i = 0; i < 60; i++) st.push(await req('B', { path: '/health' }).then((r) => r.status).catch(() => 'err'));
  const n429 = st.filter((s) => s === 429).length;
  const first429 = st.indexOf(429);
  check('S10', 'REQ-FOTA-S30', 'レート制限', n429 > 0 && first429 >= 25, `60 回中 429 が ${n429} 回（${first429 + 1} 回目から）`);
});

test('S13 同じ送信元から接続を大量に作る → 上限を超えた分を切る', async () => {
  const socks = [];
  let closed = 0;
  await new Promise((r) => setTimeout(r, 1500));
  for (let i = 0; i < 30; i++) {
    const s = net.connect(servers.B.port, '127.0.0.1');
    s.on('close', () => { closed++; }); s.on('error', () => {});
    socks.push(s);
  }
  await new Promise((r) => setTimeout(r, 1000));
  socks.forEach((s) => s.destroy());
  check('S13', 'REQ-FOTA-S30', '送信元ごとの接続数', closed >= 10, `30 本中 ${closed} 本が切られた（上限 20）`);
});
