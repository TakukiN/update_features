// FOTA サーバ 2.0（CRA 対応版）。依存パッケージなし / Node.js 22 以降
//
// 公開（ログイン不要）:
//   GET  /health                     稼働確認
//   GET  /.well-known/security.txt   脆弱性の連絡窓口（RFC 9116）
//   GET  /security-info              利用者向けのセキュリティ情報（Annex II）
//   GET  /sbom/server.cdx.json       SBOM（CycloneDX）
//   GET  /login, /static/*           管理画面のログインと静的ファイル
//   POST /api/admin/login
// 端末（署名つき要求。lib/devices.mjs）:
//   POST /api/v1/enroll  POST /api/v1/check  GET /api/v1/ota/<id>  POST /api/v1/report  POST /api/v1/selftest
// 管理者（セッション＋CSRF 対策）:
//   GET /admin  GET /api/admin/state  GET /api/admin/logs  GET /api/admin/selftest
//   POST /api/admin/logout  /api/admin/devices/<id>/(approve|revoke|delete)
//   POST /api/admin/releases/<id>/(enable|disable|resume|rollout)  /api/admin/logging  /api/admin/logs/clear
//   GET  /api/admin/devices?q=&status=&group=&page=   POST /api/admin/devices/bulk   （F-S03〜S06）
//
// デバッグ用のエンドポイントは持たない（REQ-FOTA-S34 / CAT-13）。
import https from 'node:https';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { SecurityLog, clean } from './lib/seclog.mjs';
import { RateLimiter, Lockout } from './lib/limits.mjs';
import { AdminAuth, sessionCookie, clearCookie } from './lib/admin.mjs';
import { DeviceRegistry } from './lib/devices.mjs';
import { inspectOta, MAX_OTA_BYTES } from './lib/ota.mjs';
import { Importer, ImportError, CHUNK_MAX } from './lib/importer.mjs';
import { Rollout } from './lib/rollout.mjs';
import { send, json, error, readBody, parseJson, BodyError, SECURITY_HEADERS } from './lib/http.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DATA = process.env.FOTA_DATA_DIR || path.join(HERE, 'data');
const CONFIG = JSON.parse(fs.readFileSync(process.env.FOTA_CONFIG || path.join(HERE, 'config.json'), 'utf8'));
const PRODUCT = JSON.parse(fs.readFileSync(path.join(HERE, 'product.json'), 'utf8'));
const RELEASES_JSON = process.env.FOTA_RELEASES || path.join(HERE, 'releases.json');
const RELEASES_DIR = path.join(path.dirname(RELEASES_JSON), 'releases');
const PORT = Number(process.env.FOTA_PORT || CONFIG.port);
const BIND = process.env.FOTA_BIND || CONFIG.bind;
const VERSION = PRODUCT.version;

fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
const SETTINGS_FILE = path.join(DATA, 'settings.json');
const settings = { logging: true, releaseOverrides: {}, ...readJson(SETTINGS_FILE, {}) };
const saveSettings = () => fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 2), { mode: 0o600 });

const seclog = new SecurityLog(path.join(DATA, 'security.log'), { enabled: settings.logging });
const admin = new AdminAuth(path.join(DATA, 'admin.json'));
const devices = new DeviceRegistry(path.join(DATA, 'devices.json'));
const rollout = new Rollout(path.join(DATA, 'rollout.json'));
const importer = new Importer(RELEASES_DIR, RELEASES_JSON, MAX_OTA_BYTES);
const generalLimit = new RateLimiter(CONFIG.limits.ratePerSec, CONFIG.limits.burst);
const loginLimit = new Lockout();
const perIpConnections = new Map();

function readJson(f, dflt) {
  try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return dflt; }
}

// ---------------- リリース ----------------

async function loadReleases() {
  const list = readJson(RELEASES_JSON, { releases: [] }).releases || [];
  return Promise.all(list.map(async (r) => {
    const o = settings.releaseOverrides[r.id];
    const rel = { ...r, enabled: o === undefined ? r.enabled !== false : o };
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(r.id || '')) return { ...rel, valid: false, problem: 'invalid_id' };
    try {
      const file = path.join(RELEASES_DIR, path.basename(r.file || ''));
      return { ...rel, valid: true, file, info: await inspectOta(file) };
    } catch (e) {
      return { ...rel, valid: false, problem: /^[a-z0-9_]+$/.test(e.message) ? e.message : (e.code === 'ENOENT' ? 'file_missing' : 'unreadable') };
    }
  }));
}

/** 端末に配る版を選ぶ。ダウングレード・別機種・差分の元が違うものは配らない（C21, C22） */
/**
 * 同じ版の入れ直し（reinstall）。管理者がリリースに reinstall: true を付けたときだけ、
 * 版が端末と完全に同じ（タイムスタンプとフィンガープリントが一致）なら配る。
 * 古い版（ダウングレード）は従来どおり配らない。入れ終えた端末にはもう配らない。
 */
function isReinstallFor(r, dev) {
  return r.reinstall === true && r.info.postTimestamp === dev.buildUtc && !!r.info.postBuild
    && r.info.postBuild === dev.fingerprint && rollout.outcome(r.id, dev.id) !== 'UPDATED';
}

function pickRelease(releases, dev) {
  const ok = releases.filter((r) => r.enabled && r.valid && rollout.eligible(r, dev)
    && r.info.preDevice.includes(dev.device)
    && (r.info.postTimestamp > dev.buildUtc || isReinstallFor(r, dev))
    && (!r.info.preBuild || r.info.preBuild.includes(dev.fingerprint)));
  // セキュリティ更新を優先し、同じ種類なら新しいものを選ぶ
  ok.sort((a, b) => ((b.type === 'security') - (a.type === 'security')) || (b.info.postTimestamp - a.info.postTimestamp));
  return ok[0] || null;
}

function releaseView(r) {
  return {
    id: r.id, title: clean(r.title) || r.id, type: r.type === 'security' ? 'security' : 'feature',
    cves: (r.cves || []).map(clean).slice(0, 50), severity: clean(r.severity) || null,
    notes: String(r.notes || '').slice(0, 2000),
    // 言語ごとの題名と説明（例: i18n.en.title）。端末が自分の言語を選ぶ（英語の画面に日本語を混ぜない）
    i18n: Object.fromEntries(Object.entries(r.i18n || {}).filter(([k]) => /^[a-z]{2}$/.test(k)).slice(0, 10)
      .map(([k, v]) => [k, { title: clean(v?.title) || undefined, notes: String(v?.notes || '').slice(0, 2000) || undefined }])),
    url: `/api/v1/ota/${encodeURIComponent(r.id)}`,
    size: r.info.size, sha256: r.info.sha256,
    payloadOffset: r.info.payloadOffset, payloadSize: r.info.payloadSize, headers: r.info.headers,
    preDevice: r.info.preDevice, postTimestamp: r.info.postTimestamp, postBuild: r.info.postBuild,
    reinstall: r.reinstall === true,
  };
}

// ---------------- 自己試験（B12） ----------------

const TODO = (v) => !v || /TODO/i.test(String(v));

async function selfTest() {
  const items = [];
  const add = (req, status, title, detail = '') => items.push({ req, status, title, detail });
  add('REQ-FOTA-B01', 'PASS', 'HTTPS のみで待ち受けている', `TLS ${CONFIG.tls.minVersion} 以上、ECDHE＋AEAD のみ`);
  add('REQ-FOTA-B01', 'PASS', '平文 HTTP は待ち受けていない');
  const loop = ['127.0.0.1', '::1', 'localhost'].includes(BIND);
  add('REQ-FOTA-S32', loop ? 'PASS' : 'WARN', '待ち受けアドレス', loop ? `${BIND}（ループバックのみ）` : `${BIND}（ループバック以外。公開範囲を確認すること）`);
  add('REQ-FOTA-S20', admin.configured() ? 'PASS' : 'FAIL', '管理者のパスワードが設定済み（初期パスワードなし）');
  try {
    const crt = new crypto.X509Certificate(fs.readFileSync(path.join(DATA, 'pki', 'server.crt')));
    const days = Math.floor((Date.parse(crt.validTo) - Date.now()) / 86400000);
    add('REQ-FOTA-B01', days > 30 ? 'PASS' : 'WARN', 'サーバ証明書の有効期限', `残り ${days} 日、SAN ${crt.subjectAltName}`);
  } catch { add('REQ-FOTA-B01', 'FAIL', 'サーバ証明書を読めない'); }
  const caKeyOnline = fs.existsSync(path.join(DATA, 'pki', 'ca.key'));
  add('REQ-FOTA-B01', caKeyOnline ? 'WARN' : 'PASS', 'CA の秘密鍵をサーバに置いていない', caKeyOnline ? 'data/pki/ca.key がある。証明書を作ったらオフラインの保管場所へ移す' : '');
  const major = Number(process.versions.node.split('.')[0]);
  add('REQ-FOTA-S04', major >= 22 && major % 2 === 0 ? 'PASS' : 'WARN', 'Node.js が LTS 系列', `v${process.versions.node}`);
  add('REQ-FOTA-S43', seclog.enabled ? 'PASS' : 'INFO', 'セキュリティログ', seclog.enabled ? '記録中' : '利用者が停止中（停止の操作は記録済み）');
  for (const r of await loadReleases()) {
    add('REQ-FOTA-S31', r.valid ? 'PASS' : 'FAIL', `リリース ${r.id} の検査`, r.valid ? `post-timestamp ${r.info.postTimestamp}、SHA-256 ${r.info.sha256.slice(0, 16)}…` : r.problem);
  }
  for (const [k, label] of [['manufacturer', '製造者名'], ['contact', '製造者の連絡先'], ['securityContact', '脆弱性の連絡窓口'], ['supportEnd', 'サポート終了日'], ['securityTxtExpires', 'security.txt の期限'], ['postalAddress', '製造者の所在地'], ['declarationUrl', 'EU 適合宣言の URL']]) {
    add('REQ-FOTA-B10', TODO(PRODUCT[k]) ? 'WARN' : 'PASS', label, TODO(PRODUCT[k]) ? 'TODO（事業判断の値）' : String(PRODUCT[k]));
  }
  return { product: PRODUCT.name, version: VERSION, at: new Date().toISOString(), items,
    summary: ['PASS', 'FAIL', 'WARN', 'INFO'].reduce((o, s) => ({ ...o, [s]: items.filter((i) => i.status === s).length }), {}) };
}

// ---------------- 公開ページ ----------------

function securityTxt() {
  const lines = [
    `Contact: ${TODO(PRODUCT.securityContact) ? 'mailto:TODO@example.invalid' : PRODUCT.securityContact}`,
    `Expires: ${TODO(PRODUCT.securityTxtExpires) ? new Date(Date.now() + 30 * 86400000).toISOString().replace(/\.\d+Z$/, 'Z') : PRODUCT.securityTxtExpires}`,
    'Preferred-Languages: ja, en',
    'Policy: /security-info#vulnerability',
  ];
  if (TODO(PRODUCT.securityContact)) lines.unshift('# TODO: 連絡窓口と期限は事業側で決めて product.json に入れる（仮の値）');
  return lines.join('\n') + '\n';
}

const h = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function securityInfoPage() {
  const P = PRODUCT;
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>セキュリティ情報 - ${h(P.name)}</title><link rel="stylesheet" href="/static/style.css"></head><body><main class="doc">
<h1>セキュリティ情報</h1>
<p class="mut">CRA（Regulation (EU) 2024/2847）Art 13(18)・Annex II にもとづく利用者向けの情報</p>
<table>
<tr><th>製品</th><td>${h(P.name)}（版 ${h(VERSION)}）</td></tr>
<tr><th>製造者</th><td>${h(P.manufacturer)}</td></tr>
<tr><th>所在地</th><td>${h(P.postalAddress)}</td></tr>
<tr><th>連絡先</th><td>${h(P.contact)}（${h(P.website)}）</td></tr>
<tr><th>脆弱性の連絡窓口</th><td>${h(P.securityContact)}（<a href="/.well-known/security.txt">security.txt</a>）</td></tr>
<tr><th>サポート終了日</th><td>${h(P.supportEnd)}。この日までセキュリティ更新を無償で提供する</td></tr>
<tr><th>SBOM</th><td><a href="/sbom/server.cdx.json">server.cdx.json</a>（CycloneDX）</td></tr>
<tr><th>EU 適合宣言</th><td>${h(P.declarationUrl)}</td></tr>
</table>
<h2>想定する用途</h2><p>${h(P.intendedUse)}</p>
<h2>想定される誤用とリスク</h2><ul>${(P.risks || []).map((r) => `<li>${h(r)}</li>`).join('')}</ul>
<h2>安全に使うために</h2><ul>${(P.safeUse || []).map((r) => `<li>${h(r)}</li>`).join('')}</ul>
<h2 id="vulnerability">脆弱性の報告</h2><p>${h(P.vulnerabilityPolicy)}</p>
<h2>更新</h2><p>${h(P.updatePolicy)}</p>
<h2>セキュリティに影響する変更</h2><p>サーバを公開の網へ出す、TLS の設定を緩める、管理者のパスワードを共有する、CA の秘密鍵をサーバに置いたままにする、といった変更は、端末の更新を乗っ取られる危険を高めます。</p>
<h2>使い終えるとき</h2><p>data/ フォルダ（管理者パスワードのハッシュ、端末の登録、セキュリティログ、証明書の秘密鍵）を消去し、端末側では「更新のデータをすべて消去」を実行します。</p>
<h2 id="privacy">個人情報の取り扱い</h2><p>このサーバは端末 ID・機種・ビルド・更新の結果と、接続元の IP アドレスを扱います。端末を使う人と結び付けられる場合、これらは個人データにあたります（GDPR Art 4(1)、前文 30）。目的は更新の配信とサービスの保護に限ります。セキュリティログは 90 日で消し、端末の記録は管理者が削除するまで残ります。管理者（責任者）と法的根拠は、運用する組織のプライバシー通知に記載してください。</p>
</main></body></html>`;
}

// ---------------- ルーティング ----------------

const STATIC = {
  '/static/style.css': ['public/style.css', 'text/css; charset=utf-8'],
  '/static/login.js': ['public/login.js', 'text/javascript; charset=utf-8'],
  '/static/admin.js': ['public/admin.js', 'text/javascript; charset=utf-8'],
  '/static/logo.svg': ['public/logo.svg', 'image/svg+xml'],
};

function ipOf(req) {
  return String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

/** CSRF: Sec-Fetch-Site を優先し、無ければ Origin と Host を比べる（S24） */
function sameOrigin(req) {
  const sfs = req.headers['sec-fetch-site'];
  if (sfs) return sfs === 'same-origin' || sfs === 'none';
  const origin = req.headers.origin;
  return !!origin && origin === `https://${req.headers.host}`;
}

async function handle(req, res) {
  const ip = ipOf(req);
  if (!generalLimit.take(ip)) {
    seclog.event('rate_limited', { ip });
    return error(res, 429, {}), undefined;
  }
  let url;
  try {
    url = new URL(req.url, 'https://local');
  } catch {
    return error(res, 400);
  }
  const p = url.pathname;
  // パスの検査: 生の値に .. や符号化した区切り、バックスラッシュがあれば拒否（S35）
  if (/(^|\/)\.\.(\/|$)|%2e|%2f|%5c|\\|%00/i.test(req.url.split('?')[0])) {
    seclog.event('path_rejected', { ip, reason: 'traversal_pattern' });
    return error(res, 400);
  }
  const m = req.method;
  const only = (...ms) => {
    if (ms.includes(m)) return true;
    seclog.event('method_rejected', { ip, method: m, path: p.slice(0, 64) });
    error(res, 405, {});
    return false;
  };

  // ---- 公開 ----
  if (p === '/health') return only('GET', 'HEAD') && json(res, 200, { ok: true });
  if (p === '/.well-known/security.txt') return only('GET') && send(res, 200, securityTxt(), { 'content-type': 'text/plain; charset=utf-8' });
  if (p === '/security-info') return only('GET') && send(res, 200, securityInfoPage(), { 'content-type': 'text/html; charset=utf-8' });
  if (p === '/sbom/server.cdx.json') {
    if (!only('GET')) return;
    try { return send(res, 200, await fsp.readFile(path.join(HERE, 'sbom', 'server.cdx.json')), { 'content-type': 'application/vnd.cyclonedx+json' }); } catch { return error(res, 404); }
  }
  if (STATIC[p]) {
    if (!only('GET')) return;
    const [f, type] = STATIC[p];
    return send(res, 200, await fsp.readFile(path.join(HERE, f)), { 'content-type': type, 'cache-control': 'no-cache' });
  }
  if (p === '/' || p === '/login') {
    if (!only('GET')) return;
    if (p === '/' && admin.session(req.headers.cookie)) return send(res, 302, '', { location: '/admin' });
    return send(res, 200, await fsp.readFile(path.join(HERE, 'public', 'login.html')), { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  }
  if (p === '/api/admin/login') {
    if (!only('POST')) return;
    if (!sameOrigin(req)) { seclog.event('csrf_rejected', { ip, path: p }); return error(res, 403); }
    if (!admin.configured()) return error(res, 503);
    if (loginLimit.blocked(ip)) { seclog.event('admin_login_blocked', { ip }); return error(res, 429); }
    const body = parseJson(await readBody(req, 4096));
    const ok = await admin.verify(body.password);
    if (!ok) {
      const nowBlocked = loginLimit.fail(ip);
      seclog.event(nowBlocked ? 'admin_lockout_started' : 'admin_login_failed', { ip });
      return error(res, 401);
    }
    loginLimit.success(ip);
    const sid = admin.createSession();
    seclog.event('admin_login_succeeded', { ip });
    return json(res, 200, { ok: true }, { 'set-cookie': sessionCookie(sid) });
  }

  // ---- 端末 ----
  if (p.startsWith('/api/v1/')) return handleDevice(req, res, url, ip, only);

  // ---- 管理者 ----
  if (p === '/admin' || p.startsWith('/api/admin/')) {
    if (!admin.configured()) return error(res, 503);
    const sid = admin.session(req.headers.cookie);
    if (!sid) {
      seclog.event('admin_unauthenticated', { ip, path: p.slice(0, 64) });
      return p === '/admin' ? send(res, 302, '', { location: '/login' }) : error(res, 401);
    }
    if (m !== 'GET' && !sameOrigin(req)) { seclog.event('csrf_rejected', { ip, path: p.slice(0, 64) }); return error(res, 403); }
    return handleAdmin(req, res, p, ip, sid, only);
  }
  return error(res, 404);
}

async function handleDevice(req, res, url, ip, only) {
  const p = url.pathname;
  const pq = url.pathname + url.search;
  const isOta = p.startsWith('/api/v1/ota/');
  if (isOta ? !only('GET') : !only('POST')) return;
  if (!isOta && !/^application\/json\b/.test(req.headers['content-type'] || '')) return error(res, 415);
  const raw = isOta ? Buffer.alloc(0) : await readBody(req, 16 * 1024);
  const body = isOta ? {} : parseJson(raw);

  if (p === '/api/v1/enroll') {
    const spki = typeof body.publicKey === 'string' && body.publicKey.length < 400 ? body.publicKey : null;
    if (!spki) return error(res, 400);
    const v = devices.verify(req, pq, raw, spki);
    if (!v.ok) { seclog.event('device_auth_failed', { ip, device: v.id, reason: v.reason, path: p }); return error(res, 401); }
    // 端末 ID は公開鍵から導く（他の端末の ID を名乗れない）
    const expect = crypto.createHash('sha256').update(Buffer.from(spki, 'base64')).digest('hex').slice(0, 32);
    if (v.id !== expect) { seclog.event('device_auth_failed', { ip, device: v.id, reason: 'id_key_mismatch' }); return error(res, 401); }
    const r = devices.enroll(v.id, spki, { model: clean(body.model), device: clean(body.device), fingerprint: clean(body.fingerprint) });
    if (!r.ok) { seclog.event('device_enroll_rejected', { ip, device: v.id, reason: r.reason }); return error(res, 403, { reason: r.reason }); }
    if (r.created) seclog.event('device_enrolled', { ip, device: v.id });
    return json(res, 200, { status: r.status });
  }

  const v = devices.verify(req, pq, raw);
  if (!v.ok) { seclog.event('device_auth_failed', { ip, device: v.id, reason: v.reason, path: p.slice(0, 64) }); return error(res, 401); }
  const dev = devices.get(v.id);
  if (dev.status !== 'approved') {
    seclog.event('device_not_approved', { ip, device: v.id, status: dev.status });
    return error(res, 403, { status: dev.status });
  }

  if (p === '/api/v1/check') {
    const q = {
      fingerprint: String(body.fingerprint || '').slice(0, 200),
      device: String(body.device || '').slice(0, 64),
      buildUtc: Number(body.buildUtc) || 0,
    };
    devices.update(v.id, { fingerprint: clean(q.fingerprint), device: clean(q.device), lastCheck: new Date().toISOString() });
    const r = pickRelease(await loadReleases(), { ...q, id: v.id, group: dev.group || '' });
    if (!r) return json(res, 200, { update: false, checkedAt: Date.now() });
    return json(res, 200, { update: true, checkedAt: Date.now(), release: releaseView(r) });
  }
  if (p === '/api/v1/report') {
    const status = clean(body.status);
    devices.update(v.id, { lastStatus: status, lastPercent: Number(body.percent) || 0, lastError: clean(body.error), lastReleaseId: clean(body.releaseId), lastReportAt: new Date().toISOString() });
    if (/FAIL|REJECT|MISMATCH|ROLLED_BACK/.test(status || '')) seclog.event('device_update_failed', { device: v.id, status, reason: body.error });
    const halted = rollout.record(clean(body.releaseId), v.id, status);
    if (halted) seclog.event('release_auto_halted', { release: clean(body.releaseId), reason: 'failure_rate' }, true);
    return json(res, 200, { ok: true });
  }
  if (p === '/api/v1/selftest') {
    const dir = path.join(DATA, 'selftest');
    await fsp.mkdir(dir, { recursive: true });
    await fsp.writeFile(path.join(dir, `${v.id}.json`), JSON.stringify({ receivedAt: new Date().toISOString(), ...body }, null, 2));
    devices.update(v.id, { lastSelfTestAt: new Date().toISOString(), lastSelfTestSummary: clean(body.summary) });
    return json(res, 200, { ok: true });
  }
  if (p.startsWith('/api/v1/ota/')) {
    const id = decodeURIComponent(p.slice('/api/v1/ota/'.length));
    const r = (await loadReleases()).find((x) => x.id === id && x.enabled && x.valid);
    if (!r) return error(res, 404);
    return serveFile(req, res, r.file, r.info.size, v.id);
  }
  return error(res, 404);
}

function serveFile(req, res, file, size, deviceId) {
  let start = 0; let end = size - 1; let code = 200;
  const range = req.headers.range;
  if (range) {
    const mm = /^bytes=(\d{1,15})-(\d{0,15})$/.exec(String(range).trim());
    if (!mm) return error(res, 416);
    start = Number(mm[1]);
    if (mm[2] !== '') end = Math.min(Number(mm[2]), size - 1);
    if (start > end || start >= size) return error(res, 416, {}), undefined;
    code = 206;
  }
  const headers = { ...SECURITY_HEADERS, 'content-type': 'application/octet-stream', 'content-length': end - start + 1, 'accept-ranges': 'bytes', 'cache-control': 'no-store' };
  if (code === 206) headers['content-range'] = `bytes ${start}-${end}/${size}`;
  res.writeHead(code, headers);
  if (start === 0) seclog.event('ota_download', { device: deviceId, file: path.basename(file) });
  fs.createReadStream(file, { start, end }).pipe(res);
}

async function handleAdmin(req, res, p, ip, sid, only) {
  if (p === '/admin') {
    if (!only('GET')) return;
    return send(res, 200, await fsp.readFile(path.join(HERE, 'public', 'admin.html')), { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  }
  if (p === '/api/admin/state') {
    if (!only('GET')) return;
    const all = devices.list();
    const releases = (await loadReleases()).map((r) => ({
      id: r.id, title: r.title, type: r.type, severity: r.severity || null, cves: r.cves || [], enabled: r.enabled, valid: r.valid, problem: r.problem || null,
      postTimestamp: r.info?.postTimestamp, preDevice: r.info?.preDevice, sha256: r.info?.sha256, size: r.info?.size,
      plan: rollout.plan(r.id), stats: rollout.stats(r.id),
      targets: r.valid ? all.filter((d) => d.status === 'approved' && r.info.preDevice.includes(d.device) && rollout.eligible(r, d)).length : 0,
    }));
    const count = (st) => all.filter((d) => d.status === st).length;
    const day = Date.now() - 86400000;
    const summary = {
      devices: all.length, approved: count('approved'), pending: count('pending'), revoked: count('revoked'),
      seenToday: all.filter((d) => d.lastCheck && Date.parse(d.lastCheck) > day).length,
      failing: all.filter((d) => /FAIL|REJECT|MISMATCH|ROLLED_BACK/.test(d.lastStatus || '')).length,
      groups: [...new Set(all.map((d) => d.group).filter(Boolean))].sort(),
    };
    const recent = seclog.list(300).filter((l) => /failed|rejected|lockout|halted|blocked/.test(l.type)).slice(0, 5);
    return json(res, 200, { version: VERSION, logging: seclog.enabled, releases, summary, recentAlerts: recent });
  }
  if (p === '/api/admin/devices') {
    if (!only('GET')) return;
    const u = new URL(req.url, 'https://local');
    const q = (u.searchParams.get('q') || '').toLowerCase().slice(0, 64);
    const st = u.searchParams.get('status') || '';
    const grp = u.searchParams.get('group') || '';
    const size = 50;
    const page = Math.max(1, Math.min(10000, Number(u.searchParams.get('page')) || 1));
    let list = devices.list()
      .filter((d) => !st || (st === 'failing' ? /FAIL|REJECT|MISMATCH|ROLLED_BACK/.test(d.lastStatus || '') : d.status === st))
      .filter((d) => !grp || (grp === '-' ? !d.group : d.group === grp))
      .filter((d) => !q || [d.id, d.model, d.device, d.fingerprint, d.group].some((x) => String(x || '').toLowerCase().includes(q)));
    list.sort((a, b) => (a.status === 'pending' ? -1 : 0) - (b.status === 'pending' ? -1 : 0) || String(b.lastCheck || b.enrolledAt).localeCompare(String(a.lastCheck || a.enrolledAt)));
    const total = list.length;
    list = list.slice((page - 1) * size, page * size).map((d) => ({ ...d, publicKey: undefined }));
    return json(res, 200, { total, page, size, devices: list });
  }
  if (p === '/api/admin/logs') return only('GET') && json(res, 200, { logs: seclog.list(300) });
  if (p === '/api/admin/selftest') return only('GET') && json(res, 200, await selfTest());
  // OTA の取り込み（構築要件 C3）。本文が大きい chunk だけ先に扱う
  if (p === '/api/admin/import') return only('GET') && json(res, 200, { import: importer.status(), chunkMax: CHUNK_MAX });
  let im = /^\/api\/admin\/import\/([0-9a-f]{32})$/.exec(p);
  if (im) {
    if (!only('PUT')) return;
    if (!/^application\/octet-stream\b/.test(req.headers['content-type'] || '')) return error(res, 415);
    const offset = Number(new URL(req.url, 'https://local').searchParams.get('offset'));
    try {
      return json(res, 200, await importer.chunk(im[1], offset, await readBody(req, CHUNK_MAX)));
    } catch (e) {
      if (!(e instanceof ImportError)) throw e;
      return error(res, e.status, { reason: e.reason, received: importer.status()?.received ?? null });
    }
  }
  if (!only('POST')) return;
  const body = parseJson(await readBody(req, 8192));
  im = /^\/api\/admin\/import(?:\/([0-9a-f]{32})\/(finish|cancel)|\/start)$/.exec(p);
  if (im) {
    try {
      if (!im[1]) {
        const st = await importer.start(body);
        seclog.event('release_import_started', { ip, release: st.id, size: String(st.size) });
        return json(res, 200, st);
      }
      if (im[2] === 'cancel') {
        await importer.cancel(im[1]);
        seclog.event('release_import_canceled', { ip });
        return json(res, 200, { ok: true });
      }
      const r = await importer.finish(im[1], inspectOta);
      seclog.event('release_imported', { ip, release: r.id, sha256: r.sha256 });
      return json(res, 200, { ok: true, release: r });
    } catch (e) {
      if (!(e instanceof ImportError)) throw e;
      seclog.event('release_import_failed', { ip, reason: e.reason });
      return error(res, e.status, { reason: e.reason });
    }
  }
  if (p === '/api/admin/logout') {
    admin.destroy(sid);
    seclog.event('admin_logout', { ip });
    return json(res, 200, { ok: true }, { 'set-cookie': clearCookie() });
  }
  if (p === '/api/admin/logging') {
    const on = body.enabled === true;
    seclog.setEnabled(on, ip);
    settings.logging = on; saveSettings();
    return json(res, 200, { logging: on });
  }
  if (p === '/api/admin/logs/clear') { seclog.clear(ip); return json(res, 200, { ok: true }); }
  if (p === '/api/admin/devices/bulk') {
    // 一括の操作（F-S04）。approve / revoke / group。1 回で 500 台まで
    const ids = Array.isArray(body.ids) ? body.ids.filter((x) => typeof x === 'string' && /^[0-9a-f]{16,64}$/.test(x)).slice(0, 500) : [];
    if (!ids.length) return error(res, 400);
    const act = body.action;
    if (!['approve', 'revoke', 'group'].includes(act)) return error(res, 400);
    const group = typeof body.group === 'string' ? body.group.trim() : '';
    if (act === 'group' && group && !/^[\p{L}\p{N}._ -]{1,32}$/u.test(group)) return error(res, 400);
    let n = 0;
    for (const id of ids) {
      if (!devices.get(id)) continue;
      if (act === 'group') devices.update(id, { group: group || undefined });
      else devices.setStatus(id, act === 'approve' ? 'approved' : 'revoked');
      n++;
    }
    seclog.event(act === 'group' ? 'device_group_changed' : `device_bulk_${act === 'approve' ? 'approved' : 'revoked'}`, { ip, count: String(n), group: act === 'group' ? clean(group) : undefined });
    return json(res, 200, { ok: true, count: n });
  }
  let mm = /^\/api\/admin\/devices\/([0-9a-f]{16,64})\/(approve|revoke|delete)$/.exec(p);
  if (mm) {
    const [, id, act] = mm;
    const ok = act === 'delete' ? devices.remove(id) : devices.setStatus(id, act === 'approve' ? 'approved' : 'revoked');
    if (!ok) return error(res, 404);
    seclog.event(`device_${act === 'approve' ? 'approved' : act === 'revoke' ? 'revoked' : 'deleted'}`, { ip, device: id });
    return json(res, 200, { ok: true });
  }
  mm = /^\/api\/admin\/releases\/([A-Za-z0-9._-]{1,64})\/(rollout|resume)$/.exec(p);
  if (mm) {
    const [, id, act] = mm;
    if (!(await loadReleases()).some((r) => r.id === id)) return error(res, 404);
    if (act === 'resume') {
      rollout.resume(id);
      seclog.event('release_resumed', { ip, release: id });
      return json(res, 200, { ok: true, plan: rollout.plan(id) });
    }
    const r = rollout.setPlan(id, body);
    if (!r.ok) return error(res, 400, { reason: r.reason });
    seclog.event('release_rollout_changed', { ip, release: id, percent: String(r.plan.percent), groups: r.plan.groups.join('|') || '-' });
    return json(res, 200, { ok: true, plan: r.plan });
  }
  mm = /^\/api\/admin\/releases\/([A-Za-z0-9._-]{1,64})\/(enable|disable)$/.exec(p);
  if (mm) {
    const [, id, act] = mm;
    const rel = (await loadReleases()).find((r) => r.id === id);
    if (!rel) return error(res, 404);
    if (act === 'enable' && !rel.valid) return error(res, 409, { reason: rel.problem }); // 検査 NG は配らない（UT-S10）
    settings.releaseOverrides[id] = act === 'enable'; saveSettings();
    seclog.event(act === 'enable' ? 'release_enabled' : 'release_disabled', { ip, release: id });
    return json(res, 200, { ok: true });
  }
  return error(res, 404);
}

// ---------------- サーバ ----------------

const tlsOptions = {
  key: fs.readFileSync(path.join(DATA, 'pki', 'server.key')),
  cert: fs.readFileSync(path.join(DATA, 'pki', 'server.crt')),
  minVersion: CONFIG.tls.minVersion,
  maxVersion: 'TLSv1.3',
  ciphers: CONFIG.tls.ciphers.join(':'),
  honorCipherOrder: true,
  ecdhCurve: 'X25519:P-256',
  maxHeaderSize: CONFIG.limits.maxHeaderBytes,
  requestTimeout: 30000,
  headersTimeout: 10000,
  keepAliveTimeout: 5000,
  handshakeTimeout: 10000,
};

const server = https.createServer(tlsOptions, (req, res) => {
  handle(req, res).catch((e) => {
    if (e instanceof BodyError) return error(res, e.status);
    seclog.event('internal_error', { reason: e.code || 'exception' });
    error(res, 500);
  });
});
server.maxConnections = CONFIG.limits.maxConnections;
server.maxRequestsPerSocket = CONFIG.limits.maxRequestsPerSocket;
server.setTimeout(CONFIG.limits.idleTimeoutMs);

// 送信元ごとの接続数の上限（S30）
server.on('connection', (sock) => {
  const ip = String(sock.remoteAddress || '').replace(/^::ffff:/, '');
  const n = (perIpConnections.get(ip) || 0) + 1;
  if (n > CONFIG.limits.maxConnectionsPerIp) {
    seclog.event('connection_limit', { ip });
    sock.destroy();
    return;
  }
  perIpConnections.set(ip, n);
  sock.once('close', () => {
    const c = (perIpConnections.get(ip) || 1) - 1;
    if (c <= 0) perIpConnections.delete(ip); else perIpConnections.set(ip, c);
  });
});
// TLS の失敗は理由コードだけを残す（受信データは残さない）
server.on('tlsClientError', (err, sock) => {
  seclog.event('tls_handshake_failed', { ip: String(sock.remoteAddress || '').replace(/^::ffff:/, ''), reason: err.code || 'tls_error' });
});
server.on('clientError', (err, sock) => {
  const code = err.code === 'HPE_HEADER_OVERFLOW' ? 431 : 400;
  seclog.event('client_error', { reason: err.code || 'client_error' });
  if (sock.writable) sock.end(`HTTP/1.1 ${code} ${code === 431 ? 'Request Header Fields Too Large' : 'Bad Request'}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`);
  else sock.destroy();
});

server.listen(PORT, BIND, () => {
  seclog.event('server_started', { version: VERSION, bind: BIND, port: String(server.address().port) }, true);
  console.log(`FOTA server ${VERSION} listening on https://${BIND}:${server.address().port}/`);
  if (!admin.configured()) console.log('管理者のパスワードが未設定: node tools/admin-setup.mjs を実行するまで管理機能は使えない');
});
