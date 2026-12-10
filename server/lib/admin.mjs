// 管理者の認証とセッション（REQ-FOTA-S20〜S24）
//  - 初期パスワードは無い。tools/admin-setup.mjs で設定するまで、管理機能は 503 を返す
//  - PBKDF2-HMAC-SHA256、60 万回、16 バイトのソルト。比較は定数時間
//  - セッション ID は 32 バイトの乱数。無操作 15 分、最長 8 時間で失効
import crypto from 'node:crypto';
import fs from 'node:fs';

export const PBKDF2_ITERATIONS = 600000;
const IDLE_MS = 15 * 60000;
const ABS_MS = 8 * 3600000;
export const COOKIE = '__Host-fota_sid';

const COMMON = new Set(['password1234', '123456789012', 'qwertyuiop12', 'administrator', 'passwordpassword', 'changeme1234']);

export function checkPasswordPolicy(pw) {
  if (typeof pw !== 'string' || pw.length < 12) return 'too_short';
  if (pw.length > 256) return 'too_long';
  if (COMMON.has(pw.toLowerCase())) return 'too_common';
  if (/^(.)\1+$/.test(pw)) return 'repetitive';
  return null;
}

export function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(pw, salt, PBKDF2_ITERATIONS, 32, 'sha256');
  return { algo: 'pbkdf2-sha256', iterations: PBKDF2_ITERATIONS, salt: salt.toString('base64'), hash: hash.toString('base64') };
}

export class AdminAuth {
  constructor(file) {
    this.file = file;
    this.sessions = new Map();
  }

  record() {
    try { return JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { return null; }
  }

  configured() {
    return !!this.record();
  }

  /** 非同期で検証する（PBKDF2 をイベントループで回さない） */
  verify(pw) {
    const r = this.record();
    if (!r || typeof pw !== 'string' || pw.length > 256) return Promise.resolve(false);
    return new Promise((resolve) => {
      crypto.pbkdf2(pw, Buffer.from(r.salt, 'base64'), r.iterations, 32, 'sha256', (err, key) => {
        if (err) return resolve(false);
        const want = Buffer.from(r.hash, 'base64');
        resolve(key.length === want.length && crypto.timingSafeEqual(key, want));
      });
    });
  }

  createSession() {
    const sid = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.sessions.set(sid, { created: now, last: now });
    return sid;
  }

  session(cookieHeader) {
    const sid = parseCookie(cookieHeader)[COOKIE];
    if (!sid) return null;
    const s = this.sessions.get(sid);
    const now = Date.now();
    if (!s || now - s.last > IDLE_MS || now - s.created > ABS_MS) {
      if (s) this.sessions.delete(sid);
      return null;
    }
    s.last = now;
    return sid;
  }

  destroy(sid) {
    this.sessions.delete(sid);
  }

  destroyAll() {
    this.sessions.clear();
  }
}

export function parseCookie(h) {
  const out = {};
  for (const part of String(h || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

export function sessionCookie(sid) {
  return `${COOKIE}=${sid}; Path=/; Secure; HttpOnly; SameSite=Strict`;
}

export function clearCookie() {
  return `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`;
}
