// セキュリティログ（REQ-FOTA-S40〜S43）
//  - 1 行 1 件の JSON（JSON Lines）。改行・制御文字は除去し、各値は 200 文字までに切る（S41）
//  - 受信した本文・クエリ・Cookie・パスワードは記録しない（S42）。呼び出し側は理由コードだけを渡す
//  - 1 ファイル 1 MiB で回転し、3 世代まで残す。90 日より古い世代は起動時に消す（S42）
//  - 同じ事象（種類＋送信元）が 10 秒以内に続いたら間引き、次の記録に件数を添える（S41）
//  - 記録は止められる（opt-out）。止めた操作と再開した操作は、止めていても必ず記録する（S43）
import fs from 'node:fs';
import path from 'node:path';

const MAX_BYTES = 1024 * 1024;
const KEEP = 3;
const MAX_AGE_MS = 90 * 86400000;
const THIN_MS = 10000;

// C0・DEL・C1 の制御文字と、行区切りに使われる U+2028/U+2029
const CONTROL_CHARS = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]', 'g');

export function clean(v) {
  if (v === undefined || v === null) return undefined;
  const s = typeof v === 'string' ? v : JSON.stringify(v);
  // 制御文字（C0・DEL・C1）と、行区切りに使われる U+2028/2029 を除く
  return s.replace(CONTROL_CHARS, '').slice(0, 200);
}

export class SecurityLog {
  constructor(file, { enabled = true } = {}) {
    this.file = file;
    this.enabled = enabled;
    this.thin = new Map(); // key -> { last, suppressed }
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.pruneOld();
  }

  pruneOld() {
    for (let i = 1; i <= KEEP + 5; i++) {
      const f = `${this.file}.${i}`;
      try {
        if (i > KEEP || Date.now() - fs.statSync(f).mtimeMs > MAX_AGE_MS) fs.unlinkSync(f);
      } catch { /* 無い */ }
    }
  }

  rotate() {
    try {
      if (fs.statSync(this.file).size < MAX_BYTES) return;
    } catch { return; }
    for (let i = KEEP - 1; i >= 1; i--) {
      try { fs.renameSync(`${this.file}.${i}`, `${this.file}.${i + 1}`); } catch { /* 無い */ }
    }
    fs.renameSync(this.file, `${this.file}.1`);
  }

  /**
   * @param {string} type  事象の種類（例: admin_login_failed）
   * @param {object} f     付随情報（ip, device, reason など。秘密や受信データは渡さない）
   * @param {boolean} force 記録を止めていても残す（opt-out の操作そのもの）
   */
  event(type, f = {}, force = false) {
    if (!this.enabled && !force) return;
    const key = `${type}|${f.ip || ''}`;
    const now = Date.now();
    const t = this.thin.get(key);
    if (t && now - t.last < THIN_MS && !force) { t.suppressed++; return; }
    const rec = { ts: new Date(now).toISOString(), type: clean(type) };
    for (const [k, v] of Object.entries(f)) {
      const c = clean(v);
      if (c !== undefined) rec[clean(k)] = c;
    }
    if (t && t.suppressed) rec.suppressed = t.suppressed;
    this.thin.set(key, { last: now, suppressed: 0 });
    if (this.thin.size > 10000) this.thin.clear();
    this.rotate();
    fs.appendFileSync(this.file, JSON.stringify(rec) + '\n', { mode: 0o600 });
  }

  setEnabled(enabled, actor) {
    this.event(enabled ? 'logging_enabled' : 'logging_disabled', { actor }, true);
    this.enabled = enabled;
  }

  list(limit = 200) {
    let txt = '';
    try { txt = fs.readFileSync(this.file, 'utf8'); } catch { return []; }
    return txt.trim().split('\n').filter(Boolean).slice(-limit).reverse().map((l) => {
      try { return JSON.parse(l); } catch { return { type: 'unreadable' }; }
    });
  }

  clear(actor) {
    for (let i = 0; i <= KEEP; i++) {
      try { fs.unlinkSync(i ? `${this.file}.${i}` : this.file); } catch { /* 無い */ }
    }
    this.event('logs_cleared', { actor }, true);
  }
}
