// OTA の取り込み（管理画面から。F-S07 / 構築要件 C3）
//
// オフライン運用では、製造者から媒体で受け取った OTA を管理者 PC から取り込む。
// 数 GB を 1 回の要求で送ると、遅い攻撃への備え（1 要求 30 秒の上限）を緩めることになるので、
// 32 MiB ずつに分けて順に送る。途中で切れても、受け取った位置から続けられる。
//
//   start  { id, size, sha256, type, severity, title, notes, titleEn, notesEn, cves }
//   chunk  offset=受け取り済みの位置 で、その続きだけを受け取る
//   finish 全体の SHA-256 を、製造者が公表した値（start で受け取ったもの）と照合し、
//          OTA の検査（lib/ota.mjs）に通ったら releases/ へ置き、releases.json に「無効」で登録する
//
// 守り: 同時に 1 件まで。ID・ファイル名は自分で決め、利用者の入力をパスに使わない。空き容量を先に確かめる。
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

export const CHUNK_MAX = 32 * 1024 * 1024;
const STALE_MS = 24 * 3600 * 1000;
const ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const TYPES = new Set(['security', 'feature']);
const SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);

export class ImportError extends Error {
  constructor(status, reason) { super(reason); this.status = status; this.reason = reason; }
}

const text = (v, max) => String(v ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim().slice(0, max);

export class Importer {
  /**
   * @param {string} releasesDir OTA を置く場所
   * @param {string} releasesJson リリースの一覧
   * @param {number} maxBytes OTA の上限（lib/ota.mjs と同じ値）
   */
  constructor(releasesDir, releasesJson, maxBytes) {
    this.dir = releasesDir;
    this.json = releasesJson;
    this.maxBytes = maxBytes;
    this.incoming = path.join(releasesDir, '.incoming');
    this.session = null;
    fs.mkdirSync(this.incoming, { recursive: true });
    // 前回の取り込みの残り（再起動で途切れたもの）は消す
    for (const f of fs.readdirSync(this.incoming)) fs.rmSync(path.join(this.incoming, f), { force: true });
  }

  list() {
    try { return JSON.parse(fs.readFileSync(this.json, 'utf8')).releases || []; } catch { return []; }
  }

  status() {
    const s = this.session;
    return s ? { token: s.token, id: s.meta.id, size: s.size, received: s.received, startedAt: s.startedAt } : null;
  }

  async start(body) {
    if (this.session && Date.now() - this.session.touchedAt < STALE_MS) throw new ImportError(409, 'import_in_progress');
    if (this.session) await this.cancel(this.session.token);
    const id = text(body.id, 64);
    if (!ID_RE.test(id)) throw new ImportError(400, 'invalid_id');
    if (this.list().some((r) => r.id === id)) throw new ImportError(409, 'id_exists');
    const file = `${id}.zip`;
    if (fs.existsSync(path.join(this.dir, file))) throw new ImportError(409, 'file_exists');
    const size = Number(body.size);
    if (!Number.isSafeInteger(size) || size <= 0 || size > this.maxBytes) throw new ImportError(400, 'size_out_of_range');
    const sha256 = String(body.sha256 || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(sha256)) throw new ImportError(400, 'sha256_required'); // 製造者の公表値が必須（O2）
    const type = TYPES.has(body.type) ? body.type : 'security';
    const severity = SEVERITIES.has(body.severity) ? body.severity : null;
    const title = text(body.title, 120);
    if (!title) throw new ImportError(400, 'title_required');
    const cves = (Array.isArray(body.cves) ? body.cves : String(body.cves || '').split(/[\s,]+/))
      .map((c) => text(c, 40)).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c)).slice(0, 50);
    const meta = {
      id, file, type, severity, cves, title, notes: text(body.notes, 2000),
      i18n: {
        ja: { title, notes: text(body.notes, 2000) },
        ...(text(body.titleEn, 120) ? { en: { title: text(body.titleEn, 120), notes: text(body.notesEn, 2000) } } : {}),
      },
    };
    // 空き容量: OTA ＋ 1 GiB の余裕
    try {
      const st = await fsp.statfs(this.dir);
      if (st.bavail * st.bsize < size + 1024 ** 3) throw new ImportError(507, 'insufficient_storage');
    } catch (e) {
      if (e instanceof ImportError) throw e;
    }
    const token = crypto.randomBytes(16).toString('hex');
    const part = path.join(this.incoming, `${token}.part`);
    await fsp.writeFile(part, Buffer.alloc(0), { mode: 0o600 });
    this.session = { token, part, size, sha256, meta, received: 0, startedAt: new Date().toISOString(), touchedAt: Date.now() };
    return this.status();
  }

  get(token) {
    const s = this.session;
    if (!s || s.token !== token) throw new ImportError(404, 'no_such_import');
    return s;
  }

  async chunk(token, offset, buf) {
    const s = this.get(token);
    if (!Number.isSafeInteger(offset) || offset !== s.received) throw new ImportError(409, 'offset_mismatch'); // 続きの位置を返す
    if (!buf.length || buf.length > CHUNK_MAX) throw new ImportError(400, 'bad_chunk');
    if (s.received + buf.length > s.size) throw new ImportError(400, 'too_much_data');
    await fsp.appendFile(s.part, buf);
    s.received += buf.length;
    s.touchedAt = Date.now();
    return this.status();
  }

  /**
   * @param {(file: string) => Promise<object>} inspect OTA の検査（lib/ota.mjs の inspectOta）。問題があれば例外
   */
  async finish(token, inspect) {
    const s = this.get(token);
    if (s.received !== s.size) throw new ImportError(409, 'incomplete');
    const h = crypto.createHash('sha256');
    for await (const b of fs.createReadStream(s.part)) h.update(b);
    const got = h.digest('hex');
    if (got !== s.sha256) {
      await this.cancel(token);
      throw new ImportError(422, 'sha256_mismatch');
    }
    const dest = path.join(this.dir, s.meta.file);
    if (fs.existsSync(dest)) { await this.cancel(token); throw new ImportError(409, 'file_exists'); }
    await fsp.rename(s.part, dest);
    let info;
    try {
      info = await inspect(dest);
    } catch (e) {
      await fsp.rm(dest, { force: true });
      this.session = null;
      throw new ImportError(422, /^[a-z0-9_]+$/.test(e.message) ? e.message : 'invalid_ota');
    }
    // releases.json へ「無効」で追加（配信は管理者が改めて開始する）。書き込みは一時ファイル経由で置き換える
    const all = (() => { try { return JSON.parse(fs.readFileSync(this.json, 'utf8')); } catch { return { releases: [] }; } })();
    all.releases = all.releases || [];
    all.releases.push({ ...s.meta, enabled: false, importedAt: new Date().toISOString(), sha256: got });
    const tmp = `${this.json}.tmp`;
    await fsp.writeFile(tmp, JSON.stringify(all, null, 2) + '\n');
    await fsp.rename(tmp, this.json);
    this.session = null;
    return { id: s.meta.id, size: s.size, sha256: got, postTimestamp: info.postTimestamp, preDevice: info.preDevice, postBuild: info.postBuild };
  }

  async cancel(token) {
    const s = this.get(token);
    await fsp.rm(s.part, { force: true });
    this.session = null;
  }
}
