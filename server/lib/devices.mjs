// 端末の登録と、署名つき要求の検証（REQ-FOTA-S10, S11, C10）
//
// 端末は AndroidKeyStore で作った EC P-256 鍵で、要求ごとに次の文字列へ署名する:
//   "FOTA1\n" + METHOD + "\n" + PATH(クエリ込み) + "\n" + TIMESTAMP(ms) + "\n" + NONCE + "\n" + SHA256(本文, hex)
// ヘッダ: X-Fota-Device, X-Fota-Timestamp, X-Fota-Nonce, X-Fota-Signature（DER を base64）
//  - 時刻のずれは ±5 分まで。ナンスは 10 分間覚えて、同じものの再送を拒否する
//  - 登録（enroll）は、本文に入れた公開鍵そのもので署名を確かめる（鍵の所持の証明）
//  - 管理者が承認するまで、更新は配らない
import crypto from 'node:crypto';
import fs from 'node:fs';

const SKEW_MS = 5 * 60000;
const NONCE_TTL = 10 * 60000;

export class DeviceRegistry {
  constructor(file) {
    this.file = file;
    this.nonces = new Map();
    try { this.devices = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { this.devices = {}; }
  }

  save() {
    fs.writeFileSync(this.file, JSON.stringify(this.devices, null, 2), { mode: 0o600 });
  }

  get(id) { return this.devices[id] || null; }
  list() { return Object.values(this.devices); }

  enroll(id, spkiB64, info) {
    const cur = this.devices[id];
    if (cur && cur.publicKey !== spkiB64) return { ok: false, reason: 'key_mismatch' };
    if (cur && cur.status === 'revoked') return { ok: false, reason: 'revoked' };
    if (!cur) {
      if (Object.keys(this.devices).length >= 10000) return { ok: false, reason: 'registry_full' };
      this.devices[id] = { id, publicKey: spkiB64, status: 'pending', enrolledAt: new Date().toISOString(), ...info };
      this.save();
      return { ok: true, created: true, status: 'pending' };
    }
    return { ok: true, created: false, status: cur.status };
  }

  setStatus(id, status) {
    const d = this.devices[id];
    if (!d) return false;
    d.status = status;
    d.statusChangedAt = new Date().toISOString();
    this.save();
    return true;
  }

  remove(id) {
    if (!this.devices[id]) return false;
    delete this.devices[id];
    this.save();
    return true;
  }

  update(id, fields) {
    const d = this.devices[id];
    if (!d) return;
    Object.assign(d, fields);
    this.save();
  }

  /**
   * 署名を確かめる。成功なら { ok: true, id }、失敗なら { ok: false, reason }
   * @param {string|null} spkiOverride enroll のとき本文の公開鍵を使う
   */
  verify(req, pathWithQuery, body, spkiOverride = null) {
    const id = String(req.headers['x-fota-device'] || '');
    const ts = String(req.headers['x-fota-timestamp'] || '');
    const nonce = String(req.headers['x-fota-nonce'] || '');
    const sig = String(req.headers['x-fota-signature'] || '');
    if (!/^[0-9a-f]{16,64}$/.test(id) || !/^\d{10,16}$/.test(ts) || !/^[0-9a-f]{32}$/.test(nonce) || !sig || sig.length > 200) {
      return { ok: false, reason: 'missing_or_malformed_headers' };
    }
    if (Math.abs(Date.now() - Number(ts)) > SKEW_MS) return { ok: false, reason: 'timestamp_out_of_window', id };
    const spki = spkiOverride || this.devices[id]?.publicKey;
    if (!spki) return { ok: false, reason: 'unknown_device', id };
    const msg = ['FOTA1', req.method, pathWithQuery, ts, nonce,
      crypto.createHash('sha256').update(body || Buffer.alloc(0)).digest('hex')].join('\n');
    let good = false;
    try {
      const key = crypto.createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' });
      if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
        return { ok: false, reason: 'unsupported_key', id };
      }
      good = crypto.verify('sha256', Buffer.from(msg), { key, dsaEncoding: 'der' }, Buffer.from(sig, 'base64'));
    } catch {
      good = false;
    }
    if (!good) return { ok: false, reason: 'bad_signature', id };
    // 署名が正しいことを確かめてからナンスを記録する（他人のナンスを潰されないように）
    const now = Date.now();
    for (const [k, t] of this.nonces) if (now - t > NONCE_TTL) this.nonces.delete(k);
    const nk = `${id}:${nonce}`;
    if (this.nonces.has(nk)) return { ok: false, reason: 'replayed_nonce', id };
    this.nonces.set(nk, now);
    return { ok: true, id };
  }
}
