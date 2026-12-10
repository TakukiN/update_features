// OTA zip の検査（REQ-FOTA-S31）
//  - A/B 方式であること: payload.bin（無圧縮）、payload_properties.txt、META-INF/com/android/metadata
//  - metadata から ota-type、pre-device、post-timestamp、post-build、pre-build を読む
//  - zip 全体の SHA-256 を計算し、端末に渡す（端末は取得後に照合する: C20）
//  - サイズの上限を設ける（際限のないデータへの対策: C23）
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import zlib from 'node:zlib';

export const MAX_OTA_BYTES = 8 * 1024 ** 3; // 8 GiB

async function readAt(fh, pos, len) {
  const buf = Buffer.alloc(len);
  const { bytesRead } = await fh.read(buf, 0, len, pos);
  return buf.subarray(0, bytesRead);
}

export async function listZip(file) {
  const fh = await fsp.open(file, 'r');
  try {
    const { size } = await fh.stat();
    const tailLen = Math.min(size, 65557);
    const tail = await readAt(fh, size - tailLen, tailLen);
    let eocd = -1;
    for (let i = tail.length - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
    if (eocd < 0) throw new Error('zip_eocd_not_found');
    let cdSize = tail.readUInt32LE(eocd + 12);
    let cdOffset = tail.readUInt32LE(eocd + 16);
    if (cdOffset === 0xffffffff || cdSize === 0xffffffff) {
      const loc = eocd - 20;
      if (loc < 0 || tail.readUInt32LE(loc) !== 0x07064b50) throw new Error('zip64_locator_not_found');
      const z64 = await readAt(fh, Number(tail.readBigUInt64LE(loc + 8)), 56);
      cdSize = Number(z64.readBigUInt64LE(40));
      cdOffset = Number(z64.readBigUInt64LE(48));
    }
    if (cdSize > 64 * 1024 * 1024 || cdOffset + cdSize > size) throw new Error('zip_central_directory_invalid');
    const cd = await readAt(fh, cdOffset, cdSize);
    const entries = [];
    let p = 0;
    while (p + 46 <= cd.length && cd.readUInt32LE(p) === 0x02014b50) {
      const method = cd.readUInt16LE(p + 10);
      let compSize = cd.readUInt32LE(p + 20);
      let uncompSize = cd.readUInt32LE(p + 24);
      const nameLen = cd.readUInt16LE(p + 28);
      const extraLen = cd.readUInt16LE(p + 30);
      const commentLen = cd.readUInt16LE(p + 32);
      let lho = cd.readUInt32LE(p + 42);
      const name = cd.subarray(p + 46, p + 46 + nameLen).toString('utf8');
      const extra = cd.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen);
      let e = 0;
      while (e + 4 <= extra.length) {
        const id = extra.readUInt16LE(e); const len = extra.readUInt16LE(e + 2);
        if (id === 0x0001) {
          let q = e + 4;
          if (uncompSize === 0xffffffff) { uncompSize = Number(extra.readBigUInt64LE(q)); q += 8; }
          if (compSize === 0xffffffff) { compSize = Number(extra.readBigUInt64LE(q)); q += 8; }
          if (lho === 0xffffffff) { lho = Number(extra.readBigUInt64LE(q)); }
        }
        e += 4 + len;
      }
      const lh = await readAt(fh, lho, 30);
      if (lh.length < 30 || lh.readUInt32LE(0) !== 0x04034b50) throw new Error('zip_local_header_invalid');
      const dataOffset = lho + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
      if (dataOffset + compSize > size) throw new Error('zip_entry_out_of_range');
      entries.push({ name, method, compSize, uncompSize, dataOffset });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return { entries, size };
  } finally {
    await fh.close();
  }
}

async function readEntryText(file, entry, limit = 64 * 1024) {
  if (entry.uncompSize > limit || entry.compSize > limit) throw new Error('zip_entry_too_large');
  const fh = await fsp.open(file, 'r');
  try {
    const raw = await readAt(fh, entry.dataOffset, entry.compSize);
    const data = entry.method === 0 ? raw : zlib.inflateRawSync(raw, { maxOutputLength: limit });
    return data.toString('utf8');
  } finally {
    await fh.close();
  }
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('data', (c) => h.update(c)).on('end', () => resolve(h.digest('hex'))).on('error', reject);
  });
}

const cache = new Map();

/** OTA zip を検査し、配信に必要な情報を返す。問題があれば例外（理由コード） */
export async function inspectOta(file) {
  const st = await fsp.stat(file);
  const hit = cache.get(file);
  if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) return hit.info;
  if (st.size > MAX_OTA_BYTES) throw new Error('ota_too_large');
  const { entries } = await listZip(file);
  const get = (n) => entries.find((x) => x.name === n);
  const payload = get('payload.bin');
  const props = get('payload_properties.txt');
  const meta = get('META-INF/com/android/metadata');
  if (!payload) throw new Error('payload_missing');
  if (payload.method !== 0) throw new Error('payload_compressed');
  if (!props) throw new Error('payload_properties_missing');
  if (!meta) throw new Error('metadata_missing');
  const headers = (await readEntryText(file, props)).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  for (const h of headers) if (!/^[A-Z_]+=[A-Za-z0-9+/=._-]*$/.test(h)) throw new Error('payload_properties_invalid');
  const m = {};
  for (const line of (await readEntryText(file, meta)).split(/\r?\n/)) {
    const i = line.indexOf('=');
    if (i > 0) m[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  if (m['ota-type'] !== 'AB') throw new Error('not_ab_ota');
  if (!m['pre-device']) throw new Error('pre_device_missing');
  const postTimestamp = Number(m['post-timestamp']);
  if (!Number.isFinite(postTimestamp) || postTimestamp <= 0) throw new Error('post_timestamp_missing');
  const info = {
    size: st.size,
    sha256: await sha256File(file),
    payloadOffset: payload.dataOffset,
    payloadSize: payload.compSize,
    headers,
    preDevice: m['pre-device'].split(','),
    preBuild: m['pre-build'] ? m['pre-build'].split('|') : null, // 差分 OTA のときだけ
    postBuild: m['post-build'] || '',
    postTimestamp,
  };
  cache.set(file, { mtimeMs: st.mtimeMs, size: st.size, info });
  return info;
}
