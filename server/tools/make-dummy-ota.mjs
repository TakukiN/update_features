// 通しテスト用の「偽の」A/B OTA zip を作る。
//
// 中身は本物の payload ではないので、update_engine は先頭のヘッダ検査で
// エラーを返して止まる（パーティションには書き込まない）。
// サーバ → アプリ → update_engine の経路と、アプリ側の検査（SHA-256・機種・新旧）を確かめる用途。
//
//   node tools/make-dummy-ota.mjs <out.zip> [--device generic_arm64] [--timestamp <unix秒>]
import fs from 'node:fs';
import crypto from 'node:crypto';

const args = process.argv.slice(2);
const out = args[0];
if (!out) { console.error('usage: node make-dummy-ota.mjs <out.zip> [--device D] [--timestamp T]'); process.exit(1); }
const opt = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const device = opt('--device', 'generic_arm64');
const ts = Number(opt('--timestamp', Math.floor(Date.now() / 1000)));

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const payload = Buffer.alloc(64 * 1024, 0);
Buffer.from('DUMMY-NOT-A-REAL-PAYLOAD\n').copy(payload, 0);
const sha = (b) => crypto.createHash('sha256').update(b).digest('base64');
const props = Buffer.from([
  `FILE_HASH=${sha(payload)}`, `FILE_SIZE=${payload.length}`,
  `METADATA_HASH=${sha(payload.subarray(0, 24))}`, 'METADATA_SIZE=24', '',
].join('\n'));
const metadata = Buffer.from([
  'ota-type=AB', `pre-device=${device}`, `post-timestamp=${ts}`,
  `post-build=dummy/${device}/dummy:16/DUMMY/${ts}:user/release-keys`, '',
].join('\n'));

const files = [
  { name: 'META-INF/com/android/metadata', data: metadata },
  { name: 'payload_properties.txt', data: props },
  { name: 'payload.bin', data: payload },
];

const parts = []; const central = []; let offset = 0;
for (const f of files) {
  const name = Buffer.from(f.name);
  const crc = crc32(f.data);
  const lh = Buffer.alloc(30);
  lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(10, 4);
  lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(f.data.length, 18); lh.writeUInt32LE(f.data.length, 22);
  lh.writeUInt16LE(name.length, 26);
  const ch = Buffer.alloc(46);
  ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(10, 6);
  ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(f.data.length, 20); ch.writeUInt32LE(f.data.length, 24);
  ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(offset, 42);
  parts.push(lh, name, f.data); central.push(ch, name);
  offset += lh.length + name.length + f.data.length;
}
const cd = Buffer.concat(central);
const eocd = Buffer.alloc(22);
eocd.writeUInt32LE(0x06054b50, 0);
eocd.writeUInt16LE(files.length, 8); eocd.writeUInt16LE(files.length, 10);
eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
fs.writeFileSync(out, Buffer.concat([...parts, cd, eocd]));
console.log(`wrote ${out} (device=${device}, post-timestamp=${ts})`);
