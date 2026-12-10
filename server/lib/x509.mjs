// X.509 証明書を Node.js の標準機能だけで作る（外部の openssl に頼らない）。
// 鍵は EC P-256、署名は ecdsa-with-SHA256。
//   - CA 証明書: BasicConstraints CA:TRUE pathlen:0（critical）、KeyUsage keyCertSign/cRLSign（critical）
//   - サーバ証明書: BasicConstraints CA:FALSE（critical）、KeyUsage digitalSignature（critical）、
//     EKU serverAuth、SAN（IP / DNS）
import crypto from 'node:crypto';
import net from 'node:net';

const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  let len;
  if (body.length < 0x80) len = Buffer.from([body.length]);
  else {
    const bytes = [];
    for (let n = body.length; n > 0; n >>= 8) bytes.unshift(n & 0xff);
    len = Buffer.from([0x80 | bytes.length, ...bytes]);
  }
  return Buffer.concat([Buffer.from([tag]), len, body]);
};
const seq = (...p) => tlv(0x30, ...p);
const set = (...p) => tlv(0x31, ...p);
const ctx = (n, ...p) => tlv(0xa0 + n, ...p); // 構造化・明示タグ
const int = (buf) => {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
};
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0]));
const octet = (b) => tlv(0x04, b);
const bitstr = (b, unused = 0) => tlv(0x03, Buffer.from([unused]), b);
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
function oid(s) {
  const p = s.split('.').map(Number);
  const out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) {
    const b = [];
    let n = v;
    do { b.unshift(n & 0x7f); n = Math.floor(n / 128); } while (n > 0);
    for (let i = 0; i < b.length - 1; i++) b[i] |= 0x80;
    out.push(...b);
  }
  return tlv(0x06, Buffer.from(out));
}
function time(d) {
  // 2050 年より前は UTCTime、以後は GeneralizedTime（RFC 5280 4.1.2.5）
  const iso = d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  return d.getUTCFullYear() < 2050 ? tlv(0x17, Buffer.from(iso.slice(2))) : tlv(0x18, Buffer.from(iso));
}
const name = (cn, o) => seq(
  ...(o ? [set(seq(oid('2.5.4.10'), utf8(o)))] : []),
  set(seq(oid('2.5.4.3'), utf8(cn))),
);
const ext = (id, critical, value) => seq(oid(id), ...(critical ? [bool(true)] : []), octet(value));
const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));

function keyId(spkiDer) {
  // SPKI の BIT STRING の中身（公開鍵）の SHA-1（RFC 5280 4.2.1.2 の方法 1）
  const pub = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' })
    .export({ format: 'jwk' });
  const raw = Buffer.concat([Buffer.from([4]), Buffer.from(pub.x, 'base64url'), Buffer.from(pub.y, 'base64url')]);
  return crypto.createHash('sha1').update(raw).digest();
}

/**
 * 証明書を作る。
 * @param {object} o
 * @param {crypto.KeyObject} o.publicKey  証明書に載せる公開鍵
 * @param {crypto.KeyObject} o.signingKey 署名する秘密鍵（自己署名なら対の秘密鍵）
 * @param {string} o.subjectCN, o.issuerCN, o.org
 * @param {boolean} o.ca
 * @param {string[]} [o.san] '127.0.0.1' や 'localhost'
 * @param {Buffer} [o.issuerKeyId]
 * @param {number} o.days
 * @returns {string} PEM
 */
export function makeCert(o) {
  const spki = o.publicKey.export({ format: 'der', type: 'spki' });
  const ski = keyId(spki);
  const now = new Date(Date.now() - 5 * 60 * 1000);
  const until = new Date(now.getTime() + o.days * 86400000);
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;

  const exts = [];
  if (o.ca) {
    exts.push(ext('2.5.29.19', true, seq(bool(true), int(Buffer.from([0])))));
    exts.push(ext('2.5.29.15', true, bitstr(Buffer.from([0x06]), 1))); // keyCertSign, cRLSign
  } else {
    exts.push(ext('2.5.29.19', true, seq()));
    exts.push(ext('2.5.29.15', true, bitstr(Buffer.from([0x80]), 7))); // digitalSignature
    exts.push(ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1')))); // serverAuth
    const names = (o.san || []).map((s) => (net.isIP(s)
      ? tlv(0x87, net.isIPv4(s) ? Buffer.from(s.split('.').map(Number)) : ipv6(s))
      : tlv(0x82, Buffer.from(s, 'ascii'))));
    exts.push(ext('2.5.29.17', false, seq(...names)));
  }
  exts.push(ext('2.5.29.14', false, octet(ski)));
  if (o.issuerKeyId) exts.push(ext('2.5.29.35', false, seq(tlv(0x80, o.issuerKeyId))));

  const tbs = seq(
    ctx(0, int(Buffer.from([2]))),
    int(serial),
    ECDSA_SHA256,
    name(o.issuerCN, o.org),
    seq(time(now), time(until)),
    name(o.subjectCN, o.org),
    spki,
    ctx(3, seq(...exts)),
  );
  const sig = crypto.sign('sha256', tbs, { key: o.signingKey, dsaEncoding: 'der' });
  const der = seq(tbs, ECDSA_SHA256, bitstr(sig));
  return `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}

function ipv6(s) {
  const [head, tail = ''] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const parts = [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return Buffer.from(parts.flatMap((p) => { const v = parseInt(p, 16); return [v >> 8, v & 0xff]; }));
}

export { keyId };
