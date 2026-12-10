#!/usr/bin/env python3
"""
端末の今のスロットのイメージから、本物の A/B フル OTA（payload.bin 入りの zip）を作る。

用途: 正常系（ダウンロード → 書き込み → 再起動 → スロット切り替え）の通し試験。
中身は今と同じ版の「入れ直し（reinstall）」。新しい版を作るものではない。

形式は AOSP の update_engine に合わせた（出典: platform/system/update_engine の
update_metadata.proto、payload_consumer/delta_performer.cc、payload_metadata.cc）。
  - ヘッダ: "CrAU" + major(uint64 BE)=2 + manifest の長さ(uint64 BE) + メタデータ署名の長さ(uint32 BE)
  - manifest（DeltaArchiveManifest）→ メタデータ署名 → データ → payload 署名
  - 署名する範囲: ヘッダ + manifest + データ（2 つの署名そのものは含めない）
  - フル payload は minor_version 0。全ゼロの塊は ZERO、ほかは REPLACE_XZ（チェックなし）か REPLACE
  - FILE_HASH は payload 全体、METADATA_HASH はヘッダ + manifest の SHA-256

使い方:
  python make-clone-ota.py --images DIR --parts parts.txt --key testkey.pem --out out.zip \
      --fingerprint FP --device DEV --timestamp UTC --spl YYYY-MM-DD --group NAME --group-size BYTES
parts.txt は「名前 バイト数 static|dyn」を 1 行ずつ。
"""
import argparse, base64, hashlib, lzma, os, struct, subprocess, sys, tempfile, zipfile
from concurrent.futures import ProcessPoolExecutor

BLOCK = 4096
CHUNK = 2 * 1024 * 1024  # 1 操作あたり 2 MiB（AOSP の既定と同じ大きさ）
REPLACE, ZERO, REPLACE_XZ = 0, 6, 8


# ---------------- protobuf を手で組む（依存を増やさない） ----------------
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def f_varint(field, n):
    return varint(field << 3 | 0) + varint(n)


def f_bytes(field, b):
    if isinstance(b, str):
        b = b.encode()
    return varint(field << 3 | 2) + varint(len(b)) + b


def f_fixed32(field, n):
    return varint(field << 3 | 5) + struct.pack('<I', n)


def extent(start, num):
    return f_varint(1, start) + f_varint(2, num)


# ---------------- 圧縮（並列） ----------------
def encode_chunk(data):
    """塊 1 つを、ZERO / REPLACE_XZ / REPLACE のどれで送るかを決める"""
    if data.count(0) == len(data):
        return ZERO, b''
    xz = lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_NONE,
                       filters=[{'id': lzma.FILTER_LZMA2, 'preset': 1}])
    if len(xz) < len(data):
        return REPLACE_XZ, xz
    return REPLACE, data


def read_chunks(path, size):
    with open(path, 'rb') as f:
        off = 0
        while off < size:
            d = f.read(min(CHUNK, size - off))
            if len(d) % BLOCK:
                d += b'\0' * (BLOCK - len(d) % BLOCK)
            yield off, d
            off += len(d)


def sign(key, digest):
    """PKCS#1 v1.5（DigestInfo つき SHA-256）。update_engine の RSA 検証と同じ形"""
    with tempfile.NamedTemporaryFile(delete=False) as t:
        t.write(digest)
    try:
        return subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', key, '-pkeyopt', 'digest:sha256', '-in', t.name],
                              check=True, capture_output=True).stdout
    finally:
        os.unlink(t.name)


def signatures_blob(sig):
    one = f_bytes(2, sig) + f_fixed32(3, len(sig))
    return f_bytes(1, one)


def main():
    ap = argparse.ArgumentParser()
    for a in ['images', 'parts', 'key', 'out', 'fingerprint', 'device', 'spl', 'group']:
        ap.add_argument('--' + a, required=True)
    ap.add_argument('--timestamp', type=int, required=True)
    ap.add_argument('--group-size', type=int, required=True)
    ap.add_argument('--workers', type=int, default=os.cpu_count() or 4)
    o = ap.parse_args()

    parts = []
    for line in open(o.parts, encoding='utf-8'):
        if line.strip():
            name, size, kind = line.split()
            parts.append((name, int(size), kind))
    for name, size, _ in parts:
        p = os.path.join(o.images, name + '.img')
        if os.path.getsize(p) != size or size % BLOCK:
            sys.exit(f'{name}: size mismatch or not block aligned')

    # 1) データを作る（一時ファイルへ）。操作ごとに data_offset とハッシュを記録
    tmpdir = os.path.dirname(os.path.abspath(o.out))
    data_path = os.path.join(tmpdir, 'payload-data.tmp')
    part_msgs = []
    offset = 0
    with open(data_path, 'wb') as data, ProcessPoolExecutor(o.workers) as pool:
        for name, size, kind in parts:
            ops = []
            whole = hashlib.sha256()
            img = os.path.join(o.images, name + '.img')
            chunks = list(read_chunks(img, size))
            # メモリを抑えるため 64 塊ずつ並列に圧縮
            for i in range(0, len(chunks), 64):
                batch = chunks[i:i + 64]
                for (off, raw), (typ, blob) in zip(batch, pool.map(encode_chunk, [d for _, d in batch])):
                    whole.update(raw)
                    op = f_varint(1, typ)
                    if blob:
                        op += f_varint(2, offset) + f_varint(3, len(blob))
                        data.write(blob)
                        offset += len(blob)
                    op += f_bytes(6, extent(off // BLOCK, len(raw) // BLOCK))
                    if blob:
                        op += f_bytes(8, hashlib.sha256(blob).digest())
                    ops.append(op)
                chunks[i:i + 64] = [None] * len(batch)
            msg = f_bytes(1, name)
            msg += f_bytes(7, f_varint(1, size) + f_bytes(2, whole.digest()))
            for op in ops:
                msg += f_bytes(8, op)
            part_msgs.append(msg)
            print(f'{name}: {size} B, {len(ops)} ops, data so far {offset} B', flush=True)

    # 2) manifest（payload 署名の位置と長さは、長さ固定なので先に決まる）
    key_bits = int(subprocess.run(['openssl', 'rsa', '-in', o.key, '-noout', '-text'], capture_output=True, text=True)
                   .stdout.split('(')[1].split(' ')[0])
    sig_len = len(signatures_blob(b'\0' * (key_bits // 8)))
    dyn = [n for n, _, k in parts if k == 'dyn']
    group = f_bytes(1, o.group) + f_varint(2, o.group_size) + b''.join(f_bytes(3, n) for n in dyn)
    dpm = f_bytes(1, group) + f_varint(2, 1) + f_varint(3, 0)  # snapshot_enabled=true, vabc_enabled=false
    manifest = f_varint(3, BLOCK) + f_varint(4, offset) + f_varint(5, sig_len) + f_varint(12, 0)
    manifest += b''.join(f_bytes(13, m) for m in part_msgs)
    manifest += f_varint(14, o.timestamp) + f_bytes(15, dpm) + f_bytes(18, o.spl)

    meta_sig_len = len(signatures_blob(b'\0' * (key_bits // 8)))
    header = b'CrAU' + struct.pack('>QQI', 2, len(manifest), meta_sig_len)
    metadata = header + manifest
    meta_sig = signatures_blob(sign(o.key, hashlib.sha256(metadata).digest()))
    assert len(meta_sig) == meta_sig_len

    signed = hashlib.sha256(metadata)
    with open(data_path, 'rb') as f:
        for b in iter(lambda: f.read(8 << 20), b''):
            signed.update(b)
    payload_sig = signatures_blob(sign(o.key, signed.digest()))
    assert len(payload_sig) == sig_len

    # 3) zip（payload.bin は無圧縮で置く: update_engine が zip の中を直接読む）
    file_hash = hashlib.sha256()
    total = len(metadata) + len(meta_sig) + offset + len(payload_sig)
    with zipfile.ZipFile(o.out, 'w', zipfile.ZIP_STORED, allowZip64=True) as z:
        with z.open(zipfile.ZipInfo('payload.bin', date_time=(2009, 1, 1, 0, 0, 0)), 'w', force_zip64=True) as w:
            for b in (metadata, meta_sig):
                w.write(b)
                file_hash.update(b)
            with open(data_path, 'rb') as f:
                for b in iter(lambda: f.read(8 << 20), b''):
                    w.write(b)
                    file_hash.update(b)
            w.write(payload_sig)
            file_hash.update(payload_sig)
        props = (f'FILE_HASH={base64.b64encode(file_hash.digest()).decode()}\n'
                 f'FILE_SIZE={total}\n'
                 f'METADATA_HASH={base64.b64encode(hashlib.sha256(metadata).digest()).decode()}\n'
                 f'METADATA_SIZE={len(metadata)}\n')
        z.writestr('payload_properties.txt', props)
        z.writestr('META-INF/com/android/metadata',
                   'ota-type=AB\nota-required-cache=0\n'
                   f'post-build={o.fingerprint}\npost-timestamp={o.timestamp}\npost-security-patch-level={o.spl}\n'
                   f'pre-device={o.device}\n')
    os.unlink(data_path)
    print(f'payload.bin {total} B  ->  {o.out}')
    print(props)


if __name__ == '__main__':
    main()
