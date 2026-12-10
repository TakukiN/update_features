#!/usr/bin/env python3
"""
A/B OTA（zip）を、端末に入れる前に PC で確かめる。make-clone-ota.py とは別の作りで読む。
  - manifest は protobuf ライブラリで解く（手組みのエンコーダの誤りを、同じ作りで見逃さない）
  - 署名は「端末の otacerts の証明書」の公開鍵で openssl が検証する（秘密鍵は使わない）
  - payload_properties の FILE_HASH / FILE_SIZE / METADATA_HASH / METADATA_SIZE を計算し直す
  - 各パーティションを操作どおりに組み立て、manifest のハッシュと、期待値（任意）に一致するかを見る

使い方: python verify-ota.py OTA.zip --cert otacert.pem [--expect sha256s.txt]
  sha256s.txt は「名前 SHA-256」を 1 行ずつ（端末で測った値）
"""
import argparse, base64, hashlib, lzma, os, struct, subprocess, sys, tempfile, zipfile
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

F = descriptor_pb2.FieldDescriptorProto
TYPES = {'u64': F.TYPE_UINT64, 'u32': F.TYPE_UINT32, 'i64': F.TYPE_INT64, 'bool': F.TYPE_BOOL,
         'bytes': F.TYPE_BYTES, 'str': F.TYPE_STRING, 'fx32': F.TYPE_FIXED32, 'enum': F.TYPE_INT32}
# update_metadata.proto（AOSP platform/system/update_engine）のうち、確かめに使う項目
SCHEMA = {
    'Extent': [('start_block', 1, 'u64'), ('num_blocks', 2, 'u64')],
    'Signature': [('version', 1, 'u32'), ('data', 2, 'bytes'), ('unpadded_signature_size', 3, 'fx32')],
    'Signatures': [('signatures', 1, '*Signature')],
    'PartitionInfo': [('size', 1, 'u64'), ('hash', 2, 'bytes')],
    'InstallOperation': [('type', 1, 'enum'), ('data_offset', 2, 'u64'), ('data_length', 3, 'u64'),
                         ('src_extents', 4, '*Extent'), ('dst_extents', 6, '*Extent'), ('data_sha256_hash', 8, 'bytes')],
    'PartitionUpdate': [('partition_name', 1, 'str'), ('run_postinstall', 2, 'bool'), ('old_partition_info', 6, 'PartitionInfo'),
                        ('new_partition_info', 7, 'PartitionInfo'), ('operations', 8, '*InstallOperation'), ('version', 17, 'str')],
    'DynamicPartitionGroup': [('name', 1, 'str'), ('size', 2, 'u64'), ('partition_names', 3, '*str')],
    'DynamicPartitionMetadata': [('groups', 1, '*DynamicPartitionGroup'), ('snapshot_enabled', 2, 'bool'), ('vabc_enabled', 3, 'bool')],
    'DeltaArchiveManifest': [('block_size', 3, 'u32'), ('signatures_offset', 4, 'u64'), ('signatures_size', 5, 'u64'),
                             ('minor_version', 12, 'u32'), ('partitions', 13, '*PartitionUpdate'), ('max_timestamp', 14, 'i64'),
                             ('dynamic_partition_metadata', 15, 'DynamicPartitionMetadata'), ('partial_update', 16, 'bool'),
                             ('security_patch_level', 18, 'str')],
}


def classes():
    fd = descriptor_pb2.FileDescriptorProto(name='um.proto', package='um', syntax='proto2')
    for msg, fields in SCHEMA.items():
        m = fd.message_type.add(name=msg)
        for name, num, t in fields:
            rep = t.startswith('*')
            t = t.lstrip('*')
            f = m.field.add(name=name, number=num, label=F.LABEL_REPEATED if rep else F.LABEL_OPTIONAL)
            if t in TYPES:
                f.type = TYPES[t]
            else:
                f.type, f.type_name = F.TYPE_MESSAGE, '.um.' + t
    pool = descriptor_pool.DescriptorPool()
    pool.Add(fd)
    return {n: message_factory.GetMessageClass(pool.FindMessageTypeByName('um.' + n)) for n in SCHEMA}


def verify_sig(cert, digest, sigs_blob, C, what):
    sigs = C['Signatures']()
    sigs.ParseFromString(sigs_blob)
    if len(sigs.signatures) != 1:
        return f'{what}: signatures={len(sigs.signatures)}'
    s = sigs.signatures[0]
    data = s.data[:s.unpadded_signature_size] if s.unpadded_signature_size else s.data
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, 'h'), 'wb').write(digest)
        open(os.path.join(d, 's'), 'wb').write(data)
        pub = subprocess.run(['openssl', 'x509', '-in', cert, '-noout', '-pubkey'], capture_output=True, check=True).stdout
        open(os.path.join(d, 'p'), 'wb').write(pub)
        r = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', os.path.join(d, 'p'), '-pkeyopt', 'digest:sha256',
                            '-in', os.path.join(d, 'h'), '-sigfile', os.path.join(d, 's')], capture_output=True, text=True)
    return None if r.returncode == 0 else f'{what}: {r.stdout.strip()} {r.stderr.strip()}'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zip')
    ap.add_argument('--cert', required=True)
    ap.add_argument('--expect')
    o = ap.parse_args()
    C = classes()
    errors = []
    z = zipfile.ZipFile(o.zip)
    info = z.getinfo('payload.bin')
    if info.compress_type != zipfile.ZIP_STORED:
        errors.append('payload.bin is compressed')
    props = dict(l.split('=', 1) for l in z.read('payload_properties.txt').decode().split() if '=' in l)
    print('metadata:', z.read('META-INF/com/android/metadata').decode().replace('\n', ' | '))
    with z.open('payload.bin') as f:
        head = f.read(24)
        magic, major, msize, sigsize = head[:4], *struct.unpack('>QQI', head[4:])
        if magic != b'CrAU' or major != 2:
            sys.exit(f'bad header {magic} {major}')
        mbytes = f.read(msize)
        metasig = f.read(sigsize)
        man = C['DeltaArchiveManifest']()
        man.ParseFromString(mbytes)
        metadata = head + mbytes
        e = verify_sig(o.cert, hashlib.sha256(metadata).digest(), metasig, C, 'metadata signature')
        errors += [e] if e else []
        if props.get('METADATA_SIZE') != str(len(metadata)):
            errors.append('METADATA_SIZE')
        if props.get('METADATA_HASH') != base64.b64encode(hashlib.sha256(metadata).digest()).decode():
            errors.append('METADATA_HASH')
        dpm = man.dynamic_partition_metadata
        print(f'block {man.block_size} minor {man.minor_version} max_timestamp {man.max_timestamp} spl {man.security_patch_level} '
              f'partial {man.partial_update} snapshot {dpm.snapshot_enabled} vabc {dpm.vabc_enabled}')
        for g in dpm.groups:
            print(f'group {g.name} size {g.size}: {",".join(g.partition_names)}')
        if man.minor_version != 0 or any(p.HasField('old_partition_info') for p in man.partitions):
            errors.append('not a full payload')

        # データ領域を順に読み、各パーティションを組み立ててハッシュを取る
        data_start = 24 + msize + sigsize
        signed = hashlib.sha256(metadata)
        whole = hashlib.sha256(head + mbytes + metasig)
        pos = 0
        expect = {}
        if o.expect:
            for l in open(o.expect, encoding='utf-8'):
                if l.strip():
                    n, h = l.split()
                    expect[n] = h
        bs = man.block_size
        for p in man.partitions:
            h = hashlib.sha256()
            next_block = 0
            for op in p.operations:
                if len(op.dst_extents) != 1 or op.dst_extents[0].start_block != next_block:
                    errors.append(f'{p.partition_name}: extents not sequential')
                n = op.dst_extents[0].num_blocks * bs
                next_block += op.dst_extents[0].num_blocks
                if op.data_length:
                    if op.data_offset != pos:
                        errors.append(f'{p.partition_name}: data_offset gap')
                    blob = f.read(op.data_length)
                    pos += len(blob)
                    signed.update(blob)
                    whole.update(blob)
                    if hashlib.sha256(blob).digest() != op.data_sha256_hash:
                        errors.append(f'{p.partition_name}: op hash')
                if op.type == 6:
                    out = b'\0' * n
                elif op.type == 8:
                    try:
                        out = lzma.decompress(blob, format=lzma.FORMAT_XZ)
                    except lzma.LZMAError:
                        errors.append(f'{p.partition_name}: xz data corrupt')
                        out = b''
                elif op.type == 0:
                    out = blob
                else:
                    errors.append(f'{p.partition_name}: unexpected op {op.type}')
                    continue
                if len(out) != n:
                    errors.append(f'{p.partition_name}: op output {len(out)} != {n}')
                h.update(out)
            size = p.new_partition_info.size
            ok_size = next_block * bs == size
            ok_hash = h.digest() == p.new_partition_info.hash
            ok_dev = p.partition_name not in expect or expect[p.partition_name] == h.hexdigest()
            print(f'{"OK " if ok_size and ok_hash and ok_dev else "NG "} {p.partition_name:20} {size:>12} ops {len(p.operations):>5}'
                  f'{"  = device" if p.partition_name in expect and ok_dev else ""}')
            if not (ok_size and ok_hash and ok_dev):
                errors.append(f'{p.partition_name}: size {ok_size} hash {ok_hash} device {ok_dev}')
        if pos != man.signatures_offset:
            errors.append(f'signatures_offset {man.signatures_offset} != {pos}')
        psig = f.read(man.signatures_size)
        whole.update(psig)
        e = verify_sig(o.cert, signed.digest(), psig, C, 'payload signature')
        errors += [e] if e else []
        if f.read(1):
            errors.append('trailing bytes after payload signature')
    total = data_start + pos + man.signatures_size
    if props.get('FILE_SIZE') != str(total) or info.file_size != total:
        errors.append('FILE_SIZE')
    if props.get('FILE_HASH') != base64.b64encode(whole.digest()).decode():
        errors.append('FILE_HASH')
    missing = set(expect) - {p.partition_name for p in man.partitions}
    if missing:
        errors.append(f'partitions missing: {sorted(missing)}')
    print('signatures: metadata + payload verified with', os.path.basename(o.cert) if not any('signature' in e for e in errors) else 'FAILED')
    print('RESULT:', 'PASS' if not errors else 'FAIL')
    for e in errors:
        print('  -', e)
    sys.exit(1 if errors else 0)


if __name__ == '__main__':
    try:
        main()
    except (zipfile.BadZipFile, struct.error, ValueError) as e:  # 壊れた zip・途中で切れた payload
        print('RESULT: FAIL')
        print('  -', type(e).__name__, e)
        sys.exit(1)
