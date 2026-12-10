// SBOM（CycloneDX 1.5、JSON）を作る（REQ-FOTA-V01）。
// サーバは npm の依存を持たないので、構成要素は「サーバ本体」と「Node.js ランタイム」。
// ビルドに使った道具ではなく、実行時に含まれるものを載せる。
//   node tools/gen-sbom.mjs   →  sbom/server.cdx.json
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..');
const product = JSON.parse(fs.readFileSync(path.join(ROOT, 'product.json'), 'utf8'));

// サーバのソース一式のハッシュ（どの中身の SBOM かを示す）
const files = ['server.mjs', ...fs.readdirSync(path.join(ROOT, 'lib')).map((f) => `lib/${f}`),
  ...fs.readdirSync(path.join(ROOT, 'public')).map((f) => `public/${f}`)].sort();
const h = crypto.createHash('sha256');
for (const f of files) h.update(f).update(fs.readFileSync(path.join(ROOT, f)));

const nodeVer = process.versions.node;
const bom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  serialNumber: `urn:uuid:${crypto.randomUUID()}`,
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: { components: [{ type: 'application', name: 'fota gen-sbom.mjs', version: product.version }] },
    component: {
      type: 'application', 'bom-ref': 'fota-server', name: 'fota-server', version: product.version,
      supplier: { name: product.manufacturer },
      hashes: [{ alg: 'SHA-256', content: h.digest('hex') }],
      licenses: [{ license: { name: 'TODO: ライセンス（事業側で決める）' } }],
    },
  },
  components: [
    {
      type: 'platform', 'bom-ref': 'nodejs', name: 'node', version: nodeVer,
      purl: `pkg:generic/nodejs/node@${nodeVer}`,
      supplier: { name: 'OpenJS Foundation' },
      licenses: [{ license: { id: 'MIT' } }],
      externalReferences: [{ type: 'website', url: 'https://nodejs.org/' }],
      properties: [
        { name: 'bundled:openssl', value: process.versions.openssl },
        { name: 'bundled:v8', value: process.versions.v8 },
        { name: 'bundled:llhttp', value: process.versions.llhttp },
        { name: 'bundled:zlib', value: process.versions.zlib },
      ],
    },
  ],
  dependencies: [{ ref: 'fota-server', dependsOn: ['nodejs'] }],
};
fs.mkdirSync(path.join(ROOT, 'sbom'), { recursive: true });
fs.writeFileSync(path.join(ROOT, 'sbom', 'server.cdx.json'), JSON.stringify(bom, null, 2));
console.log(`wrote sbom/server.cdx.json (node ${nodeVer}, openssl ${process.versions.openssl})`);
