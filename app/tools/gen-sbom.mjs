// クライアントの SBOM（CycloneDX 1.5）を作り、assets/sbom.cdx.json に置く（REQ-FOTA-V01）。
// クライアントは外部のライブラリを含まない。実行時に使うのは端末の Android フレームワークだけ。
//   node tools/gen-sbom.mjs <buildToolsVersion> <compileSdk>
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const [bt = '?', sdk = '?'] = process.argv.slice(2);
const product = JSON.parse(fs.readFileSync(path.join(ROOT, 'assets', 'product.json'), 'utf8'));

const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
const h = crypto.createHash('sha256');
for (const f of [path.join(ROOT, 'AndroidManifest.xml'), ...walk(path.join(ROOT, 'src')).sort()]) h.update(fs.readFileSync(f));

const bom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  serialNumber: `urn:uuid:${crypto.randomUUID()}`,
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: { components: [{ type: 'application', name: 'fota app gen-sbom.mjs', version: product.version }] },
    component: {
      type: 'application', 'bom-ref': 'fota-client', name: 'local.fota.client', version: product.version,
      supplier: { name: product.manufacturer },
      hashes: [{ alg: 'SHA-256', content: h.digest('hex') }],
      licenses: [{ license: { name: 'TODO: ライセンス（事業側で決める）' } }],
      properties: [
        { name: 'build:android-build-tools', value: bt },
        { name: 'build:compileSdk', value: sdk },
        { name: 'build:minSdk', value: '31' },
      ],
    },
  },
  components: [
    {
      type: 'platform', 'bom-ref': 'android-framework', name: 'Android framework (device provided)', version: 'device',
      description: '実行時に端末が提供する。APK には含まない。SystemApi の android.os.UpdateEngine を使う',
      licenses: [{ license: { id: 'Apache-2.0' } }],
      externalReferences: [{ type: 'website', url: 'https://source.android.com/' }],
    },
  ],
  dependencies: [{ ref: 'fota-client', dependsOn: ['android-framework'] }],
};
fs.writeFileSync(path.join(ROOT, 'assets', 'sbom.cdx.json'), JSON.stringify(bom, null, 2));
console.log('wrote assets/sbom.cdx.json');
