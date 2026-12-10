// 端末アプリの攻撃シナリオ試験（実機。REQ-FOTA-C03, C20〜C23, C31）
//   前提: 本物のサーバは止めておく（この試験が 8766 で起動する）。端末は承認済み。
//   ANDROID_SERIAL で端末を指定する。PC の 8765 が使用中なら FOTA_PROXY_PORT で中継の番号を変える（終わったら adb reverse を戻す）。
//   node tests/client-device.mjs
// 結果は ../docs/test-records/client-device-<日時>.json に残す。
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const adb = (...a) => execFileSync('adb', a, { encoding: 'utf8' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const RETRY = ['もう一度試す', 'ダウンロードしてインストール', 'Try again', 'Download and install'];
function tapRetry() {
  adb('shell', 'am', 'start', '-n', 'local.fota.client/.MainActivity');
  execFileSync('node', ['-e', 'setTimeout(()=>{},2500)']);
  adb('shell', 'uiautomator', 'dump', '/sdcard/fota-ui.xml');
  const x = adb('exec-out', 'cat', '/sdcard/fota-ui.xml');
  for (const m of x.matchAll(/<node [^>]*>/g)) {
    const t = (m[0].match(/ text="([^"]*)"/) || [])[1];
    const b = m[0].match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
    if (RETRY.includes(t) && b) {
      adb('shell', 'input', 'tap', String((+b[1] + +b[3]) >> 1), String((+b[2] + +b[4]) >> 1));
      return;
    }
  }
}

const CASES = [
  { id: 'C-T01', req: 'REQ-FOTA-C03', mode: 'foreign-ca', title: '別の CA の証明書を出す偽サーバ', expect: /h_check_failed \/ SSLHandshakeException/ },
  { id: 'C-T02', req: 'REQ-FOTA-C21', mode: 'downgrade', title: '古い版への更新（ダウングレード）', expect: /h_rejected \/ .*: downgrade/ },
  { id: 'C-T03', req: 'REQ-FOTA-C22', mode: 'wrong-device', title: '別機種用の更新', expect: /h_rejected \/ .*: device_mismatch/ },
  { id: 'C-T04', req: 'REQ-FOTA-C23', mode: 'oversize', title: '上限を超える大きさの更新', expect: /h_rejected \/ .*: size_out_of_range/ },
  { id: 'C-T05', req: 'REQ-FOTA-C20', mode: 'tamper-ota', title: '取得の途中で中身を 1 バイト書き換える', expect: /h_rejected \/ .*: sha256_mismatch/ },
  { id: 'C-T06', req: 'REQ-FOTA-C31', mode: 'pass', title: '正しい経路（偽の payload を update_engine が拒否し、結果を報告）', expect: /h_apply_failed \/ .*DOWNLOAD_INVALID_METADATA_MAGIC_STRING/ },
];

function startNode(args, env = {}) {
  const p = spawn(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  return new Promise((resolve, reject) => {
    p.stdout.on('data', (d) => { if (/listening/.test(d)) resolve(p); });
    p.on('exit', (c) => reject(new Error(`exit ${c}`)));
  });
}

const results = [];
const upstream = await startNode(['server.mjs'], { FOTA_PORT: '8766' });
const PROXY = process.env.FOTA_PROXY_PORT || '8765';
adb('reverse', 'tcp:8765', 'tcp:' + PROXY);
try {
  for (const t of CASES) {
    const proxy = await startNode(['tests/tools/evil-proxy.mjs', t.mode]);
    adb('logcat', '-c');
    adb('shell', 'cmd', 'jobscheduler', 'run', '-f', 'local.fota.client', '4201');
    let lines = '';
    for (let i = 0; i < 30; i++) {
      await sleep(1000);
      lines = adb('logcat', '-d', '-s', 'FOTA:I').split('\n').filter((l) => l.includes('history:')).join('\n');
      if (t.expect.test(lines)) break;
      // 自動の再試行をやめている版（同じ版に 2 回失敗）は、画面の「もう一度試す」で手動に切り替える
      if ((t.mode === 'pass' || t.mode === 'tamper-ota') && i === 6) tapRetry();
    }
    proxy.kill();
    const ok = t.expect.test(lines);
    const evidence = lines.split('\n').map((l) => l.replace(/^.*history: /, '')).filter(Boolean).slice(-4);
    results.push({ id: t.id, req: t.req, title: t.title, mode: t.mode, result: ok ? 'PASS' : 'FAIL', evidence });
    console.log(`${ok ? 'PASS' : 'FAIL'} ${t.id} ${t.title}\n   ${evidence.join('\n   ')}`);
    await sleep(1500);
  }
} finally {
  upstream.kill();
}
const at = new Date().toISOString();
const dir = path.join(ROOT, '..', 'docs', 'test-records');
fs.mkdirSync(dir, { recursive: true });
const summary = { PASS: results.filter((r) => r.result === 'PASS').length, FAIL: results.filter((r) => r.result === 'FAIL').length };
fs.writeFileSync(path.join(dir, `client-device-${at.replace(/[:.]/g, '-')}.json`), JSON.stringify({ product: 'local.fota.client', version: '2.1.0', at, summary, results }, null, 2));
console.log(JSON.stringify(summary));
process.exit(summary.FAIL ? 1 : 0);
