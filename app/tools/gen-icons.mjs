// アプリのアイコンと画面の絵を、1 か所の定義から作る。
//   Android の vector drawable（res/drawable）と、確認・文書用の SVG（docs/ux/icons/）を書き出す。
//   node tools/gen-icons.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const RES = path.join(ROOT, 'res');
const SVG_OUT = path.join(ROOT, '..', 'docs', 'ux', 'icons');
const BRAND = '#1F4FD8';

// 形は {d, fill?, stroke?, width?} の並び。色は 'fg'（前景）か 'bg'（背景）か具体値
const ring = (cx, cy, r, w, head) => {
  // 上から時計回りに 300 度の弧と、終わりの矢じり
  const rad = (a) => (a * Math.PI) / 180;
  const p = (a, rr = r) => [cx + rr * Math.cos(rad(a)), cy + rr * Math.sin(rad(a))].map((v) => +v.toFixed(2));
  const [sx, sy] = p(-90); const [ex, ey] = p(210);
  const dir = [-Math.sin(rad(210)), Math.cos(rad(210))];
  const nor = [Math.cos(rad(210)), Math.sin(rad(210))];
  const tip = [ex + head * 1.15 * dir[0], ey + head * 1.15 * dir[1]].map((v) => +v.toFixed(2));
  const b1 = [ex + head * nor[0], ey + head * nor[1]].map((v) => +v.toFixed(2));
  const b2 = [ex - head * nor[0], ey - head * nor[1]].map((v) => +v.toFixed(2));
  return [
    { d: `M${sx},${sy} A${r},${r} 0 1 1 ${ex},${ey}`, stroke: 'fg', width: w },
    { d: `M${tip[0]},${tip[1]} L${b1[0]},${b1[1]} L${b2[0]},${b2[1]} Z`, fill: 'fg' },
  ];
};
const shield = (cx, top, w, h) => {
  const l = cx - w / 2; const r = cx + w / 2; const b = top + h;
  const s = (v) => +v.toFixed(2);
  return `M${cx},${top} L${r},${s(top + h * 0.15)} V${s(top + h * 0.46)} C${r},${s(top + h * 0.73)} ${s(cx + w * 0.25)},${s(top + h * 0.9)} ${cx},${b} C${s(cx - w * 0.25)},${s(top + h * 0.9)} ${l},${s(top + h * 0.73)} ${l},${s(top + h * 0.46)} V${s(top + h * 0.15)} Z`;
};

const ICONS = {
  // ランチャーの前景（108dp、安全域は中心から半径 33dp）
  ic_launcher_foreground: { size: 108, shapes: [
    ...ring(54, 54, 24, 6, 6.5),
    { d: shield(54, 41, 22, 26), fill: 'fg' },
    { d: 'M48.5,54 L52.5,58 L59.5,50.5', stroke: BRAND, width: 3.2 },
  ] },
  // 通知の小さなアイコン（白一色）
  ic_notify: { size: 24, shapes: [
    ...ring(12, 12, 8.6, 2.2, 2.6),
    { d: shield(12, 7.2, 7.6, 9.4), fill: 'fg' },
  ] },
  // 画面の状態アイコン（48dp、線だけ。丸い背景は画面側で敷き、色はアプリ側で塗る）
  ic_state_ok: { size: 48, shapes: [
    { d: 'M12,25 L20.5,33.5 L36.5,16', stroke: 'fg', width: 5 },
  ] },
  ic_state_update: { size: 48, shapes: [
    { d: 'M24,9 V30 M15,22 L24,31 L33,22', stroke: 'fg', width: 4.6 },
    { d: 'M13,38.5 H35', stroke: 'fg', width: 4.6 },
  ] },
  ic_state_progress: { size: 48, shapes: [
    { d: 'M24,7 A17,17 0 1 1 23.99,7', stroke: 'fg', width: 4 },
    { d: 'M24,14.5 V24 L30.5,28.5', stroke: 'fg', width: 4 },
  ] },
  ic_state_reboot: { size: 48, shapes: [
    ...ring(24, 24, 14, 4.4, 5),
  ] },
  ic_state_warn: { size: 48, shapes: [
    { d: 'M24,10 V28', stroke: 'fg', width: 5.4 },
    { d: 'M24,37 V37.2', stroke: 'fg', width: 6 },
  ] },
  ic_state_error: { size: 48, shapes: [
    { d: 'M14,14 L34,34 M34,14 L14,34', stroke: 'fg', width: 5 },
  ] },
  ic_state_wait: { size: 48, shapes: [
    { d: 'M14,9 H34 M14,39 H34', stroke: 'fg', width: 4 },
    { d: 'M17,9 C17,19 31,20 31,24 C31,28 17,29 17,39 M31,9 C31,19 17,20 17,24 C17,28 31,29 31,39', stroke: 'fg', width: 3.4 },
  ] },
  // 上のバーの「その他」と「戻る」
  ic_more: { size: 24, shapes: [
    { d: 'M12,5.5 V5.6 M12,12 V12.1 M12,18.5 V18.6', stroke: 'fg', width: 3.2 },
  ] },
  ic_back: { size: 24, shapes: [
    { d: 'M19,12 H5.5 M11,6 L5,12 L11,18', stroke: 'fg', width: 2.2 },
  ] },
};

function vector(name, { size, shapes }) {
  const col = (c) => (c === 'fg' ? '#FFFFFFFF' : c);
  const paths = shapes.map((s) => s.stroke
    ? `    <path android:pathData="${s.d}" android:strokeColor="${col(s.stroke)}" android:strokeWidth="${s.width}" android:strokeLineCap="round" android:strokeLineJoin="round" android:fillColor="#00000000"/>`
    : `    <path android:pathData="${s.d}" android:fillColor="${col(s.fill)}"/>`).join('\n');
  return `<?xml version="1.0" encoding="utf-8"?>
<!-- tools/gen-icons.mjs が作る。手で直さない -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="${size}dp" android:height="${size}dp"
    android:viewportWidth="${size}" android:viewportHeight="${size}">
${paths}
</vector>
`;
}

function svg({ size, shapes }, fg, bg) {
  const col = (c) => (c === 'fg' ? fg : c);
  const body = shapes.map((s) => s.stroke
    ? `<path d="${s.d}" stroke="${col(s.stroke)}" stroke-width="${s.width}" stroke-linecap="round" stroke-linejoin="round" fill="none"/>`
    : `<path d="${s.d}" fill="${col(s.fill)}"/>`).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size * 4}" height="${size * 4}">${bg ? `<rect width="${size}" height="${size}" rx="${size * 0.22}" fill="${bg}"/>` : ''}${body}</svg>`;
}

fs.mkdirSync(path.join(RES, 'drawable'), { recursive: true });
fs.mkdirSync(path.join(RES, 'mipmap-anydpi-v26'), { recursive: true });
fs.mkdirSync(SVG_OUT, { recursive: true });
for (const [name, def] of Object.entries(ICONS)) {
  fs.writeFileSync(path.join(RES, 'drawable', `${name}.xml`), vector(name, def));
  const preview = name === 'ic_launcher_foreground' ? svg(def, '#FFFFFF', BRAND)
    : name === 'ic_notify' ? svg(def, '#FFFFFF', '#202124')
      : svg(def, name.startsWith('ic_state') ? BRAND : '#202124', null);
  fs.writeFileSync(path.join(SVG_OUT, `${name}.svg`), preview);
}
// アダプティブアイコン（背景色＋前景、テーマのアイコン用に単色版も）
const adaptive = `<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@color/brand"/>
    <foreground android:drawable="@drawable/ic_launcher_foreground"/>
    <monochrome android:drawable="@drawable/ic_launcher_foreground"/>
</adaptive-icon>
`;
fs.writeFileSync(path.join(RES, 'mipmap-anydpi-v26', 'ic_launcher.xml'), adaptive);
fs.writeFileSync(path.join(RES, 'mipmap-anydpi-v26', 'ic_launcher_round.xml'), adaptive);
console.log(`wrote ${Object.keys(ICONS).length} drawables and previews`);
