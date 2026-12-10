// 段階配信と自動停止（F-S01, F-S02）
//
// 配信の対象: 有効なリリースのうち、
//   1. 対象グループが空、または端末のグループが含まれる
//   2. 端末 ID とリリース ID から決まる 0〜99 の値が、配信の割合より小さい（同じ端末は割合を広げても外れない）
//   3. 自動停止していない
// 自動停止: 結果が minSamples 件以上たまり、失敗の割合が failThreshold% 以上になったら止める。
//           止めた理由と時刻を残し、管理者が「再開」するまで配らない。
import crypto from 'node:crypto';
import fs from 'node:fs';

export const DEFAULT_PLAN = { percent: 100, groups: [], failThreshold: 20, minSamples: 3, halted: false };
const FAIL = new Set(['FAILED', 'HASH_MISMATCH', 'REJECTED', 'ROLLED_BACK']);
const DONE = new Set(['UPDATED', 'APPLIED']);
const ACTIVE = new Set(['DOWNLOADING', 'APPLY_REQUESTED']);

export function bucket(deviceId, releaseId) {
  return crypto.createHash('sha256').update(`${releaseId}:${deviceId}`).digest().readUInt16BE(0) % 100;
}

export class Rollout {
  constructor(file) {
    this.file = file;
    try { this.data = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { this.data = { plans: {}, outcomes: {} }; }
    this.data.plans ||= {};
    this.data.outcomes ||= {};
  }

  save() {
    fs.writeFileSync(this.file, JSON.stringify(this.data, null, 2), { mode: 0o600 });
  }

  plan(id) {
    return { ...DEFAULT_PLAN, ...(this.data.plans[id] || {}) };
  }

  /** 配信の計画を変える。値は検査してから入れる */
  setPlan(id, { percent, groups, failThreshold, minSamples }) {
    const p = this.plan(id);
    if (percent !== undefined) {
      const n = Number(percent);
      if (!Number.isInteger(n) || n < 0 || n > 100) return { ok: false, reason: 'bad_percent' };
      p.percent = n;
    }
    if (groups !== undefined) {
      if (!Array.isArray(groups) || groups.length > 20 || !groups.every((g) => typeof g === 'string' && /^[\p{L}\p{N}._ -]{1,32}$/u.test(g))) return { ok: false, reason: 'bad_groups' };
      p.groups = [...new Set(groups.map((g) => g.trim()).filter(Boolean))];
    }
    if (failThreshold !== undefined) {
      const n = Number(failThreshold);
      if (!Number.isInteger(n) || n < 1 || n > 100) return { ok: false, reason: 'bad_threshold' };
      p.failThreshold = n;
    }
    if (minSamples !== undefined) {
      const n = Number(minSamples);
      if (!Number.isInteger(n) || n < 1 || n > 10000) return { ok: false, reason: 'bad_min_samples' };
      p.minSamples = n;
    }
    this.data.plans[id] = p;
    this.save();
    return { ok: true, plan: p };
  }

  resume(id) {
    const p = this.plan(id);
    p.halted = false;
    delete p.haltReason;
    delete p.haltedAt;
    this.data.plans[id] = p;
    // 再開の前の失敗は数え直さない（原因を直したので、新しい結果で判断する）
    this.data.outcomes[id] = Object.fromEntries(Object.entries(this.data.outcomes[id] || {}).filter(([, s]) => !FAIL.has(s)));
    this.save();
  }

  /** 端末にこのリリースを配ってよいか */
  eligible(release, dev) {
    const p = this.plan(release.id);
    if (p.halted) return false;
    if (p.groups.length && !p.groups.includes(dev.group || '')) return false;
    return bucket(dev.id, release.id) < p.percent;
  }

  /** 端末からの報告を記録し、自動停止を判断する。止めたら理由を返す */
  record(releaseId, deviceId, status) {
    if (!releaseId || !/^[A-Za-z0-9._-]{1,64}$/.test(releaseId)) return null;
    const o = (this.data.outcomes[releaseId] ||= {});
    o[deviceId] = status;
    let halted = null;
    const s = this.stats(releaseId);
    const p = this.plan(releaseId);
    if (!p.halted && s.failed + s.done >= p.minSamples && (s.failed * 100) / (s.failed + s.done) >= p.failThreshold) {
      p.halted = true;
      p.haltedAt = new Date().toISOString();
      p.haltReason = `失敗 ${s.failed} 件 / 結果 ${s.failed + s.done} 件（${Math.round((s.failed * 100) / (s.failed + s.done))}%）がしきい値 ${p.failThreshold}% 以上`;
      this.data.plans[releaseId] = p;
      halted = p.haltReason;
    }
    this.save();
    return halted;
  }

  /** その端末がそのリリースで最後に報告した状態（無ければ undefined） */
  outcome(releaseId, deviceId) {
    return this.data.outcomes[releaseId]?.[deviceId];
  }

  stats(releaseId) {
    const o = this.data.outcomes[releaseId] || {};
    const v = Object.values(o);
    return {
      done: v.filter((s) => DONE.has(s)).length,
      failed: v.filter((s) => FAIL.has(s)).length,
      active: v.filter((s) => ACTIVE.has(s)).length,
      total: v.length,
    };
  }
}
