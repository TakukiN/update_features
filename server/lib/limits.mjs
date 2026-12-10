// 送信元ごとのレート制限（トークンバケット）と、ログインの総当たり対策（REQ-FOTA-S22, S30）

export class RateLimiter {
  /** @param {number} rate 1 秒あたりの補充数 @param {number} burst 最大の貯め */
  constructor(rate, burst) {
    this.rate = rate;
    this.burst = burst;
    this.buckets = new Map();
  }

  take(key, cost = 1) {
    const now = Date.now();
    let b = this.buckets.get(key);
    if (!b) { b = { tokens: this.burst, at: now }; this.buckets.set(key, b); }
    b.tokens = Math.min(this.burst, b.tokens + ((now - b.at) / 1000) * this.rate);
    b.at = now;
    if (this.buckets.size > 50000) this.buckets.clear();
    if (b.tokens < cost) return false;
    b.tokens -= cost;
    return true;
  }
}

/** 5 分間に 10 回失敗したら 15 分ブロックする */
export class Lockout {
  constructor({ windowMs = 5 * 60000, maxFailures = 10, blockMs = 15 * 60000 } = {}) {
    Object.assign(this, { windowMs, maxFailures, blockMs });
    this.state = new Map(); // key -> { fails: number[], blockedUntil }
  }

  blocked(key) {
    const s = this.state.get(key);
    return !!(s && s.blockedUntil && s.blockedUntil > Date.now());
  }

  /** @returns {boolean} この失敗でブロックに入ったか */
  fail(key) {
    const now = Date.now();
    const s = this.state.get(key) || { fails: [], blockedUntil: 0 };
    s.fails = s.fails.filter((t) => now - t < this.windowMs);
    s.fails.push(now);
    let newlyBlocked = false;
    if (s.fails.length >= this.maxFailures) {
      s.blockedUntil = now + this.blockMs;
      s.fails = [];
      newlyBlocked = true;
    }
    this.state.set(key, s);
    return newlyBlocked;
  }

  success(key) {
    this.state.delete(key);
  }
}
