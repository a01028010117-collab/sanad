/**
 * Sanad (سند) — Sliding-Window Rate Limiter (Zero Dependencies)
 */

export class RateLimiter {
  constructor() {
    this.buckets = new Map();
  }

  check(key, { limit = 60, windowMs = 60000 } = {}) {
    const now = Date.now();
    const cutoff = now - windowMs;
    let hits = this.buckets.get(key);
    if (!hits) {
      hits = [];
      this.buckets.set(key, hits);
    }
    while (hits.length > 0 && hits[0] <= cutoff) {
      hits.shift();
    }
    if (hits.length >= limit) {
      const retryAfterSec = Math.max(1, Math.ceil((hits[0] + windowMs - now) / 1000));
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    hits.push(now);
    return { allowed: true, remaining: limit - hits.length, retryAfterSec: 0 };
  }

  reset() {
    this.buckets.clear();
  }
}
