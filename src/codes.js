// One-time codes for email verification: short expiry, few attempts, single
// use, bound to the origin that asked for them, and rate limited.
import { createHmac, randomInt, timingSafeEqual } from "node:crypto";
import { originProblem } from "./otp-token.js";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

export const DEFAULTS = Object.freeze({
  digits: 6,
  ttlMs: 10 * MINUTE,
  maxAttempts: 5,
  resendCooldownMs: MINUTE,
  maxSendsPerEmailPerHour: 5,
  maxSendsPerIpPerHour: 20,
});

export function normalizeEmail(email) {
  return String(email).trim().toLowerCase();
}

export class CodeStore {
  constructor({ secret, now = Date.now, ...options } = {}) {
    if (!secret || String(secret).length < 32) throw new Error("secret must be at least 32 characters");
    this.secret = String(secret);
    this.now = now;
    this.options = { ...DEFAULTS, ...options };
    this.challenges = new Map(); // email -> { digest, origin, expiresAt, attempts }
    this.sendsByEmail = new Map(); // email -> [timestamps]
    this.sendsByIp = new Map(); // ip -> [timestamps]
    this.issuesSincePrune = 0;
  }

  #digest(email, origin, code) {
    // Store an HMAC, never the code: a leaked table does not leak live codes.
    return createHmac("sha256", this.secret).update(`${origin}\n${email}\n${code}`).digest();
  }

  // Read a sliding window without allocating an entry for a new key.
  #recent(map, key, windowMs) {
    const since = this.now() - windowMs;
    const list = (map.get(key) ?? []).filter((t) => t > since);
    if (list.length) map.set(key, list);
    else map.delete(key);
    return list;
  }

  #record(map, key, t) {
    const list = map.get(key) ?? [];
    list.push(t);
    map.set(key, list);
  }

  /** Drop expired challenges and empty rate-limit windows. Called on issue. */
  prune() {
    const now = this.now();
    for (const [k, c] of this.challenges) if (c.expiresAt <= now) this.challenges.delete(k);
    for (const map of [this.sendsByEmail, this.sendsByIp]) {
      for (const k of map.keys()) this.#recent(map, k, HOUR);
    }
  }

  /** Issue a new code. A new code replaces any earlier one for the address. */
  issue({ email, origin, ip = "unknown" }) {
    const problem = originProblem(origin);
    if (problem) throw new TypeError(problem);
    const key = normalizeEmail(email);
    const now = this.now();
    const o = this.options;

    if (++this.issuesSincePrune >= 1000) {
      this.issuesSincePrune = 0;
      this.prune();
    }
    // The per-IP limit is checked first, so a flood of new addresses from
    // one client is refused before any per-address state is created.
    const byIp = this.#recent(this.sendsByIp, ip, HOUR);
    if (byIp.length >= o.maxSendsPerIpPerHour) {
      return { ok: false, reason: "ip_rate", retryAfterMs: byIp[0] + HOUR - now };
    }
    const byEmail = this.#recent(this.sendsByEmail, key, HOUR);
    const last = byEmail.at(-1);
    if (last !== undefined && now - last < o.resendCooldownMs) {
      return { ok: false, reason: "cooldown", retryAfterMs: o.resendCooldownMs - (now - last) };
    }
    if (byEmail.length >= o.maxSendsPerEmailPerHour) {
      return { ok: false, reason: "email_rate", retryAfterMs: byEmail[0] + HOUR - now };
    }
    const code = String(randomInt(0, 10 ** o.digits)).padStart(o.digits, "0");
    const expiresAt = now + o.ttlMs;
    this.challenges.set(key, { digest: this.#digest(key, origin, code), origin, expiresAt, attempts: 0 });
    this.#record(this.sendsByEmail, key, now);
    this.#record(this.sendsByIp, ip, now);
    return { ok: true, code, origin, expiresAt };
  }

  /**
   * Check a submitted code. `origin` is the Origin of the request that
   * submitted it, so a code typed into another site's form fails even when
   * the digits are right.
   */
  verify({ email, origin, code }) {
    const key = normalizeEmail(email);
    const c = this.challenges.get(key);
    if (!c) return { ok: false, reason: "no_code" };
    if (this.now() >= c.expiresAt) {
      this.challenges.delete(key);
      return { ok: false, reason: "expired" };
    }
    if (c.attempts >= this.options.maxAttempts) return { ok: false, reason: "too_many_attempts" };
    c.attempts += 1;
    const submitted = String(code ?? "").trim();
    // The digest covers the origin, so a wrong origin cannot match. The
    // separate check only gives a clearer reason.
    if (origin !== c.origin) return { ok: false, reason: "wrong_origin", attemptsLeft: this.options.maxAttempts - c.attempts };
    const match = timingSafeEqual(this.#digest(key, origin, submitted), c.digest);
    if (!match) return { ok: false, reason: "wrong_code", attemptsLeft: this.options.maxAttempts - c.attempts };
    this.challenges.delete(key); // single use
    return { ok: true };
  }
}
