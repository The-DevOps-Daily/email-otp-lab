import { test } from "node:test";
import assert from "node:assert/strict";
import { CodeStore } from "../src/codes.js";

const SECRET = "x".repeat(32);
const ORIGIN = "https://otp-lab.example";
function store(opts = {}) {
  let t = 1_000_000;
  const s = new CodeStore({ secret: SECRET, now: () => t, ...opts });
  return { s, advance: (ms) => (t += ms) };
}

test("a code is six digits and verifies once", () => {
  const { s } = store();
  const r = s.issue({ email: "A@Example.com", origin: ORIGIN });
  assert.match(r.code, /^\d{6}$/);
  assert.deepEqual(s.verify({ email: "a@example.com", origin: ORIGIN, code: r.code }), { ok: true });
  assert.equal(s.verify({ email: "a@example.com", origin: ORIGIN, code: r.code }).reason, "no_code");
});

test("the store keeps a digest, not the code", () => {
  const { s } = store();
  const r = s.issue({ email: "a@example.com", origin: ORIGIN });
  assert.ok(!JSON.stringify([...s.challenges.values()]).includes(r.code));
});

test("codes expire after ten minutes", () => {
  const { s, advance } = store();
  const r = s.issue({ email: "a@example.com", origin: ORIGIN });
  advance(10 * 60_000);
  assert.equal(s.verify({ email: "a@example.com", origin: ORIGIN, code: r.code }).reason, "expired");
});

test("right digits from another origin fail", () => {
  const { s } = store();
  const r = s.issue({ email: "a@example.com", origin: ORIGIN });
  assert.equal(s.verify({ email: "a@example.com", origin: "https://phish.example", code: r.code }).reason, "wrong_origin");
  assert.equal(s.verify({ email: "a@example.com", origin: ORIGIN, code: r.code }).ok, true);
});

test("five wrong attempts lock the code, even if the sixth is right", () => {
  const { s } = store();
  const r = s.issue({ email: "a@example.com", origin: ORIGIN });
  const wrong = r.code === "000000" ? "111111" : "000000";
  for (let i = 0; i < 5; i++) assert.equal(s.verify({ email: "a@example.com", origin: ORIGIN, code: wrong }).reason, "wrong_code");
  assert.equal(s.verify({ email: "a@example.com", origin: ORIGIN, code: r.code }).reason, "too_many_attempts");
});

test("a new code replaces the old one", () => {
  const { s, advance } = store();
  const first = s.issue({ email: "a@example.com", origin: ORIGIN });
  advance(61_000);
  const second = s.issue({ email: "a@example.com", origin: ORIGIN });
  if (first.code !== second.code) {
    assert.equal(s.verify({ email: "a@example.com", origin: ORIGIN, code: first.code }).reason, "wrong_code");
  }
  assert.equal(s.verify({ email: "a@example.com", origin: ORIGIN, code: second.code }).ok, true);
});

test("resend cooldown, per-address and per-IP limits", () => {
  const { s, advance } = store();
  assert.equal(s.issue({ email: "a@example.com", origin: ORIGIN }).ok, true);
  assert.equal(s.issue({ email: "a@example.com", origin: ORIGIN }).reason, "cooldown");
  for (let i = 0; i < 4; i++) {
    advance(61_000);
    assert.equal(s.issue({ email: "a@example.com", origin: ORIGIN }).ok, true);
  }
  advance(61_000);
  assert.equal(s.issue({ email: "a@example.com", origin: ORIGIN }).reason, "email_rate");
  advance(60 * 60_000);
  assert.equal(s.issue({ email: "a@example.com", origin: ORIGIN }).ok, true);

  const ip = store({ maxSendsPerIpPerHour: 3 }).s;
  for (let i = 0; i < 3; i++) assert.equal(ip.issue({ email: `u${i}@example.com`, origin: ORIGIN, ip: "203.0.113.9" }).ok, true);
  assert.equal(ip.issue({ email: "u9@example.com", origin: ORIGIN, ip: "203.0.113.9" }).reason, "ip_rate");
});

test("refuses an origin the OTP-Token draft would reject", () => {
  const { s } = store();
  assert.throws(() => s.issue({ email: "a@example.com", origin: "http://example.com" }));
});

test("a refused request allocates no per-address state, and prune empties old windows", () => {
  const { s, advance } = store({ maxSendsPerIpPerHour: 2 });
  for (let i = 0; i < 2; i++) assert.equal(s.issue({ email: `u${i}@example.com`, origin: ORIGIN, ip: "203.0.113.9" }).ok, true);
  for (let i = 2; i < 500; i++) assert.equal(s.issue({ email: `u${i}@example.com`, origin: ORIGIN, ip: "203.0.113.9" }).reason, "ip_rate");
  assert.equal(s.sendsByEmail.size, 2);
  advance(2 * 60 * 60_000);
  s.prune();
  assert.deepEqual([s.challenges.size, s.sendsByEmail.size, s.sendsByIp.size], [0, 0, 0]);
});
