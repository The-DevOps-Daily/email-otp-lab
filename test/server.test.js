// Smoke test of the demo server's request checks (dev mode, no keys).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const port = 20000 + (process.pid % 20000);
const origin = `http://localhost:${port}`;
let child, dir;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), "otp-lab-server-"));
  child = spawn(process.execPath, ["server.js"], {
    env: { ...process.env, PORT: String(port), APP_ORIGIN: origin, EVP_LOG: join(dir, "log.jsonl"), EVP_LOG_MAX_BYTES: "400", EVP_POSTS_PER_IP_PER_10_MIN: "1000", EVP_SESSION_MAX: "8", EVP_SESSIONS_PER_CLIENT: "5", EVP_FORMS_PER_IP_PER_10_MIN: "1000", SMTPFAST_API_KEY: "" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((resolve) => child.stdout.once("data", resolve));
});
after(() => {
  child.kill();
  rmSync(dir, { recursive: true, force: true });
});

async function form(path, body, { cookie, from = origin } = {}) {
  return fetch(`${origin}${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...(from ? { origin: from } : {}), ...(cookie ? { cookie } : {}) },
    body: new URLSearchParams(body),
  });
}
async function newSession() {
  const res = await fetch(`${origin}/`);
  return res.headers.get("set-cookie").split(";")[0];
}

test("404s do not create sessions", async () => {
  const res = await fetch(`${origin}/nope`);
  assert.equal(res.status, 404);
  assert.equal(res.headers.get("set-cookie"), null);
});

test("cross-site and session-less posts are refused before any work", async () => {
  const cookie = await newSession();
  assert.equal((await form("/start", { email: "a@example.com" }, { cookie, from: "https://evil.example" })).status, 403);
  assert.equal((await form("/start", { email: "a@example.com" }, { cookie, from: null })).status, 403);
  assert.equal((await form("/start", { email: "a@example.com" })).status, 403);
});

test("email is validated on the server, and a form nonce works once", async () => {
  let cookie = await newSession();
  assert.equal((await form("/start", { email: "not-an-email" }, { cookie })).status, 400);
  cookie = await newSession();
  const ok = await form("/start", { email: "a@example.com" }, { cookie });
  assert.equal(ok.status, 200);
  assert.match(await ok.text(), /autocomplete="one-time-code"/);
  assert.equal((await form("/start", { email: "a@example.com" }, { cookie })).status, 403);
});

test("a bad token falls back to a code instead of verifying", async () => {
  const cookie = await newSession();
  const res = await form("/start", { email: "b@example.com", token: "not.a.token~x" }, { cookie });
  assert.equal(res.status, 200);
  assert.match(await res.text(), /6-digit code/);
});

test("a full log rotates through five files and logging continues", async () => {
  for (let i = 0; i < 12; i++) {
    const cookie = await newSession();
    await form("/start", { email: `rot${i}@example.com` }, { cookie });
  }
  for (const n of [1, 2, 3, 4, 5]) assert.ok(existsSync(join(dir, `log.jsonl.${n}`)), `log.jsonl.${n}`);
  assert.ok(!existsSync(join(dir, "log.jsonl.6")));
  const current = readFileSync(join(dir, "log.jsonl"), "utf8");
  assert.ok(current.length <= 400 + 300);
  assert.match(current, /rot11@example.com/); // the newest events are still logged
});

test("unverified events are rate limited per IP with one summary line", async () => {
  const cookie = await newSession();
  await form("/start", { email: "c@example.com" }, { cookie });
  for (let i = 0; i < 25; i++) await form("/verify", { code: "000000" }, { cookie });
  const all = [0, 1, 2, 3, 4, 5]
    .map((n) => join(dir, n ? `log.jsonl.${n}` : "log.jsonl"))
    .filter(existsSync)
    .map((f) => readFileSync(f, "utf8"))
    .join("");
  const limited = all.split("\n").filter((l) => l.includes('"log_rate_limited"'));
  assert.equal(limited.length, 1);
});

test("one client flooding sign-up forms only displaces its own sessions", async () => {
  // Another client: the same server over IPv6 loopback, a different /64.
  const other = await fetch(`http://[::1]:${port}/`);
  const otherCookie = other.headers.get("set-cookie").split(";")[0];
  for (let i = 0; i < 60; i++) assert.equal((await fetch(`http://127.0.0.1:${port}/`)).status, 200);
  const res = await form("/start", { email: "keep@example.com" }, { cookie: otherCookie });
  assert.equal(res.status, 200, "the other client's session survived the flood");
});
