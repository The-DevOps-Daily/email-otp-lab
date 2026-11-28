// Session limits of the demo server, on their own server instance:
// quota per client (IPv4 address or IPv6 /64), and the global cap.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const port = 20000 + ((process.pid + 7919) % 20000);
const origin = `http://localhost:${port}`;
const A = `http://127.0.0.1:${port}`; // client A
const B = `http://[::1]:${port}`; // client B, a different client key
let child, dir;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), "otp-lab-sessions-"));
  child = spawn(process.execPath, ["server.js"], {
    env: {
      ...process.env, PORT: String(port), APP_ORIGIN: origin, EVP_LOG: join(dir, "log.jsonl"), SMTPFAST_API_KEY: "",
      EVP_SESSION_MAX: "4", EVP_SESSIONS_PER_CLIENT: "3", EVP_SESSION_IDLE_MS: "300", EVP_FORMS_PER_IP_PER_10_MIN: "1000",
    },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((resolve) => child.stdout.once("data", resolve));
});
after(() => {
  child.kill();
  rmSync(dir, { recursive: true, force: true });
});

const get = async (base) => {
  const res = await fetch(`${base}/`);
  return { status: res.status, cookie: res.headers.get("set-cookie")?.split(";")[0] };
};
const start = (base, cookie, email) =>
  fetch(`${base}/start`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", origin, cookie },
    body: new URLSearchParams({ email }),
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const verify = (base, cookie) =>
  fetch(`${base}/verify`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", origin, cookie },
    body: new URLSearchParams({ code: "000000" }),
  });
let a;

test("quota per client: 429, and the client's existing sessions are kept", async () => {
  a = [await get(A), await get(A), await get(A)];
  assert.deepEqual(a.map((x) => x.status), [200, 200, 200]);
  assert.equal((await get(A)).status, 429);
  assert.equal((await start(A, a[2].cookie, "a3@example.com")).status, 200); // a3 has progressed now
});

test("global cap: 503 while nothing is idle, then only an idle, unprogressed session of a multi-session client is evicted", async () => {
  const b1 = await get(B); // 4 of 4
  assert.equal(b1.status, 200);
  assert.equal((await get(B)).status, 503); // a1 and a2 are not idle yet
  await sleep(400);
  assert.equal((await get(B)).status, 200); // evicts a1: A holds 3, a1 idle and never used
  assert.equal((await get(B)).status, 200); // evicts a2
  assert.equal((await get(B)).status, 429); // B is at its quota of 3; nothing evicted for it
  // a1 and a2 are gone; a3 (progressed) and b1 survive.
  assert.equal((await start(A, a[0].cookie, "a1@example.com")).status, 403);
  assert.equal((await start(A, a[1].cookie, "a2@example.com")).status, 403);
  assert.equal((await verify(A, a[2].cookie)).status, 400); // wrong code, but the session is alive
  assert.equal((await start(B, b1.cookie, "b1@example.com")).status, 200);
});
