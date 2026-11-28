import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isBlockedAddress, issuerProblem, safeFetchJson } from "../src/safe-fetch.js";

test("address classifier", () => {
  for (const a of ["127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "not-an-ip"]) {
    assert.equal(isBlockedAddress(a), true, a);
  }
  for (const a of ["142.250.74.78", "1.1.1.1", "2606:4700:4700::1111"]) assert.equal(isBlockedAddress(a), false, a);
});

test("issuer origin rules", () => {
  assert.equal(issuerProblem("https://accounts.google.com"), null);
  for (const o of ["http://accounts.google.com", "https://10.0.0.1", "https://[::1]", "https://localhost", "https://issuer.example:8443", "https://issuer.example/path", "https://intranet"]) {
    assert.notEqual(issuerProblem(o), null, o);
  }
});

// A local HTTPS server with a throwaway certificate for "issuer.test".
let server, port, ca, dir;
const routes = {
  "/ok": (res) => res.end('{"keys":[]}'),
  "/redirect": (res) => {
    res.writeHead(302, { location: "https://169.254.169.254/latest/meta-data" });
    res.end();
  },
  "/big": (res) => res.end(JSON.stringify({ pad: "x".repeat(100_000) })),
  "/slow": () => {},
};
before(() => {
  dir = mkdtempSync(join(tmpdir(), "otp-lab-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=issuer.test",
    "-addext", "subjectAltName=DNS:issuer.test", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { stdio: "ignore" });
  ca = readFileSync(join(dir, "c.pem"));
  server = createServer({ key: readFileSync(join(dir, "k.pem")), cert: ca }, (req, res) => (routes[req.url] ?? ((r) => r.end("{}")))(res));
  return new Promise((r) => server.listen(0, "127.0.0.1", () => ((port = server.address().port), r())));
});
after(() => {
  server.closeAllConnections();
  server.close();
  rmSync(dir, { recursive: true, force: true });
});

const toLoopback = (host, opts, cb) => cb(null, [{ address: "127.0.0.1", family: 4 }]);
const testOnlyAllowLoopback = (a) => a !== "127.0.0.1";
const url = (path) => `https://issuer.test:${port}${path}`;

test("a host that resolves to loopback is refused before connecting", async () => {
  await assert.rejects(safeFetchJson(url("/ok"), { lookup: toLoopback, ca }), /blocked address 127\.0\.0\.1/);
});

test("a host that resolves to a private address is refused", async () => {
  const toPrivate = (host, opts, cb) => cb(null, [{ address: "10.20.30.40", family: 4 }]);
  await assert.rejects(safeFetchJson(url("/ok"), { lookup: toPrivate, ca }), /blocked address 10\.20\.30\.40/);
});

test("the happy path works when the address is allowed", async () => {
  assert.deepEqual(await safeFetchJson(url("/ok"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, ca }), { keys: [] });
});

test("redirects are not followed", async () => {
  await assert.rejects(safeFetchJson(url("/redirect"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, ca }), /302 \(redirects are not followed\)/);
});

test("responses over the size cap are refused", async () => {
  await assert.rejects(safeFetchJson(url("/big"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, ca, maxBytes: 64 * 1024 }), /larger than/);
});

test("slow responses time out", async () => {
  await assert.rejects(safeFetchJson(url("/slow"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, ca, timeoutMs: 300 }), /timed out/);
});

test("http URLs are refused", async () => {
  await assert.rejects(safeFetchJson("http://issuer.test/jwks"), /non-https/);
});
