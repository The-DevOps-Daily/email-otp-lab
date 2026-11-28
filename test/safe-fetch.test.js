import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isBlockedAddress, issuerProblem, safeFetchJson } from "../src/safe-fetch.js";

test("address classifier", () => {
  const blockedList = [
    "127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "::1", "::", "fd00::1", "fe80::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "0:0:0:0:0:ffff:7f00:0001", "::FFFF:A9FE:A9FE", // IPv4-mapped, any form
    "::127.0.0.1", "::7f00:1", // IPv4-compatible
    "64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", // NAT64
    "2002:7f00:1::", "2002:a9fe:a9fe::1", // 6to4
    "2001::1", "2001:0:4136:e378::1", "2001:db8::1", // Teredo, documentation
    "fe80::1%eth0", "not-an-ip",
  ];
  for (const a of blockedList) assert.equal(isBlockedAddress(a), true, a);
  for (const a of ["142.250.74.78", "1.1.1.1", "2606:4700:4700::1111", "2a00:1450:4001:80b::200e", "2001:4860:4860::8888"]) {
    assert.equal(isBlockedAddress(a), false, a);
  }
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
  "/trickle": (res) => {
    res.writeHead(200, { "content-type": "application/json" });
    const t = setInterval(() => res.write(" "), 50);
    res.on("close", () => clearInterval(t));
  },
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
  await assert.rejects(safeFetchJson(url("/ok"), { lookup: toLoopback, testOnlyAllowPort: true, ca }), /blocked address 127\.0\.0\.1/);
});

test("a host that resolves to a private address is refused", async () => {
  const toPrivate = (host, opts, cb) => cb(null, [{ address: "10.20.30.40", family: 4 }]);
  await assert.rejects(safeFetchJson(url("/ok"), { lookup: toPrivate, testOnlyAllowPort: true, ca }), /blocked address 10\.20\.30\.40/);
});

test("the happy path works when the address is allowed", async () => {
  assert.deepEqual(await safeFetchJson(url("/ok"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, testOnlyAllowPort: true, ca }), { keys: [] });
});

test("redirects are not followed", async () => {
  await assert.rejects(safeFetchJson(url("/redirect"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, testOnlyAllowPort: true, ca }), /302 \(redirects are not followed\)/);
});

test("responses over the size cap are refused", async () => {
  await assert.rejects(safeFetchJson(url("/big"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, testOnlyAllowPort: true, ca, maxBytes: 64 * 1024 }), /larger than/);
});

test("slow responses time out", async () => {
  await assert.rejects(safeFetchJson(url("/slow"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, testOnlyAllowPort: true, ca, timeoutMs: 300 }), /timed out|exceeded 300 ms/);
});

test("a server that trickles bytes is cut off by the overall deadline", async () => {
  const started = Date.now();
  await assert.rejects(
    safeFetchJson(url("/trickle"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, testOnlyAllowPort: true, ca, timeoutMs: 400 }),
    /exceeded 400 ms/,
  );
  assert.ok(Date.now() - started < 2000);
});

test("IP literals, non-default ports and credentials are refused inside the helper", async () => {
  await assert.rejects(safeFetchJson("https://169.254.169.254/latest/meta-data"), /IP literal/);
  await assert.rejects(safeFetchJson("https://[::1]/x"), /IP literal/);
  await assert.rejects(safeFetchJson("https://issuer.test:8443/jwks"), /non-default port/);
  await assert.rejects(safeFetchJson("https://u:p@issuer.test/jwks"), /credentials/);
});

test("an AbortSignal stops a request in flight", async () => {
  const ac = new AbortController();
  setTimeout(() => ac.abort(new Error("caller gave up")), 200);
  const started = Date.now();
  await assert.rejects(
    safeFetchJson(url("/slow"), { lookup: toLoopback, isBlocked: testOnlyAllowLoopback, testOnlyAllowPort: true, ca, timeoutMs: 5000, signal: ac.signal }),
    /caller gave up/,
  );
  assert.ok(Date.now() - started < 1500);
});

test("http URLs are refused", async () => {
  await assert.rejects(safeFetchJson("http://issuer.test/jwks"), /non-https/);
});
