import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair } from "jose";
import { decodeSdJwtSync } from "@sd-jwt/core";
import { hasher, verifyEvt } from "../src/evt.js";
import { makeIssuer, mintToken, offlineNetwork } from "./helpers/mint-evt.js";
import { chromeDocsSnippet } from "./helpers/chrome-docs-snippet.js";

const EMAIL = "demo@example.test";
const AUD = "https://example.com";
const NONCE = "session-nonce-123";

async function setup(overrides = {}) {
  const issuer = await makeIssuer();
  const token = await mintToken({ issuer, email: EMAIL, nonce: NONCE, audience: AUD, ...overrides });
  return { issuer, token, net: offlineNetwork(issuer) };
}

test("a well-formed token verifies", async () => {
  const { token, net } = await setup();
  assert.deepEqual(await verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net }), {
    email: EMAIL,
    iss: "https://issuer.test",
  });
});

test("email comparison is case-insensitive", async () => {
  const { token, net } = await setup();
  assert.equal((await verifyEvt({ token, email: "Demo@Example.TEST", nonce: NONCE, audience: AUD, ...net })).email, EMAIL);
});

const rejects = (name, fn, step) =>
  test(name, async () => {
    await assert.rejects(fn, (err) => err.step === step);
  });

rejects("empty token field means fall back to a code", () => verifyEvt({ token: "", email: EMAIL, nonce: NONCE, audience: AUD }), "parse");

rejects("wrong nonce (token minted for another session)", async () => {
  const { token, net } = await setup({ nonce: "other" });
  return verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net });
}, "signature");

rejects("wrong audience (token minted for another site)", async () => {
  const { token, net } = await setup({ audience: "https://attacker.example" });
  return verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net });
}, "signature");

rejects("KB-JWT signed by a key other than cnf", async () => {
  const other = await generateKeyPair("Ed25519");
  const { token, net } = await setup({ kbSignerKey: other.privateKey });
  return verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net });
}, "signature");

rejects("email in the form differs from the token", async () => {
  const { token, net } = await setup();
  return verifyEvt({ token, email: "someone@example.test", nonce: NONCE, audience: AUD, ...net });
}, "claims");

rejects("email_verified false", async () => {
  const { token, net } = await setup({ emailVerified: false });
  return verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net });
}, "claims");

rejects("old token", async () => {
  const { token, net } = await setup({ iat: Math.floor(Date.now() / 1000) - 3600 });
  return verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net });
}, "claims");

rejects("DNS delegates to a different issuer", async () => {
  const issuer = await makeIssuer();
  const token = await mintToken({ issuer, email: EMAIL, nonce: NONCE, audience: AUD });
  return verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...offlineNetwork(issuer, { dnsIss: "accounts.other.test" }) });
}, "dns");

rejects("EVT signed by a key the issuer does not publish", async () => {
  const issuer = await makeIssuer();
  const impostor = await makeIssuer(); // same iss, different key
  const token = await mintToken({ issuer: impostor, email: EMAIL, nonce: NONCE, audience: AUD });
  return verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...offlineNetwork(issuer) });
}, "signature");

// The snippet in Chrome's verifier guide passes { kb: { expectedNonce,
// expectedAudience, required } }. @sd-jwt/core reads keyBindingNonce and
// expectedKeyBindingAudience instead, and skips key binding without them.
test("Chrome guide snippet as published: accepts a token bound to another site and session", async () => {
  const other = await generateKeyPair("Ed25519");
  const { issuer, token } = await setup({
    nonce: "nonce-from-attacker-site",
    audience: "https://attacker.example",
    kbSignerKey: other.privateKey,
  });
  const decoded = decodeSdJwtSync(token, hasher);
  const out = await chromeDocsSnippet({
    rawToken: token,
    decoded,
    evtPayload: decoded.jwt.payload,
    jwksData: issuer.jwks,
    sessionNonce: NONCE,
    submittedEmail: EMAIL,
  });
  assert.equal(out.verifiedPayload.email, EMAIL);
  assert.equal(out.kbChecked, false);
});

// SSRF guards: the issuer host and jwks_uri come from DNS and metadata that
// the owner of the email domain controls.
async function withNetwork(netOptions, verifyOptions = {}) {
  const issuer = await makeIssuer();
  const token = await mintToken({ issuer, email: EMAIL, nonce: NONCE, audience: AUD });
  const net = offlineNetwork(issuer, netOptions);
  const run = () => verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net, ...verifyOptions });
  return { run, net };
}

test("a forged iss is never fetched", async () => {
  const issuer = await makeIssuer("https://169.254.169.254");
  const token = await mintToken({ issuer, email: EMAIL, nonce: NONCE, audience: AUD });
  const net = offlineNetwork(await makeIssuer()); // DNS still says issuer.test
  await assert.rejects(verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net }), (e) => e.step === "dns");
  assert.deepEqual(net.fetched, []);
});

test("an issuer that is an IP literal is refused before any fetch", async () => {
  const issuer = await makeIssuer("https://10.0.0.5");
  const token = await mintToken({ issuer, email: EMAIL, nonce: NONCE, audience: AUD });
  const net = offlineNetwork(issuer, { dnsIss: "10.0.0.5" });
  await assert.rejects(verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net }), /IP literal/);
  assert.deepEqual(net.fetched, []);
});

test("an issuer off the allowlist is refused before any fetch", async () => {
  const { run, net } = await withNetwork({}, { allowedIssuers: ["https://accounts.google.com"] });
  await assert.rejects(run(), /not on the allowlist/);
  assert.deepEqual(net.fetched, []);
});

test("jwks_uri on another origin is refused", async () => {
  const { run, net } = await withNetwork({ jwksUri: "https://169.254.169.254/latest/meta-data" });
  await assert.rejects(run(), /jwks_uri must be https on https:\/\/issuer.test/);
  assert.equal(net.fetched.length, 1); // metadata only
});

test("http jwks_uri is refused", async () => {
  const { run } = await withNetwork({ jwksUri: "http://issuer.test/jwks" });
  await assert.rejects(run(), /jwks_uri must be https/);
});

test("JWKS is cached between verifications", async () => {
  const issuer = await makeIssuer();
  const net = offlineNetwork(issuer);
  for (let i = 0; i < 2; i++) {
    const token = await mintToken({ issuer, email: EMAIL, nonce: NONCE, audience: AUD });
    await verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net });
  }
  assert.equal(net.fetched.filter((u) => u.endsWith("/jwks")).length, 1);
});

test("Gmail's documented jwks_uri on another origin is allowed for accounts.google.com only", async () => {
  const { TRUSTED_JWKS_ORIGINS } = await import("../src/evt.js");
  assert.deepEqual(TRUSTED_JWKS_ORIGINS["https://accounts.google.com"], ["https://verifiablecredentials-pa.googleapis.com"]);
  const { run } = await withNetwork({ jwksUri: "https://verifiablecredentials-pa.googleapis.com/.well-known/vc-public-jwks" });
  await assert.rejects(run(), /jwks_uri must be https on https:\/\/issuer.test,/); // not trusted for issuer.test
});

test("audience is required and must be a bare origin", async () => {
  const { token, net } = await setup();
  for (const audience of [undefined, "", "https://example.com/", "example.com"]) {
    await assert.rejects(verifyEvt({ token, email: EMAIL, nonce: NONCE, audience, ...net }), /audience must be/, String(audience));
  }
});

test("an issuer JWT whose typ is not evt+jwt is refused", async () => {
  const { token, net } = await setup({ typ: "JWT" });
  await assert.rejects(verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net }), /expected evt\+jwt/);
});

test("an aborted verification stops its DNS and HTTP work and settles", async () => {
  const issuer = await makeIssuer();
  const token = await mintToken({ issuer, email: EMAIL, nonce: NONCE, audience: AUD });
  const net = offlineNetwork(issuer);
  const seen = { dnsSignal: null, fetchSignal: null };
  const hang = (signal) =>
    new Promise((_, reject) => signal.addEventListener("abort", () => reject(new Error("aborted by signal")), { once: true }));
  const ac = new AbortController();
  const started = Date.now();
  const p = verifyEvt({
    token, email: EMAIL, nonce: NONCE, audience: AUD, jwksCache: net.jwksCache, signal: ac.signal,
    resolveTxt: async (name, opts) => ((seen.dnsSignal = opts?.signal), net.resolveTxt(name)),
    fetchJson: (url, opts) => ((seen.fetchSignal = opts?.signal), hang(opts.signal)),
  });
  setTimeout(() => ac.abort(new Error("deadline")), 100);
  await assert.rejects(p, /aborted by signal/);
  assert.ok(Date.now() - started < 1000);
  assert.equal(seen.dnsSignal, ac.signal);
  assert.equal(seen.fetchSignal, ac.signal);
});

test("an already-aborted signal does no work", async () => {
  const { token, net } = await setup();
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(verifyEvt({ token, email: EMAIL, nonce: NONCE, audience: AUD, ...net, signal: ac.signal }), /cancelled/);
  assert.deepEqual(net.fetched, []);
});
