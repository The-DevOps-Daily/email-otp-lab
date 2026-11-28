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
