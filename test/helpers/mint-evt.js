// Mint Email Verification Tokens locally, shaped like the ones in Chrome's
// verifier guide, so the verifier can be tested without a browser or network.
import { createHash } from "node:crypto";
import { SignJWT, exportJWK, generateKeyPair } from "jose";

export async function makeIssuer(iss = "https://issuer.test") {
  const { publicKey, privateKey } = await generateKeyPair("Ed25519", { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), alg: "Ed25519" };
  return { iss, privateKey, jwks: { keys: [jwk] } };
}

export async function mintToken({
  issuer,
  email,
  nonce,
  audience,
  iat = Math.floor(Date.now() / 1000),
  emailVerified = true,
  kbSignerKey, // sign the KB-JWT with a different key than cnf names
  typ = "evt+jwt",
}) {
  const browser = await generateKeyPair("Ed25519", { extractable: true });
  const cnfJwk = await exportJWK(browser.publicKey);
  const evtJwt = await new SignJWT({ cnf: { jwk: cnfJwk }, email, email_verified: emailVerified })
    .setProtectedHeader({ alg: "Ed25519", typ }) // no kid, like Gmail
    .setIssuer(issuer.iss)
    .setIssuedAt(iat)
    .setExpirationTime(iat + 300)
    .sign(issuer.privateKey);
  const sdHash = createHash("sha256").update(`${evtJwt}~`).digest("base64url");
  const kbJwt = await new SignJWT({ aud: audience, nonce, sd_hash: sdHash })
    .setProtectedHeader({ alg: "Ed25519", typ: "kb+jwt" })
    .setIssuedAt(iat)
    .sign(kbSignerKey ?? browser.privateKey);
  return `${evtJwt}~${kbJwt}`;
}

export function offlineNetwork(issuer, { dnsIss = new URL(issuer.iss).host, jwksUri = `${issuer.iss}/jwks` } = {}) {
  const fetched = [];
  return {
    fetched,
    jwksCache: new Map(), // fresh per test: every test issuer shares one iss
    resolveTxt: async (name) => {
      if (name === "_email-verification.example.test") return [[`iss=${dnsIss}`]];
      const err = new Error("ENOTFOUND");
      err.code = "ENOTFOUND";
      throw err;
    },
    fetchJson: async (url) => {
      fetched.push(url);
      if (url === `${issuer.iss}/.well-known/email-verification`) {
        return { issuer: issuer.iss, jwks_uri: jwksUri, signing_alg_values_supported: ["Ed25519", "EdDSA"] };
      }
      if (url === jwksUri) return issuer.jwks;
      throw new Error(`unexpected fetch ${url}`);
    },
  };
}
