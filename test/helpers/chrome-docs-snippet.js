// The "Example verification logic in Node.js" from Chrome's verifier guide
// (https://developer.chrome.com/docs/identity/email-verification/verifier,
// read 2026-11-28), wrapped in a function so a test can call it. The body
// between the markers is copied as published; only the free variables it
// expects (rawToken, decoded, evtPayload, jwksData, sessionNonce,
// submittedEmail) are passed in.
import { SDJwtInstance } from "@sd-jwt/core";
import { importJWK, compactVerify } from "jose";
import { createHash } from "node:crypto";

export async function chromeDocsSnippet({ rawToken, decoded, evtPayload, jwksData, sessionNonce, submittedEmail }) {
  // ---- copied from the guide ----
  const allowedAlgs = ["Ed25519", "EdDSA", "ES256"];
  const evtAlg = decoded.jwt.header.alg;
  const kbAlg = decoded.kbJwt?.header.alg;
  if (!allowedAlgs.includes(evtAlg) || !allowedAlgs.includes(kbAlg)) {
    throw new Error("Unsupported signing algorithm");
  }
  const hasher = (data, alg) =>
    createHash(alg === "sha-256" ? "sha256" : alg)
      .update(data)
      .digest();
  const sdJwt = new SDJwtInstance({ hasher });
  sdJwt.config({
    hasher,
    // Verifier for the Issuer-signed EVT
    verifier: async (data, sig) => {
      const token = `${data}.${sig}`;
      const header = decoded.jwt.header;
      // Match by kid if present, or iterate across matching algorithm keys
      const keysToTry = header.kid
        ? jwksData.keys.filter(k => k.kid === header.kid)
        : jwksData.keys;
      for (const jwk of keysToTry) {
        try {
          const pubKey = await importJWK(jwk, jwk.alg || evtAlg);
          await compactVerify(token, pubKey);
          return true;
        } catch {
          // Try next candidate key
        }
      }
      return false;
    },
    // Verifier for the Key Binding JWT (KB-JWT)
    kbVerifier: async (data, sig) => {
      try {
        const browserJwkKey = evtPayload.cnf?.jwk;
        if (!browserJwkKey) return false;
        const pubKey = await importJWK(browserJwkKey, kbAlg);
        await compactVerify(`${data}.${sig}`, pubKey);
        return true;
      } catch {
        return false;
      }
    },
  });
  // The library automatically verifies EVT signature, KB-JWT signature, audience, nonce, and sd_hash
  const result = await sdJwt.verify(rawToken, {
    kb: {
      expectedNonce: sessionNonce,
      expectedAudience: "https://example.com",
      required: true,
    },
  });
  const verifiedPayload = result.payload;
  if (
    verifiedPayload.email_verified !== true ||
    verifiedPayload.email?.toLowerCase() !== submittedEmail.toLowerCase()
  ) {
    throw new Error("Token email does not match submitted email");
  }
  // ---- end of copied code ----
  return { verifiedPayload, kbChecked: result.kb !== undefined };
}
