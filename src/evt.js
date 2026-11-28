// Verify an Email Verification Token (EVT) from Chrome's Email Verification
// API origin trial: <Issuer-signed EVT>~<Disclosures...>~<KB-JWT>.
// Steps follow https://developer.chrome.com/docs/identity/email-verification/verifier
import { createHash } from "node:crypto";
import { resolveTxt as dnsResolveTxt } from "node:dns/promises";
import { SDJwtInstance, decodeSdJwtSync } from "@sd-jwt/core";
import { compactVerify, importJWK } from "jose";

const ALLOWED_ALGS = ["Ed25519", "EdDSA", "ES256"];

export const hasher = (data, alg = "sha-256") =>
  createHash(alg === "sha-256" ? "sha256" : alg)
    .update(data)
    .digest();

async function defaultFetchJson(url) {
  const res = await fetch(url, { redirect: "error", headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`GET ${url} returned ${res.status}`);
  return res.json();
}

async function verifyWithAnyKey(token, keys, alg) {
  for (const jwk of keys) {
    try {
      await compactVerify(token, await importJWK(jwk, jwk.alg || alg));
      return true;
    } catch {
      // try the next key: Gmail's tokens carry no kid
    }
  }
  return false;
}

export class EvtError extends Error {
  constructor(step, message) {
    super(`${step}: ${message}`);
    this.step = step;
  }
}

/**
 * Returns { email, iss } when every check passes, throws EvtError otherwise.
 * `resolveTxt` and `fetchJson` are injectable so tests can run offline.
 */
export async function verifyEvt({
  token,
  email,
  nonce,
  audience,
  now = () => Date.now(),
  maxAgeSeconds = 300,
  resolveTxt = dnsResolveTxt,
  fetchJson = defaultFetchJson,
}) {
  if (!token) throw new EvtError("parse", "empty token field, fall back to sending a code");
  if (!nonce) throw new EvtError("parse", "no session nonce");

  // 1. Parse with an SD-JWT library, not by splitting on "~".
  let decoded;
  try {
    decoded = decodeSdJwtSync(token, hasher);
  } catch (err) {
    throw new EvtError("parse", err.message);
  }
  const evtHeader = decoded.jwt?.header ?? {};
  const evt = decoded.jwt?.payload ?? {};
  const kbHeader = decoded.kbJwt?.header ?? {};
  if (!decoded.kbJwt) throw new EvtError("parse", "no key binding JWT");
  if (!ALLOWED_ALGS.includes(evtHeader.alg) || !ALLOWED_ALGS.includes(kbHeader.alg)) {
    throw new EvtError("parse", `unsupported alg ${evtHeader.alg}/${kbHeader.alg}`);
  }

  // 2. Expected values.
  if (evt.email_verified !== true) throw new EvtError("claims", "email_verified is not true");
  if (typeof evt.email !== "string" || evt.email.toLowerCase() !== String(email).trim().toLowerCase()) {
    throw new EvtError("claims", "email does not match the form");
  }
  const nowSec = Math.floor(now() / 1000);
  if (typeof evt.exp === "number" && evt.exp < nowSec) throw new EvtError("claims", "EVT expired");
  if (typeof evt.iat !== "number" || nowSec - evt.iat > maxAgeSeconds) throw new EvtError("claims", "EVT too old");

  // 3. DNS delegation: _email-verification.<domain> TXT "iss=<host>".
  const domain = String(email).split("@").pop().toLowerCase();
  let records;
  try {
    records = (await resolveTxt(`_email-verification.${domain}`)).map((chunks) => chunks.join(""));
  } catch (err) {
    throw new EvtError("dns", `no _email-verification record for ${domain}: ${err.code ?? err.message}`);
  }
  const issHosts = records.filter((r) => r.startsWith("iss=")).map((r) => r.slice(4).trim());
  if (!issHosts.some((h) => `https://${h}` === evt.iss)) {
    throw new EvtError("dns", `DNS says ${issHosts.join(",") || "nothing"}, token says ${evt.iss}`);
  }

  // 4. Issuer metadata and keys.
  const metadata = await fetchJson(`${evt.iss}/.well-known/email-verification`);
  if (metadata.issuer !== undefined && metadata.issuer !== evt.iss) throw new EvtError("issuer", "metadata issuer mismatch");
  const jwks = await fetchJson(metadata.jwks_uri);
  const keys = evtHeader.kid ? jwks.keys.filter((k) => k.kid === evtHeader.kid) : jwks.keys;

  // 5. Signatures and key binding. The option names matter: @sd-jwt/core
  // reads keyBindingNonce and expectedKeyBindingAudience. Without
  // keyBindingNonce it returns early and never looks at the KB-JWT.
  const sdJwt = new SDJwtInstance({
    hasher,
    verifier: (data, sig) => verifyWithAnyKey(`${data}.${sig}`, keys, evtHeader.alg),
    kbVerifier: async (data, sig) => {
      if (!evt.cnf?.jwk) return false;
      try {
        await compactVerify(`${data}.${sig}`, await importJWK(evt.cnf.jwk, kbHeader.alg));
        return true;
      } catch {
        return false;
      }
    },
  });
  let result;
  try {
    result = await sdJwt.verify(token, {
      keyBindingNonce: nonce,
      expectedKeyBindingAudience: audience,
      currentDate: nowSec,
    });
  } catch (err) {
    throw new EvtError("signature", err.message);
  }
  if (!result.kb) throw new EvtError("signature", "key binding was not verified");
  const kbIat = result.kb.payload.iat;
  if (typeof kbIat !== "number" || nowSec - kbIat > maxAgeSeconds || kbIat - nowSec > 60) {
    throw new EvtError("claims", "KB-JWT iat outside the allowed window");
  }
  return { email: result.payload.email, iss: result.payload.iss };
}
