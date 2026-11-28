// Verify an Email Verification Token (EVT) from Chrome's Email Verification
// API origin trial: <Issuer-signed EVT>~<Disclosures...>~<KB-JWT>.
// Steps follow https://developer.chrome.com/docs/identity/email-verification/verifier
import { createHash } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { SDJwtInstance, decodeSdJwtSync } from "@sd-jwt/core";
import { compactVerify, importJWK } from "jose";
import { issuerProblem, safeFetchJson } from "./safe-fetch.js";

const ALLOWED_ALGS = ["Ed25519", "EdDSA", "ES256"];

export const hasher = (data, alg = "sha-256") =>
  createHash(alg === "sha-256" ? "sha256" : alg)
    .update(data)
    .digest();

const JWKS_TTL_MS = 10 * 60_000;
const JWKS_CACHE_MAX = 100;
const defaultJwksCache = new Map(); // jwks_uri -> { at, jwks }, oldest first

// Time budget: one DNS query (2 s) and two HTTP fetches (3 s each) add up
// to 8 s, below the demo server's 10 s deadline. A signal stops all of them.
const DNS_TIMEOUT_MS = 2000;
const FETCH_TIMEOUT_MS = 3000;
function dnsResolveTxt(name, { signal } = {}) {
  const resolver = new Resolver({ timeout: DNS_TIMEOUT_MS, tries: 1 });
  const onAbort = () => resolver.cancel();
  signal?.addEventListener("abort", onAbort, { once: true });
  return resolver.resolveTxt(name).finally(() => signal?.removeEventListener("abort", onAbort));
}

// Issuers whose documented jwks_uri is on another origin. Chrome's verifier
// guide gives Gmail's: issuer https://accounts.google.com, keys at
// https://verifiablecredentials-pa.googleapis.com/.well-known/vc-public-jwks.
// Any other issuer must serve its keys from its own origin.
export const TRUSTED_JWKS_ORIGINS = Object.freeze({
  "https://accounts.google.com": ["https://verifiablecredentials-pa.googleapis.com"],
});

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
  fetchJson = safeFetchJson,
  allowedIssuers, // optional list of issuer origins, e.g. ["https://accounts.google.com"]
  jwksOrigins = TRUSTED_JWKS_ORIGINS,
  jwksCache = defaultJwksCache,
  signal, // AbortSignal: stops DNS and HTTP work when the caller gives up
}) {
  const checkAborted = () => {
    if (signal?.aborted) throw new EvtError("aborted", "verification was cancelled");
  };
  checkAborted();
  if (!token) throw new EvtError("parse", "empty token field, fall back to sending a code");
  if (!nonce) throw new EvtError("parse", "no session nonce");
  // Without an audience the library would skip the audience comparison.
  let canonicalAudience;
  try {
    canonicalAudience = new URL(audience).origin;
  } catch {
    canonicalAudience = null;
  }
  if (!audience || canonicalAudience !== audience) throw new EvtError("parse", "audience must be this site's origin");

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
  if (evtHeader.typ !== "evt+jwt") throw new EvtError("parse", `EVT typ is ${evtHeader.typ}, expected evt+jwt`);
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
    records = (await resolveTxt(`_email-verification.${domain}`, { signal })).map((chunks) => chunks.join(""));
  } catch (err) {
    throw new EvtError("dns", `no _email-verification record for ${domain}: ${err.code ?? err.message}`);
  }
  const issHosts = records.filter((r) => r.startsWith("iss=")).map((r) => r.slice(4).trim());
  // The token's iss is untrusted until DNS for the email's domain names it.
  // From here on, `issuer` is the value we derived, not the token's.
  const issuer = issHosts.map((h) => `https://${h}`).find((o) => o === evt.iss);
  if (!issuer) throw new EvtError("dns", `DNS says ${issHosts.join(",") || "nothing"}, token says ${evt.iss}`);
  // Whoever owns the email domain controls that DNS record, so the host is
  // still untrusted input: allowlist it if you can, and only contact https
  // hostnames on public addresses (safeFetchJson checks the addresses).
  const problem = issuerProblem(issuer);
  if (problem) throw new EvtError("issuer", problem);
  if (allowedIssuers && !allowedIssuers.includes(issuer)) throw new EvtError("issuer", `${issuer} is not on the allowlist`);

  // 4. Issuer metadata and keys.
  let metadata;
  try {
    checkAborted();
    metadata = await fetchJson(`${issuer}/.well-known/email-verification`, { signal, timeoutMs: FETCH_TIMEOUT_MS });
  } catch (err) {
    throw new EvtError("issuer", err.message);
  }
  if (metadata.issuer !== undefined && metadata.issuer !== issuer) throw new EvtError("issuer", "metadata issuer mismatch");
  let jwksUrl;
  try {
    jwksUrl = new URL(metadata.jwks_uri);
  } catch {
    throw new EvtError("issuer", "jwks_uri is not a URL");
  }
  const jwksAllowed = [issuer, ...(jwksOrigins[issuer] ?? [])];
  if (jwksUrl.protocol !== "https:" || !jwksAllowed.includes(jwksUrl.origin)) {
    throw new EvtError("issuer", `jwks_uri must be https on ${jwksAllowed.join(" or ")}, got ${jwksUrl.origin}`);
  }
  let jwks = jwksCache.get(jwksUrl.href)?.at > now() - JWKS_TTL_MS ? jwksCache.get(jwksUrl.href).jwks : null;
  if (!jwks) {
    try {
      checkAborted();
      jwks = await fetchJson(jwksUrl.href, { signal, timeoutMs: FETCH_TIMEOUT_MS });
    } catch (err) {
      throw new EvtError("issuer", err.message);
    }
    if (!Array.isArray(jwks?.keys)) throw new EvtError("issuer", "JWKS has no keys array");
    jwksCache.delete(jwksUrl.href);
    jwksCache.set(jwksUrl.href, { at: now(), jwks });
    while (jwksCache.size > JWKS_CACHE_MAX) jwksCache.delete(jwksCache.keys().next().value);
  }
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
