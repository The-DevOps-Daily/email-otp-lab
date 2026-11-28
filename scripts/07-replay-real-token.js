// Stage 7: take a token Chrome really minted in stage 5 (captured by the demo
// server with EVP_CAPTURE=1) and present it the ways an attacker would:
// to the right site, to a site with a different session nonce, and to a
// different site. Runs our verifier and the snippet from Chrome's verifier
// guide side by side. Run within five minutes of stage 5 (token freshness).
// Writes results/replay-report.json.
import { readFileSync, writeFileSync } from "node:fs";
import { decodeSdJwtSync } from "@sd-jwt/core";
import { hasher, verifyEvt } from "../src/evt.js";
import { codeHash } from "../src/run-stamp.js";
import { chromeDocsSnippet } from "../test/helpers/chrome-docs-snippet.js";

const cap = JSON.parse(readFileSync("results/raw/evt-capture.json", "utf8"));
const decoded = decodeSdJwtSync(cap.token, hasher);
const jwksData = await (await fetch("https://rowan.fyi/made/email-provider/jwks")).json();

const cases = [
  { name: "same site, same session", nonce: cap.nonce, audience: cap.audience },
  { name: "same site, another session (replay)", nonce: "a-different-session-nonce", audience: cap.audience },
  { name: "another site", nonce: "nonce-on-site-b", audience: "https://example.com" },
  // Isolates the audience check: right nonce, wrong site.
  { name: "another site, token's own nonce", nonce: cap.nonce, audience: "https://example.com" },
];

const rows = [];
for (const c of cases) {
  const ours = await verifyEvt({ token: cap.token, email: cap.email, nonce: c.nonce, audience: c.audience }).then(
    (r) => ({ accepted: true, iss: r.iss }),
    (e) => ({ accepted: false, reason: e.message }),
  );
  // The guide's snippet hardcodes expectedAudience "https://example.com".
  const snippet = await chromeDocsSnippet({
    rawToken: cap.token,
    decoded,
    evtPayload: decoded.jwt.payload,
    jwksData,
    sessionNonce: c.nonce,
    submittedEmail: cap.email,
  }).then(
    (r) => ({ accepted: true, kb_checked: r.kbChecked }),
    (e) => ({ accepted: false, reason: e.message }),
  );
  rows.push({ case: c.name, expected_nonce: c.nonce === cap.nonce ? "token's nonce" : c.nonce, expected_audience: c.audience, ours, chrome_guide_snippet: snippet });
}

const kb = decoded.kbJwt.payload;
const out = {
  code_sha: codeHash(),
  token: { length: cap.token.length, iss: decoded.jwt.payload.iss, evt_alg: decoded.jwt.header.alg, kb_alg: decoded.kbJwt.header.alg, kb_aud: kb.aud, evt_kid: decoded.jwt.header.kid ?? null, disclosures: decoded.disclosures?.length ?? 0 },
  rows,
};
writeFileSync("results/replay-report.json", JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify(out, null, 2));
