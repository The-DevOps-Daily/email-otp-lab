// Stage 3: compare the OTP-Token header we sent with what arrived, and record
// which DKIM signatures cover it. Writes results/header-report.json.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dkimResults, inspect } from "../src/inspect.js";
import { unfold } from "../src/otp-token.js";
import { codeHash, requireSameRun } from "../src/run-stamp.js";

const sends = JSON.parse(readFileSync("results/sends.json", "utf8"));
const received = JSON.parse(readFileSync("results/received.json", "utf8"));
requireSameRun([sends, received]);

const rows = [];
for (const s of sends.sends) {
  const r = received.received.find((x) => x.variant === s.variant);
  const path = `results/raw/${s.variant}.eml`;
  if (!r || !existsSync(path)) {
    rows.push({ variant: s.variant, provider: s.provider, arrived: false, http_status: s.http_status });
    continue;
  }
  const raw = readFileSync(path);
  const info = inspect(raw);
  const sentValues = Object.entries(s.headers_sent)
    .filter(([k]) => k.toLowerCase() === "otp-token")
    .map(([, v]) => v);
  const receivedValues = info.otp_token_fields.map((f) => unfold(f.slice(f.indexOf(":") + 1)).trim());
  rows.push({
    variant: s.variant,
    provider: s.provider,
    arrived: true,
    delay_s: r.delay_s,
    sent_otp_token: sentValues,
    received_otp_token_fields: info.otp_token_fields,
    byte_identical_after_unfolding:
      sentValues.length === receivedValues.length && sentValues.every((v, i) => v === receivedValues[i]),
    folded_in_transit: info.otp_token_fields.some((f) => /\r?\n/.test(f)),
    draft_parser: info.parsed.ok ? { ok: true, code: info.parsed.otp.code, origin: info.parsed.otp.origin } : info.parsed,
    dkim_signatures: info.dkim.map(({ d, s: sel, covers_otp_token, signed_headers }) => ({ d, s: sel, covers_otp_token, signed_headers })),
    dkim_verify: await dkimResults(raw),
    authentication_results: info.authentication_results,
  });
}

writeFileSync(
  "results/header-report.json",
  JSON.stringify({ run_id: sends.run_id, code_sha: codeHash(), checked_at: new Date().toISOString(), rows }, null, 2) + "\n",
);
for (const row of rows) {
  if (!row.arrived) {
    console.log(`${row.variant}: did not arrive (send HTTP ${row.http_status})`);
    continue;
  }
  const covers = row.dkim_signatures.map((d) => `${d.d}:${d.covers_otp_token ? "signs" : "does not sign"} OTP-Token`).join(", ");
  console.log(
    `${row.variant}: fields=${row.received_otp_token_fields.length} identical=${row.byte_identical_after_unfolding} parser=${row.draft_parser.ok ? "ok" : `fail step ${row.draft_parser.step}`} dkim=[${row.dkim_verify.map((d) => `${d.d}:${d.result}`).join(", ")}] ${covers}`,
  );
}
