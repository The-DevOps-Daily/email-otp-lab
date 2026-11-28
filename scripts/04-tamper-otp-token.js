// Stage 4, the break script: rewrite the OTP-Token header of each received
// message (new code, attacker origin) and verify DKIM again. A control edit
// to the Subject shows the verifier does fail when a signed header changes.
// Writes results/tamper-report.json.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dkimResults } from "../src/inspect.js";
import { requireSameRun, stamp } from "../src/run-stamp.js";

const received = JSON.parse(readFileSync("results/received.json", "utf8"));
requireSameRun([JSON.parse(readFileSync("results/sends.json", "utf8")), received]);
const FORGED = 'OTP-Token: "000000"; origin="https://attacker.example"';

function rewrite(raw, pattern, replacement) {
  const text = raw.toString("latin1");
  const end = text.search(/\r?\n\r?\n/);
  const head = text.slice(0, end).replace(pattern, replacement);
  if (head === text.slice(0, end)) return null;
  return Buffer.from(head + text.slice(end), "latin1");
}

const rows = [];
for (const r of received.received) {
  const path = `results/raw/${r.variant}.eml`;
  if (!existsSync(path)) continue;
  const raw = readFileSync(path);
  const forged = rewrite(raw, /^OTP-Token:.*(\r?\n[ \t].*)*/im, FORGED);
  const subject = rewrite(raw, /^Subject: /im, "Subject: [edited] ");
  rows.push({
    variant: r.variant,
    original: await dkimResults(raw),
    otp_token_rewritten: forged ? await dkimResults(forged) : "no OTP-Token header to rewrite",
    control_subject_edited: subject ? await dkimResults(subject) : null,
  });
}

writeFileSync("results/tamper-report.json", JSON.stringify({ run_id: received.run_id, ...stamp(), rows }, null, 2) + "\n");
const fmt = (x) => (Array.isArray(x) ? x.map((d) => `${d.d}:${d.result}`).join(", ") : x);
for (const row of rows) {
  console.log(`${row.variant}\n  original:          ${fmt(row.original)}\n  OTP-Token forged:  ${fmt(row.otp_token_rewritten)}\n  Subject edited:    ${fmt(row.control_subject_edited)}`);
}
