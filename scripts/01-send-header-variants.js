// Stage 1: send one verification email per header variant to an inbox we own.
// Writes results/sends.json. Usage: node --env-file=.env scripts/01-send-header-variants.js
import { mkdirSync, writeFileSync } from "node:fs";
import { randomBytes, randomUUID } from "node:crypto";
import { CodeStore } from "../src/codes.js";
import { buildOtpTokenValue } from "../src/otp-token.js";
import { buildVerificationEmail } from "../src/message.js";
import { assertOwnInbox, sendResend, sendSmtpfast } from "../src/providers.js";
import { codeHash } from "../src/run-stamp.js";

const FROM = process.env.OTP_LAB_FROM;
const TO = process.env.OTP_LAB_TO;
const ORIGIN = process.env.OTP_LAB_ORIGIN;
if (!FROM || !TO || !ORIGIN) throw new Error("set OTP_LAB_FROM, OTP_LAB_TO and OTP_LAB_ORIGIN");
assertOwnInbox(TO);

const runId = randomUUID();
const store = new CodeStore({ secret: randomBytes(32).toString("hex"), resendCooldownMs: 0 });
const longOrigin = `https://${"a-long-subdomain-to-push-the-line-past-78".slice(0, 40)}.${new URL(ORIGIN).host}`;

const variants = [
  { id: "v1-draft-form", provider: "smtpfast", origin: ORIGIN },
  { id: "v2-long-line", provider: "smtpfast", origin: longOrigin },
  {
    id: "v3-token-param",
    provider: "smtpfast",
    origin: ORIGIN,
    // Section 6.1 "future work": a second, longer value for automated delivery.
    extra: (v) => `${v}; token=:${randomBytes(32).toString("base64")}:`,
  },
  { id: "v4-duplicate", provider: "smtpfast", origin: ORIGIN, duplicate: true },
  { id: "v5-resend", provider: "resend", origin: ORIGIN },
  { id: "v6-control-no-header", provider: "smtpfast", origin: ORIGIN, noHeader: true },
];

const only = process.env.OTP_LAB_ONLY?.split(",");
const sends = [];
for (const v of variants) {
  if (only && !only.includes(v.id)) continue;
  if (v.provider === "resend" && !process.env.RESEND_API_KEY) {
    console.log(`${v.id}: skipped, no RESEND_API_KEY`);
    continue;
  }
  const issued = store.issue({ email: `${v.id}:${TO}`, origin: v.origin });
  const msg = buildVerificationEmail({ code: issued.code, origin: v.origin, siteName: "OTP Lab", otpTokenHeader: !v.noHeader });
  const headers = { ...msg.headers, "X-OTP-Lab-Run": `${runId} ${v.id}` };
  if (v.extra) headers["OTP-Token"] = v.extra(headers["OTP-Token"]);
  if (v.duplicate) headers["otp-token"] = buildOtpTokenValue("000000", "https://attacker.example");
  const payload = { from: FROM, to: TO, subject: `${msg.subject} [${v.id}]`, text: msg.text, html: msg.html, headers };
  const sentAt = new Date().toISOString();
  const res = v.provider === "resend" ? await sendResend(payload) : await sendSmtpfast(payload);
  console.log(`${v.id}: ${v.provider} HTTP ${res.status} ${res.json.id ?? JSON.stringify(res.json).slice(0, 200)}`);
  sends.push({
    variant: v.id,
    provider: v.provider,
    sent_at: sentAt,
    http_status: res.status,
    provider_id: res.json.id ?? null,
    provider_response: res.status >= 300 ? res.json : undefined,
    headers_sent: headers,
  });
}

mkdirSync("results", { recursive: true });
writeFileSync(
  "results/sends.json",
  JSON.stringify({ run_id: runId, code_sha: codeHash(), to: TO, origin: ORIGIN, sends }, null, 2) + "\n",
);
console.log(`run ${runId}: ${sends.length} sends written to results/sends.json`);
