// Demo sign-up flow: try the Chrome Email Verification API first, fall back to
// an emailed code. Run: node --env-file=.env server.js
// Without SMTPFAST_API_KEY the code is printed to the console instead of sent.
import { createServer } from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { CodeStore } from "./src/codes.js";
import { verifyEvt } from "./src/evt.js";
import { buildVerificationEmail } from "./src/message.js";
import { sendSmtpfast } from "./src/providers.js";

const PORT = Number(process.env.PORT ?? 8787);
const APP_ORIGIN = process.env.APP_ORIGIN ?? `http://localhost:${PORT}`;
const OT_TOKEN = process.env.ORIGIN_TRIAL_TOKEN ?? "";
// Comma-separated issuer origins, e.g. https://accounts.google.com. Empty
// means any issuer that DNS names and that passes the public-address checks.
const ALLOWED_ISSUERS = process.env.EVP_ALLOWED_ISSUERS ? process.env.EVP_ALLOWED_ISSUERS.split(",").map((s) => s.trim()) : undefined;
const LOG = process.env.EVP_LOG ?? "results/server-log.jsonl";
const store = new CodeStore({ secret: process.env.CODE_SECRET ?? randomBytes(32).toString("hex") });
const sessions = new Map(); // sid -> { nonce, email }
mkdirSync("results", { recursive: true });

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const log = (event) => appendFileSync(LOG, JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n");

function page(body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
${OT_TOKEN ? `<meta http-equiv="origin-trial" content="${esc(OT_TOKEN)}">` : ""}
<title>OTP Lab</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:2rem auto;padding:0 1rem}
input,button{font:inherit;padding:.5rem;margin:.25rem 0;width:100%;box-sizing:border-box}</style>
</head><body>${body}</body></html>`;
}

function session(req, res) {
  const sid = /(?:^|;\s*)sid=([\w-]+)/.exec(req.headers.cookie ?? "")?.[1];
  if (sid && sessions.has(sid)) return sessions.get(sid);
  const id = randomUUID();
  const s = { id };
  sessions.set(id, s);
  res.setHeader("set-cookie", `sid=${id}; HttpOnly; SameSite=Lax; Path=/${APP_ORIGIN.startsWith("https:") ? "; Secure" : ""}`);
  return s;
}

async function readForm(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 64_000) throw new Error("body too large");
  }
  return Object.fromEntries(new URLSearchParams(body));
}

function startForm(s) {
  s.nonce = randomBytes(24).toString("base64url"); // one nonce per rendered form
  return page(`<h1>Sign up</h1>
<form method="post" action="/start">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="email" required>
  <input type="hidden" name="token" autocomplete="email-verification-token" nonce="${s.nonce}">
  <button>Continue</button>
</form>`);
}

function codeForm(email, note = "") {
  return page(`<h1>Check your email</h1>
<p>We sent a 6-digit code to ${esc(email)}. ${esc(note)}</p>
<form method="post" action="/verify">
  <label for="code">Verification code</label>
  <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code"
         pattern="\\d{6}" maxlength="6" required>
  <button>Verify</button>
</form>
<script>
// WebOTP, for comparison: Chrome only accepts the "sms" transport, so this
// does nothing for an emailed code. It is here to show where an email
// transport would plug in if browsers ever add one.
if ("OTPCredential" in window) {
  const ac = new AbortController();
  document.querySelector("form").addEventListener("submit", () => ac.abort());
  navigator.credentials.get({ otp: { transport: ["sms"] }, signal: ac.signal })
    .then((otp) => { document.getElementById("code").value = otp.code; })
    .catch(() => {});
}
</script>`);
}

const server = createServer(async (req, res) => {
  try {
    const s = session(req, res);
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("content-security-policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'");
    if (req.method === "GET" && req.url === "/") return res.end(startForm(s));

    if (req.method === "POST" && req.url === "/start") {
      const form = await readForm(req);
      const email = String(form.email ?? "").trim();
      const nonce = s.nonce;
      s.nonce = undefined; // a nonce is good for one submission
      if (form.token) {
        try {
          const ok = await verifyEvt({ token: form.token, email, nonce, audience: APP_ORIGIN, allowedIssuers: ALLOWED_ISSUERS });
          log({ event: "evt_verified", email: ok.email, iss: ok.iss, token_length: form.token.length });
          if (process.env.EVP_CAPTURE === "1") {
            // Lab only: keep the token so scripts/07 can replay it elsewhere.
            mkdirSync("results/raw", { recursive: true });
            writeFileSync("results/raw/evt-capture.json", JSON.stringify({ token: form.token, email, nonce, audience: APP_ORIGIN }));
          }
          s.verified = email;
          return res.end(page(`<h1>Verified</h1><p>${esc(email)} was verified by ${esc(ok.iss)}. No email was sent.</p>`));
        } catch (err) {
          log({ event: "evt_rejected", email, step: err.step, reason: err.message, token_length: form.token.length });
        }
      } else {
        log({ event: "evt_absent", email });
      }
      // Fall back to a code. The origin is ours, never taken from the request.
      const issued = store.issue({ email, origin: APP_ORIGIN, ip: req.socket.remoteAddress });
      if (!issued.ok) {
        res.statusCode = 429;
        res.setHeader("retry-after", Math.ceil(issued.retryAfterMs / 1000));
        return res.end(page(`<p>Too many codes requested (${issued.reason}). Try again later.</p>`));
      }
      s.email = email;
      const msg = buildVerificationEmail({ code: issued.code, origin: APP_ORIGIN, siteName: "OTP Lab" });
      if (process.env.SMTPFAST_API_KEY && process.env.OTP_LAB_FROM) {
        const r = await sendSmtpfast({ from: process.env.OTP_LAB_FROM, to: email, ...msg });
        log({ event: "code_sent", email, status: r.status });
      } else {
        console.log(`[dev] code for ${email}: ${issued.code}  header: OTP-Token: ${msg.headers["OTP-Token"]}`);
      }
      return res.end(codeForm(email));
    }

    if (req.method === "POST" && req.url === "/verify") {
      const form = await readForm(req);
      // The browser's Origin header says which site submitted the form.
      const r = store.verify({ email: s.email ?? "", origin: req.headers.origin ?? "", code: form.code });
      log({ event: "code_checked", email: s.email, ok: r.ok, reason: r.reason });
      if (r.ok) return res.end(page(`<h1>Verified</h1><p>${esc(s.email)} is verified.</p>`));
      res.statusCode = 400;
      return res.end(codeForm(s.email ?? "", `That did not work (${r.reason}).`));
    }
    res.statusCode = 404;
    res.end(page("<p>Not found</p>"));
  } catch (err) {
    res.statusCode = 500;
    res.end(page(`<p>Error: ${esc(err.message)}</p>`));
  }
});

server.listen(PORT, () => console.log(`OTP Lab on ${APP_ORIGIN}`));
