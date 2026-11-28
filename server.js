// Demo sign-up flow: try the Chrome Email Verification API first, fall back to
// an emailed code. Run: node --env-file=.env server.js
// Without SMTPFAST_API_KEY the code is printed to the console instead of sent.
//
// A single-process demo: sessions, limits and codes live in memory. Run it
// directly, not behind a reverse proxy: the per-client limits use the socket
// address, and behind a proxy every client would share one limit.
// If you add a proxy, read the client IP only from a header that your own
// proxy sets, and only on connections that come from that proxy.
import { createServer } from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, renameSync, statSync, writeFileSync } from "node:fs";
import { CodeStore } from "./src/codes.js";
import { verifyEvt } from "./src/evt.js";
import { ipv6Groups } from "./src/safe-fetch.js";
import { isIP } from "node:net";
import { buildVerificationEmail } from "./src/message.js";
import { sendSmtpfast } from "./src/providers.js";

const PORT = Number(process.env.PORT ?? 8787);
const APP_ORIGIN = process.env.APP_ORIGIN ?? `http://localhost:${PORT}`;
const OT_TOKEN = process.env.ORIGIN_TRIAL_TOKEN ?? "";
// Comma-separated issuer origins, e.g. https://accounts.google.com. Empty
// means any issuer that DNS names and that passes the public-address checks.
const ALLOWED_ISSUERS = process.env.EVP_ALLOWED_ISSUERS ? process.env.EVP_ALLOWED_ISSUERS.split(",").map((s) => s.trim()) : undefined;
const LOG = process.env.EVP_LOG ?? "results/server-log.jsonl";
const LOG_MAX_BYTES = Number(process.env.EVP_LOG_MAX_BYTES ?? 5 * 1024 * 1024);
const SESSION_TTL_MS = 30 * 60_000;
const SESSION_MAX = Number(process.env.EVP_SESSION_MAX ?? 10_000);
const SESSIONS_PER_CLIENT = Number(process.env.EVP_SESSIONS_PER_CLIENT ?? 20);
const POSTS_PER_IP_PER_10_MIN = Number(process.env.EVP_POSTS_PER_IP_PER_10_MIN ?? 30);
const FORMS_PER_IP_PER_10_MIN = Number(process.env.EVP_FORMS_PER_IP_PER_10_MIN ?? 60);
const MAX_EVT_IN_FLIGHT = 8;
const EVT_DEADLINE_MS = 10_000;

const store = new CodeStore({ secret: process.env.CODE_SECRET ?? randomBytes(32).toString("hex") });
const sessions = new Map(); // sid -> session, oldest first
const postsByIp = new Map(); // ip -> [timestamps]
const formsByIp = new Map(); // ip -> [timestamps]
let evtInFlight = 0;
mkdirSync("results", { recursive: true });
let logBytes = existsSync(LOG) ? statSync(LOG).size : 0;

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
// The log is bounded by rotation, not by going quiet: at the cap the file
// moves to <log>.1 and older files shift up to <log>.5, and logging
// continues. A demo keeps files on disk; in production, send these events to
// an append-only log sink that a client cannot flood out.
const LOG_KEEP = 5;
function writeLine(event) {
  const line = JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n";
  if (logBytes + line.length > LOG_MAX_BYTES && logBytes > 0) {
    for (let i = LOG_KEEP - 1; i >= 1; i--) if (existsSync(`${LOG}.${i}`)) renameSync(`${LOG}.${i}`, `${LOG}.${i + 1}`);
    renameSync(LOG, `${LOG}.1`);
    logBytes = 0;
  }
  logBytes += line.length;
  appendFileSync(LOG, line);
}

// Events a client can trigger without being verified (bad tokens, wrong
// codes) are rate limited per IP, so one client cannot rotate everyone
// else's lines away. Dropped lines are counted and reported in one line.
const LOG_LINES_PER_IP_PER_10_MIN = 20;
const logBudget = new Map(); // ip -> { start, used, dropped }
function log(event, { ip } = {}) {
  if (ip === undefined) return writeLine(event);
  const now = Date.now();
  let b = logBudget.get(ip);
  if (!b || now - b.start > 10 * 60_000) {
    if (b?.dropped) writeLine({ event: "log_rate_limited", ip, dropped_lines: b.dropped });
    b = { start: now, used: 0, dropped: 0 };
    logBudget.delete(ip);
    logBudget.set(ip, b);
    if (logBudget.size > 50_000) logBudget.delete(logBudget.keys().next().value);
  }
  if (b.used >= LOG_LINES_PER_IP_PER_10_MIN) {
    if (b.dropped++ === 0) writeLine({ event: "log_rate_limited", ip, note: "further lines from this IP are counted, not written, for 10 minutes" });
    return;
  }
  b.used += 1;
  writeLine({ ...event, ip });
}

function page(body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
${OT_TOKEN ? `<meta http-equiv="origin-trial" content="${esc(OT_TOKEN)}">` : ""}
<title>OTP Lab</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:2rem auto;padding:0 1rem}
input,button{font:inherit;padding:.5rem;margin:.25rem 0;width:100%;box-sizing:border-box}</style>
</head><body>${body}</body></html>`;
}

// One "client" for every limit below: an IPv4 address, or an IPv6 /64,
// because one host usually controls a whole /64.
function clientKey(req) {
  const ip = req.socket.remoteAddress ?? "unknown";
  if (isIP(ip) === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
    if (mapped) return mapped[1];
    try {
      return `${ipv6Groups(ip).slice(0, 4).map((g) => g.toString(16)).join(":")}::/64`;
    } catch {
      return ip;
    }
  }
  return ip;
}

function findSession(req) {
  const sid = /(?:^|;\s*)sid=([\w-]+)/.exec(req.headers.cookie ?? "")?.[1];
  const s = sid && sessions.get(sid);
  if (!s || Date.now() - s.createdAt > SESSION_TTL_MS) return null;
  return s;
}

// Sessions are created only when the sign-up form is rendered, rate limited
// per client, and bounded twice. A client at its quota gets 429; nothing of
// anyone else's is evicted for it. At the global cap, only a session that is
// idle and has not progressed (no email entered, not verified, unused for
// SESSION_IDLE_MS) from a client holding more than one may be evicted;
// otherwise the new session is refused with 503.
const SESSION_IDLE_MS = Number(process.env.EVP_SESSION_IDLE_MS ?? 2 * 60_000);
const sessionsByClient = new Map(); // client -> [session ids], oldest first
function dropSession(id) {
  const s = sessions.get(id);
  if (!s) return;
  sessions.delete(id);
  const list = sessionsByClient.get(s.client);
  if (list) {
    list.splice(list.indexOf(id), 1);
    if (!list.length) sessionsByClient.delete(s.client);
  }
}
function newSession(res, client) {
  const now = Date.now();
  for (const [id, s] of sessions) {
    if (now - s.createdAt <= SESSION_TTL_MS) break; // oldest first: the rest are newer
    dropSession(id);
  }
  if ((sessionsByClient.get(client)?.length ?? 0) >= SESSIONS_PER_CLIENT) return { status: 429 };
  if (sessions.size >= SESSION_MAX) {
    let victim = null;
    for (const s of sessions.values()) {
      const idle = !s.email && !s.verified && now - s.lastUsed > SESSION_IDLE_MS;
      if (idle && sessionsByClient.get(s.client).length > 1) {
        victim = s;
        break;
      }
    }
    if (!victim) return { status: 503 };
    dropSession(victim.id);
  }
  const s = { id: randomUUID(), createdAt: now, lastUsed: now, client };
  sessions.set(s.id, s);
  if (!sessionsByClient.has(client)) sessionsByClient.set(client, []);
  sessionsByClient.get(client).push(s.id);
  res.setHeader("set-cookie", `sid=${s.id}; HttpOnly; SameSite=Lax; Path=/${APP_ORIGIN.startsWith("https:") ? "; Secure" : ""}`);
  return s;
}

function allow(map, ip, limit) {
  const since = Date.now() - 10 * 60_000;
  const list = (map.get(ip) ?? []).filter((t) => t > since);
  if (list.length >= limit) return false;
  list.push(Date.now());
  map.delete(ip);
  map.set(ip, list);
  if (map.size > 50_000) map.delete(map.keys().next().value);
  return true;
}
const allowPost = (ip) => allow(postsByIp, ip, POSTS_PER_IP_PER_10_MIN);

const validEmail = (e) => e.length <= 254 && /^[^\s@<>"]{1,64}@[a-z0-9.-]+\.[a-z]{2,}$/i.test(e);

async function readForm(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 16_000) throw new Error("body too large");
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
<p>If ${esc(email)} can receive mail, a 6-digit code is on its way. ${esc(note)}</p>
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

// Both paths end here, so a session is marked verified the same way.
function complete(res, s, email, how) {
  s.verified = email;
  s.nonce = undefined;
  s.email = undefined;
  return res.end(page(`<h1>Verified</h1><p>${esc(email)} is verified (${esc(how)}).</p>`));
}

function fail(res, status, message) {
  res.statusCode = status;
  return res.end(page(`<p>${esc(message)}</p>`));
}

// At most MAX_EVT_IN_FLIGHT verifications run at once. The slot is released
// only when verifyEvt itself settles, not when the response stops waiting,
// and the deadline aborts verifyEvt's DNS and HTTP work so it settles soon.
async function tryEvt(form, email, nonce) {
  if (evtInFlight >= MAX_EVT_IN_FLIGHT) throw Object.assign(new Error("busy, falling back to a code"), { step: "busy" });
  evtInFlight += 1;
  const ac = new AbortController();
  const work = verifyEvt({ token: form.token, email, nonce, audience: APP_ORIGIN, allowedIssuers: ALLOWED_ISSUERS, signal: ac.signal })
    .finally(() => {
      evtInFlight -= 1;
    });
  work.catch(() => {}); // the race below reports the error; avoid an unhandled rejection after a timeout
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      ac.abort(new Error("deadline"));
      reject(Object.assign(new Error("verification took too long"), { step: "deadline" }));
    }, EVT_DEADLINE_MS);
  });
  try {
    return await Promise.race([work, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

const server = createServer(async (req, res) => {
  try {
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("content-security-policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'");
    if (req.method === "GET" && req.url === "/") {
      let s = findSession(req);
      if (!s) {
        if (!allow(formsByIp, clientKey(req), FORMS_PER_IP_PER_10_MIN)) return fail(res, 429, "Too many requests. Try again in a few minutes.");
        s = newSession(res, clientKey(req));
        if (s.status === 429) return fail(res, 429, "Too many sign-ups started from your network. Finish one or try again later.");
        if (s.status === 503) return fail(res, 503, "Too many sign-ups in progress. Try again in a few minutes.");
      }
      return res.end(startForm(s));
    }

    if (req.method === "POST" && (req.url === "/start" || req.url === "/verify")) {
      // Checks that cost nothing come before any work: same-origin form post,
      // an existing session, and a per-IP request budget.
      if (req.headers.origin !== APP_ORIGIN) return fail(res, 403, "Cross-site form posts are not accepted.");
      const s = findSession(req);
      if (!s) return fail(res, 403, "Your session expired. Reload the sign-up page.");
      if (!allowPost(clientKey(req))) return fail(res, 429, "Too many requests. Try again in a few minutes.");
      s.lastUsed = Date.now(); // only a submission counts as use; reloading the form does not
      const form = await readForm(req);

      if (req.url === "/start") {
        const email = String(form.email ?? "").trim();
        const nonce = s.nonce;
        s.nonce = undefined; // a nonce is good for one submission
        if (!nonce) return fail(res, 403, "This form was already used. Reload the sign-up page.");
        if (!validEmail(email)) return fail(res, 400, "That does not look like an email address.");
        if (form.token) {
          try {
            const ok = await tryEvt(form, email, nonce);
            log({ event: "evt_verified", email: ok.email, iss: ok.iss, token_length: form.token.length });
            if (process.env.EVP_CAPTURE === "1") {
              // Lab only: keep the token so scripts/07 can replay it.
              mkdirSync("results/raw", { recursive: true });
              writeFileSync("results/raw/evt-capture.json", JSON.stringify({ token: form.token, email, nonce, audience: APP_ORIGIN }));
            }
            return complete(res, s, email, `by ${ok.iss}, no email sent`);
          } catch (err) {
            log(
              { event: "evt_rejected", step: err.step, reason: String(err.message).slice(0, 200), token_length: form.token.length },
              { ip: clientKey(req) },
            );
          }
        } else {
          log({ event: "evt_absent", email });
        }
        // Fall back to a code. The origin is ours, never taken from the request.
        const issued = store.issue({ email, origin: APP_ORIGIN, ip: clientKey(req) });
        if (!issued.ok) {
          res.setHeader("retry-after", Math.ceil(issued.retryAfterMs / 1000));
          return fail(res, 429, `Too many codes requested (${issued.reason}). Try again later.`);
        }
        s.email = email;
        const msg = buildVerificationEmail({ code: issued.code, origin: APP_ORIGIN, siteName: "OTP Lab" });
        if (process.env.SMTPFAST_API_KEY && process.env.OTP_LAB_FROM) {
          const r = await sendSmtpfast({ from: process.env.OTP_LAB_FROM, to: email, ...msg });
          // 2xx means the API accepted the message, not that it was delivered.
          log({ event: r.status < 300 ? "code_accepted_by_api" : "code_send_failed", email, status: r.status });
          if (r.status >= 300) return fail(res, 502, "We could not send a code right now. Try again in a minute.");
        } else {
          log({ event: "code_issued_dev_console", email });
          console.log(`[dev] code for ${email}: ${issued.code}  header: OTP-Token: ${msg.headers["OTP-Token"]}`);
        }
        return res.end(codeForm(email));
      }

      // /verify
      if (!s.email) return fail(res, 400, "Start from the sign-up page.");
      const r = store.verify({ email: s.email, origin: req.headers.origin, code: form.code });
      if (r.ok) log({ event: "code_checked", email: s.email, ok: true });
      else log({ event: "code_checked", email: s.email, ok: false, reason: r.reason }, { ip: clientKey(req) });
      if (r.ok) return complete(res, s, s.email, "by emailed code");
      res.statusCode = 400;
      return res.end(codeForm(s.email, `That did not work (${r.reason}).`));
    }
    return fail(res, 404, "Not found");
  } catch (err) {
    return fail(res, 500, "Something went wrong.");
  }
});

server.listen(PORT, () => console.log(`OTP Lab on ${APP_ORIGIN}`));
