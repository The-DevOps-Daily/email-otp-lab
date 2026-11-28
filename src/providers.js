// Minimal API clients. Keys come from the environment, never from argv.
const UA = "email-otp-lab/1.0 (+https://github.com/The-DevOps-Daily/email-otp-lab)";

function key(name) {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set (see .env.example)`);
  return v;
}

async function call(url, { method = "GET", token, body }) {
  const res = await fetch(url, {
    method,
    headers: { authorization: `Bearer ${token}`, "user-agent": UA, ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json };
}

const SMTPFAST = process.env.SMTPFAST_BASE_URL ?? "https://smtpfa.st";

export function sendSmtpfast({ from, to, subject, text, html, headers }) {
  return call(`${SMTPFAST}/api/v1/emails`, {
    method: "POST",
    token: key("SMTPFAST_API_KEY"),
    body: { from, to, subject, text, html, headers, category: "transactional", track_opens: false, track_clicks: false },
  });
}

export function sendResend({ from, to, subject, text, html, headers }) {
  return call("https://api.resend.com/emails", {
    method: "POST",
    token: key("RESEND_API_KEY"),
    body: { from, to: [to], subject, text, html, headers },
  });
}

export function listReceived(limit = 50) {
  return call(`${SMTPFAST}/api/v1/emails/receiving?limit=${limit}`, { token: key("SMTPFAST_API_KEY") });
}

export function getReceived(id) {
  return call(`${SMTPFAST}/api/v1/emails/receiving/${encodeURIComponent(id)}`, { token: key("SMTPFAST_API_KEY") });
}

export async function download(url) {
  const res = await fetch(url, { headers: { "user-agent": UA } });
  if (!res.ok) throw new Error(`download ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

/** Refuse to send anywhere that is not one of our own inbound domains. */
export function assertOwnInbox(to) {
  const own = (process.env.OTP_LAB_OWN_DOMAINS ?? "").split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
  const domain = String(to).split("@").pop().toLowerCase();
  if (!own.includes(domain)) throw new Error(`${to} is not in OTP_LAB_OWN_DOMAINS; only send tests to inboxes you own`);
}
