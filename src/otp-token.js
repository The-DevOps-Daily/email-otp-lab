// Build and parse the OTP-Token email header from draft-goto-otp-token-01.
// The draft is an individual Internet-Draft (September 2026). No mail client
// reads this header yet; this module only follows the text of the draft.
import { parseItem, serializeString } from "structured-headers";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Section 3.1: the origin must be an ASCII serialized origin, not "null",
 * potentially trustworthy, and canonical (lowercase, default port omitted,
 * ASCII only). Returns a reason string, or null when the origin is valid.
 */
export function originProblem(origin) {
  if (typeof origin !== "string") return "origin is not a string";
  if (origin === "null") return "origin is null";
  if (!/^[\x21-\x7e]+$/.test(origin)) return "origin is not printable ASCII";
  let url;
  try {
    url = new URL(origin);
  } catch {
    return "origin does not parse";
  }
  // A serialized origin has no path, query, fragment or credentials, so the
  // canonical serialization must equal the input byte for byte.
  if (url.origin !== origin) return `origin is not canonical (expected ${url.origin})`;
  const trustworthy =
    url.protocol === "https:" || url.protocol === "wss:" || (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname));
  if (!trustworthy) return "origin is not potentially trustworthy";
  return null;
}

/** Value for the header field, in the same form as the draft's example. */
export function buildOtpTokenValue(code, origin) {
  if (typeof code !== "string" || code.length === 0) throw new TypeError("code must be a non-empty string");
  const problem = originProblem(origin);
  if (problem) throw new TypeError(problem);
  // serializeString escapes quotes and backslashes and refuses non-ASCII.
  return `${serializeString(code)}; origin=${serializeString(origin)}`;
}

/** Split a raw RFC 5322 message into its top-level header fields. */
export function headerFields(rawMessage) {
  const text = Buffer.isBuffer(rawMessage) ? rawMessage.toString("latin1") : String(rawMessage);
  const end = text.search(/\r?\n\r?\n/);
  const section = end === -1 ? text : text.slice(0, end);
  const fields = [];
  for (const line of section.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && fields.length) {
      // Continuation line: keep the CRLF so callers can see the folding.
      fields[fields.length - 1].raw += "\r\n" + line;
    } else if (line.length) {
      fields.push({ raw: line });
    }
  }
  return fields.map(({ raw }) => {
    const colon = raw.indexOf(":");
    return { name: raw.slice(0, colon), raw, value: raw.slice(colon + 1) };
  });
}

/** RFC 5322 section 2.2.3: unfolding removes each CRLF that precedes WSP. */
export function unfold(value) {
  return value.replace(/\r?\n(?=[ \t])/g, "");
}

/**
 * Section 3.2 of the draft, step by step. Only the message's own header
 * section is read, so OTP-Token fields inside MIME body parts are ignored.
 * Returns { ok: true, otp } or { ok: false, step, reason }.
 */
export function parseOtpToken(rawMessage, receivedAt = new Date()) {
  const matches = headerFields(rawMessage).filter((f) => f.name.trim().toLowerCase() === "otp-token");
  if (matches.length !== 1) return { ok: false, step: 1, reason: `found ${matches.length} OTP-Token fields, need exactly 1` };
  const value = unfold(matches[0].value).trim();
  let parsed;
  try {
    parsed = parseItem(value);
  } catch (err) {
    return { ok: false, step: 3, reason: `not a structured field item: ${err.message}` };
  }
  const [bareItem, params] = parsed;
  if (typeof bareItem !== "string") return { ok: false, step: 4, reason: "bare item is not a String" };
  if (!params.has("origin")) return { ok: false, step: 5, reason: "no origin parameter" };
  const origin = params.get("origin");
  const problem = originProblem(origin);
  if (problem) return { ok: false, step: 7, reason: problem };
  return {
    ok: true,
    otp: { code: bareItem, origin, received: receivedAt.toISOString(), folded: /\r?\n/.test(matches[0].raw) },
  };
}
