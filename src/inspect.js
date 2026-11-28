// Read the parts of a received message that matter for OTP-Token.
import { dkimVerify } from "mailauth";
import { headerFields, parseOtpToken, unfold } from "./otp-token.js";

export function dkimSignatures(raw) {
  return headerFields(raw)
    .filter((f) => f.name.toLowerCase() === "dkim-signature")
    .map((f) => {
      const tags = Object.fromEntries(
        unfold(f.value)
          .replace(/\s+/g, "")
          .split(";")
          .filter(Boolean)
          .map((t) => [t.slice(0, t.indexOf("=")), t.slice(t.indexOf("=") + 1)]),
      );
      const signed = (tags.h ?? "").split(":").map((h) => h.toLowerCase());
      return { d: tags.d, s: tags.s, signed_headers: signed, covers_otp_token: signed.includes("otp-token") };
    });
}

export async function dkimResults(raw, options = {}) {
  const r = await dkimVerify(raw, options);
  return r.results.map((x) => ({ d: x.signingDomain, s: x.selector, result: x.status?.result }));
}

export function inspect(raw) {
  const fields = headerFields(raw);
  return {
    otp_token_fields: fields.filter((f) => f.name.trim().toLowerCase() === "otp-token").map((f) => f.raw),
    parsed: parseOtpToken(raw),
    dkim: dkimSignatures(raw),
    authentication_results: fields.filter((f) => f.name.toLowerCase() === "authentication-results").map((f) => unfold(f.value).trim()),
  };
}
