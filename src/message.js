// The verification email. "plain" is the layout the demo uses; the other
// layouts exist only to compare how inbox providers treat them. Gmail does not
// document how it detects codes, so none of these is "the one Gmail wants".
import { buildOtpTokenValue } from "./otp-token.js";

const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

export const LAYOUTS = ["plain", "boxed", "spaced", "subject-only", "no-keyword"];

export function buildVerificationEmail({ code, origin, siteName, minutes = 10, layout = "plain", otpTokenHeader = true }) {
  if (!LAYOUTS.includes(layout)) throw new TypeError(`unknown layout ${layout}`);
  const host = new URL(origin).host;
  const footer = [
    `This code works only on ${origin} and expires in ${minutes} minutes.`,
    `${siteName} will never ask you for this code by phone, chat or email.`,
    "If you did not ask for it, you can ignore this email.",
  ];
  let subject = `Your ${siteName} verification code`;
  let lead;
  let codeLine = code;
  switch (layout) {
    case "plain":
    case "boxed":
      lead = `Your ${siteName} verification code is:`;
      break;
    case "spaced":
      lead = `Your ${siteName} verification code is:`;
      codeLine = code.split("").join(" ");
      break;
    case "subject-only":
      subject = `${code} is your ${siteName} verification code`;
      lead = `Use the code in the subject line to finish signing in to ${host}.`;
      codeLine = null;
      break;
    case "no-keyword":
      // No "code", "OTP" or "verification" near the digits.
      subject = `Finish signing in to ${siteName}`;
      lead = `Type these digits on ${host}:`;
      break;
  }

  const text = [lead, "", codeLine, "", ...footer].filter((l) => l !== null).join("\n");
  const codeHtml =
    codeLine === null
      ? ""
      : layout === "boxed"
        ? `<p style="font-size:28px;font-weight:700;letter-spacing:6px;padding:12px 16px;border:1px solid #d0d7de;border-radius:6px;display:inline-block;font-family:monospace">${escapeHtml(codeLine)}</p>`
        : `<p style="font-size:24px;font-weight:700;font-family:monospace">${escapeHtml(codeLine)}</p>`;
  const html = [
    "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;line-height:1.5\">",
    `<p>${escapeHtml(lead)}</p>`,
    codeHtml,
    ...footer.map((l) => `<p style="color:#57606a;font-size:13px">${escapeHtml(l)}</p>`),
    "</body></html>",
  ].join("\n");

  const headers = otpTokenHeader ? { "OTP-Token": buildOtpTokenValue(code, origin) } : {};
  return { subject, text, html, headers };
}
