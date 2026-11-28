import { test } from "node:test";
import assert from "node:assert/strict";
import { LAYOUTS, buildVerificationEmail } from "../src/message.js";

test("every layout carries the code and the OTP-Token header", () => {
  for (const layout of LAYOUTS) {
    const m = buildVerificationEmail({ code: "482913", origin: "https://otp-lab.example", siteName: "OTP Lab", layout });
    const all = m.subject + m.text + m.html;
    assert.ok(all.includes("482913") || all.includes("4 8 2 9 1 3"), layout);
    assert.equal(m.headers["OTP-Token"], '"482913"; origin="https://otp-lab.example"');
  }
});

test("the plain layout puts the code alone on its own line", () => {
  const m = buildVerificationEmail({ code: "482913", origin: "https://otp-lab.example", siteName: "OTP Lab" });
  assert.ok(m.text.split("\n").includes("482913"));
  assert.ok(!m.subject.includes("482913"));
});

test("site names are escaped in HTML", () => {
  const m = buildVerificationEmail({ code: "1", origin: "https://otp-lab.example", siteName: "<b>x</b>" });
  assert.ok(!m.html.includes("<b>x</b>"));
});
