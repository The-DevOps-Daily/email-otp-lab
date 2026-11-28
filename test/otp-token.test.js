import { test } from "node:test";
import assert from "node:assert/strict";
import { buildOtpTokenValue, originProblem, parseOtpToken } from "../src/otp-token.js";

const msg = (...headerLines) => [...headerLines, "Subject: x", "", "body"].join("\r\n");

test("builds the draft's example value", () => {
  assert.equal(buildOtpTokenValue("123456", "https://example.com"), '"123456"; origin="https://example.com"');
});

test("parses the draft's example header", () => {
  const r = parseOtpToken(msg('OTP-Token: "123456"; origin="https://example.com"'));
  assert.equal(r.ok, true);
  assert.equal(r.otp.code, "123456");
  assert.equal(r.otp.origin, "https://example.com");
});

test("header name is case-insensitive", () => {
  assert.equal(parseOtpToken(msg('otp-token: "1"; origin="https://example.com"')).ok, true);
});

test("a folded header is unfolded before structured-field parsing", () => {
  const r = parseOtpToken(msg('OTP-Token: "123456";\r\n origin="https://example.com"'));
  assert.equal(r.ok, true);
  assert.equal(r.otp.folded, true);
});

test("two OTP-Token fields fail at step 1", () => {
  const r = parseOtpToken(msg('OTP-Token: "1"; origin="https://a.example"', 'otp-token: "2"; origin="https://a.example"'));
  assert.deepEqual([r.ok, r.step], [false, 1]);
});

test("an OTP-Token inside a MIME body part is ignored", () => {
  const raw = [
    'Content-Type: multipart/alternative; boundary="b"',
    "",
    "--b",
    'OTP-Token: "999999"; origin="https://attacker.example"',
    "Content-Type: text/plain",
    "",
    "hi",
    "--b--",
  ].join("\r\n");
  assert.deepEqual([parseOtpToken(raw).ok, parseOtpToken(raw).step], [false, 1]);
});

test("code must be a String, not a number or token", () => {
  assert.equal(parseOtpToken(msg('OTP-Token: 123456; origin="https://example.com"')).step, 4);
});

test("origin must be a quoted String", () => {
  const r = parseOtpToken(msg('OTP-Token: "1"; origin=https://example.com'));
  assert.deepEqual([r.ok, r.step], [false, 7]);
});

test("missing origin fails at step 5", () => {
  assert.equal(parseOtpToken(msg('OTP-Token: "1"')).step, 5);
});

test("non-canonical and untrustworthy origins are rejected", () => {
  for (const o of [
    "https://Example.com",
    "https://example.com/",
    "https://example.com:443",
    "http://example.com",
    "null",
    "https://exämple.com",
    "https://example.com/login",
  ]) {
    assert.notEqual(originProblem(o), null, o);
  }
  for (const o of ["https://example.com", "https://login.example.com:8443", "http://localhost:3000", "https://xn--exmple-cua.com"]) {
    assert.equal(originProblem(o), null, o);
  }
});

test("the future-work token parameter is ignored by the parser", () => {
  const r = parseOtpToken(msg('OTP-Token: "123456"; origin="https://example.com"; token=:NjU0MzIx:'));
  assert.equal(r.ok, true);
});

test("quotes in a code are escaped, not injected", () => {
  assert.equal(buildOtpTokenValue('12"3', "https://example.com"), '"12\\"3"; origin="https://example.com"');
  assert.throws(() => buildOtpTokenValue("1", "https://Example.com"));
});
