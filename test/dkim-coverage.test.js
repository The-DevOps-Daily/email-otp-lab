// Mirrors stage 4 offline: a DKIM signature only protects the headers listed
// in its h= tag. The real messages in results/ were signed without OTP-Token
// in h=; this test shows both cases with a local key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { dkimSign } from "mailauth";
import { dkimResults, dkimSignatures } from "../src/inspect.js";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const pem = privateKey.export({ type: "pkcs8", format: "pem" });
const p = publicKey.export({ type: "spki", format: "der" }).toString("base64");
const resolver = async (name, type) => {
  if (type === "TXT" && name === "lab._domainkey.example.test") return [[`v=DKIM1; k=rsa; p=${p}`]];
  const err = new Error("ENOTFOUND");
  err.code = "ENOTFOUND";
  throw err;
};

const message = [
  "From: OTP Lab <otp@example.test>",
  "To: user@example.test",
  "Subject: Your OTP Lab verification code",
  "Date: Sat, 28 Nov 2026 21:00:00 +0000",
  "Message-ID: <lab-1@example.test>",
  "MIME-Version: 1.0",
  "Content-Type: text/plain; charset=utf-8",
  'OTP-Token: "482913"; origin="https://otp-lab.example.test"',
  "",
  "Your OTP Lab verification code is:",
  "",
  "482913",
  "",
].join("\r\n");

async function signed(headerList) {
  const r = await dkimSign(message, { headerList, signatureData: [{ signingDomain: "example.test", selector: "lab", privateKey: pem }] });
  return Buffer.from(r.signatures + message);
}
const verify = async (raw) => (await dkimResults(raw, { resolver }))[0].result;
const forge = (raw) => Buffer.from(raw.toString().replace(/^OTP-Token:.*$/m, 'OTP-Token: "000000"; origin="https://attacker.example"'));

test("h= without OTP-Token: forged header still passes DKIM", async () => {
  const raw = await signed("from:to:subject:date:message-id:mime-version:content-type");
  assert.equal(dkimSignatures(raw)[0].covers_otp_token, false);
  assert.equal(await verify(raw), "pass");
  assert.equal(await verify(forge(raw)), "pass");
  assert.equal(await verify(Buffer.from(raw.toString().replace("Subject: ", "Subject: [x] "))), "fail");
});

test("h= with OTP-Token: forged header fails DKIM", async () => {
  const raw = await signed("from:to:subject:date:message-id:mime-version:content-type:otp-token");
  assert.equal(dkimSignatures(raw)[0].covers_otp_token, true);
  assert.equal(await verify(raw), "pass");
  assert.equal(await verify(forge(raw)), "fail");
});
