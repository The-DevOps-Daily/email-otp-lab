// Stage 5: try Chrome's Email Verification API end to end in an automated
// browser. Needs Playwright (npm i --no-save playwright@1.65.1) and is meant
// for a test box, not CI. Signs in to the public mock issuer from Chrome's
// docs (https://rowan.fyi/made/email-provider/, account demo@rowan.fyi), then
// submits a sign-up form and records what the browser did.
//
//   EVP_MODE=flag-local  our verifier on APP_ORIGIN, feature enabled by flag
//   EVP_MODE=ot-demo     the docs' verifier demo, enabled by its origin trial
//
// Writes results/evp-<mode>-<channel>.json and a screenshot next to it.
import { mkdirSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { chromium } from "playwright";
import { codeHash } from "../src/run-stamp.js";

const MODE = process.env.EVP_MODE ?? "flag-local";
const CHANNEL = process.env.CHROME_CHANNEL || undefined; // e.g. "chrome" for Google Chrome stable
const HEADLESS = process.env.HEADLESS !== "0";
const APP_ORIGIN = process.env.APP_ORIGIN ?? "http://localhost:8787";
const ISSUER = "https://rowan.fyi/made/email-provider/";
const TARGET = MODE === "ot-demo" ? "https://rowan.fyi/made/email-verification/" : `${APP_ORIGIN}/`;
const EMAIL = "demo@rowan.fyi";
const args = MODE === "flag-local" ? ["--enable-features=EmailVerificationProtocol"] : [];

const out = { mode: MODE, channel: CHANNEL ?? "playwright-chromium", headless: HEADLESS, args, target: TARGET, code_sha: codeHash(), steps: [] };
const step = (name, data = {}) => {
  out.steps.push({ at: new Date().toISOString(), name, ...data });
  console.log(name, JSON.stringify(data));
};

const browser = await chromium.launch({ channel: CHANNEL, headless: HEADLESS, args });
out.browser_version = browser.version();
const context = await browser.newContext({ viewport: { width: 1200, height: 760 } });
const page = await context.newPage();
const issuerRequests = [];
context.on("request", (r) => {
  const u = r.url();
  if (u.includes("rowan.fyi") && !u.endsWith(".png") && !u.includes("/_astro/")) {
    issuerRequests.push({ method: r.method(), url: u, sec_fetch_dest: r.headers()["sec-fetch-dest"] });
  }
});
const issuerResponses = [];
context.on("response", async (r) => {
  const u = r.url();
  if (!u.includes("rowan.fyi") || u.endsWith(".png") || u.includes("/_astro/")) return;
  let body = null;
  if (/accounts|well-known|issuance/.test(u)) body = (await r.text().catch(() => "")).slice(0, 400);
  issuerResponses.push({ url: u, status: r.status(), body });
});
// Browser UI (permission prompts) is outside the page, so page screenshots
// cannot show it. Under xvfb-run, grab the whole X screen instead.
const screenGrab = (file) => {
  if (!process.env.DISPLAY || HEADLESS) return null;
  try {
    execFileSync("ffmpeg", ["-loglevel", "error", "-y", "-f", "x11grab", "-video_size", "1280x900", "-i", process.env.DISPLAY, "-frames:v", "1", file]);
    return file;
  } catch (err) {
    return `failed: ${err.message}`;
  }
};
page.on("console", (m) => step("console", { type: m.type(), text: m.text().slice(0, 300) }));

// FedCM dialogs can be driven over CDP; record whether the EVP prompt is one.
const cdp = await context.newCDPSession(page);
const dialogs = [];
try {
  await cdp.send("FedCm.enable", { disableRejectionDelay: true });
  cdp.on("FedCm.dialogShown", (e) => {
    dialogs.push(e);
    step("fedcm_dialog", { dialogType: e.dialogType, title: e.title });
  });
} catch (err) {
  step("fedcm_cdp_unavailable", { error: err.message });
}

// 1. Sign in at the issuer.
await page.goto(ISSUER, { waitUntil: "load" });
const loginButton = page.getByRole("button", { name: /Log in as demo@rowan\.fyi/ });
if (await loginButton.count()) {
  await loginButton.click();
  await page.waitForLoadState("load");
}
step("issuer_session", {
  logged_in_text: await page.getByText("Logged in as").count(),
  navigator_login: await page.evaluate(() => typeof navigator.login?.setStatus === "function"),
});

// 2. Fill the verifier form the way a person would: type, then leave the field.
await page.goto(TARGET, { waitUntil: "load" });
const features = await page.evaluate(() => ({
  identity_credential: typeof window.IdentityCredential,
  otp_credential: "OTPCredential" in window,
  hidden_token_inputs: document.querySelectorAll('input[autocomplete="email-verification-token"]').length,
}));
step("verifier_page", features);
await page.fill("#email", EMAIL);
await page.keyboard.press("Tab");
await page.waitForTimeout(4000);
// EVP_CLICK="x,y": answer Chrome's first-use prompt ("Verify this email
// automatically?") with a real X11 click on its Verify button.
if (process.env.EVP_CLICK && !HEADLESS) {
  step("prompt_before_click", { screen: screenGrab(`results/evp-${MODE}-screen-prompt.png`) });
  const [x, y] = process.env.EVP_CLICK.split(",");
  step("x11_click", { out: execFileSync(process.env.PYTHON ?? "python3", ["scripts/x11-click.py", x, y]).toString().trim() });
}
await page.waitForTimeout(4000);
step("after_blur", {
  screen: screenGrab(`results/evp-${MODE}-screen-after-blur.png`),
  issuer_requests_so_far: issuerRequests.length,
  token_value_length: await page.evaluate(() => document.querySelector('input[autocomplete="email-verification-token"]')?.value.length ?? -1),
});

// 3. Submit and read the result.
const submitted = page.waitForNavigation({ waitUntil: "load" }).catch(() => null);
await page.locator("form").first().evaluate((f) => f.requestSubmit());
await submitted;
await page.waitForTimeout(1500);
const resultText = (await page.locator("body").innerText()).replace(/\s+/g, " ").slice(0, 1500);
step("result", { text: resultText });

mkdirSync("results", { recursive: true });
const name = `results/evp-${MODE}-${out.channel}`;
await page.screenshot({ path: `${name}.png`, fullPage: true });
out.issuer_requests = issuerRequests;
out.issuer_responses = issuerResponses;
out.fedcm_dialogs = dialogs;
writeFileSync(`${name}.json`, JSON.stringify(out, null, 2) + "\n");
await browser.close();
console.log(`wrote ${name}.json`);
