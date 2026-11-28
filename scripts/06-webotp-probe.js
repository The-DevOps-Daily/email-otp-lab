// Stage 6: what WebOTP does with an "email" transport today. Needs Playwright.
// Writes results/webotp-<channel>.json.
import { createServer } from "node:http";
import { mkdirSync, writeFileSync } from "node:fs";
import { chromium } from "playwright";
import { stamp } from "../src/run-stamp.js";

const CHANNEL = process.env.CHROME_CHANNEL || undefined;
const server = createServer((_, res) => res.end("<!doctype html><title>probe</title>")).listen(0);
const origin = `http://localhost:${server.address().port}`;
const browser = await chromium.launch({ channel: CHANNEL, headless: process.env.HEADLESS !== "0" });
const page = await browser.newPage();
await page.goto(origin);
const result = await page.evaluate(async () => {
  const attempt = async (transport) => {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 3000);
    const t0 = performance.now();
    const ms = () => Math.round(performance.now() - t0);
    try {
      const r = await navigator.credentials.get({ otp: { transport }, signal: ac.signal });
      return { outcome: "resolved", code: r?.code ?? null, ms: ms() };
    } catch (e) {
      return { outcome: "rejected", name: e.name, message: e.message, ms: ms(), aborted_by_our_timer: ac.signal.aborted };
    } finally {
      clearTimeout(timer);
    }
  };
  return {
    otp_credential_in_window: "OTPCredential" in window,
    sms: await attempt(["sms"]),
    email: await attempt(["email"]),
  };
});
const out = { ...stamp(), channel: CHANNEL ?? "playwright-chromium", browser_version: browser.version(), origin, ...result };
mkdirSync("results", { recursive: true });
writeFileSync(`results/webotp-${out.channel}.json`, JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify(out, null, 2));
await browser.close();
server.close();
