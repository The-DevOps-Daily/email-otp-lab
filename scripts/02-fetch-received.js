// Stage 2: wait for the stage 1 emails in our own inbound inbox and save the
// raw MIME of each one. Reads results/sends.json, writes results/raw/*.eml
// (gitignored) and results/received.json.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { download, getReceived, listReceived } from "../src/providers.js";
import { codeHash } from "../src/run-stamp.js";

const sends = JSON.parse(readFileSync("results/sends.json", "utf8"));
const wanted = new Map(sends.sends.filter((s) => s.http_status < 300).map((s) => [s.variant, s]));
const found = new Map();
const deadline = Date.now() + 10 * 60_000;
mkdirSync("results/raw", { recursive: true });

while (found.size < wanted.size && Date.now() < deadline) {
  const list = await listReceived(50);
  if (list.status !== 200) throw new Error(`list HTTP ${list.status}`);
  for (const item of list.json.data ?? []) {
    if (found.has(item.id) || ![item.to].flat().includes(sends.to)) continue;
    if (new Date(item.created_at) < new Date(sends.sends[0]?.sent_at ?? 0) - 60_000) continue;
    const detail = await getReceived(item.id);
    if (detail.status !== 200) continue;
    const runHeader = Object.entries(detail.json.headers ?? {}).find(([k]) => k.toLowerCase() === "x-otp-lab-run")?.[1];
    const [runId, variant] = String(runHeader ?? "").split(" ");
    if (runId !== sends.run_id || !wanted.has(variant) || [...found.values()].some((f) => f.variant === variant)) continue;
    const raw = await download(detail.json.raw.download_url);
    writeFileSync(`results/raw/${variant}.eml`, raw);
    const sentAt = new Date(wanted.get(variant).sent_at);
    found.set(item.id, {
      variant,
      received_id: item.id,
      received_at: item.created_at,
      delay_s: Math.round((new Date(item.created_at) - sentAt) / 100) / 10,
      raw_bytes: raw.length,
    });
    console.log(`${variant}: received after ${found.get(item.id).delay_s}s (${raw.length} bytes)`);
  }
  if (found.size < wanted.size) await new Promise((r) => setTimeout(r, 10_000));
}

const missing = [...wanted.keys()].filter((v) => ![...found.values()].some((f) => f.variant === v));
writeFileSync(
  "results/received.json",
  JSON.stringify({ run_id: sends.run_id, code_sha: codeHash(), received: [...found.values()], missing }, null, 2) + "\n",
);
console.log(`received ${found.size}/${wanted.size}${missing.length ? `, missing: ${missing.join(", ")}` : ""}`);
