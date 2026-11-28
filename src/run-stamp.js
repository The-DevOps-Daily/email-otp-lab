// Every results file carries the run id, the git commit, and a hash of the
// code that made it, so a later stage can refuse files from a different run
// and a reader can check which code produced which file.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const ROOT = new URL("..", import.meta.url).pathname;
const FILES = ["server.js", "package-lock.json"];
const DIRS = ["src", "scripts", "test/helpers"];

export function codeHash(root = ROOT) {
  const h = createHash("sha256");
  const files = [...FILES, ...DIRS.flatMap((d) => readdirSync(join(root, d)).filter((f) => /\.(js|py)$/.test(f)).map((f) => `${d}/${f}`))];
  for (const f of files.sort()) if (existsSync(join(root, f))) h.update(f).update(readFileSync(join(root, f)));
  return h.digest("hex").slice(0, 16);
}

export function gitCommit(root = ROOT) {
  try {
    const sha = execFileSync("git", ["-C", root, "rev-parse", "--short", "HEAD"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    const dirty = execFileSync("git", ["-C", root, "status", "--porcelain", "--", ...FILES, ...DIRS], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    return dirty ? `${sha}+dirty` : sha;
  } catch {
    return "unknown";
  }
}

export const stamp = () => ({ code_sha: codeHash(), git_commit: gitCommit() });

export function requireSameRun(files) {
  const ids = new Set(files.map((f) => f.run_id));
  if (ids.size !== 1 || ids.has(undefined)) throw new Error(`refusing mixed or unstamped results: ${[...ids].join(", ")}`);
  const shas = new Set(files.map((f) => f.code_sha));
  if (shas.size !== 1) throw new Error(`refusing results made by different code: ${[...shas].join(", ")}`);
}
