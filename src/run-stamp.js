// Every results file carries the run id and a hash of the code that made it,
// so a later stage can refuse files from a different run or code version.
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export function codeHash(root = new URL("..", import.meta.url).pathname) {
  const h = createHash("sha256");
  for (const dir of ["src", "scripts"]) {
    for (const f of readdirSync(join(root, dir)).sort()) {
      if (f.endsWith(".js")) h.update(f).update(readFileSync(join(root, dir, f)));
    }
  }
  return h.digest("hex").slice(0, 16);
}

export function requireSameRun(files) {
  const ids = new Set(files.map((f) => f.run_id));
  if (ids.size !== 1 || ids.has(undefined)) throw new Error(`refusing mixed or unstamped results: ${[...ids].join(", ")}`);
}
