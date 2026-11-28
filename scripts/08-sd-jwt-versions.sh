#!/usr/bin/env bash
# Stage 8: check, per @sd-jwt/core version, what verify() reads and whether
# the snippet from Chrome's verifier guide skips key binding. Prints the
# library source lines it relies on, then runs the snippet test against that
# version. Usage: bash scripts/08-sd-jwt-versions.sh > results/sd-jwt-versions.txt
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for v in 0.24.3 0.25.1; do
  work=$(mktemp -d)
  echo "=== @sd-jwt/core $v"
  (cd "$work" && npm pack "@sd-jwt/core@$v" --silent >/dev/null && tar xzf ./*.tgz)
  dist="$work/package/dist/index.mjs"
  echo "--- exports named *Instance:"
  grep -oE "export \{[^}]*\}" "$dist" | tr ',' '\n' | grep -oE "S[Dd][Jj]wtInstance" | sort -u
  echo "--- verify(): the early return and the options it reads"
  grep -nE "async verify\(encodedSdJwt|async verify\(encodedSDJwt" "$dist" | head -1
  grep -nE "if \(!options\?\.keyBindingNonce\) return" "$dist" | head -1
  grep -nE "expectedKeyBindingAudience" "$dist" | head -1
  echo "--- every line that reads options.kb (none is inside verify(); see the line numbers):"
  grep -nE "options\??\.kb\b" "$dist" | cut -c1-120 || true
  echo "--- snippet test against $v"
  mkdir -p "$work/run" && cp -r "$ROOT/src" "$ROOT/test" "$ROOT/package.json" "$work/run/"
  (cd "$work/run" && npm install --silent --no-audit --no-fund "@sd-jwt/core@$v" >/dev/null 2>&1)
  if grep -q "SdJwtInstance" <<<"$(grep -oE "export \{[^}]*\}" "$dist")"; then
    echo "(this version exports SdJwtInstance, so the guide's 'import { SDJwtInstance }' fails; the test aliases it)"
    sed -i 's/import { SDJwtInstance } from "@sd-jwt\/core";/import { SdJwtInstance as SDJwtInstance } from "@sd-jwt\/core";/' "$work/run/test/helpers/chrome-docs-snippet.js"
    sed -i 's/import { SDJwtInstance, decodeSdJwtSync } from "@sd-jwt\/core";/import { SdJwtInstance as SDJwtInstance, decodeSdJwtSync } from "@sd-jwt\/core";/' "$work/run/src/evt.js"
  fi
  (cd "$work/run" && node --test test/evt.test.js 2>&1 | grep -E "Chrome guide snippet|wrong nonce|wrong audience|KB-JWT signed|^ℹ (pass|fail)")
  rm -rf "$work"
done
