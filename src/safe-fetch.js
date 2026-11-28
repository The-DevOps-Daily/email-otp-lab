// Fetch issuer metadata and keys without letting a token steer the server.
// The issuer host comes from the email domain's DNS, which whoever owns that
// domain controls, so every request is checked: https only, default port, a
// hostname rather than an IP literal, every resolved address public (checked
// at connect time, so DNS rebinding cannot swap it), no redirects, a timeout
// and a size cap.
import { lookup as dnsLookup } from "node:dns";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";

const blockedV4 = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
]) blockedV4.addSubnet(net, prefix, "ipv4");

/** Expand any written form of an IPv6 address to its eight 16-bit groups. */
export function ipv6Groups(address) {
  let a = address.toLowerCase().split("%")[0];
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (v4) {
    const o = v4[1].split(".").map(Number);
    a = a.slice(0, -v4[1].length) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16);
  }
  const [head, tail] = a.includes("::") ? a.split("::") : [a, null];
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = tail === null ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  if (groups.length !== 8) throw new Error(`bad IPv6 address ${address}`);
  return groups.map((g) => parseInt(g, 16));
}

/**
 * True unless the address is a plain public unicast address. IPv4 uses a
 * blocklist. IPv6 uses an allowlist: only global unicast (2000::/3), and
 * within it not 2001::/23 (Teredo, benchmarking and other special ranges),
 * 2001:db8::/32 (documentation) or 2002::/16 (6to4, which embeds IPv4).
 * Everything else is refused, which covers loopback, link-local, ULA,
 * multicast, IPv4-mapped (::ffff:0:0/96 in any written form),
 * IPv4-compatible (::/96) and NAT64 (64:ff9b::/96, 64:ff9b:1::/48).
 */
export function isBlockedAddress(address) {
  const family = isIP(address);
  if (family === 4) return blockedV4.check(address, "ipv4");
  if (family !== 6) return true;
  let g;
  try {
    g = ipv6Groups(address);
  } catch {
    return true;
  }
  if ((g[0] & 0xe000) !== 0x2000) return true;
  if (g[0] === 0x2001 && g[1] < 0x200) return true;
  if (g[0] === 0x2001 && g[1] === 0xdb8) return true;
  if (g[0] === 0x2002) return true;
  return false;
}

/** An issuer origin we are willing to contact: https, a DNS name, default port. */
export function issuerProblem(origin) {
  let url;
  try {
    url = new URL(origin);
  } catch {
    return "issuer is not a URL";
  }
  if (url.origin !== origin) return "issuer is not a bare origin";
  if (url.protocol !== "https:") return "issuer is not https";
  if (url.port !== "") return "issuer uses a non-default port";
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host)) return "issuer is an IP literal";
  if (!host.includes(".") || host.endsWith(".localhost") || host === "localhost") return "issuer is not a public hostname";
  return null;
}

/**
 * GET a small JSON document. Options exist for tests: `lookup` replaces DNS,
 * `isBlocked` replaces the address check, `ca` trusts a test certificate.
 */
export function safeFetchJson(
  url,
  { timeoutMs = 5000, maxBytes = 64 * 1024, lookup = dnsLookup, isBlocked = isBlockedAddress, ca, testOnlyAllowPort = false, signal } = {},
) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? new Error("aborted"));
    let u;
    try {
      u = new URL(url);
    } catch {
      return reject(new Error(`refusing unparsable URL ${url}`));
    }
    // The same rules as issuerProblem(), enforced here too so the helper is
    // safe on its own: an IP literal would skip the lookup check below.
    if (u.protocol !== "https:") return reject(new Error(`refusing non-https URL ${url}`));
    if (isIP(u.hostname.replace(/^\[|\]$/g, ""))) return reject(new Error(`refusing IP literal URL ${url}`));
    if (u.port !== "" && !testOnlyAllowPort) return reject(new Error(`refusing non-default port in ${url}`));
    if (u.username || u.password) return reject(new Error(`refusing URL with credentials`));
    const checkedLookup = (hostname, options, callback) => {
      lookup(hostname, { ...options, all: true }, (err, addresses) => {
        if (err) return callback(err);
        const list = Array.isArray(addresses) ? addresses : [{ address: addresses, family: options.family }];
        const bad = list.find((a) => isBlocked(a.address));
        if (bad) return callback(new Error(`refusing ${hostname}: resolves to blocked address ${bad.address}`));
        if (options.all) return callback(null, list);
        return callback(null, list[0].address, list[0].family);
      });
    };
    const req = request(
      u,
      { method: "GET", headers: { accept: "application/json" }, lookup: checkedLookup, timeout: timeoutMs, ca },
      (res) => {
        res.on("error", reject);
        if (res.statusCode !== 200) {
          reject(new Error(`GET ${url} returned ${res.statusCode}${res.headers.location ? " (redirects are not followed)" : ""}`));
          return req.destroy(); // do not read the body of a rejected response
        }
        let size = 0;
        const chunks = [];
        res.on("data", (c) => {
          size += c.length;
          if (size > maxBytes) {
            req.destroy(new Error(`GET ${url} is larger than ${maxBytes} bytes`));
          } else {
            chunks.push(c);
          }
        });
        res.on("end", () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch {
            reject(new Error(`GET ${url} is not JSON`));
          }
        });
      },
    );
    // `timeout` above is an idle timeout; a server that sends one byte at a
    // time never trips it. The deadline bounds the whole request.
    const deadline = setTimeout(() => req.destroy(new Error(`GET ${url} exceeded ${timeoutMs} ms`)), timeoutMs);
    // The caller's signal stops the request too (verifyEvt passes one down).
    const onAbort = () => req.destroy(signal.reason ?? new Error("aborted"));
    signal?.addEventListener("abort", onAbort, { once: true });
    req.on("close", () => {
      clearTimeout(deadline);
      signal?.removeEventListener("abort", onAbort);
    });
    req.on("timeout", () => req.destroy(new Error(`GET ${url} timed out`)));
    req.on("error", reject);
    req.end();
  });
}
