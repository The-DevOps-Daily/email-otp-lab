// Fetch issuer metadata and keys without letting a token steer the server.
// The issuer host comes from the email domain's DNS, which whoever owns that
// domain controls, so every request is checked: https only, default port, a
// hostname rather than an IP literal, every resolved address public (checked
// at connect time, so DNS rebinding cannot swap it), no redirects, a timeout
// and a size cap.
import { lookup as dnsLookup } from "node:dns";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";

const blocked = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
]) blocked.addSubnet(net, prefix, "ipv4");
for (const [net, prefix] of [
  // IPv4-mapped (::ffff:0:0/96) is handled in isBlockedAddress: Node's
  // BlockList would also match plain IPv4 addresses against it.
  ["::", 128], ["::1", 128], ["100::", 64], ["2001:db8::", 32],
  ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
]) blocked.addSubnet(net, prefix, "ipv6");

/** True for loopback, private, link-local (cloud metadata), CGNAT, documentation and multicast. */
export function isBlockedAddress(address) {
  const family = isIP(address);
  if (family === 0) return true;
  if (family === 6 && /^64:ff9b::/i.test(address)) return true; // NAT64 can reach any IPv4
  if (family === 6 && /^::ffff:/i.test(address)) {
    const v4 = address.slice(7);
    if (isIP(v4) === 4) return blocked.check(v4, "ipv4");
  }
  return blocked.check(address, family === 4 ? "ipv4" : "ipv6");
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
  { timeoutMs = 5000, maxBytes = 64 * 1024, lookup = dnsLookup, isBlocked = isBlockedAddress, ca } = {},
) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    if (u.protocol !== "https:") return reject(new Error(`refusing non-https URL ${url}`));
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
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`GET ${url} returned ${res.statusCode}${res.headers.location ? " (redirects are not followed)" : ""}`));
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
    req.on("timeout", () => req.destroy(new Error(`GET ${url} timed out`)));
    req.on("error", reject);
    req.end();
  });
}
