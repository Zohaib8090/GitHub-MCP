import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";

/**
 * Download a file from a user-supplied URL without letting it reach the server's own network.
 *
 * - https only, no credentials in the URL.
 * - Every address the host name resolves to must be public. The check runs inside the socket's DNS lookup, so
 *   it applies to the address actually connected to (a second lookup cannot swap in a private one).
 * - Redirects are followed by hand (max 3) and each hop goes through the same checks.
 * - The body is read as a stream and the download is aborted as soon as it goes over maxBytes.
 */

const blocked = new net.BlockList();
for (const [addr, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
]) blocked.addSubnet(addr, bits, "ipv4");
for (const [addr, bits] of [
  ["::", 128], ["::1", 128], ["64:ff9b::", 96], ["100::", 64], ["2001:db8::", 32],
  ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
]) blocked.addSubnet(addr, bits, "ipv6");

// Note: Node checks an IPv4-mapped IPv6 address (::ffff:a.b.c.d) against the IPv4 rules above, and the reverse, so
// no rule for ::ffff:0:0/96 is added (it would block every IPv4 address).

/** True for a routable, public IP address (not loopback, private, link-local, metadata, multicast ...). */
export function isPublicAddress(ip) {
  const family = net.isIP(String(ip));
  if (!family) return false;
  return !blocked.check(String(ip), family === 4 ? "ipv4" : "ipv6");
}

function requestOnce(url, { maxBytes, timeoutMs, lookup, isPublic, signal }) {
  return new Promise((resolve, reject) => {
    const guardedLookup = (hostname, options, cb) => {
      lookup(hostname, { ...options, all: true }, (err, addrs) => {
        if (err) return cb(err);
        const list = Array.isArray(addrs) ? addrs : [{ address: addrs, family: net.isIP(addrs) }];
        if (!list.length || list.some((a) => !isPublic(a.address))) return cb(new Error(`blocked: ${hostname} does not resolve to a public address`));
        return options?.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
      });
    };
    const lib = url.protocol === "https:" ? https : http;
    const req = lib.request(url, { method: "GET", lookup: guardedLookup, headers: { "User-Agent": "github-mcp", Accept: "*/*" } }, (res) => {
      const status = res.statusCode || 0;
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        return resolve({ redirect: res.headers.location });
      }
      if (status !== 200) { res.resume(); return reject(new Error(`download failed: HTTP ${status}`)); }
      const declared = Number(res.headers["content-length"]);
      if (Number.isFinite(declared) && declared > maxBytes) { res.resume(); return reject(new Error(`file too large (over ${maxBytes} bytes)`)); }
      const chunks = [];
      let total = 0;
      res.on("data", (c) => {
        total += c.length;
        if (total > maxBytes) { req.destroy(new Error(`file too large (over ${maxBytes} bytes)`)); return; }
        chunks.push(c);
      });
      res.on("end", () => resolve({ body: Buffer.concat(chunks) }));
      res.on("error", reject);
    });
    const timer = setTimeout(() => req.destroy(new Error(`download timed out after ${timeoutMs} ms`)), timeoutMs);
    req.on("error", (e) => { clearTimeout(timer); reject(e); });
    req.on("close", () => clearTimeout(timer));
    signal?.addEventListener("abort", () => req.destroy(new Error("aborted")), { once: true });
    req.end();
  });
}

/**
 * @param {string} urlStr
 * @param {{maxBytes?: number, timeoutMs?: number, maxRedirects?: number,
 *   allowHttp?: boolean, isPublic?: (ip: string) => boolean, lookup?: Function}} opts
 *   allowHttp / isPublic / lookup exist for tests only. Production callers leave them alone.
 * @returns {Promise<Buffer>}
 */
export async function fetchPublic(urlStr, opts = {}) {
  const { maxBytes = 25 * 1024 * 1024, timeoutMs = 30_000, maxRedirects = 3, allowHttp = false, isPublic = isPublicAddress, lookup = dns.lookup } = opts;
  const deadline = Date.now() + timeoutMs;
  let url;
  try { url = new URL(urlStr); } catch { throw new Error("source_url is not a valid URL"); }
  for (let hop = 0; ; hop++) {
    if (url.protocol !== "https:" && !(allowHttp && url.protocol === "http:")) throw new Error("source_url must be an https URL");
    if (url.username || url.password) throw new Error("source_url must not contain credentials");
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (net.isIP(host) && !isPublic(host)) throw new Error(`blocked: ${host} is not a public address`);
    if (/^localhost$|\.localhost$|\.internal$|\.local$/i.test(host)) throw new Error(`blocked: ${host} is not a public host`);
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error(`download timed out after ${timeoutMs} ms`);
    const r = await requestOnce(url, { maxBytes, timeoutMs: remaining, lookup, isPublic });
    if (r.body) return r.body;
    if (hop >= maxRedirects) throw new Error("too many redirects");
    try { url = new URL(r.redirect, url); } catch { throw new Error("redirect to an invalid URL"); }
  }
}
