import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { fetchPublic, isPublicAddress } from "../src/safe-fetch.js";

// Unit tests for the SSRF-safe downloader behind gh_upload_release_asset.

test("isPublicAddress: public addresses pass, private, loopback, link-local and metadata ranges do not", () => {
  for (const ip of ["8.8.8.8", "1.1.1.1", "140.82.112.3", "2606:4700:4700::1111", "2a00:1450:4001:81b::200e"]) assert.equal(isPublicAddress(ip), true, ip);
  for (const ip of [
    "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "127.255.255.254", "169.254.169.254", "172.16.0.1", "172.31.255.255",
    "192.168.0.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fc00::1", "fd12:3456::1", "fe80::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "not-an-ip", "",
  ]) assert.equal(isPublicAddress(ip), false, ip);
  assert.equal(isPublicAddress("172.32.0.1"), true, "just outside 172.16/12");
});

test("fetchPublic rejects bad URLs before any network use", async () => {
  const never = () => assert.fail("must not resolve or connect");
  for (const [url, re] of [
    ["not a url", /valid URL/], ["http://example.com/a", /https/], ["ftp://example.com/a", /https/], ["file:///etc/passwd", /https/],
    ["https://u:p@example.com/a", /credentials/], ["https://127.0.0.1/a", /blocked/], ["https://[::1]/a", /blocked/],
    ["https://[::ffff:127.0.0.1]/a", /blocked/], ["https://169.254.169.254/a", /blocked/], ["https://localhost/a", /blocked/],
    ["https://x.localhost/a", /blocked/], ["https://db.internal/a", /blocked/], ["https://printer.local/a", /blocked/],
  ]) await assert.rejects(fetchPublic(url, { lookup: never }), re, url);
});

test("fetchPublic rejects a host name that resolves to a private address (any of its addresses)", async () => {
  const lookupTo = (...addrs) => (host, opts, cb) => cb(null, addrs.map((a) => ({ address: a, family: a.includes(":") ? 6 : 4 })));
  await assert.rejects(fetchPublic("https://sneaky.example/a", { lookup: lookupTo("127.0.0.1") }), /blocked/);
  await assert.rejects(fetchPublic("https://sneaky.example/a", { lookup: lookupTo("93.184.216.34", "10.0.0.7") }), /blocked/, "one private address among public ones is enough to refuse");
  await assert.rejects(fetchPublic("https://sneaky.example/a", { lookup: lookupTo("::1") }), /blocked/);
  await assert.rejects(fetchPublic("https://sneaky.example/a", { lookup: (h, o, cb) => cb(new Error("ENOTFOUND")) }), /ENOTFOUND/);
});

// Local server; isPublic/allowHttp are test-only switches so a loopback server can play "the internet".
let srv;
const sockets = new Set();
const started = (async () => {
  srv = http.createServer((req, res) => {
    if (req.url === "/ok") { res.setHeader("Content-Length", 5); return res.end("hello"); }
    if (req.url === "/chunked-big") { res.write(Buffer.alloc(1024, 1)); const t = setInterval(() => res.write(Buffer.alloc(1024, 1)), 5); res.on("close", () => clearInterval(t)); return; }
    if (req.url === "/declared-big") { res.setHeader("Content-Length", 10_000_000); res.write("x"); return; }
    if (req.url === "/hop1") { res.statusCode = 302; res.setHeader("Location", "/hop2"); return res.end(); }
    if (req.url === "/hop2") { res.statusCode = 301; res.setHeader("Location", "/ok"); return res.end(); }
    if (req.url === "/loop") { res.statusCode = 302; res.setHeader("Location", "/loop"); return res.end(); }
    if (req.url === "/to-private") { res.statusCode = 302; res.setHeader("Location", "http://private.test/secret"); return res.end(); }
    if (req.url === "/stall") { res.write("a"); return; }
    if (req.url === "/missing") { res.statusCode = 404; return res.end("no"); }
    res.statusCode = 500; res.end();
  });
  srv.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
})();
after(() => { for (const s of sockets) s.destroy(); srv?.close(); });

const lookup = (host, opts, cb) => cb(null, [{ address: host === "private.test" ? "10.9.9.9" : "127.0.0.1", family: 4 }]);
const local = async (path, extra = {}) => {
  await started;
  return fetchPublic(`http://good.test:${srv.address().port}${path}`, { allowHttp: true, lookup, isPublic: (ip) => ip === "127.0.0.1", ...extra });
};

test("fetchPublic downloads a file and follows redirects, up to the limit", async () => {
  assert.equal((await local("/ok")).toString(), "hello");
  assert.equal((await local("/hop1")).toString(), "hello", "two redirects are followed");
  await assert.rejects(local("/hop1", { maxRedirects: 1 }), /too many redirects/);
  await assert.rejects(local("/loop"), /too many redirects/);
  await assert.rejects(local("/missing"), /HTTP 404/);
});

test("fetchPublic re-checks every redirect hop: a redirect to a private host is refused", async () => {
  await assert.rejects(local("/to-private"), /blocked/);
});

test("fetchPublic stops downloading once the size limit is passed (declared or streamed)", async () => {
  await assert.rejects(local("/declared-big", { maxBytes: 1000 }), /too large/);
  const t0 = Date.now();
  await assert.rejects(local("/chunked-big", { maxBytes: 20_000 }), /too large/);
  assert.ok(Date.now() - t0 < 3000, "aborts early instead of reading an endless stream");
});

test("fetchPublic gives up on a stalled download", async () => {
  const t0 = Date.now();
  await assert.rejects(local("/stall", { timeoutMs: 400 }), /timed out/);
  assert.ok(Date.now() - t0 < 2500);
});
