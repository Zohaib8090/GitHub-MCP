import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { spawn } from "node:child_process";
import { keepAliveConfig, startKeepAlive, DEFAULT_MINUTES, MAX_MINUTES } from "../src/keepalive.js";

// Keep-alive: config parsing, the ping loop against a fake fetch, and the real server's /healthz.

const RENDER = "https://github-mcp-olpy.onrender.com";
const min = (n) => n * 60_000;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- config
test("off when no public URL is known (local dev, tests)", () => {
  assert.equal(keepAliveConfig({}), null);
  assert.equal(keepAliveConfig({ PUBLIC_URL: "https://example.com" }), null);
});

test("uses RENDER_EXTERNAL_URL with the default interval", () => {
  const c = keepAliveConfig({ RENDER_EXTERNAL_URL: RENDER });
  assert.equal(c.url, `${RENDER}/healthz`);
  assert.equal(c.intervalMs, min(DEFAULT_MINUTES));
  assert.ok(c.intervalMs < min(15));
});

test("KEEPALIVE_URL overrides RENDER_EXTERNAL_URL and trailing slashes are dropped", () => {
  const c = keepAliveConfig({ RENDER_EXTERNAL_URL: RENDER, KEEPALIVE_URL: "https://gh.example.com/base/" });
  assert.equal(c.url, "https://gh.example.com/base/healthz");
});

test("KEEPALIVE_MINUTES=0 turns it off", () => {
  assert.equal(keepAliveConfig({ RENDER_EXTERNAL_URL: RENDER, KEEPALIVE_MINUTES: "0" }), null);
});

test("interval is kept under Render's 15-minute idle limit", () => {
  const c = keepAliveConfig({ RENDER_EXTERNAL_URL: RENDER, KEEPALIVE_MINUTES: "30" });
  assert.equal(c.intervalMs, min(MAX_MINUTES));
  assert.match(c.notes.join(" "), /lowered/);
  assert.equal(keepAliveConfig({ RENDER_EXTERNAL_URL: RENDER, KEEPALIVE_MINUTES: "10" }).intervalMs, min(10));
  assert.equal(keepAliveConfig({ RENDER_EXTERNAL_URL: RENDER, KEEPALIVE_MINUTES: "0.1" }).intervalMs, min(1));
});

test("an unreadable interval falls back to the default", () => {
  for (const v of ["abc", "-5", ""]) {
    assert.equal(keepAliveConfig({ RENDER_EXTERNAL_URL: RENDER, KEEPALIVE_MINUTES: v }).intervalMs, min(DEFAULT_MINUTES), v);
  }
});

test("only https URLs are pinged", () => {
  const c = keepAliveConfig({ KEEPALIVE_URL: "http://example.com" });
  assert.equal(c.url, null);
  assert.match(c.notes[0], /https/);
  assert.equal(keepAliveConfig({ KEEPALIVE_URL: "not a url" }).url, null);
});

// ---------------------------------------------------------------- ping loop
test("pings /healthz on the interval", async () => {
  const urls = [];
  const ka = startKeepAlive({ url: `${RENDER}/healthz`, intervalMs: 15, log: () => {},
    fetchImpl: async (u) => { urls.push(u); return new Response("ok"); } });
  await wait(80);
  ka.stop();
  assert.ok(urls.length >= 2, `expected several pings, got ${urls.length}`);
  assert.ok(urls.every((u) => u === `${RENDER}/healthz`));
  const n = urls.length;
  await wait(40);
  assert.equal(urls.length, n, "no pings after stop()");
});

test("a failing or bad ping is logged quietly and never throws", async () => {
  const logs = [];
  let calls = 0;
  const ka = startKeepAlive({ url: `${RENDER}/healthz`, intervalMs: 60_000, log: (l) => logs.push(JSON.parse(l)),
    fetchImpl: async () => { calls++; if (calls === 1) throw new Error("ECONNRESET"); return new Response("no", { status: 503 }); } });
  assert.equal(await ka.ping(), false);
  assert.equal(await ka.ping(), false);
  ka.stop();
  assert.deepEqual(logs.map((l) => l.keepalive), ["failed", "bad_status"]);
  assert.equal(logs[0].error, "ECONNRESET");
  assert.equal(logs[1].status, 503);
});

test("a healthy ping logs nothing", async () => {
  const logs = [];
  const ka = startKeepAlive({ url: `${RENDER}/healthz`, intervalMs: 60_000, log: (l) => logs.push(l),
    fetchImpl: async () => new Response("ok") });
  assert.equal(await ka.ping(), true);
  ka.stop();
  assert.deepEqual(logs, []);
});

test("slow pings do not stack up", async () => {
  let inFlight = 0, maxInFlight = 0;
  const ka = startKeepAlive({ url: `${RENDER}/healthz`, intervalMs: 5, log: () => {},
    fetchImpl: async () => { inFlight++; maxInFlight = Math.max(maxInFlight, inFlight); await wait(40); inFlight--; return new Response("ok"); } });
  await wait(60);
  ka.stop();
  await wait(50);
  assert.equal(maxInFlight, 1);
});

// ---------------------------------------------------------------- real server
let proc, base, output = "";
const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => res(p)); }); });

before(async () => {
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  proc = spawn(process.execPath, ["server.js"], {
    env: { PATH: process.env.PATH, PORT: String(port), AUTH_MODE: "static", GITHUB_TOKEN: "ghp_test", MCP_SECRET: "s".repeat(32) },
  });
  proc.stdout.on("data", (d) => { output += d; });
  await new Promise((res, rej) => {
    proc.stdout.on("data", () => { if (output.includes("listening")) res(); });
    proc.stderr.on("data", (d) => process.stderr.write(d));
    proc.on("exit", (c) => rej(new Error(`server exited (${c})`)));
    setTimeout(() => rej(new Error("start timeout")), 8000).unref();
  });
});

after(() => proc?.kill());

test("/healthz answers ok without auth and with no data", async () => {
  const r = await fetch(`${base}/healthz`);
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "ok");
  assert.equal(r.headers.get("cache-control"), "no-store");
});

test("server does not start the keep-alive without a public URL", async () => {
  await wait(100);
  assert.doesNotMatch(output, /keep-alive/);
});
