import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";
import { spawn } from "node:child_process";

// GitHub user-token renewal, end to end: the real server talks to a mock GitHub that issues expiring access
// tokens and SINGLE-USE refresh tokens (like GitHub Apps and OAuth Apps with expiring tokens).

const REDIRECT = "http://127.0.0.1:9/cb";
const GOOGLE_REDIRECT = "https://oauth-redirect.googleusercontent.com/r/test-app";
const b64u = (b) => Buffer.from(b).toString("base64url");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let mock, server, base;
const logs = [];
const hung = [];
let n; // token counter, restarts per test
let tag = 0; // makes token names unique across tests (the server remembers renewals for its whole life)
const ghu = (i) => `ghu_${tag}_${i}`;
const ghr = (i) => `ghr_${tag}_${i}`;
let st; // mock GitHub behaviour, reset before every test

const reset = () => {
  n = 0; tag += 1;
  hung.length = 0;
  logs.length = 0;
  st = {
    expiresIn: 1800,        // lifetime GitHub gives at sign-in (seconds). undefined = non-expiring token
    renewExpiresIn: 28800,  // lifetime GitHub gives on renewal
    renewMode: "ok",        // ok | bad (bad_refresh_token) | http500 | hang
    renewDelayMs: 0,
    renewCalls: [],         // { refresh_token, client_id, client_secret }
    validRefresh: new Set(),
    dead: new Set(),        // access tokens GitHub answers 401 for
    userSeen: [],
  };
};

const freePort = () => new Promise((res) => {
  const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => res(p)); });
});
const readBody = (req) => new Promise((res) => { let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => res(raw)); });

function mint(expiresIn) {
  n += 1;
  const out = { access_token: ghu(n), token_type: "bearer", scope: "" };
  if (expiresIn !== undefined) {
    out.expires_in = expiresIn;
    out.refresh_token = ghr(n);
    out.refresh_token_expires_in = 15897600;
    st.validRefresh.add(out.refresh_token);
  }
  return out;
}

before(async () => {
  reset();
  mock = http.createServer(async (req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.method === "POST" && req.url === "/login/oauth/access_token") {
      const body = JSON.parse((await readBody(req)) || "{}");
      if (body.grant_type === "refresh_token") {
        st.renewCalls.push(body);
        if (st.renewDelayMs) await sleep(st.renewDelayMs);
        if (st.renewMode === "hang") { hung.push(res); return; }
        if (st.renewMode === "http500") { res.statusCode = 500; return res.end('{"message":"boom"}'); }
        if (st.renewMode === "bad" || !st.validRefresh.has(body.refresh_token)) return res.end(JSON.stringify({ error: "bad_refresh_token", error_description: "The refresh token passed is incorrect or expired." }));
        st.validRefresh.delete(body.refresh_token); // single use
        return res.end(JSON.stringify(mint(st.renewExpiresIn)));
      }
      return res.end(JSON.stringify(mint(st.expiresIn)));
    }
    if (req.url === "/user") {
      const tok = /^Bearer (.+)$/.exec(req.headers.authorization || "")?.[1];
      st.userSeen.push(tok);
      if (!tok || st.dead.has(tok)) { res.statusCode = 401; return res.end("{}"); }
      return res.end(JSON.stringify({ login: "zohaib8090", id: 1 }));
    }
    res.statusCode = 404; res.end("{}");
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const mockUrl = `http://127.0.0.1:${mock.address().port}`;
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  server = spawn(process.execPath, ["server.js"], {
    env: {
      PATH: process.env.PATH, PORT: String(port), PUBLIC_URL: base, AUTH_MODE: "oauth",
      GITHUB_CLIENT_ID: "test-client", GITHUB_CLIENT_SECRET: "test-secret",
      GITHUB_WEB_URL: mockUrl, GITHUB_API_URL: mockUrl, GITHUB_HTTP_TIMEOUT_MS: "700", OAUTH_RATE_LIMIT_PER_MINUTE: "5000",
      ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
      ALLOWED_GITHUB_USERS: "Zohaib8090", ALLOWED_REDIRECT_HOSTS: "claude.ai,claude.com", ALLOW_LOCALHOST_REDIRECTS: "true",
    },
  });
  server.stdout.on("data", (d) => { for (const l of String(d).split("\n")) if (l.startsWith("{")) { try { logs.push(JSON.parse(l)); } catch { /* not a log line */ } } });
  await new Promise((res, rej) => {
    server.stdout.on("data", (d) => { if (String(d).includes("listening")) res(); });
    server.stderr.on("data", (d) => console.error(String(d)));
    server.on("exit", (c) => rej(new Error(`server exited early (${c})`)));
    setTimeout(() => rej(new Error("server start timeout")), 8000).unref();
  });
});
beforeEach(reset);
after(() => { server?.kill(); for (const r of hung) r.destroy(); mock?.closeAllConnections?.(); mock?.close(); });

// ---------------------------------------------------------------- helpers
async function signIn(redirectUri = REDIRECT) {
  const reg = await (await fetch(`${base}/register`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "Test client" }),
  })).json();
  const verifier = b64u(crypto.randomBytes(32));
  const challenge = b64u(crypto.createHash("sha256").update(verifier).digest());
  const authz = await fetch(`${base}/authorize?` + new URLSearchParams({
    response_type: "code", client_id: reg.client_id, redirect_uri: redirectUri,
    code_challenge: challenge, code_challenge_method: "S256", state: "s",
  }));
  const html = await authz.text();
  const req = /name="req" value="([^"]+)"/.exec(html)[1];
  const cookie = authz.headers.get("set-cookie").split(";")[0];
  const ap = await fetch(`${base}/authorize/approve`, {
    method: "POST", redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie }, body: new URLSearchParams({ req }),
  });
  const target = /<meta http-equiv="refresh" content="0;url=([^"]+)"/i.exec(await ap.text())[1].replaceAll("&amp;", "&");
  const ghState = new URL(target).searchParams.get("state");
  const cb = await fetch(`${base}/github/callback?code=abc&state=${encodeURIComponent(ghState)}`, { redirect: "manual", headers: { Cookie: cookie } });
  const code = new URL(cb.headers.get("location")).searchParams.get("code");
  const tr = await fetch(`${base}/token`, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code, client_id: reg.client_id, redirect_uri: redirectUri, code_verifier: verifier }),
  });
  assert.equal(tr.status, 200);
  return { clientId: reg.client_id, tokens: await tr.json() };
}

const refresh = (clientId, refresh_token) => fetch(`${base}/token`, {
  method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({ grant_type: "refresh_token", refresh_token, client_id: clientId }),
});

// Calls a tool as the signed-in user; the mock records which GitHub token reached /user.
async function whoami(accessToken) {
  st.userSeen.length = 0;
  const r = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${accessToken}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "gh_whoami", arguments: {} } }),
  });
  return { status: r.status, text: await r.text(), github: [...st.userSeen] };
}

// ---------------------------------------------------------------- renewal
test("sign-in keeps GitHub's expiry: the access token never outlives the GitHub token inside it", async () => {
  const { tokens } = await signIn();
  assert.ok(tokens.expires_in <= 1800 && tokens.expires_in > 1700, `expires_in was ${tokens.expires_in}`);
  assert.ok(logs.some((l) => l.event === "login_ok" && l.gh_refresh_token === true && l.gh_expires_in === 1800));
});

test("under an hour left: the refresh renews the GitHub token with GitHub's refresh token and the new token is used", async () => {
  const { clientId, tokens } = await signIn();
  const r = await refresh(clientId, tokens.refresh_token);
  assert.equal(r.status, 200);
  const t2 = await r.json();
  assert.equal(st.renewCalls.length, 1);
  assert.deepEqual(st.renewCalls[0], { client_id: "test-client", client_secret: "test-secret", grant_type: "refresh_token", refresh_token: ghr(1) });
  const who = await whoami(t2.access_token);
  assert.equal(who.status, 200);
  assert.deepEqual(who.github, [ghu(2)], "tools must run with the renewed GitHub token");
  assert.ok(t2.expires_in > 3000, "after renewal the access token gets its full lifetime again");
  assert.ok(logs.some((l) => l.event === "token_refreshed" && l.gh_renewed === true));
});

test("the rotated GitHub refresh token is kept: the next renewal uses it, not the consumed one", async () => {
  st.renewExpiresIn = 1800; // renewal result is again under an hour, so the next refresh renews again
  const { clientId, tokens } = await signIn();
  const t2 = await (await refresh(clientId, tokens.refresh_token)).json();
  const r3 = await refresh(clientId, t2.refresh_token);
  assert.equal(r3.status, 200, "GitHub accepts the second refresh token only if the server kept the rotated token");
  assert.deepEqual(st.renewCalls.map((c) => c.refresh_token), [ghr(1), ghr(2)]);
  const t3 = await r3.json();
  assert.deepEqual((await whoami(t3.access_token)).github, [ghu(3)]);
});

test("an older Claude refresh token still works after GitHub's refresh token was rotated (lost response, second session)", async () => {
  const { clientId, tokens } = await signIn();
  assert.equal((await refresh(clientId, tokens.refresh_token)).status, 200); // consumes ghr_1
  const again = await refresh(clientId, tokens.refresh_token);               // same old Claude token
  assert.equal(again.status, 200);
  assert.equal(st.renewCalls.length, 1, "GitHub's consumed refresh token must not be sent again");
  assert.deepEqual((await whoami((await again.json()).access_token)).github, [ghu(2)]);
});

test("simultaneous refreshes share a single GitHub renewal", async () => {
  st.renewDelayMs = 150;
  const { clientId, tokens } = await signIn();
  const rs = await Promise.all([1, 2, 3, 4].map(() => refresh(clientId, tokens.refresh_token)));
  assert.deepEqual(rs.map((r) => r.status), [200, 200, 200, 200]);
  assert.equal(st.renewCalls.length, 1);
  const seen = await Promise.all(rs.map(async (r) => (await whoami((await r.json()).access_token)).github[0]));
  assert.deepEqual(new Set(seen), new Set([ghu(2)]));
});

test("more than an hour left: no GitHub renewal, the same GitHub token carries on", async () => {
  st.expiresIn = 28800;
  const { clientId, tokens } = await signIn();
  const r = await refresh(clientId, tokens.refresh_token);
  assert.equal(r.status, 200);
  assert.equal(st.renewCalls.length, 0);
  assert.deepEqual((await whoami((await r.json()).access_token)).github, [ghu(1)]);
});

test("an already expired GitHub token is renewed", async () => {
  st.expiresIn = 1;
  const { clientId, tokens } = await signIn();
  await sleep(1400);
  assert.equal((await whoami(tokens.access_token)).status, 401, "the access token itself expires with the GitHub token");
  const r = await refresh(clientId, tokens.refresh_token);
  assert.equal(r.status, 200);
  assert.equal(st.renewCalls.length, 1);
  assert.equal((await whoami((await r.json()).access_token)).status, 200);
});

test("GitHub answering 401 for a token that should still be good triggers a renewal", async () => {
  st.expiresIn = 28800;
  const { clientId, tokens } = await signIn();
  st.dead.add(ghu(1));
  const r = await refresh(clientId, tokens.refresh_token);
  assert.equal(r.status, 200);
  assert.equal(st.renewCalls.length, 1);
  assert.deepEqual((await whoami((await r.json()).access_token)).github, [ghu(2)]);
});

// ---------------------------------------------------------------- failures
test("invalid_grant only when GitHub rejects the refresh token itself", async () => {
  const { clientId, tokens } = await signIn();
  st.renewMode = "bad";
  const r = await refresh(clientId, tokens.refresh_token);
  assert.equal(r.status, 400);
  assert.equal((await r.json()).error, "invalid_grant");
  assert.ok(logs.some((l) => l.event === "github_refresh_rejected"), "the reason is logged");
  assert.ok(logs.some((l) => l.event === "token_rejected" && l.error === "invalid_grant"));
});

test("a GitHub outage with a still-valid token keeps the connector working on the current token", async () => {
  const { clientId, tokens } = await signIn(); // 1800 s left
  for (const mode of ["http500", "hang"]) {
    st.renewMode = mode;
    const t0 = Date.now();
    const r = await refresh(clientId, tokens.refresh_token);
    assert.equal(r.status, 200, mode);
    assert.ok(Date.now() - t0 < 5000, `${mode}: the GitHub call is bounded by the timeout`);
    const t = await r.json();
    assert.ok(t.expires_in <= 1800, "access token stays capped by the old GitHub token");
    assert.deepEqual((await whoami(t.access_token)).github, [ghu(1)]);
  }
  assert.ok(logs.some((l) => l.event === "github_renew_deferred"));
});

test("a GitHub outage with an expired token answers 503, not invalid_grant, and the grant survives", async () => {
  st.expiresIn = 1;
  const { clientId, tokens } = await signIn();
  await sleep(1400);
  for (const mode of ["http500", "hang"]) {
    st.renewMode = mode;
    const t0 = Date.now();
    const r = await refresh(clientId, tokens.refresh_token);
    assert.equal(r.status, 503, mode);
    assert.equal((await r.json()).error, "temporarily_unavailable");
    assert.ok(Date.now() - t0 < 5000, `${mode}: bounded by the timeout`);
  }
  st.renewMode = "ok";
  assert.equal((await refresh(clientId, tokens.refresh_token)).status, 200, "same Claude refresh token works once GitHub is back");
});

test("non-expiring GitHub tokens: refresh works without renewal, and a revoked grant is still invalid_grant", async () => {
  st.expiresIn = undefined;
  const { clientId, tokens } = await signIn();
  assert.ok(tokens.expires_in > 3000);
  const r = await refresh(clientId, tokens.refresh_token);
  assert.equal(r.status, 200);
  assert.equal(st.renewCalls.length, 0);
  st.dead.add(ghu(1));
  const gone = await refresh(clientId, tokens.refresh_token);
  assert.equal(gone.status, 400);
  assert.equal((await gone.json()).error, "invalid_grant");
  const why = logs.filter((l) => l.event === "github_refresh_rejected").at(-1);
  assert.equal(why.has_refresh_token, false, "the log says this connection has no GitHub refresh token");
  assert.match(why.reason, /no GitHub refresh token/);
});

// ---------------------------------------------------------------- Gemini (stable refresh token)
test("Gemini: the refresh token stays the same while the GitHub token is renewed behind it", async () => {
  const { clientId, tokens } = await signIn(GOOGLE_REDIRECT);
  const r = await refresh(clientId, tokens.refresh_token);
  assert.equal(r.status, 200);
  const t2 = await r.json();
  assert.equal(t2.refresh_token, tokens.refresh_token);
  assert.deepEqual((await whoami(t2.access_token)).github, [ghu(2)]);
  const r2 = await refresh(clientId, tokens.refresh_token);
  assert.equal(r2.status, 200);
  assert.equal(st.renewCalls.length, 1, "the second refresh finds the renewed token instead of reusing a consumed one");
  assert.deepEqual((await whoami((await r2.json()).access_token)).github, [ghu(2)]);
});

// ---------------------------------------------------------------- 401 challenge, crash, body parsing
const mcp = (headers, body = "{}") => fetch(`${base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers }, body });

test("401 says error=\"invalid_token\" when a bad or expired token was sent, and not when none was", async () => {
  const none = await mcp({});
  assert.equal(none.status, 401);
  assert.match(none.headers.get("www-authenticate"), /^Bearer resource_metadata="[^"]+oauth-protected-resource"$/);
  assert.doesNotMatch(none.headers.get("www-authenticate"), /error=/);

  const bad = await mcp({ Authorization: "Bearer not-a-real-token" });
  assert.equal(bad.status, 401);
  assert.match(bad.headers.get("www-authenticate"), /^Bearer error="invalid_token", error_description="[^"]+", resource_metadata="[^"]+oauth-protected-resource"$/);

  st.expiresIn = 1;
  const { tokens } = await signIn();
  await sleep(1400);
  const expired = await mcp({ Authorization: `Bearer ${tokens.access_token}` });
  assert.equal(expired.status, 401);
  assert.match(expired.headers.get("www-authenticate"), /error="invalid_token"/);
});

test("a malformed cookie cannot crash the server", async () => {
  for (const path of ["/github/callback?state=x", "/github/callback?code=1&state=x", "/authorize/approve"]) {
    const r = await fetch(`${base}${path}`, {
      method: path.startsWith("/authorize") ? "POST" : "GET",
      headers: { Cookie: "mcp_oauth_nonce=%E0%A4%A; other=%", "Content-Type": "application/x-www-form-urlencoded" },
      body: path.startsWith("/authorize") ? "req=x" : undefined,
    });
    assert.equal(r.status, 400, path);
  }
  assert.equal(await (await fetch(`${base}/healthz`)).text(), "ok");
  assert.equal(server.exitCode, null, "server process is still running");
});

test("the request body is not parsed until the caller is authenticated", async () => {
  // With auth first, broken JSON from an anonymous caller is a 401, never a 400 from the body parser.
  const broken = await mcp({}, "{not json");
  assert.equal(broken.status, 401);
  const big = await mcp({}, Buffer.alloc(36 * 1024 * 1024, 97)); // over the 35 MB parser limit: would be 413 if parsed first
  assert.equal(big.status, 401);
  // A signed-in caller with broken JSON gets a clean client error, and the server stays up.
  st.expiresIn = 28800;
  const { tokens } = await signIn();
  const authed = await mcp({ Authorization: `Bearer ${tokens.access_token}` }, "{not json");
  assert.equal(authed.status, 400);
  assert.equal(await (await fetch(`${base}/healthz`)).text(), "ok");
});
