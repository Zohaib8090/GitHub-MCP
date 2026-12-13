import crypto from "node:crypto";
import express from "express";
import rateLimit from "express-rate-limit";

/**
 * OAuth 2.1 authorization server for MCP clients (Claude and Gemini Apps), with GitHub as
 * the identity provider.
 *
 *  MCP client --(DCR, PKCE)--> this server --(GitHub OAuth App login)--> GitHub
 *
 * - Dynamic client registration is restricted to explicitly allowed redirect hosts.
 * - PKCE (S256) is mandatory. A consent page + cookie nonce stops drive-by authorization.
 * - Only GitHub logins listed in ALLOWED_GITHUB_USERS can finish a login.
 * - The user's GitHub token is never stored on disk: it lives only inside AES-GCM sealed access/refresh tokens.
 * - GitHub user tokens can expire (8 hours for GitHub Apps and OAuth Apps with expiring tokens). The GitHub
 *   refresh token and expiry are kept inside the sealed tokens, and every Claude refresh renews the GitHub
 *   token when it has under an hour left (or is already expired). GitHub rotates its refresh tokens, so the
 *   newest one is always handed back to the client and remembered in memory for a lost response or retry.
 * - Auth codes are single use, refresh tokens renew on use without burning the old one, /revoke is supported.
 */

const COOKIE = "mcp_oauth_nonce";
const UA = "github-mcp";
const s = (v) => (typeof v === "string" ? v : "");
const rid = () => crypto.randomBytes(16).toString("base64url");
const sha = (v) => crypto.createHash("sha256").update(String(v)).digest("base64url");
const nowS = () => Math.floor(Date.now() / 1000);
// Renew the GitHub token when it has less than this many seconds left.
export const RENEW_WINDOW = 3600;
// GitHub answers a refresh with HTTP 200 and { error } in the body. These mean the refresh token itself is dead.
const REFRESH_REJECTED = new Set(["bad_refresh_token", "invalid_grant"]);
class GithubRejected extends Error {}
class GithubUnavailable extends Error {}
// Express 4 ignores rejected promises from async handlers; forward them to the error handler instead.
const asyncH = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const b64url = (buf) => Buffer.from(buf).toString("base64url");
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeEq = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
// A malformed percent-escape (for example "%E0%A4%A") must not throw: keep the raw value instead.
const safeDecode = (v) => { try { return decodeURIComponent(v); } catch { return v; } };
export function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = safeDecode(part.slice(i + 1).trim());
  }
  return out;
}

export function createOAuth(cfg, sealer, log = () => {}) {
  const {
    baseUrl, githubClientId, githubClientSecret, githubWeb, githubApi, scopes,
    allowedUsers, allowedRedirectHosts, allowLocalhost, accessTtl, refreshTtl, googleRefreshTtl,
    githubTimeoutMs = 10_000, rateLimitPerMinute = 60,
  } = cfg;
  const secure = baseUrl.startsWith("https://");

  // jti -> exp. Holds spent auth codes and revoked tokens (in memory only).
  const spent = new Map();
  // sha(consumed GitHub refresh token) -> the tokens GitHub gave in exchange, so a retry or an older Claude
  // refresh token still resolves to the newest GitHub token. In memory only: lost on restart.
  const renewed = new Map();
  const inflight = new Map(); // sha(GitHub refresh token) -> Promise of an in-progress renewal
  setInterval(() => {
    const now = Date.now() / 1000;
    for (const [k, v] of spent) if (v < now) spent.delete(k);
    for (const [k, v] of renewed) if (v.until < now) renewed.delete(k);
  }, 60_000).unref();

  const isGoogleRedirect = (uri) => {
    try {
      return [
        "oauth-redirect.googleusercontent.com",
        "oauth-redirect-sandbox.googleusercontent.com",
        "oauth-redirect-test.googleusercontent.com",
      ].includes(new URL(uri).hostname);
    } catch { return false; }
  };

  const validRedirect = (uri) => {
    try {
      const u = new URL(uri);
      if (u.hash) return false;
      if (u.protocol === "https:") return allowedRedirectHosts.includes(u.hostname) || isGoogleRedirect(uri);
      if (u.protocol === "http:" && allowLocalhost) return ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
      return false;
    } catch { return false; }
  };

  // Host + path only (never the query), capped, for logs.
  const describeUri = (uri) => {
    try { const u = new URL(uri); return `${u.protocol}//${u.host}${u.pathname}`.slice(0, 200); }
    catch { return "(not a url)"; }
  };

  const setNonce = (res, nonce) =>
    res.append("Set-Cookie", `${COOKIE}=${nonce}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600${secure ? "; Secure" : ""}`);
  const clearNonce = (res) =>
    res.append("Set-Cookie", `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure ? "; Secure" : ""}`);

  // g = { gh, ghr?, ghExp? }: the GitHub access token, its refresh token and its expiry (epoch seconds).
  // The access token never outlives the GitHub token inside it.
  const accessTtlFor = (g) => Math.max(1, Math.min(accessTtl, g.ghExp ? g.ghExp - nowS() : Infinity));
  const sealAccess = (g, sub, cid) => {
    const ttl = accessTtlFor(g);
    return { token: sealer.seal("access", { gh: g.gh, ghExp: g.ghExp, sub, cid, jti: rid() }, ttl), ttl };
  };
  const issue = (g, sub, cid, redirectUri) => {
    const a = sealAccess(g, sub, cid);
    return {
      access_token: a.token,
      token_type: "Bearer",
      expires_in: a.ttl,
      // Gemini Connected Apps requires refresh-token persistence rather than rotation.
      refresh_token: sealer.seal("refresh", {
        gh: g.gh, ghr: g.ghr, ghExp: g.ghExp, sub, cid, ru: redirectUri, jti: rid(),
      }, isGoogleRedirect(redirectUri) ? googleRefreshTtl : refreshTtl),
      scope: "github",
    };
  };

  // Follow the renewal chain (old GitHub refresh token -> its replacement) to the newest tokens we know.
  const latest = (g) => {
    let cur = g;
    for (let i = 0; i < 100 && cur.ghr; i++) {
      const next = renewed.get(sha(cur.ghr));
      if (!next) break;
      cur = next;
    }
    return cur;
  };

  // Exchange GitHub's refresh token for a new access token. GitHub refresh tokens are single use, so
  // concurrent callers share one request and the result is remembered under the token it consumed.
  function renewGithub(g) {
    const key = sha(g.ghr);
    if (inflight.has(key)) return inflight.get(key);
    const p = (async () => {
      let res, body;
      try {
        res = await fetch(`${githubWeb}/login/oauth/access_token`, {
          method: "POST",
          headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": UA },
          body: JSON.stringify({
            client_id: githubClientId, client_secret: githubClientSecret,
            grant_type: "refresh_token", refresh_token: g.ghr,
          }),
          signal: AbortSignal.timeout(githubTimeoutMs),
        });
        body = await res.json().catch(() => null);
      } catch (e) {
        throw new GithubUnavailable(`GitHub token endpoint unreachable: ${e?.name || "error"}`);
      }
      if (body?.error) {
        if (REFRESH_REJECTED.has(body.error)) throw new GithubRejected(body.error);
        throw new GithubUnavailable(`GitHub refused the renewal: ${body.error}`);
      }
      if (!res.ok || !body?.access_token) throw new GithubUnavailable(`GitHub token endpoint returned ${res.status}`);
      const next = {
        gh: body.access_token,
        ghr: body.refresh_token || undefined,
        ghExp: body.expires_in ? nowS() + Number(body.expires_in) : undefined,
        until: nowS() + (Number(body.refresh_token_expires_in) || 15_897_600),
      };
      renewed.set(key, next);
      return next;
    })().finally(() => inflight.delete(key));
    inflight.set(key, p);
    return p;
  }

  // Bounded GET /user used to see whether GitHub still honours a token. Resolves to the HTTP status, 0 if unreachable.
  const probeGithub = async (token) => {
    try {
      const ur = await fetch(`${githubApi}/user`, {
        headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": UA },
        signal: AbortSignal.timeout(githubTimeoutMs),
      });
      return ur.status;
    } catch { return 0; }
  };

  const r = express.Router();
  const limiter = rateLimit({ windowMs: 60_000, limit: rateLimitPerMinute, standardHeaders: true, legacyHeaders: false });
  const form = express.urlencoded({ extended: false, limit: "20kb" });
  const json = express.json({ limit: "20kb" });
  const noStore = (res) => { res.set("Cache-Control", "no-store"); res.set("Pragma", "no-cache"); };

  // ------------------------------------------------------------ discovery
  const resourceMeta = (_req, res) => res.json({
    resource: `${baseUrl}/mcp`,
    authorization_servers: [baseUrl],
    bearer_methods_supported: ["header"],
    scopes_supported: ["github"],
  });
  r.get("/.well-known/oauth-protected-resource", resourceMeta);
  r.get("/.well-known/oauth-protected-resource/mcp", resourceMeta);
  const asMeta = (_req, res) => res.json({
    issuer: baseUrl,
    authorization_endpoint: `${baseUrl}/authorize`,
    token_endpoint: `${baseUrl}/token`,
    registration_endpoint: `${baseUrl}/register`,
    revocation_endpoint: `${baseUrl}/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["github"],
  });
  r.get("/.well-known/oauth-authorization-server", asMeta);
  r.get("/.well-known/oauth-authorization-server/mcp", asMeta);

  // ------------------------------------------------------------ dynamic client registration (stateless)
  r.post("/register", limiter, json, (req, res) => {
    noStore(res);
    const b = req.body || {};
    const asked = Array.isArray(b.redirect_uris) ? b.redirect_uris.map(s) : [];
    // Keep the allowed URIs and drop the rest, so one odd extra URI cannot make a client (Gemini) fail to register.
    const uris = asked.slice(0, 20).filter(validRedirect);
    if (!asked.length || asked.length > 20 || !uris.length) {
      log({ event: "register_rejected", count: asked.length, redirect_uris: asked.slice(0, 20).map(describeUri) });
      return res.status(400).json({ error: "invalid_redirect_uri", error_description: "redirect_uri host is not allowed" });
    }
    const client_name = (s(b.client_name) || "MCP client").slice(0, 80);
    // Gemini registers six Google redirects (3 hosts x /r/ and /a/). /authorize accepts any allowed Google redirect
    // once one is registered, so seal only the first Google one: it keeps the client_id short.
    const sealedUris = [...uris.filter((u) => !isGoogleRedirect(u)), ...uris.filter(isGoogleRedirect).slice(0, 1)];
    const client_id = sealer.seal("client", { redirect_uris: sealedUris, client_name }, 365 * 24 * 3600);
    res.status(201).json({
      client_id, client_name, redirect_uris: uris,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    });
  });

  // ------------------------------------------------------------ authorize: consent page
  r.get("/authorize", limiter, (req, res) => {
    const q = req.query;
    const client = sealer.unseal("client", s(q.client_id));
    if (!client) return res.status(400).type("text").send("Unknown client. Remove and re-add this MCP connection.");
    const ru = s(q.redirect_uri);
    // Gemini can send a per-connector Google redirect that differs from the one it registered, so a Google
    // redirect is accepted when the client registered any Google redirect and the host is on the allowlist.
    const redirectOk = client.redirect_uris.includes(ru) ||
      (isGoogleRedirect(ru) && validRedirect(ru) && client.redirect_uris.some(isGoogleRedirect));
    if (!redirectOk) {
      log({ event: "authorize_redirect_rejected", redirect_uri: describeUri(ru), registered: client.redirect_uris.map(describeUri) });
      return res.status(400).type("text").send("redirect_uri is not registered for this client.");
    }
    const back = (error, desc) => {
      const u = new URL(ru);
      u.searchParams.set("error", error);
      if (desc) u.searchParams.set("error_description", desc);
      if (s(q.state)) u.searchParams.set("state", s(q.state));
      return res.redirect(302, u.toString());
    };
    if (s(q.response_type) !== "code") return back("unsupported_response_type");
    if (!s(q.code_challenge) || s(q.code_challenge_method) !== "S256") return back("invalid_request", "PKCE with S256 is required");

    const nonce = rid();
    const reqToken = sealer.seal("authreq", { cid: s(q.client_id), ru, cc: s(q.code_challenge), st: s(q.state), nonce }, 600);
    setNonce(res, nonce);
    const deny = new URL(ru);
    deny.searchParams.set("error", "access_denied");
    if (s(q.state)) deny.searchParams.set("state", s(q.state));
    res.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
    res.set("X-Frame-Options", "DENY");
    res.type("html").send(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize GitHub MCP</title>
<style>body{font:16px system-ui,sans-serif;background:#0d1117;color:#e6edf3;display:grid;place-items:center;min-height:100vh;margin:0}
main{max-width:440px;padding:28px;background:#161b22;border:1px solid #30363d;border-radius:12px}
h1{font-size:20px;margin:0 0 12px}p{color:#9da7b3;line-height:1.5}code{color:#e6edf3}
.row{display:flex;gap:10px;margin-top:20px}button,a.btn{flex:1;text-align:center;padding:10px 14px;border-radius:8px;border:1px solid #30363d;font:inherit;cursor:pointer;text-decoration:none;color:#e6edf3;background:#21262d}
button.ok{background:#238636;border-color:#2ea043}</style></head><body><main>
<h1>Authorize ${esc(client.client_name)}</h1>
<p><b>${esc(client.client_name)}</b> (returns to <code>${esc(new URL(ru).host)}</code>) wants to control your GitHub account through this server. You will sign in with GitHub next.</p>
<p>Scopes requested: <code>${esc(scopes)}</code></p>
<form method="post" action="/authorize/approve"><input type="hidden" name="req" value="${esc(reqToken)}">
<div class="row"><a class="btn" href="${esc(deny.toString())}">Cancel</a><button class="ok" type="submit">Continue</button></div></form>
</main></body></html>`);
  });

  // ------------------------------------------------------------ authorize: approve -> GitHub login
  r.post("/authorize/approve", limiter, form, (req, res) => {
    const a = sealer.unseal("authreq", s(req.body?.req));
    const nonce = parseCookies(req)[COOKIE];
    if (!a || !nonce || !safeEq(nonce, a.nonce)) {
      return res.status(400).type("text").send("Session expired or invalid. Start the MCP connection again.");
    }
    const u = new URL(`${githubWeb}/login/oauth/authorize`);
    u.searchParams.set("client_id", githubClientId);
    u.searchParams.set("redirect_uri", `${baseUrl}/github/callback`);
    u.searchParams.set("scope", scopes);
    u.searchParams.set("state", sealer.seal("ghstate", a, 600));
    u.searchParams.set("allow_signup", "false");
    // A form POST that responds with a cross-origin 302 can be blocked by browsers
    // under form-action CSP during Gemini's OAuth relay flow. Complete the POST on
    // this origin, then navigate to GitHub with a meta refresh instead.
    const next = esc(u.toString());
    res.set("Cache-Control", "no-store");
    res.status(200).type("html").send(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="0;url=${next}"><title>Continue to GitHub</title></head><body>
<p>Continue to <a href="${next}">GitHub sign-in</a>.</p></body></html>`);
  });

  // ------------------------------------------------------------ GitHub callback
  r.get("/github/callback", limiter, asyncH(async (req, res) => {
    const a = sealer.unseal("ghstate", s(req.query.state));
    const nonce = parseCookies(req)[COOKIE];
    if (!a || !nonce || !safeEq(nonce, a.nonce)) {
      return res.status(400).type("text").send("Session expired or invalid. Start the MCP connection again.");
    }
    clearNonce(res);
    const back = new URL(a.ru);
    if (a.st) back.searchParams.set("state", a.st);
    if (req.query.error || !s(req.query.code)) {
      back.searchParams.set("error", "access_denied");
      return res.redirect(302, back.toString());
    }
    try {
      const tr = await fetch(`${githubWeb}/login/oauth/access_token`, {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": UA },
        body: JSON.stringify({
          client_id: githubClientId, client_secret: githubClientSecret,
          code: s(req.query.code), redirect_uri: `${baseUrl}/github/callback`,
        }),
      });
      const t = await tr.json();
      if (!t.access_token) throw new Error(t.error_description || t.error || "token exchange failed");
      const ur = await fetch(`${githubApi}/user`, {
        headers: { Authorization: `Bearer ${t.access_token}`, Accept: "application/vnd.github+json", "User-Agent": UA },
      });
      if (!ur.ok) throw new Error(`GitHub /user returned ${ur.status}`);
      const user = await ur.json();
      if (!allowedUsers.includes(String(user.login).toLowerCase())) {
        log({ event: "login_denied", user: user.login });
        return res.status(403).type("text").send("This GitHub account is not allowed to use this server.");
      }
      // Expiring user tokens (GitHub Apps, or OAuth Apps with the option on) come with a refresh token and expires_in.
      const code = sealer.seal("code", {
        cid: a.cid, ru: a.ru, cc: a.cc, gh: t.access_token, sub: user.login, jti: rid(),
        ghr: t.refresh_token || undefined,
        ghExp: t.expires_in ? nowS() + Number(t.expires_in) : undefined,
      }, 300);
      log({ event: "login_ok", user: user.login, scopes: t.scope, gh_expires_in: t.expires_in ?? null, gh_refresh_token: !!t.refresh_token });
      back.searchParams.set("code", code);
      res.redirect(302, back.toString());
    } catch (e) {
      log({ event: "login_error", error: String(e.message || e) });
      res.status(502).type("text").send("GitHub sign-in failed.");
    }
  }));

  // ------------------------------------------------------------ token endpoint
  r.post("/token", limiter, form, json, asyncH(async (req, res) => {
    noStore(res);
    const b = req.body || {};
    const fail = (error, error_description) => {
      log({ event: "token_rejected", grant: s(b.grant_type), error, reason: error_description });
      return res.status(400).json({ error, error_description });
    };

    if (s(b.grant_type) === "authorization_code") {
      const c = sealer.unseal("code", s(b.code));
      if (!c) return fail("invalid_grant", "code is invalid or expired");
      if (spent.has(c.jti)) { log({ event: "code_reuse", user: c.sub }); return fail("invalid_grant", "code already used"); }
      spent.set(c.jti, c.exp); // single use, burned even if the checks below fail
      if (s(b.client_id) !== c.cid) return fail("invalid_grant", "client mismatch");
      if (s(b.redirect_uri) !== c.ru) return fail("invalid_grant", "redirect_uri mismatch");
      const verifier = s(b.code_verifier);
      const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
      if (!verifier || !safeEq(challenge, c.cc)) return fail("invalid_grant", "PKCE verification failed");
      log({ event: "token_issued", user: c.sub, gh_expires_in: c.ghExp ? c.ghExp - nowS() : null });
      return res.json(issue({ gh: c.gh, ghr: c.ghr, ghExp: c.ghExp }, c.sub, c.cid, c.ru));
    }

    if (s(b.grant_type) === "refresh_token") {
      const t = sealer.unseal("refresh", s(b.refresh_token));
      if (!t) return fail("invalid_grant", "refresh token is invalid or expired");
      if (spent.has(t.jti)) { log({ event: "refresh_revoked", user: t.sub }); return fail("invalid_grant", "refresh token was revoked"); }
      if (s(b.client_id) && s(b.client_id) !== t.cid) return fail("invalid_grant", "client mismatch");
      // Make sure the GitHub token inside the new tokens works. Start from the newest token we know of: GitHub
      // refresh tokens are single use, so an older one may already have been exchanged.
      let cur = latest({ gh: t.gh, ghr: t.ghr, ghExp: t.ghExp });
      let renewedNow = false;
      try {
        const expiring = !!(cur.ghr && cur.ghExp);
        const left = cur.ghExp ? cur.ghExp - nowS() : Infinity;
        if (expiring && left < RENEW_WINDOW) {
          try { cur = await renewGithub(cur); renewedNow = true; }
          catch (e) {
            // A transient failure is survivable while the current token still works.
            if (e instanceof GithubRejected || left <= 60) throw e;
            log({ event: "github_renew_deferred", user: t.sub, reason: e.message, left });
          }
        } else if ((await probeGithub(cur.gh)) === 401) {
          // GitHub no longer accepts the token (revoked, or expired early): renew if we can, else the grant is gone.
          if (!expiring) throw new GithubRejected(cur.ghr ? "GitHub authorization was revoked" : "no GitHub refresh token in this connection (made before renewal existed, or GitHub issues non-expiring tokens) and GitHub no longer accepts its token");
          cur = await renewGithub(cur);
          renewedNow = true;
        }
      } catch (e) {
        if (e instanceof GithubRejected) {
          log({ event: "github_refresh_rejected", user: t.sub, reason: e.message, has_refresh_token: !!cur.ghr, gh_expired: !!(cur.ghExp && cur.ghExp <= nowS()) });
          return fail("invalid_grant", "GitHub rejected the refresh token. Reconnect the connector.");
        }
        // GitHub is down, slow or misbehaving: not the user's fault, so do not discard their grant.
        log({ event: "github_unavailable", user: t.sub, reason: e.message });
        return res.status(503).set("Retry-After", "5").json({
          error: "temporarily_unavailable", error_description: "GitHub could not be reached to renew the token. Try again shortly.",
        });
      }
      log({ event: "token_refreshed", user: t.sub, gh_renewed: renewedNow, gh_expires_in: cur.ghExp ? cur.ghExp - nowS() : null });
      if (isGoogleRedirect(t.ru)) {
        // Gemini Connected Apps requires the exact same refresh token on refresh.
        // Do not rotate it; /revoke still invalidates it immediately. The newest GitHub token is found through
        // the in-memory renewal chain, so this works until the server restarts.
        const a = sealAccess(cur, t.sub, t.cid);
        return res.json({
          access_token: a.token,
          token_type: "Bearer",
          expires_in: a.ttl,
          refresh_token: s(b.refresh_token),
          scope: "github",
        });
      }
      // Renew the refresh token (fresh 30 days) but do NOT burn the old one. A lost response or two sessions
      // refreshing at once then cannot log you out. /revoke still kills the token. The new refresh token carries
      // the newest GitHub refresh token.
      return res.json(issue(cur, t.sub, t.cid, t.ru));
    }

    return fail("unsupported_grant_type");
  }));

  // ------------------------------------------------------------ revocation (RFC 7009)
  r.post("/revoke", limiter, form, json, (req, res) => {
    noStore(res);
    const tok = s(req.body?.token);
    const p = sealer.unseal("access", tok) || sealer.unseal("refresh", tok);
    if (p) { spent.set(p.jti, p.exp); log({ event: "revoked", user: p.sub }); }
    res.status(200).json({});
  });

  // ------------------------------------------------------------ used by the MCP endpoint
  function authenticate(req) {
    const m = /^Bearer (.+)$/i.exec(req.headers.authorization || "");
    if (!m) return null;
    const p = sealer.unseal("access", m[1]);
    if (!p || spent.has(p.jti)) return null;
    if (p.ghExp && p.ghExp <= nowS()) return null; // the GitHub token inside has expired: make the client refresh
    return { token: p.gh, sub: p.sub };
  }

  return { router: r, authenticate, baseUrl };
}
