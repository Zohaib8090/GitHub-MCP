# GitHub-MCP

A self-hosted GitHub connector for Claude and Gemini Apps (any compatible MCP client) with **real OAuth sign-in** and optional full control
over your GitHub account: repos, Actions runs and logs, releases and assets, branch protection, webhooks, Pages,
Actions secrets, and a generic REST escape hatch (`gh_api`) that can call any endpoint.

- **No personal access token to leak.** You sign in with GitHub (OAuth App). Your GitHub token is never stored:
  it only exists inside AES-256-GCM encrypted access/refresh tokens held by the MCP client.
- **No database.** Tokens, auth codes and client ids are sealed, stateless blobs. Runs fine on Render's free tier.
- **Locked to you.** Only GitHub logins in `ALLOWED_GITHUB_USERS` can finish a login.
- **Hardened OAuth 2.1:** PKCE (S256) required, consent page, cookie-bound state, single-use codes, refresh token
  single-use auth codes, `/revoke`, rate limiting, and explicit Claude + Google redirect-host allowlists.

> **Full control is the default** (`FULL_CONTROL=true`): every repo your token can reach, writes and deletes with
> no confirmation. Anyone who can sign in as an allowed user, or hold a valid token, has that power.
> Set `FULL_CONTROL=false` to turn on `ALLOWED_REPOS`, `READ_ONLY` and confirmation-gated destructive actions.

## Setup (about 10 minutes)

1. **Fork or clone** this repo and deploy it as a Node web service (a `render.yaml` blueprint is included).
2. **Create a GitHub OAuth App**: GitHub -> Settings -> Developer settings -> OAuth Apps -> New.
   - Homepage URL: `https://YOUR-SERVICE.onrender.com`
   - Authorization callback URL: `https://YOUR-SERVICE.onrender.com/github/callback`
   - Generate a client secret.
3. **Set environment variables** on the service (see [`.env.example`](.env.example)):
   `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `ALLOWED_GITHUB_USERS`.
   With the included `render.yaml` blueprint, Render also generates `ENCRYPTION_KEY` for you and the server
   reads its own URL from `RENDER_EXTERNAL_URL`, so you do not set `PUBLIC_URL`. On other hosts set `PUBLIC_URL`
   and `ENCRYPTION_KEY` (`openssl rand -base64 32`) yourself.
   The default Render URL is `https://github-mcp.onrender.com`. If Render gives you a different URL, update the
   OAuth App's callback URL to match.
4. **Add the connector in Claude** (optional): Settings -> Connectors -> Add custom connector ->
   `https://YOUR-SERVICE.onrender.com/mcp`.
5. **Connect Gemini Apps**:
   - Open Gemini in a browser and go to Settings -> Connected Apps.
   - Under Custom apps, add the MCP URL: `https://YOUR-SERVICE.onrender.com/mcp`.
   - Gemini should discover the OAuth metadata, register itself dynamically, and send you through the
     GitHub consent/login flow.
   - To test/debug first, open [Gemini Apps Developer Mode](https://gemini.google.com/devmode),
     choose **+ Create new**, enter the same HTTPS MCP URL, and select **Dynamic Client Registration**
     in Authentication. Check the Tool Schemas and Event Log tabs.
   - If the sign-in dialog does not render, use the redirect authentication fallback where available.
   - If you previously configured `ALLOWED_REDIRECT_HOSTS` manually on Render, add all three Google hosts:
     `oauth-redirect.googleusercontent.com`, `oauth-redirect-sandbox.googleusercontent.com`, and
     `oauth-redirect-test.googleusercontent.com`. New deployments include them by default.

   **Availability note:** Google's consumer custom-app connection currently has account and regional
   eligibility requirements. If Connected Apps or custom apps is missing from your Gemini account,
   the server deployment alone cannot enable that Google-side feature.

Organization repos: an OAuth App needs the organization's approval (GitHub -> your org -> Settings -> Third-party
access). Without it the org's private repos stay invisible.

## How the login works

```
MCP client --register--> /register     (stateless client id, redirect host must be allowlisted)
MCP client --browser---> /authorize     (consent page, PKCE S256 required, cookie nonce)
                     /authorize/approve --> github.com/login/oauth/authorize
GitHub --browser---> /github/callback   (checks the login against ALLOWED_GITHUB_USERS)
MCP client --code--> /token             (verifies PKCE, returns sealed access + refresh tokens)
MCP client --Bearer-> /mcp              (token unsealed per request, your GitHub token used for that call)
```

Access tokens last 1 hour. Claude refresh tokens last 30 days and are renewed on every refresh; the old one stays valid, so a lost response or two sessions refreshing at once never log you out. Google/Gemini refresh tokens
are stable (not rotated) for 365 days by default; set `GOOGLE_REFRESH_TOKEN_TTL` to change that fixed lifetime.
Because this server is stateless, it does not extend the same refresh token's expiry on refresh; users must
re-link after the configured lifetime. Revoke a token with `POST /revoke`.

**GitHub tokens that expire.** A GitHub App, or an OAuth App with "Expiring user tokens" turned on, gives user
tokens that last 8 hours plus a single-use refresh token. The server keeps GitHub's refresh token and expiry inside
the sealed tokens. On each Claude refresh, if the GitHub token has under an hour left (or has expired), it is renewed
with GitHub's refresh token, and the newest GitHub refresh token goes into the tokens handed back. The access token
never lives longer than the GitHub token inside it. Only when GitHub rejects the refresh token itself does `/token`
answer `invalid_grant` (the client must reconnect); if GitHub is down or slow it answers `503` and the grant survives.
Renewals are remembered in memory so a retry, a lost response or an older Claude refresh token still finds the newest
GitHub token; after a server restart that memory is gone, so a refresh with a stale token may need a reconnect.
`GITHUB_HTTP_TIMEOUT_MS` (default 10000) bounds every call this server makes to GitHub during sign-in and refresh.
To log everyone out at once, change `ENCRYPTION_KEY` or revoke the app at
GitHub -> Settings -> Applications.

## Tools

**390+ tools** covering the GitHub API. The full list is in [TOOLS.md](TOOLS.md).

| Toolset | What it covers |
| --- | --- |
| core (always on) | whoami, repos, Actions runs/logs/secrets, releases, branch protection, webhooks, Pages, `gh_api` (any REST endpoint) |
| `repos` | create/fork/transfer/delete repos, branches, tags, commits, compare, collaborators, traffic, stars, topics, deploy keys, security toggles |
| `git` | read/write files, **multi-file commits** (`gh_push_files`), trees, blobs, refs |
| `issues` | issues, comments, labels, milestones, assignees, sub-issues, reactions, timeline |
| `pulls` | PRs, diffs, reviews, inline comments, review threads, reviewers, Copilot review, merge |
| `actions`, `environments` | runs, jobs, artifacts, caches, variables, secrets, runners, permissions, environments |
| `checks`, `deployments` | check runs/suites, commit statuses, deployments |
| `security`, `rulesets` | Dependabot, code scanning, secret scanning, advisories, SBOM, rulesets |
| `releases`, `webhooks`, `pages` | release/asset management, webhook deliveries, Pages builds |
| `search` | repos, code, commits, issues, PRs, users, topics |
| `gists`, `users`, `orgs`, `notifications` | gists, profile/keys/follows, orgs/teams/members, notifications inbox |
| `projects`, `discussions`, `graphql` | Projects (v2), Discussions, raw GraphQL |
| `codespaces`, `packages`, `meta` | codespaces, packages, rate limit, licenses, markdown rendering |

### Keep the tool list lean

Every tool costs a little context in each chat. Pick what you need with `GITHUB_TOOLSETS`:

```
GITHUB_TOOLSETS=all                          # default
GITHUB_TOOLSETS=repos,git,issues,pulls       # just the day-to-day set
GITHUB_TOOLSETS=all,-codespaces,-packages    # everything except these
```

List responses are slimmed to the useful fields; pass `full: true` to any tool that has it to get the raw GitHub JSON.
After changing the tool list, reconnect the connector (or start a new chat) so your MCP client refreshes it.

Destructive tools (deletes, force pushes, transfers) need no confirmation under `FULL_CONTROL=true`. With
`FULL_CONTROL=false` they need `ENABLE_DESTRUCTIVE=true` and `confirm` set to the exact request path.
Writes are logged to stdout. Tokens are never logged.

### Adding a tool

Most tools are one line of data in `src/tools/specs/*.js`:

```js
["gh_lock_issue", "PUT /repos/{owner}/{repo}/issues/{issue_number:n}/lock", "Lock an issue.", "b.lock_reason?:s"]
```

`npm test` calls every spec against a mock GitHub and checks method, path, query and body.
Tools that need several API calls live in `src/tools/custom.js`.

The default OAuth scopes are broad (`repo workflow delete_repo admin:repo_hook admin:org gist notifications user project codespace ...`).
Narrow them with `GITHUB_SCOPES` if you do not need everything.

## Staying awake on Render's free tier

Render spins a free web service down after 15 minutes with no inbound traffic, and the next request then waits
for a cold start. To avoid that, the server pings its own public `GET /healthz` every 4 minutes. The ping goes out
to the internet and comes back in through Render's proxy, the same way a visitor's request does.

- It turns on by itself on Render (`RENDER_EXTERNAL_URL` is set there) and stays off locally and in tests.
- `KEEPALIVE_URL` sets another https URL to ping (for a custom domain or another host).
- `KEEPALIVE_MINUTES` changes the interval (kept between 1 and 14), and `KEEPALIVE_MINUTES=0` turns it off.
- `/healthz` needs no sign-in, returns only `ok` and does no work. Failed pings are logged as one JSON line.

Two limits to know:

- **Free instance hours.** Render gives each workspace 750 free instance hours a month, shared by every free
  service in it. One service kept awake all month uses about 744 of them. Two always-awake free services run out
  partway through the month, and Render then suspends all free services in the workspace until the next month.
- **It can't wake a sleeping instance.** The timer only runs while the server runs. If Render restarts or spins
  the instance down anyway, the first real request wakes it and the pings start again. Render's docs don't say
  whether a service's request to its own URL counts as inbound traffic. If the instance still falls asleep, use an
  outside pinger instead, such as a free uptime monitor or a scheduled GitHub Actions workflow hitting `/healthz`.

## Run locally

```bash
npm install
cp .env.example .env      # fill it in; use http://localhost:3000 as PUBLIC_URL and the callback URL
export $(grep -v '^#' .env | grep . | xargs) && ALLOW_LOCALHOST_REDIRECTS=true npm start
npm test                  # end-to-end OAuth tests against a mock GitHub
```

For quick local hacking without OAuth, `AUTH_MODE=static` uses one `GITHUB_TOKEN` and a secret URL
`/mcp/<MCP_SECRET>`. Do not use static mode for a public deployment.

## Security

See [SECURITY.md](SECURITY.md) for the threat model and how to report a problem.

## License

Copyright (c) 2026 Zohaib Baig. Released under the [MIT No-AI License](LICENSE): the MIT terms plus one restriction.
You may use, copy, change and share this project, but you may not train AI models on it or feed its code to AI tools.
Because of that restriction it is not the standard MIT License and not open source by the usual definition.

Versions released before this change stay under their earlier license (MIT).
