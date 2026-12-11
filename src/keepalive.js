// Keep-alive for Render's free tier.
//
// Render spins a free web service down after 15 minutes with no inbound traffic. The server pings its own
// public https URL (GET /healthz) on an interval under that limit. The request leaves the instance and comes
// back in through Render's proxy like any other visitor, which is what resets the idle timer.
//
// It cannot wake an instance that is already asleep (the timer only runs while the process runs), and every
// awake hour counts against the workspace's 750 free instance hours per month.

export const DEFAULT_MINUTES = 4;
export const MIN_MINUTES = 1;
export const MAX_MINUTES = 14; // stay under Render's 15-minute idle limit

// Returns { url, intervalMs, notes } or null when keep-alive is off.
// URL: KEEPALIVE_URL, else RENDER_EXTERNAL_URL (Render sets it). Unset in local dev and tests, so it stays off.
// KEEPALIVE_MINUTES: 0 turns it off; other values are clamped to 1..14; anything unreadable uses the default.
export function keepAliveConfig(env = process.env) {
  const notes = [];
  const raw = (env.KEEPALIVE_URL || env.RENDER_EXTERNAL_URL || "").trim();
  if (!raw) return null;

  let url;
  try { url = new URL(raw); } catch { notes.push(`keep-alive off: not a valid URL (${raw})`); return { url: null, intervalMs: 0, notes }; }
  if (url.protocol !== "https:") { notes.push("keep-alive off: the URL must be https"); return { url: null, intervalMs: 0, notes }; }

  let minutes = DEFAULT_MINUTES;
  const m = env.KEEPALIVE_MINUTES;
  if (m !== undefined && String(m).trim() !== "") {
    const n = Number(m);
    if (!Number.isFinite(n) || n < 0) notes.push(`KEEPALIVE_MINUTES=${m} is not a number, using ${DEFAULT_MINUTES}`);
    else if (n === 0) return null;
    else if (n < MIN_MINUTES) { minutes = MIN_MINUTES; notes.push(`KEEPALIVE_MINUTES raised to ${MIN_MINUTES}`); }
    else if (n > MAX_MINUTES) { minutes = MAX_MINUTES; notes.push(`KEEPALIVE_MINUTES lowered to ${MAX_MINUTES} to stay under the 15-minute idle limit`); }
    else minutes = n;
  }

  const base = `${url.origin}${url.pathname}`.replace(/\/+$/, "");
  return { url: `${base}/healthz`, intervalMs: Math.round(minutes * 60_000), notes };
}

// Starts the ping timer. Never throws: failures are logged as one JSON line and the timer keeps going.
// The timer is unref'd so it never keeps the process alive on its own.
export function startKeepAlive({ url, intervalMs, fetchImpl = fetch, log = console.log, timeoutMs = 20_000 }) {
  let busy = false;
  const line = (o) => log(JSON.stringify({ t: new Date().toISOString(), ...o }));
  const ping = async () => {
    if (busy) return; // previous ping still waiting; don't stack them up
    busy = true;
    try {
      const r = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs), headers: { "User-Agent": "github-mcp-keepalive" } });
      if (!r.ok) line({ keepalive: "bad_status", status: r.status });
      try { await r.body?.cancel?.(); } catch { /* body already consumed or not a stream */ }
      return r.ok;
    } catch (e) {
      line({ keepalive: "failed", error: String(e?.message || e) });
      return false;
    } finally {
      busy = false;
    }
  };
  const timer = setInterval(ping, intervalMs);
  timer.unref?.();
  return { ping, stop: () => clearInterval(timer) };
}
