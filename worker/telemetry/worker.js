// nowifi telemetry worker — free, zero-config, anonymous
//
// Deployed once by the maintainer; shared across all opt-in nowifi users.
// Uses Cloudflare Analytics Engine (AE) for aggregation. AE free tier:
//   - 100,000 writes/day forever
//   - SQL-queryable via Workers Analytics Engine API
//
// PRIVACY MODEL:
//   - No IP stored (CF-IPCountry kept for geographic aggregation only)
//   - No MAC, no SSID, no portal URL, no DNS names ever collected
//   - Each request is independent — no session/user tracking
//   - Opt-in only (clients default to disabled)
//
// PURPOSE:
//   Track which bypass techniques actually succeed against which inflight
//   providers, across the user base. Aggregate data informs:
//     1. Security research (which portals are weakest)
//     2. Client updates (better RecommendedOrder rankings)
//
// Maintainer deploys via wrangler:
//   npx wrangler deploy
//
// Client posts to:  https://nowifi-telemetry.<account>.workers.dev/event
// Client polls:     https://nowifi-telemetry.<account>.workers.dev/rankings

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // CORS preflight — let any origin query rankings.
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: corsHeaders(),
      });
    }

    if (url.pathname === "/event" && request.method === "POST") {
      return handleEvent(request, env);
    }

    if (url.pathname === "/rankings" && request.method === "GET") {
      return handleRankings(request, env);
    }

    if (url.pathname === "/" || url.pathname === "/about") {
      return new Response(
        `nowifi telemetry endpoint\n\n` +
          `Purpose: track which captive-portal bypass techniques succeed\n` +
          `against which inflight WiFi providers. Anonymous, opt-in.\n\n` +
          `Endpoints:\n` +
          `  POST /event      Submit an anonymous event\n` +
          `  GET  /rankings   Fetch community rankings\n\n` +
          `Source: https://github.com/MikkoParkkola/nowifi\n`,
        { status: 200, headers: { "Content-Type": "text/plain", ...corsHeaders() } }
      );
    }

    return new Response("Not Found", { status: 404, headers: corsHeaders() });
  },

  // Cron: aggregate the last 7 days of events into rankings and cache
  // them in KV for /rankings to serve.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(updateRankings(env));
  },
};

// Aggregates raw AE rows into the rankings payload /rankings serves.
// rows: [{ technique, wins, attempts }] as returned by the AE SQL query.
// Exported for tests.
export function aggregateRankings(rows) {
  const eligible = rows.filter(
    (r) => r && typeof r.technique === "string" && r.technique !== "" && r.attempts >= 20
  );
  eligible.sort((a, b) => b.wins - a.wins || b.attempts - a.attempts);
  const order = eligible.map((r) => r.technique);
  const win_rates = {};
  for (const r of eligible) {
    win_rates[r.technique] = Math.round((r.wins / r.attempts) * 1000) / 1000;
  }
  return {
    version: Math.floor(Date.now() / 1000),
    order,
    win_rates,
    updated: new Date().toISOString(),
  };
}

async function updateRankings(env) {
  if (!env.AE_SQL_TOKEN || !env.CF_ACCOUNT_ID) {
    console.log("rankings: AE_SQL_TOKEN or CF_ACCOUNT_ID not set; keeping previous rankings");
    return;
  }
  if (!env.RANKINGS) {
    console.log("rankings: RANKINGS KV not bound; skipping aggregation");
    return;
  }

  const query =
    "SELECT blob1 AS technique, SUM(double2) AS wins, COUNT() AS attempts " +
    "FROM nowifi_events " +
    "WHERE timestamp > NOW() - INTERVAL '7' DAY " +
    "GROUP BY technique ORDER BY wins DESC";

  let payload;
  try {
    const resp = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/analytics_engine/sql`,
      {
        method: "POST",
        headers: { "X-Query-Key": env.AE_SQL_TOKEN, "Content-Type": "text/plain" },
        body: query,
      }
    );
    const body = await resp.json();
    if (!resp.ok || !body.success) {
      console.log("rankings: AE SQL query failed:", resp.status);
      return;
    }
    payload = aggregateRankings(body.result || []);
  } catch (err) {
    console.log("rankings: aggregation failed:", err && err.message);
    return;
  }

  try {
    await env.RANKINGS.put("rankings.json", JSON.stringify(payload));
  } catch (err) {
    console.log("rankings: KV write failed:", err && err.message);
  }
}

async function handleEvent(request, env) {
  let event;
  try {
    event = await request.json();
  } catch {
    return json({ error: "invalid JSON" }, 400);
  }

  // Validate: only accept known fields. Drop anything else silently.
  const technique = safeString(event.technique, 64);
  const success = !!event.success;
  const provider = safeString(event.provider || "unknown", 64);
  const durationMs = clampInt(event.duration_ms, 0, 300000);
  const version = safeString(event.version, 16);
  const osArch = safeString(event.os_arch, 32); // e.g., "darwin/arm64"

  if (!technique || !version) {
    return json({ error: "missing required fields" }, 400);
  }

  // Country from CF-IPCountry header (set by Cloudflare edge). Never log IP.
  const country = request.headers.get("CF-IPCountry") || "XX";

  // Write to Analytics Engine if bound.
  if (env.TELEMETRY) {
    env.TELEMETRY.writeDataPoint({
      blobs: [technique, provider, country, version, osArch],
      doubles: [durationMs, success ? 1 : 0],
      indexes: [technique], // AE supports one index — query by technique
    });
  }

  return json({ ok: true });
}

async function handleRankings(request, env) {
  // Returns community-aggregated technique ranking per provider.
  // Served from a KV or D1 cache that a cron job populates from AE.
  //
  // For the initial launch we return a static baseline; cron job can
  // update the KV entry once enough telemetry accumulates.
  if (env.RANKINGS) {
    const cached = await env.RANKINGS.get("rankings.json");
    if (cached) {
      return new Response(cached, {
        status: 200,
        headers: { "Content-Type": "application/json", ...corsHeaders() },
      });
    }
  }

  // Baseline: no crowdsourced data yet. Same schema the cron job writes.
  return json(
    {
      version: 0,
      order: [],
      win_rates: {},
      updated: new Date().toISOString(),
    },
    200
  );
}

// --- helpers ---

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
}

function safeString(v, maxLen) {
  if (typeof v !== "string") return "";
  // Only allow printable ASCII + "_" + "-" + "/" + ".".
  const cleaned = v.replace(/[^A-Za-z0-9_\-\/\.]/g, "");
  return cleaned.slice(0, maxLen);
}

function clampInt(v, min, max) {
  const n = Number(v) | 0;
  if (n < min) return min;
  if (n > max) return max;
  return n;
}
