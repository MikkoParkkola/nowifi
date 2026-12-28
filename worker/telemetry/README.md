# nowifi-telemetry

Anonymous, opt-in telemetry endpoint for [nowifi](https://github.com/MikkoParkkola/nowifi).

Runs as a single Cloudflare Worker serving thousands of users under the free tier (100K events/day).

## What it collects

Per event:
- Technique ID (e.g., `warp_tunnel`, `portal_relay`)
- Success: true/false
- Provider ID (e.g., `panasonic_avionics`, `unknown`)
- Duration (ms)
- Country code (from Cloudflare edge, never IP)
- nowifi version + OS/arch

## What it does NOT collect

- No IP address
- No MAC address
- No SSID
- No portal URL
- No DNS names
- No user identifier — each event is independent

## Deployment (maintainer only)

```bash
npm install -g wrangler
wrangler login
cd worker/telemetry
wrangler deploy
```

## Cron rankings

A daily cron (03:17 UTC, `[triggers]` in `wrangler.toml`) queries AE for the
last 7 days, aggregates wins/attempts per technique, and stores the result in
the `RANKINGS` KV namespace under `rankings.json`. `/rankings` serves that
object, or a static baseline if nothing has been written yet.

Required secrets/vars:
```bash
wrangler secret put AE_SQL_TOKEN   # Analytics Engine SQL read token
# CF_ACCOUNT_ID is set as a plain var in the Cloudflare dashboard
```

Payload schema (both baseline and cron-written):
```json
{
  "version": 1735,
  "order": ["warp_tunnel", "portal_relay"],
  "win_rates": {"warp_tunnel": 0.83},
  "updated": "2026-12-28T03:17:00.000Z"
}
```
`version` is unix seconds at aggregation time; `order` lists techniques by
wins (ties broken by attempts), only techniques with >= 20 attempts included;
`updated` is the ISO timestamp.

## Querying

Cloudflare Analytics Engine SQL:
```sql
SELECT
  blob1 AS technique,
  blob2 AS provider,
  COUNT() AS attempts,
  SUM(double2) AS successes,
  SUM(double2) / COUNT() AS success_rate
FROM nowifi_events
WHERE timestamp > NOW() - INTERVAL '7' DAY
GROUP BY technique, provider
ORDER BY attempts DESC
```

## Cost

$0/month. 100K events/day free forever. Analytics Engine is included.
