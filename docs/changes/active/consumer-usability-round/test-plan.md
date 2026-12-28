# Test plan: consumer-usability round

Pre-code suite (P2). Each item names the test that will exist before/with the change.

| # | Behavior | Test |
|---|----------|------|
| 1 | portalcred store round-trip, atomic write, 0600, uid check, digest keying | `internal/portalcred/portalcred_test.go` |
| 2 | `portal.Options{Username,Password}` fills a login form (httptest portal) | `internal/portal/portal_test.go` |
| 3 | `watch` re-auth path uses stored creds (unit-level: option threading) | `internal/cli/watch_test.go` |
| 4 | `nowifi update`: version compare, checksum verify fail/success, cosign-missing path, dev-version refusal | `internal/cli/update_test.go` (httptest fake release) |
| 5 | `/api/setup` saves consent + setup_done, requires confirm+CSRF, rejects unknown fields | `internal/ui/consumer_test.go` |
| 6 | `/api/audit {autopilot:true}` yields ApprovalRequired:false config, safe-only methods still enforced | `internal/ui/consumer_test.go` |
| 7 | Wizard first-run detection (SetupDone false → Active true, stage sequence) | `internal/ui/consumer_test.go` |
| 8 | Embedded wordlist: count ≥ 8000, all ≥ 8 chars, no dupes | `internal/crack/passwords_test.go` |
| 9 | `monitor.USBAdapters` parses fixture system_profiler/lsusb JSON | `internal/monitor/monitor_test.go` |
| 10 | Preflight emits `monitor_adapter` capability with actionable text when unsupported | `internal/preflight/preflight_test.go` |
| 11 | Rankings fetch: cache hit, offline tolerance, bonus bounded in `autopilotPriority` | `internal/telemetry` + `internal/bypass` tests |
| 12 | Worker scheduled handler aggregation (fixture AE SQL response → KV payload) | `worker/telemetry/worker_test.js` (or doc-tested script) |
| 13 | `nowifi status` output states/next-step mapping (offline, login, online) | `internal/cli/status_test.go` |
| 14 | Release artifact: `Nowifi.app.tar.gz` in checksums + cosign steps (workflow YAML) | `actionlint` + review |
| 15 | Docs consistency: 47 techniques, `make docs` contract | `TestReferenceDocIsCurrent`, lint sweep |
| 16 | Heartbeat: once per day, install id stable across runs, suppression matrix (version/CI/opt-out envs) | `internal/heartbeat/heartbeat_test.go` |
| 17 | Usage report: completed days only, retention window, counts `calls:0:errors`, per-day nonce, watermark advances only after a full drain, fresh-install skip | `internal/heartbeat/heartbeat_test.go` |
| 18 | Receiver widening: nowifi technique usage accepted (all 47), trvl/nowifi capability sets disjoint, unknown names 422 | `workers/heartbeat/contract.json` + `index.test.js` (trvl repo) |
| 19 | `history.Entries` round-trips retained entries oldest-first | `internal/history/history_test.go` |

Manual/visual: dashboard wizard + one-click in a browser (`./bin/nowifi ui --port 8325`); tray item
presence (darwin build).
