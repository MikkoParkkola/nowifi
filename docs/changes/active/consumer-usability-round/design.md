# Design: consumer-usability round

## Shared contracts (fixed up front)

### Portal credential store — `internal/portalcred`

- File `~/.nowifi/portal-credentials.json`, mode 0600, atomic temp+rename, uid-checked (pattern of
  `internal/guard/journal.go`).
- JSON: `{"version":1,"entries":[{"network_key":"<sha256 hex>","username":"…","password":"…","updated":"RFC3339"}]}`.
- Key is `history.NetworkKey(ssid, bssid, gateway)` — raw SSID never stored (privacy invariant).
- API: `Store{Path string}`, `Load() (*Store, error)`, `(s *Store) Get(networkKey) (Credentials, bool)`,
  `Put(Credentials) error`, `Delete(networkKey) error`.
- `portal.Options` gains `Username, Password string`; when set, `autoLogin` fills a login form with
  them before falling back to the no-credential flows. Success still requires `Verify()`.

### Config additions (`internal/config`)

- `SetupDone bool` ↔ JSON key `setup_done`; add to `knownConfigKeys()` so `config set/unset` and
  Save round-trips keep it.

### Dashboard additions (`internal/ui`)

- `State` gains `Wizard WizardState{Active, Stage}` (stages: `privilege`, `consent`, `network`, `done`).
- `POST /api/setup {confirm:true, skip:bool, auto_accept_terms:bool, auto_register:bool,
  allow_disruption:bool}` — writes consent keys + `setup_done`, clears the wizard. This introduces
  the dashboard's config-save path (previously read-only).
- One-click: `POST /api/audit` accepts `autopilot:true` → `dashboardBypassConfig` returns
  `ApprovalRequired:false` for that run (Autopilot stays true → only `SafeForAutopilot` methods run);
  every auto-approved method is still logged. CSRF + `{confirm:true}` + JS `confirm()` retained.
- Tray gains "Connect now" → exported `ui.RunConnectBackground()` (in-process autopilot audit,
  mirrors `runResetBackground` reachability). "Get connected" stays a deep link.
- `menubar.go` Long help updated to the real tray item list.

### `nowifi update` (`internal/cli/update.go`, self-registers via `init()`)

- Fetch latest GitHub release; compare tag vs running version; download
  `nowifi-$GOOS-$GOARCH.tar.gz` + `checksums.sha256`; verify SHA-256 (always) and the cosign
  keyless bundle of `checksums.sha256` when `cosign` is on PATH (identity
  `https://github.com/MikkoParkkola/nowifi/.github/workflows/release.yml@refs/tags/*`,
  issuer `token.actions.githubusercontent.com`; skip with a warning if cosign missing).
- Atomic replace of the running binary (temp+rename), previous copy kept as `<name>.previous`.
- Flags `--check`, `--yes`, `--version <tag>`; refuses when version is `dev` without `--version`.

### Wordlist

- `internal/crack/passwords.go` grows the embedded curated list from 1,000 to ~10k entries
  (SecLists 2020-10000, deduped, filtered to ≥8 chars for WPA). Offline by construction; no new
  network surface; `commonWifiPasswords` name unchanged.

### Preflight adapter advisor

- `internal/monitor.USBAdapters()` enumerates USB Wi-Fi adapters (darwin: `system_profiler
  SPUSBDataType -json`; linux: `lsusb`) and matches known-good chipsets (Realtek RTL8812AU/BU,
  Atheros AR9271, MediaTek MT7612U, Ralink RT5372 …).
- `preflight.Assess` gains a `monitor_adapter` capability: `unsupported` → names detected adapters
  and known-good models in Summary/Action. Still fully offline.

### Telemetry aggregation loop

- `worker/telemetry`: `[triggers]` cron + `scheduled()` handler queries the Analytics Engine SQL
  API (env secret `AE_SQL_TOKEN`) and writes aggregated success-rank JSON to the `RANKINGS` KV
  binding. No token or no KV → no-op, previous rankings keep serving.
- Go: `telemetry.FetchRankings` (opt-in only, 24 h cache in `~/.nowifi/`, 2 s timeout, offline-tolerant)
  returns ordered technique IDs; `bypass.autopilotPriority` subtracts a small bounded global bonus so
  local history stays dominant.

### bully / ntpescape

- Add `bully` to `systemTools` so `tools check` reports it; add `ntpescape` to the downloadable
  registry with pinned version+checksums if upstream publishes release binaries (verified during
  implementation; else documented in `Unavailable`). Offline bundle keeps including discovered
  binaries.

### Cask + release artifact

- `release.yml` gains a macos job that runs `make macos-app`, tars `Nowifi.app` →
  `Nowifi.app.tar.gz` (+ sha256, cosign bundle, included in `checksums.sha256`).
- Cask file prepared in-repo (`homebrew/Casks/nowifi.rb`), mirrored to the tap after merge. App is
  ad-hoc signed only → README documents `brew install --cask --no-quarantine mikko/tap/nowifi`.

### `nowifi status`

- Thin top-level command over the existing `describeConnection`/`printConnectionStatus` helpers,
  plus `describeWifi` context. Read-only; no state changes.

## Concurrency of implementation

Slices are file-disjoint: portalcred+watch+status (owner: main agent), update.go, ui/*, crack/passwords.go,
monitor+preflight, worker/telemetry+telemetry client+bypass priority hook, toolchain+release.yml.
`internal/cli/root.go` is NOT touched by subagents; new commands self-register in their own `init()`.

## Simplicity classification (operator rule: every control CUT/AUTOMATE/KEEP)

Applied to this round's new surfaces. CUT on a surface that is not yet in a
versioned release is free; removals from shipped surfaces ride the ratification
brief. Never simplified away: safety, security, data-loss protection,
accessibility, checks, gates.

| Surface | Control / step | Class | Reason |
| --- | --- | --- | --- |
| `nowifi status` | command itself | KEEP | single plain-language answer to "am I online, what next"; otherwise users must run diagnose and read technical output |
| `nowifi status` | flags | CUT | zero flags; `--interface` inherited from the persistent flag set, no status-specific choices exist |
| `nowifi portal login` | `--username`/`--password` flags | CUT | prompt is the only route (password flags also leak via shell history); one route beats a choice |
| `nowifi portal login` | verify-then-store flow | AUTOMATE | signal: `AutoLoginWithOptions` success incl. Verify() 204 — credentials are stored only after a proven login |
| `nowifi portal forget` | `--all` flag | CUT | AUTOMATED instead: when the current network has nothing stored, the command offers clearing the whole store via the standard `[y/N]` prompt (signal: per-network miss) |
| `nowifi portal list` | output fields | AUTOMATE | signal: store contents; prints username, digest prefix, saved date; passwords never printed |
| `nowifi watch` | portal re-auth | AUTOMATE | signal: stored credentials for the current network's digest; falls back to config consent when none stored |
| dashboard hero | second "Connect me" button | CUT | replaced the two-button hero with ONE smart button; click routes by association signal (no SSID → network selection scroll; SSID → autopilot audit) |
| tray | "Get connected" vs "Connect now" | CUT+AUTOMATE | "Get connected" removed; single "Connect now" falls back to opening /#connect when there is no association (signal: association state) |
| wizard | "network selection" stage | CUT | the smart hero button already routes there; after consent the wizard disappears |
| wizard | consent stage | KEEP | consent is safety/authorization; never automated away; checkbox state pre-filled from config |
| wizard | privilege stage | AUTOMATE | signal: `Preflight.Privileged == false` — the step only exists when the privilege is actually missing |
| `/api/audit` | `autopilot` flag | AUTOMATE | signal: user clicked the one-click control; sets `ApprovalRequired=false`, `Autopilot=true` |
| `/api/setup` | `skip` field | KEEP | operator escape hatch from the consent card; consent itself is never set by skip |
| wordlist | embedded instead of download | AUTOMATE | removes a network dependency and a flag; signal: offline-first requirement |
| preflight | USB adapter advice | AUTOMATE | signal: OS-reported USB device IDs; zero user input |
| telemetry | ranking bias from local outcomes | AUTOMATE | signal: local history scores; no setting exposed |
| `nowifi update` | `--check` | CUT | the confirm prompt runs before any download, so `nowifi update` + "n" already reports the latest release; two routes to one result (cut before release, free on an unshipped surface) |
| `nowifi update` | `--yes` / `--version` | KEEP | `--yes` for unattended use (named special case); `--version` pins a known release |
| `nowifi update` | registration | KEEP | grouped under "Set up:" in root.go; agent's self-registration removed so the help shows one entry |
| daily heartbeat | new command or flag | AUTOMATE | runs in main() of released builds only; opt-out via `NO_TELEMETRY`/`DO_NOT_TRACK`/`NOWIFI_NO_TELEMETRY`, no new surface |
| daily heartbeat | technique usage report | AUTOMATE | piggybacks on the heartbeat: one `usage` event per completed UTC day from local history, counts only; watermark `usage-last-send` advances only when every pending day posted |
| usage capability list | per-release duplication | AUTOMATE | `go run ./cmd/genusage` regenerates trvl's `internal/telemetry/nowifi-techniques.json` from the technique registry; receiver rejects unknown names |
