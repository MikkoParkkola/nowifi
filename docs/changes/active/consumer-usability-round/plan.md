# Plan: consumer-usability round (target v0.18.0)

## Goal

A consumer can go from "not connected" to "connected" with minimal friction, while staying
informed before any step with consequences.

## Work items

1. Portal credential store + auto re-auth in `nowifi watch` (`internal/portalcred`, `internal/portal`,
   `internal/cli/watch.go`, new `nowifi portal login|forget`).
2. `nowifi update` command with checksum + sigstore verification (`internal/cli/update.go`).
3. Homebrew cask for `Nowifi.app` + release app artifact + README quickstart (`release.yml`, tap).
4. Guided first-run setup in the web dashboard (`internal/ui`, config-save path, `setup_done` key).
5. Curated checksum-quality wordlist: extend the embedded list from 1,000 to ~10k common passwords
   (offline-by-construction; replaces a network fetch) (`internal/crack/passwords.go`).
6. Preflight adapter advisor: USB monitor-mode adapter detection + known-good chipset guidance
   (`internal/monitor`, `internal/preflight`).
7. Telemetry aggregation loop: worker cron folds AE data into `/rankings`; opt-in client biases
   autopilot ordering (`worker/telemetry`, `internal/telemetry`, `internal/bypass`).
8. Static `bully`/`ntpescape` availability in the tool registry / offline bundle (`internal/toolchain`).
9. Usability pass: one-click "connect me" (dashboard hero + tray), `nowifi status`, menubar Long help fix.
10. (Done) Profile README listing says 47 techniques.

## Invariants

- 47 techniques = 39 portal + 8 WPA everywhere in docs.
- Raw SSIDs never persisted (SHA-256 `history.NetworkKey` digests only; crack resume exception stays).
- Passwords never serialized to the dashboard; store files 0600 with uid checks.
- Runtime makes no downloads except opt-in telemetry/update/tools.
- Any flag/help edit → `make docs`.

## Verification

Targeted package tests + `make docs` + linux lint parity (golangci-lint v2.11.4, go1.26.12) +
cross-build (linux+darwin) + browser check of the dashboard + shellcheck-ish `sh -n` + plist lint.
