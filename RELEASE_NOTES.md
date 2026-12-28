# nowifi v0.18.0

## First-run setup that finishes itself

This release shortens the distance between install and a working connection:

- The dashboard (`nowifi ui`) now runs a first-run wizard: macOS network permissions, consent, and endpoint setup in guided steps. The wizard runs only until setup is done; later visits open straight on the connect screen.
- One **Connect me** button on the dashboard: it picks a network if none is joined, or runs the consented bypass directly.
- `nowifi setup --wizard` runs the same guided setup from the terminal.
- Preflight reports USB Wi-Fi adapters and says, in plain language, whether the attached adapter supports monitor mode before you buy or borrow anything else.
- The embedded password list grew to 10,000 common passwords, so offline WPA auditing works without any download.

## Stored portal logins and unattended recovery

`nowifi portal login` verifies credentials against the live portal before storing them, and `nowifi watch` now re-authenticates captive-portal sessions automatically using the stored login for that network. Credentials are stored under `~/.nowifi/`, keyed by a one-way digest of the network. Passwords are never serialized to logs, and network names are never written to disk.

`nowifi status` answers the only question that matters when a network misbehaves: one of four states (`online`, `login_required`, `blocked`, `offline`) and the next command to run. It is read-only.

## In-place updates and Homebrew

`nowifi update` upgrades a running installation: it downloads the latest release, verifies the SHA-256 checksum and its Sigstore signature, and keeps the previous binary next to the new one. The same artifact is now installable as a Homebrew cask:

```bash
brew install --cask MikkoParkkola/tap/nowifi
```

## Daily heartbeat (default-on, separate from telemetry)

Released builds send one anonymous heartbeat per day: an install id, install date, a shared machine id, the version, and the OS/architecture. The same send reports which techniques ran and succeeded over the past completed days, as counts only. This is separate from the opt-in community telemetry; it needs no setup, and released builds suppress it entirely under `NO_TELEMETRY`, `DO_NOT_TRACK`, or `NOWIFI_NO_TELEMETRY`. Dev builds, CI runs, and unset versions never send. State lives in `~/.nowifi/heartbeat/`; deleting that directory resets the install id.

The receiver validates technique names against the set generated from this repository's technique registry, so a renamed or removed technique can never be counted.

## Menubar and fixes

The macOS menubar app now opens its help menu correctly. Portal technique handling, dashboard state handling, and several race and error paths found during this round were fixed along the way.

## Verification

- Focused test suites passed for heartbeat, history, CLI, bypass, portal, and cracking packages; the shared heartbeat receiver contract (`workers/heartbeat` in trvl) passes with 140 tests, including the 47 nowifi technique names.
- `make docs` regenerated `docs/REFERENCE.md` against current command help; docs-consistency tests pass.
- Linux and macOS builds passed on Go 1.26; lint parity (`golangci-lint` v2.11.4) is clean.

## Limits

The heartbeat and usage report never include IP, MAC, SSID, portal URL, or any personal identifier; they cannot be traced back to a network. As before, password recovery needs monitor-mode hardware and installed tools (the 4 WPA techniques), and everything here applies only to networks you own or are authorized to assess.
