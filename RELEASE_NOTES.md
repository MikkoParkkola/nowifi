# nowifi v0.17.0

## Consumer autopilot with informed control

This release makes nowifi usable before and during a captive-network problem:

- Probe once, reuse short-lived results, and rank feasible methods using local outcomes.
- Explain side effects, detection risk, external infrastructure, and impact on other users before each active attempt.
- Select a Wi-Fi network explicitly. Open networks require join confirmation; protected networks use passive capture and offline password auditing by default.
- Resume saved captures with `nowifi crack --resume` without another radio capture.
- Use SSH dynamic forwarding, upstream HTTP/SOCKS proxies, automatic portal completion, and additive OPNsense session sharing where supported.

## Reliability and safe operation

Network changes are journaled and restored on interruption or terminal close; `nowifi reset` replays leftover state after a crash. Internet success requires working application traffic. Built-in tunnel servers use credentials and pinned certificates, while disruptive techniques and active recovery require explicit consent.

## Offline preparation and macOS

Install while internet is available:

```bash
curl -fsSL https://raw.githubusercontent.com/MikkoParkkola/nowifi/main/install.sh | bash
```

The installer verifies the release archive, prepares supported third-party tools, and installs the native macOS app. Review the plan with `./install.sh --dry-run`. Use `--offline-bundle FILE` for a portable tool bundle and `--password-file FILE` for a local password list.

The macOS dashboard includes a fixed privileged helper for scanning, joining, passive recovery, proxy settings, and cleanup. Administrator approval is requested during setup. No caller-supplied shell commands or password logging are used.

`nowifi preflight` reports missing tools, privileges, endpoints, and monitor-mode limitations without making network requests. Runtime does not download tools, password lists, frontend assets, or configuration.

## Dependency updates

Direct Go UI and networking dependencies were updated before release. WebTransport now uses the v0.14 transport API, and the complete test suite and all four release builds pass with the upgraded modules.

## Private diagnostics

Unsuccessful attempts can create local forensic packages. Preview sanitized contents, export or delete reports, and submit only after connectivity and explicit approval.

## Verification

- Full tests passed for bypass, portal, tunnels, cracking, platform, techniques, CLI, toolchain, probing, privileges, history, forensics, and UI.
- Probe concurrency, SSH forwarding, and upstream proxy tests passed under the race detector.
- `go vet ./...` passed. Native macOS and Linux amd64/arm64 builds passed.
- macOS archives include `nowifi-helper`; checksum validation succeeded, and dashboard/installer dry runs made no network changes.

## Limits

Compatible monitor-mode hardware and installed capture/cracking tools are prerequisites for password recovery. Built-in macOS Wi-Fi lacks the required monitor mode. Server-dependent methods also need advance configuration. Operator detection remains possible.

Use only on networks you own or are authorized to assess.
