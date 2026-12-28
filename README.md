# nowifi — Captive Portal Bypass & Wi-Fi Password Recovery

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![CI](https://github.com/MikkoParkkola/nowifi/actions/workflows/ci.yml/badge.svg)](https://github.com/MikkoParkkola/nowifi/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/MikkoParkkola/nowifi)](https://goreportcard.com/report/github.com/MikkoParkkola/nowifi)
[![Release](https://img.shields.io/github/v/release/MikkoParkkola/nowifi)](https://github.com/MikkoParkkola/nowifi/releases)
[![Downloads](https://img.shields.io/github/downloads/MikkoParkkola/nowifi/total)](https://github.com/MikkoParkkola/nowifi/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/MikkoParkkola/nowifi/main?filename=go.mod)](go.mod)
[![Dependencies](https://img.shields.io/librariesio/github/MikkoParkkola/nowifi)](https://libraries.io/github/MikkoParkkola/nowifi)
[![GitHub Stars](https://img.shields.io/github/stars/MikkoParkkola/nowifi?style=social)](https://github.com/MikkoParkkola/nowifi)

### No WiFi? Now WiFi.

**Author: Mikko Parkkola**

One probe. Informed choices. 47 techniques. Local changes are restored on exit.

```bash
sudo nowifi
```

<p align="center">
  <img src="docs/images/nowifi-dashboard.webp" alt="nowifi consumer dashboard with network selection, readiness checks, and informed bypass approval" width="800">
</p>

`nowifi` is an offline-prepared **captive portal bypass and Wi-Fi password recovery tool for macOS and Linux**. Use the native macOS GUI or CLI for hotel, airport, cafe, and inflight Wi-Fi. It probes once, selects feasible methods from 39 portal techniques, and explains each active attempt before asking your approval. A successful proxy is configured automatically. `Ctrl+C` restores local network changes.

For a password-protected network that you own or are authorized to assess, use `nowifi crack`. Its default is passive PMKID/handshake capture followed by offline password auditing. WPS, online guessing, active beacons, and deauthentication require `--allow-active`.

When no Wi-Fi is connected, nowifi lists nearby networks and waits for your selection. It joins a selected open network after confirmation; a protected network goes through the password-audit flow. There is no automatic strongest-SSID choice.

---

## Installation

### Prepared Installation (Recommended)

Run this while internet is available:

```bash
curl -fsSL https://raw.githubusercontent.com/MikkoParkkola/nowifi/main/install.sh | bash
```

Review the plan before anything changes. The installer downloads a checksum-verified release, prepares supported third-party tools, and installs the native macOS app. Password auditing starts with built-in candidates; `--password-file FILE` adds a local list. Use `--dry-run` to inspect the plan or `--offline-bundle FILE` to save prepared resources. Source builds use `make build`, `make macos-app`, and `nowifi tools install --all` while online.

A bare Homebrew install does not prepare offline recovery. Complete it while online:

```bash
brew trust --tap MikkoParkkola/tap   # Homebrew 6.0+
brew install MikkoParkkola/tap/nowifi
nowifi tools install --all
nowifi preflight
```

Supported platforms are Apple Silicon, Intel Macs, Linux x86_64, and Linux arm64. Missing packages, hardware limitations, and optional configuration are reported explicitly.

Preview removal with `./uninstall.sh --dry-run`. The uninstaller removes the app and managed tools, preserves user data and shared system packages, and offers administrator-approved helper removal separately.

See [RELEASE_NOTES.md](RELEASE_NOTES.md) for the current release summary and limitations.

### Pre-built Binaries (Manual)

Download the latest release for your platform from
[GitHub Releases](https://github.com/MikkoParkkola/nowifi/releases/latest)
and verify checksums against
[`checksums.sha256`](https://github.com/MikkoParkkola/nowifi/releases/latest/download/checksums.sha256).
Release assets also include CycloneDX SBOMs, Sigstore keyless signatures
(`.sigstore.json` bundles), and GitHub provenance attestations.

```bash
# macOS Apple Silicon
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/nowifi-darwin-arm64.tar.gz
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/checksums.sha256
shasum -a 256 -c checksums.sha256 --ignore-missing
tar xzf nowifi-darwin-arm64.tar.gz
sudo install -m 0755 nowifi-darwin-arm64 /usr/local/bin/nowifi
sudo install -m 0755 nowifi-helper-darwin-arm64 /usr/local/bin/nowifi-helper

# macOS Intel
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/nowifi-darwin-amd64.tar.gz
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/checksums.sha256
shasum -a 256 -c checksums.sha256 --ignore-missing
tar xzf nowifi-darwin-amd64.tar.gz
sudo install -m 0755 nowifi-darwin-amd64 /usr/local/bin/nowifi
sudo install -m 0755 nowifi-helper-darwin-amd64 /usr/local/bin/nowifi-helper

# Linux x86_64
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/nowifi-linux-amd64.tar.gz
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/checksums.sha256
sha256sum -c checksums.sha256 --ignore-missing
tar xzf nowifi-linux-amd64.tar.gz
sudo install -m 0755 nowifi-linux-amd64 /usr/local/bin/nowifi

# Linux ARM64
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/nowifi-linux-arm64.tar.gz
curl -LO https://github.com/MikkoParkkola/nowifi/releases/latest/download/checksums.sha256
sha256sum -c checksums.sha256 --ignore-missing
tar xzf nowifi-linux-arm64.tar.gz
sudo install -m 0755 nowifi-linux-arm64 /usr/local/bin/nowifi
```

### Build from Source

```bash
git clone https://github.com/MikkoParkkola/nowifi.git
cd nowifi
make build
make test-short
make ci
sudo install -m 0755 bin/nowifi /usr/local/bin/nowifi  # optional
```

Requires Go 1.26+. The macOS menubar (`nowifi menubar`) requires CGO and is
only included in native macOS source builds. Release binaries hide it.

### macOS App

```bash
make macos-app
open dist/Nowifi.app
```

The app contains nowifi, its fixed privileged helper, a native menubar launcher, and the embedded local dashboard. It supports readiness checks, Wi-Fi selection, passive recovery, per-method approval, private reports, and network reset. This target creates an unsigned development bundle; it does not download a frontend or require Xcode.

On macOS, choose **Set up macOS network permissions** in the dashboard, or run `sudo nowifi privilege install` while online. macOS requests administrator approval. The helper exposes only scanning, joining, passive recovery, proxy settings, and cleanup; it does not execute caller-supplied shell commands. Remove it with `sudo nowifi privilege uninstall`.

---

## Quick Start

```bash
# First-run readiness and optional guided setup
nowifi setup --wizard

# Probe once, review side effects, then approve each active attempt.
sudo nowifi

# Optional guided setup for SSH, an upstream proxy, consent, or a wordlist.
nowifi setup --wizard

# Local readiness check (no network requests)
nowifi preflight

# Read-only assessment (no changes to network)
nowifi diagnose

# Check the connection, confirm, bypass, and stay connected until you stop.
sudo nowifi

# Capture a forensic package when an environment can't be bypassed (read-only)
nowifi forensics

# Passive capture and offline WPA auditing; joins after recovery by default.
sudo nowifi crack

# Resume offline auditing without another radio capture.
sudo nowifi crack --resume

# Explicitly permit active radio operations and online techniques.
sudo nowifi crack --allow-active

# Check system health
nowifi doctor
```

`sudo nowifi` checks for working internet, probes once, and selects feasible techniques. Before an active attempt it shows the purpose, detection risk, external infrastructure, and possible effect on other users. Disruptive methods require `--allow-disruption`; `--approve-all` explicitly pre-approves unattended attempts. Successful access is maintained until `Ctrl+C`, and the exit summary lists restored state.

On Linux there is no system-wide proxy. When a technique provides a local SOCKS5 proxy, nowifi prints the address to use, for example `export ALL_PROXY=socks5h://127.0.0.1:1080`.

---

## Key Features

- **Session persistence** — maintains an approved connection until `Ctrl+C`. Reconnection follows the saved safety and approval policy.
- **Stealth-first defaults** — passive discovery precedes active attempts. Online guessing, deauthentication, default credentials, and disruptive cloning are opt-in. Detection risk is disclosed before attempts.
- **Inflight WiFi intelligence** — profiles for 7 major providers covering 40+ airlines guide technique ordering, with high-latency awareness.
- **Tunnel servers you control** — `nowifi server create` sets up an endpoint and saves it to your configuration. A local server is used only with consent.
- **Prepared offline runtime** — installation downloads supported tools and password resources while online. Captive operation never downloads tools, wordlists, or configuration.
- **Local readiness and efficient probing** — preflight finds missing hardware and tools; bounded probes reuse short-lived cached results, while successful local outcomes improve recommendations.
- **Private failure forensics** — preview, export, or delete sanitized local reports; submission waits for connectivity and explicit approval.
- **Journaled clean restore** — network changes are recorded before execution. `Ctrl+C`, termination, or closing the terminal restores the original MAC, proxy, routes, TTL, firewall rules, and tunnel processes. After a crash, `sudo nowifi reset` replays the journal.

---

## Common Commands and Examples

The full list of commands and flags is in [`docs/REFERENCE.md`](docs/REFERENCE.md).

| Command | What it does |
|---------|-------------|
| `sudo nowifi` | Check the connection, ask for confirmation, bypass, maintain access, restore on exit |
| `nowifi -p` | Same read-only check as `nowifi diagnose` |
| `nowifi --dry-run` | Same read-only check as `nowifi diagnose` |
| `sudo nowifi --auto` | Confirm in advance and skip the prompt |
| `sudo nowifi --allow-affects-others` | Also run techniques that affect other devices or the network operator |
| `sudo nowifi --plain` | Plain text output (`--quiet` and `--verbose` are also available) |
| `sudo nowifi --fast` | Skip stealth timing (faster but more detectable) |
| `sudo nowifi -t URL` | Use a specific chisel tunnel server |
| `sudo nowifi --http3-server https://vps:443` | HTTP/3-ALPN tunnel to nowifi server (#22) |
| `sudo nowifi --doq-server 1.1.1.1:853` | Override default DoQ resolver (#21) |
| `sudo nowifi --ech-server https://... --ech-config-list <b64>` | TLS 1.3 ECH domain fronting (#24) |
| `sudo nowifi --masque-server https://proxy:443` | MASQUE tunnel via HTTP/3 Extended CONNECT (#27) |
| `sudo nowifi --wt-server https://proxy:443/wt` | WebTransport tunnel over HTTP/3 (#28) |
| `sudo nowifi --h2-proxy https://proxy:443` | HTTP/2 CONNECT tunnel (gRPC-style) (#29) |
| `sudo nowifi --sse-server https://relay.example.com` | SSE streaming tunnel (#30) |
| `sudo nowifi --grpc-server https://proxy:443` | gRPC bidi streaming tunnel (#31) |
| `sudo nowifi --connectip-server https://proxy:443` | CONNECT-IP full IP tunnel (#32) |
| `sudo nowifi -i en1` | Use a different WiFi interface (default: saved or detected) |
| `nowifi recon -o klm.json` | Passive network fingerprint for contributing provider profiles |
| `nowifi diagnose` | Read-only security assessment (no changes to network) |
| `nowifi diagnose --json -o report.json` | Save diagnosis as JSON file |
| `nowifi diagnose --fast` | Skip probe delays |
| `nowifi --dry-run --json` | Print the read-only check as JSON |
| `nowifi forensics` | Capture a portable forensic package of which channels survive enforcement (read-only, no sudo, local-only `holes-<ts>.{txt,json}`) |
| `nowifi forensics --json` | Print the forensic package as JSON |
| `nowifi forensics --baseline` | Capture a full-access baseline to diff against later under enforcement |
| `nowifi report` | Review and submit queued reports from networks nowifi couldn't bypass (consent-gated GitHub issue, MACs redacted) |
| `nowifi crack` | Passive capture and offline WPA auditing; active techniques require `--allow-active` |
| `nowifi preflight` | Check offline readiness without network requests |
| `nowifi privilege install` | Install the fixed macOS helper with administrator approval |
| `nowifi report --list` | List pending local forensic reports |
| `nowifi report preview <id>` | Preview sanitized reports; `export` and `delete` manage local copies |
| `nowifi crack --resume` | Continue offline auditing from a preserved capture |
| `nowifi setup --wizard` | Guided endpoint, consent, and wordlist setup |
| `nowifi crack --scan-only` | Scan for WiFi networks without attacking |
| `nowifi scan` | Scan nearby WiFi networks with signal/security info (`--json` for JSON) |
| `sudo nowifi watch` | Maintain access -- auto-reconnect on session expiry (`--auto-login` for portal login) |
| `nowifi history` | Show past sessions (`history show latest`, `history clear`, `--json`) |
| `nowifi tools` | Show which optional external tools are installed |
| `nowifi tools -d` | Checksum-verified auto-download of missing tools (chisel, hysteria, cloudflared) |
| `nowifi server create` | Create a tunnel server (CF Worker or VPS) |
| `nowifi server list` | List active tunnel servers |
| `nowifi server rotate-token` | Redeploy the managed Worker with a fresh `nowifi_token` |
| `nowifi server destroy` | Destroy a tunnel server |
| `nowifi server info` | Show which techniques need a server |
| `nowifi server flags` | List the server options accepted by `nowifi` |
| `nowifi techniques` | List portal techniques and what each one needs |
| `nowifi config list` | Show saved defaults such as tunnel endpoints and interface |
| `sudo nowifi server listen` | Run the HTTP/3-ALPN tunnel server (peer for `--http3-server`) |
| `nowifi ecosystem` | Show complementary tools (bettercap, wifiphisher, etc.) |
| `nowifi setup` | Interactive first-time setup wizard |
| `nowifi doctor` | System health check, split into required and optional checks |
| `nowifi doctor --json` | Machine-readable health check output |
| `nowifi ui` | Launch the read-only web dashboard |
| `nowifi menubar` | Launch the macOS menubar app (native macOS source builds only) |
| `nowifi score` | Grade nearby WiFi networks (A-F) |
| `sudo nowifi reset` | Emergency network reset after crash/kill |

---

## 47 Techniques

### Portal Bypass (39 techniques)

These apply when you're connected to WiFi but stuck behind a captive portal login page.

- **Needs a server:** 21 techniques need an external endpoint. See `nowifi server info`.
- **Finding only:** #1, #5, #11, #12, #13, #17, #19, #20, #21, and #26 report a condition and do not carry your traffic.
- **Opt-in:** #6, #7, #12, and #13 affect other devices or the network operator and run only with `--allow-affects-others`.

A technique counts as successful only when internet traffic works through the path your applications use.

| # | Technique | How it works | Severity | Notes |
|---|-----------|-------------|----------|-------|
| 1 | **IPv6 bypass** | Portal only filters IPv4; IPv6 passes unfiltered | Critical | finding only |
| 2 | **HTTPS/WS tunnel** | Chisel WebSocket tunnel through HTTPS to your server | Critical | needs server |
| 3 | **CNA User-Agent spoof** | Portal auto-approves Apple CNA/Wispr User-Agent requests | High | - |
| 4 | **JS-only bypass** | Portal enforces auth only in JavaScript, not server-side | High | - |
| 5 | **HTTP CONNECT abuse** | Tunnel through the portal's transparent proxy via CONNECT | High | finding only |
| 6 | **MAC clone (idle)** | Clone an inactive authenticated device's MAC address | Critical | opt-in |
| 7 | **MAC clone (any)** | Clone any authenticated device's MAC from ARP table | Critical | opt-in |
| 8 | **DNS tunnel** | IP-over-DNS via iodine (50-500 Kbps) | High | needs server |
| 9 | **ICMP tunnel** | IP-over-ping via hans (100-300 Kbps) | High | needs server |
| 10 | **VPN on port 53** | WireGuard/OpenVPN on DNS port, usually allowed | High | needs server |
| 11 | **Whitelist domain** | Tunnel via whitelisted CDN domain | Medium | finding only, needs server |
| 12 | **Session cookie replay** | Sniff and replay portal auth cookies (HTTP portals) | High | finding only, opt-in |
| 13 | **Portal default creds** | Try default admin passwords on portal management | Critical | finding only, opt-in |
| 14 | **MAC rotate** | Fresh random MAC for new session/quota/time limit | High | - |
| 15 | **DHCP rotate** | New IP via DHCP release/renew cycle | Medium | - |
| 16 | **QUIC tunnel** | Hysteria2 over UDP/443 (looks like HTTP/3 to DPI) | Critical | needs server |
| 17 | **CF Workers proxy** | Serverless proxy via Cloudflare Workers (no server needed) | Critical | finding only, needs server |
| 18 | **NTP tunnel** | Data encoded in NTP extension fields on UDP/123 | High | needs server |
| 19 | **DoH tunnel** | DNS-over-HTTPS to Cloudflare/Google (whitelisted endpoints) | High | finding only, needs server |
| 20 | **CAPPORT extend** | RFC 8908 captive-portal API — surfaces session state and user-portal URL | Medium | finding only |
| 21 | **DoQ tunnel** | DNS-over-QUIC (RFC 9250) to public resolver, bypasses DNS interception | High | finding only, needs server |
| 22 | **HTTP/3 tunnel** | Pure-Go QUIC tunnel with ALPN `h3` on UDP/443, SOCKS5 wrapper | Critical | needs server |
| 23 | **DHCP Option 121 route** | CVE-2024-3661 "TunnelVision" — honor DHCP-advertised static routes that bypass the portal's filter chain (serverless) | High | - |
| 24 | **ECH domain fronting** | TLS 1.3 Encrypted Client Hello (RFC 9147) cloaks the real SNI behind a CDN cover name | Critical | needs server |
| 25 | **WG-over-WebSocket** | WireGuard/tunnel payloads in WS binary frames on TCP/443 (looks like Teams/Zoom) | Critical | needs server |
| 26 | **Secondary interface** | Use cellular/USB-Ethernet/Bluetooth-PAN to exit the carrier, bypassing portal entirely (serverless) | Critical | finding only |
| 27 | **MASQUE tunnel** | HTTP/3 Extended CONNECT (RFC 9220/9298) — identical to Apple Private Relay/Cloudflare WARP | Critical | needs server |
| 28 | **WebTransport tunnel** | RFC 9220 WebTransport over HTTP/3 — looks like Google Meet/Zoom to DPI | Critical | needs server |
| 29 | **HTTP/2 CONNECT tunnel** | HTTP/2 binary-framed CONNECT — looks like gRPC/Cloud API to DPI | Critical | needs server |
| 30 | **SSE streaming tunnel** | Server-Sent Events downlink + HTTP POST uplink — looks like a news feed | High | needs server |
| 31 | **gRPC bidi streaming tunnel** | HTTP/2 + application/grpc framing — looks like Kubernetes/microservice API traffic | High | needs server |
| 32 | **CONNECT-IP tunnel** | RFC 9484 full IP tunnel via QUIC datagrams — identical to Apple Private Relay | Critical | needs server |
| 33 | **Cloudflare WARP tunnel** | Zero-config — auto-registers free WARP device, tunnels via HTTP/2 CONNECT | Critical | - |
| 34 | **Portal self-relay** | Zero-config — tunnels through portal-whitelisted domains (Stripe, Google, Apple) via HTTP/2 CONNECT | Critical | - |
| 35 | **TURN relay** | Zero-config — relays through public WebRTC TURN servers on TCP/443 | High | - |
| 36 | **Automatic portal completion** | Consent-gated free terms/trial completion with fresh tokens; stops at payment, OTP, CAPTCHA, SSO, or unknown fields | High | - |
| 37 | **Additive session share** | Linux OPNsense roaming module adds your unique IP without cloning the victim IP; shared accounting/quota | Critical | - |
| 38 | **SSH dynamic forwarding** | Pure-Go SSH `direct-tcpip` to local SOCKS5 using keys/agent and strict `known_hosts` verification | Critical | needs server |
| 39 | **Upstream proxy chaining** | Pure-Go HTTP CONNECT, verified HTTPS CONNECT, and SOCKS5 forwarding with optional authentication | Critical | needs server |

### When nowifi can't bypass — the self-improving loop

If every technique fails, nowifi captures a short **forensic package** (which egress channels survived enforcement, the portal's control-plane surface, the ranked candidate techniques) and **queues it locally** — because a failed bypass means you're offline and can't file anything yet.

The next time you run nowifi **with working internet** (or `nowifi watch` reconnects), it shows the full report and asks:

```
Submit this report to github.com/MikkoParkkola/nowifi? [y/N]
```

On `y`, it files a GitHub issue with your authenticated `gh` CLI. Nothing is ever uploaded without that explicit consent. The network name is left out, and your MAC plus nearby device MACs are redacted to vendor IDs first. A declined report is not offered again. Disable with `nowifi config set report_failures false`.

### Anonymous Telemetry (opt-in, zero-cost)

nowifi can send anonymous data about which bypass techniques succeed on which captive portals. Purpose: security research + improved technique ordering in future releases.

```bash
nowifi telemetry enable    # opt in
nowifi telemetry status    # show state
nowifi telemetry disable   # opt out
```

**Collected**: technique ID, success, provider, duration, version, country, OS/architecture (e.g. `darwin/arm64`)
**NEVER collected**: IP, MAC, SSID, portal URL, DNS names, or any personal identifier

Data goes to a single Cloudflare Worker running on the free tier (100K events/day). Source: [worker/telemetry/](worker/telemetry/).

### WPA Cracking (4 techniques)

These assess the WiFi password of a network you own. A target SSID and confirmation are required, external tools are needed, and nowifi does not enable monitor mode itself. The stages run in order, and slower fallback steps only run if the earlier capture and smart-crack stages fail.

| # | Technique | How it works |
|---|-----------|-------------|
| C1 | **PMKID capture** | Extract PMKID from AP's first message -- no clients needed (~60% of APs) |
| C2 | **WPS Pixie-Dust** | Exploit weak RNG in WPS (~30% of WPS-enabled APs, 5-30s) |
| C3 | **Handshake capture + hashcat** | Deauth a client, capture 4-way handshake, GPU crack |
| C4 | **WPS PIN brute force** | Brute force 11,000 PIN combinations (2-10 hours, last resort) |

### Smart Cracking (4 additional strategies)

| # | Technique | How it works |
|---|-----------|-------------|
| C5 | **Smart common passwords** | Top 1000 WiFi passwords (embedded, no wordlist needed) |
| C6 | **Numeric mask attack** | 8-digit patterns common in ISP-issued routers |
| C7 | **Word+number rules** | Hashcat rules combining dictionary words with numbers |
| C8 | **Online brute force** | wpa_supplicant PSK attempts (no monitor mode needed) |

The smart-crack pipeline also runs dictionary, smart-brute, and (opt-in) full-brute stages between rules and online brute force, in increasing cost order.

---

## External Tools

nowifi works out of the box for many techniques. External tools are optional and unlock tunnel and cracking capabilities. Download them while you are online.

```bash
# Check what's installed
nowifi tools

# Checksum-verified auto-download of supported tools
nowifi tools -d
```

| Tool | Unlocks | Install |
|------|---------|---------|
| chisel | HTTPS/WS tunnel (#2) | `nowifi tools -d` |
| hysteria | QUIC tunnel (#16) | `nowifi tools -d` |
| cloudflared | DoH tunnel (#19) | `nowifi tools -d` |
| iodine | DNS tunnel (#8) | `brew install iodine` |
| hans | ICMP tunnel (#9) | `brew install hans` |
| hashcat | WPA cracking (GPU) | `brew install hashcat` |
| aircrack-ng | WPA cracking (CPU) | `brew install aircrack-ng` |
| hcxdumptool | PMKID/handshake capture | `brew install hcxdumptool` |
| hcxpcapngtool | Convert captures for hashcat | `brew install hcxtools` |
| reaver | WPS Pixie-Dust/PIN attacks | `brew install reaver` |

### Antivirus false positives (chisel, hysteria, cloudflared)

These tools are legitimate FOSS tunneling utilities, but several antivirus engines classify them as **HackTool / PUA** (potentially unwanted application) — not a virus, not a trojan, but a dual-use tool also seen in real attack chains (CISA AA22-216A, AA23-129A flagged chisel use by ransomware groups).

What you may see:

| Engine | Verdict | Severity |
|---|---|---|
| Microsoft Defender | `HackTool:Win64/Chisel`, `HackTool:Linux/Chisel` | informational |
| ESET | `Linux/Chisel.A` (potentially unsafe application) | low |
| Sophos | `HackTool/Chisel-A` | low |
| Kaspersky | `not-a-virus:RemoteAdmin.*` | informational |
| VirusTotal | 15-25 / 70 detections, all "HackTool / PUA" category | — |

**Verification you have the real binaries:**

```bash
# nowifi auto-downloads from official release pages and verifies SHA-256.
# To re-check manually:
shasum -a 256 ~/.nowifi/bin/chisel       # compare to github.com/jpillora/chisel/releases
shasum -a 256 ~/.nowifi/bin/hysteria     # compare to github.com/apernet/hysteria/releases
shasum -a 256 ~/.nowifi/bin/cloudflared  # compare to github.com/cloudflare/cloudflared/releases
```

**If your antivirus quarantines a tool:**

1. Confirm the binary path is under `~/.nowifi/bin/` (auto-downloaded, SHA-verified) — not a random location.
2. Whitelist by SHA-256 in your AV (preferred, narrow exception). Generic path-whitelisting `~/.nowifi/bin/*` is also acceptable.
3. If the SHA-256 does **not** match the upstream release, do **not** whitelist — re-run `nowifi tools -d` to re-download, or report a supply-chain concern in [SECURITY.md](SECURITY.md).

These tools are not malware. They are the same binaries used by network engineers, pentesters, and remote-access tooling worldwide. Treat the AV verdict as informational, not a stop-the-line signal.

---

## Tunnel Server Setup

Some techniques work without a server (CNA spoof, MAC rotate, etc.). Tunnel-based bypasses need a server you control outside the portal's network.

### Quickest: Cloudflare Workers (Free)

```bash
nowifi server create
# Deploys a free authenticated Cloudflare Worker proxy (100K req/day)
```

The generated Worker URL includes a `nowifi_token` query parameter. Keep that
full URL in your nowifi config; tokenless Worker URLs are rejected to avoid
leaving an open public proxy on your Cloudflare account.

nowifi currently uses this Worker only to report a finding (#17). For working
traffic, use a VPS or a self-hosted server.

### VPS (DigitalOcean / Hetzner)

```bash
nowifi server create -p digitalocean --token do_xxx_token
# Creates $0.007/hr droplet with authenticated chisel, plus iodine and hans
```

The VPS gets its own credential and pinned certificate, and the connection
details are saved to your configuration. `--ttl 24h` stops the chisel services
after 24 hours, but the VPS keeps running until you destroy it.

### Your Own Server

```bash
# On your server:
AUTH=user:long-random-password chisel server --socks5 --port 443

# On your laptop (behind portal):
sudo nowifi -t https://user:long-random-password@your-server.example.com
```

### HTTP/3-ALPN Tunnel Server (#22, pure-Go, no external binary)

```bash
# On your server (once):
sudo nowifi server listen --addr 0.0.0.0:443 --hostname tunnel.example.com
# Creates a credential and a self-signed cert (or pass --cert/--key for Let's Encrypt).

# On your laptop, run the two commands the server prints:
nowifi config set tunnel_token <token>
nowifi config set tunnel_cert_pin <sha256>
sudo nowifi --http3-server https://tunnel.example.com:443
```

Every built-in server mode requires the credential and refuses to forward to private or local addresses unless `--allow-private-targets` is set. The server speaks QUIC with ALPN `h3` on UDP/443. From a middlebox's point of view the traffic is indistinguishable from a browser HTTP/3 session, so it passes TCP-only DPI and most captive-portal filters.

### DoH/DoQ (no server needed)

Technique #21 (DoQ) connects to a public resolver (default `dns.adguard.com:853`), so no infrastructure is required. Same for #19 (DoH — Cloudflare/Google). Both report findings only.

---

## Recipes

Hands-on guides for specific scenarios:

- [VPN over Cloudflare Quick Tunnel](docs/recipes/vpn-over-quick-tunnel.md) — carry a VPN through a TCP-only captive portal using zero-config UDP (`nowifi server create -p cloudflare-quick --udp`), plus four alternative strategies (chisel-legacy, OpenVPN TCP, wstunnel, Tailscale/ZeroTier).

See [`CHANGELOG.md`](CHANGELOG.md) for the full release history.
Security-sensitive changes should also use the
[`SECURITY.md`](SECURITY.md) policy and
[`docs/SECURITY-REGRESSION-CHECKLIST.md`](docs/SECURITY-REGRESSION-CHECKLIST.md).

---

## Architecture (Go)

```
cmd/nowifi/main.go         Entry point
internal/
  cli/                     Cobra commands (audit, diagnose, crack, tools, ...)
  detect/                  Portal detection: canary URLs, DNS hijack, vendor fingerprinting
  probe/                   Leak enumeration: DNS, ICMP, IPv6, HTTPS, QUIC, NTP, DoH, ports
  bypass/                  39 portal techniques, feasibility-filtered and risk-ranked
  techniques/              Technique registry, safety, and risk labels
  forensics/, failreport/  Forensic capture and private queued failure reports
  telemetry/               Opt-in anonymous telemetry
  crack/                   WPA cracking: PMKID, handshake, hashcat, WPS, smart crack
  tunnel/                  Tunnel management: chisel, iodine, hans, hysteria
  platform/                OS abstraction: macOS (darwin.go) / Linux (linux.go)
  report/                  Terminal, markdown, and JSON report generation
  toolchain/               External tool discovery, auto-download, version management
  server/                  Cloudflare Workers + VPS provisioning (DO, Hetzner)
  config/                  Persistent config (~/.nowifi/config.json)
  capture/                 Audit trail storage (~/.nowifi/captures/)
  guard/                   State restoration on exit (MAC, proxy, routes, TTL, firewall)
  discover/                WiFi network scanning
  portal/                  Auto-login to known portal types
  inflight/                Airline portal intelligence: 7 provider profiles, 40+ airlines
  score/                   WiFi network scoring (A-F grade)
  ui/                      Web dashboard + menubar app
```

---

## Responsible Use

This tool is for **authorized security assessments** of captive portal implementations.

- **Only test networks you own or have explicit written authorization to test.** Unauthorized access to computer networks is illegal in most jurisdictions (e.g., CFAA in the US, Computer Misuse Act in the UK, Rikoslaki 38:8 in Finland).
- **Active radio operations** — deauthentication, WPS attempts, and online guessing are disabled by default because they can affect third parties, trigger lockouts, and create regulatory obligations even on a network you own. Enable them deliberately with `--allow-active`.
- **MAC cloning** another device's address can collide with its authenticated session or disconnect it. Use it in a controlled lab or with explicit consent.
- **Session cookie replay** — capturing another user's network traffic may violate wiretapping laws, so use passive capture only where you have authorization.

The authors accept no liability for misuse. This tool is published for defensive research, security assessment, and education.

---

## More Tools

| Tool | What it does |
|------|-------------|
| [trvl](https://github.com/MikkoParkkola/trvl) | AI travel agent — flights, hotels, ferries, 33 MCP tools |
| [axterminator](https://github.com/MikkoParkkola/axterminator) | macOS GUI automation — 30 MCP tools, audio/camera capture |
| [mcp-gateway](https://github.com/MikkoParkkola/mcp-gateway) | Universal MCP gateway — single-port multiplexing |
| [nab](https://github.com/MikkoParkkola/nab) | Token-optimized HTTP client for LLMs |

All tools: `brew tap MikkoParkkola/tap && brew install trvl axterminator mcp-gateway nab nowifi`

## License

[AGPL-3.0](LICENSE) -- Copyright (C) 2026 Mikko Parkkola
