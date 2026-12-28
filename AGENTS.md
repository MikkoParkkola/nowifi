# nowifi -- Setup for AI Assistants

> `nowifi` is a standalone CLI tool, NOT an MCP server. There are no MCP tools to register.

## What To Do

You are setting up `nowifi` -- a captive portal bypass and Wi-Fi recovery tool. One probe, 47 techniques, informed approval before active attempts, and restoration of local network changes on exit.

### Step 1: Install

```bash
brew trust --tap MikkoParkkola/tap   # Homebrew 6.0+
brew install MikkoParkkola/tap/nowifi
```

Pre-built binary, no toolchain needed. If Homebrew is not available:

```bash
# macOS Apple Silicon
curl -L https://github.com/MikkoParkkola/nowifi/releases/latest/download/nowifi-darwin-arm64.tar.gz | tar xz
sudo install -m 0755 nowifi-darwin-arm64 /usr/local/bin/nowifi
```

### Step 2: Run

```bash
# First run: choose an interface and prepare optional tools
nowifi setup

# Read-only assessment (no changes to network)
nowifi diagnose

# Check the connection, confirm, bypass, maintain, restore on exit
sudo nowifi

# Check what optional external tools are installed
nowifi tools
```

That is it. `nowifi` checks for working internet, probes once, selects feasible techniques, and explains side effects before active attempts. It stops on verified traffic, maintains the approved connection until `Ctrl+C`, and restores local network changes on exit.

---

## Commands

| Command | What it does |
|---------|-------------|
| `nowifi setup` | First-run wizard that saves your answers |
| `sudo nowifi` | Check the connection, ask for confirmation, bypass, maintain, restore on exit |
| `sudo nowifi --auto` | Confirm in advance for non-interactive use |
| `sudo nowifi --allow-affects-others` | Also run techniques that affect other devices or the network operator |
| `sudo nowifi --plain` | Plain text output; `--quiet` and `--verbose` are also available |
| `nowifi -p` / `nowifi --dry-run` | Same read-only check as `nowifi diagnose` |
| `sudo nowifi --fast` | Skip stealth timing (faster but more detectable) |
| `sudo nowifi -t URL` | Use a specific chisel tunnel server |
| `sudo nowifi --masque-server URL` | MASQUE tunnel via HTTP/3 Extended CONNECT |
| `sudo nowifi --grpc-server URL` | gRPC bidi streaming tunnel |
| `sudo nowifi --connectip-server URL` | CONNECT-IP full IP tunnel (TUN device) |
| `nowifi diagnose` | Read-only security assessment |
| `nowifi diagnose --json` | Assessment as JSON |
| `nowifi diagnose --fast` | Skip probe delays |
| `nowifi forensics` | Capture a portable forensic package of which egress channels survive enforcement (read-only, no sudo, local-only) |
| `nowifi report` | Review/submit queued reports from environments nowifi could not bypass (consent-gated GitHub issue) |
| `sudo nowifi crack --target SSID` | WPA/WPA2 password assessment of a named network (8 techniques) |
| `nowifi scan` | Scan nearby WiFi networks |
| `sudo nowifi watch` | Maintain access -- auto-reconnect on session expiry |
| `nowifi score` | Grade nearby networks A-F |
| `nowifi tools` | Show optional external tools |
| `nowifi tools -d` | Auto-download missing tools (chisel, hysteria, cloudflared) |
| `nowifi server listen` | Run an authenticated tunnel server (modes: quic/h3/h2/sse/grpc/connectip/all) |
| `nowifi server flags` | List the server options accepted by `nowifi` |
| `nowifi techniques` | List portal techniques and what each one needs |
| `nowifi history` | Show past sessions (`history show latest`, `history clear`) |
| `nowifi doctor` | System health check, split into required and optional checks |
| `nowifi ui` | Launch the read-only web dashboard |
| `sudo nowifi reset` | Emergency network reset after crash |

## 47 Techniques

**Portal Bypass (39)**: IPv6 bypass, HTTPS/WS tunnel, CNA User-Agent spoof, JS-only bypass, HTTP CONNECT abuse, MAC clone (idle), MAC clone (any), DNS tunnel, ICMP tunnel, VPN on port 53, whitelist domain, session cookie replay, portal default creds, MAC rotate, DHCP rotate, QUIC tunnel, CF Workers proxy, NTP tunnel, DoH tunnel, CAPPORT session extend, DoQ tunnel, HTTP/3 tunnel, DHCP route bypass, ECH domain fronting, WireGuard-over-WebSocket, secondary interface bypass, MASQUE tunnel, WebTransport tunnel, HTTP/2 CONNECT tunnel, SSE streaming tunnel, gRPC bidi streaming tunnel, CONNECT-IP tunnel, Cloudflare WARP tunnel, portal self-relay, TURN relay, automatic portal completion, additive session sharing, SSH dynamic forwarding, and upstream proxy chaining.

**WPA Cracking (4)**: PMKID capture, WPS Pixie-Dust, handshake capture + hashcat, WPS PIN brute force.

**Smart Cracking (4)**: Common passwords, numeric mask, word+number rules, online brute force.

Techniques run in order of power. The tool stops on the first success. 19 portal techniques need a server, 10 only report findings, and 4 that affect others are opt-in. Run `nowifi techniques` for details.

## Server Modes

`nowifi server listen --mode <mode>` runs a tunnel server:

| Mode | Protocol | Looks like |
|------|----------|------------|
| `quic` | Raw QUIC bidi streams | Generic QUIC |
| `h3` | MASQUE + WebTransport | Google Meet / Apple Private Relay |
| `h2` | HTTP/2 CONNECT proxy | gRPC / Cloud API |
| `sse` | Server-Sent Events relay | News feed / chat stream |
| `grpc` | gRPC bidi streaming | Kubernetes API / microservices |
| `connectip` | CONNECT-IP (RFC 9484) | Apple Private Relay / iCloud+ |
| `all` | HTTP/2, SSE, and gRPC on one port | HTTPS API |

On startup the server prints `nowifi config set tunnel_token ...` and `nowifi config set tunnel_cert_pin ...`. Run those on the client. Servers refuse private and local targets unless `--allow-private-targets` is set.

## Optional External Tools

Many techniques work out of the box. Tunnel and cracking techniques need external tools:

| Tool | Unlocks | Install |
|------|---------|---------|
| chisel | HTTPS/WS tunnel | `nowifi tools -d` |
| hysteria | QUIC tunnel | `nowifi tools -d` |
| cloudflared | DoH tunnel | `nowifi tools -d` |
| iodine | DNS tunnel | `brew install iodine` |
| hashcat | WPA cracking (GPU) | `brew install hashcat` |
| aircrack-ng | WPA cracking (CPU) | `brew install aircrack-ng` |

## Important Notes

- Requires `sudo` for bypass, watch, crack, and reset commands (network changes need root).
- `Ctrl+C`, termination, and closing the terminal restore the original MAC, proxy, routes, TTL, and firewall rules. After a crash, run `sudo nowifi reset`.
- On Linux, point applications at the SOCKS5 address nowifi prints.
- Failed commands exit with a non-zero status.
- Inflight WiFi profiles for 7 providers (Panasonic, Gogo, Viasat, etc.) covering 40+ airlines.
- This is for authorized security assessments only.

## Source

- GitHub: https://github.com/MikkoParkkola/nowifi
- License: AGPL-3.0
