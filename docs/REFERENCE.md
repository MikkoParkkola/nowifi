# nowifi reference

Generated from the command tree and the technique registry. Run `make docs` after changing either.

## Commands

### `nowifi`

No WiFi? Now WiFi.

- `--accept-terms`: Allow automatic acceptance of network terms after a first-run acknowledgement
- `--allow-affects-others`: Alias for --allow-disruption
- `--allow-disruption`: Allow methods that may interrupt other clients or trigger active defenses (includes --allow-affects-others)
- `--approve-all`: Pre-approve all selected active attempts after displaying their side effects
- `--auto-register`: Allow automatic registration on free portals without verification
- `--dry-run`: Read-only diagnosis listing feasible techniques (same as nowifi diagnose)
- `--fast`: Skip stealth delays
- `--json`: Print the --probe-only or --dry-run report as JSON
- `--plain`: Use plain text output without color or the full-screen view
- `--stealth`: Randomized probe timing (default)
- `-V, --verbose`: Print detailed progress
- `-i, --interface`: Network interface (default: saved or detected Wi-Fi interface)
- `-p, --probe-only`: Read-only diagnosis (same as nowifi diagnose)
- `-q, --quiet`: Print only the outcome
- `-t, --tunnel-server`: Chisel tunnel endpoint URL
- `-y, --auto`: Automatically select feasible bypasses after probing (default; use --auto=false to choose interactively)

### `nowifi config`

View and edit saved nowifi defaults

- `--show-secrets`: Show token-bearing values without redaction

### `nowifi config get <key>`

Print one config value

### `nowifi config list`

List saved config values

### `nowifi config path`

Print the config file path

### `nowifi config set <key> <value>`

Set one config value

### `nowifi config unset <key>`

Unset one config value

### `nowifi crack`

Crack WPA/WPA2 passwords

- `--allow-active`: Allow WPS, online guessing, active beacons, and deauthentication
- `--no-connect`: Do not join the network after recovering its password
- `--resume`: Resume offline auditing from a preserved capture without new radio capture
- `--scan-only`: Only scan for targets, don't crack
- `--timeout`: Max time for capture phase (seconds)
- `-t, --target`: Target SSID (empty = scan and ask you to select)
- `-w, --wordlist`: Path to wordlist file
- `-y, --yes`: Confirm in advance that you are authorized to test the target and skip the approval prompt

### `nowifi diagnose`

Read-only network security assessment

- `--fast`: Skip probe delays
- `--json`: Print the report as JSON
- `-f, --format`: Output format: terminal, json, markdown
- `-o, --output`: Write report to file (default: stdout)

### `nowifi doctor`

Check system health and diagnose common issues

- `--json`: Output machine-readable JSON

### `nowifi ecosystem`

Show complementary tools for deeper WiFi assessment

### `nowifi forensics`

Capture a portable, read-only diagnostic package (offline analysis)

- `--baseline-file`: Path to a prior baseline file; include a section-10 diff (open in both = reliable holes)
- `--baseline`: Capture-at-full-access mode: also write a baseline-<ts>.txt for later diff
- `--json`: Print the JSON package to stdout (or save it with --output)
- `--nmap`: Run the slow nmap gateway service sweep (section 8b; needs nmap installed)
- `--portal-base`: Override the pax-api base URL (derived from detected portal otherwise)
- `--timeout`: Hard total time cap in seconds for live collection
- `-f, --format`: Output format: both, json, txt
- `-o, --output`: Output directory for the package (default: current directory)

### `nowifi history`

Show past sessions

- `--json`: Print history as JSON

### `nowifi history clear`

Delete all saved sessions

- `-y, --yes`: Delete without asking

### `nowifi history show <id|latest>`

Show the details of one session

- `--json`: Print the session as JSON

### `nowifi menubar`

Launch the macOS menubar app with the web dashboard (native macOS source builds only).

- `--port`: Dashboard listen port

### `nowifi portal`

Save or forget portal credentials for automatic re-login

### `nowifi portal forget`

Remove stored portal credentials

### `nowifi portal list`

Show which networks have stored portal credentials

### `nowifi portal login`

Verify and store the login for the current captive portal

### `nowifi preflight`

Check offline readiness without contacting the network

- `--json`: Emit the local readiness report as JSON

### `nowifi privilege`

Manage the narrowly scoped macOS privileged helper

### `nowifi privilege install`

Install the root-owned launchd helper

- `--yes`: Proceed after displaying all side effects

### `nowifi privilege status`

Show privileged helper installation status

### `nowifi privilege uninstall`

Remove the launchd helper and restore saved proxy settings

- `--yes`: Proceed after displaying all side effects

### `nowifi privilege`

Manage the narrowly scoped macOS privileged helper

### `nowifi privilege install`

Install the root-owned launchd helper

- `--yes`: Proceed after displaying all side effects

### `nowifi privilege status`

Show privileged helper installation status

### `nowifi privilege uninstall`

Remove the launchd helper and restore saved proxy settings

- `--yes`: Proceed after displaying all side effects

### `nowifi recon`

Passively fingerprint the current network (for contributing provider profiles)

- `--json`: Print the report as JSON (the only recon format)
- `-o, --output`: Write JSON to this file instead of stdout

### `nowifi report`

Review and submit queued unsolved-network forensic reports

- `--dry-run`: Print the sanitized issue body without submitting
- `--list`: List pending reports without submitting
- `-y, --yes`: Submit all pending reports without prompting

### `nowifi report delete <report-id>`

Delete a queued local forensic report after confirmation

- `--yes`: Confirm deletion of this exact report ID

### `nowifi report export <report-id> [destination.json]`

Export a sanitized forensic report to a new local file

### `nowifi report preview <report-id>`

Print a sanitized forensic report without uploading it

### `nowifi reset`

Reset network to clean state after a crash or forced kill

### `nowifi scan`

Scan nearby WiFi networks

- `--json`: Print the networks as JSON

### `nowifi score`

Security score all nearby WiFi networks (A-F grade)

- `--deep`: Deep analysis of connected network (probes)
- `--fast`: Skip probe delays in --deep analysis
- `--json`: Print the report as JSON
- `-f, --format`: Output format: terminal, json, markdown
- `-o, --output`: Write report to file

### `nowifi server`

Manage tunnel server infrastructure

### `nowifi server client`

Start UDP-over-WebSocket client (peer side of --udp tunnel)

- `--udp-local`: Local UDP address to listen on (WireGuard/VPN peer endpoint)
- `--url`: Quick Tunnel URL (wss://... or https://...) printed by server create --udp

### `nowifi server create`

Create a tunnel server (CF Worker, Quick Tunnel, Codespace, or VPS)

- `--target`: Local service to expose (required for cloudflare-quick) or relay repo (github-codespace)
- `--token`: API token for cloud provider
- `--ttl`: Expected lifetime in hours; VPS chisel services stop then, but the VPS is not deleted
- `--udp`: Enable UDP-over-WebSocket mode (cloudflare-quick only); starts in-process udpws bridge
- `-p, --provider`: Infrastructure provider: cloudflare, cloudflare-quick, github-codespace, digitalocean, hetzner

### `nowifi server destroy [server-id]`

Destroy a tunnel server

- `--all`: Destroy all active servers
- `--token`: API token for cloud provider

### `nowifi server flags`

List the server options accepted by `nowifi`

### `nowifi server info`

Show which techniques need a server and which don't

### `nowifi server list`

List active tunnel servers

### `nowifi server listen`

Run an authenticated built-in tunnel server

- `--addr`: Listen address (UDP for quic/h3/connectip, TCP otherwise)
- `--allow-private-targets`: Allow clients to reach private and local addresses through this server
- `--cert`: TLS certificate PEM file (uses a stored self-signed certificate if omitted)
- `--hostname`: SNI hostname for auto-generated certs
- `--key`: TLS private key PEM file (uses a stored self-signed key if omitted)
- `--mode`: Server mode: "quic" (raw QUIC, #22), "h3" (MASQUE+WT, #27-28), "h2" (HTTP/2 CONNECT, #29), "sse" (SSE relay, #30), "grpc" (gRPC tunnel, #31), "connectip" (CONNECT-IP, #32), "all" (H2+gRPC on one port, plus an experimental SSE relay)
- `--write-cert`: Write a fresh self-signed cert to this path and exit
- `--write-key`: Write a fresh self-signed key to this path and exit (use with --write-cert)

### `nowifi server rotate-token`

Rotate the Cloudflare Worker authentication token

### `nowifi setup`

Interactive first-time setup wizard

- `--wizard`: Guide optional endpoints, consent, safety, and offline wordlist setup

### `nowifi status`

Show whether you are connected and what to do next

### `nowifi techniques`

List portal techniques and what each one needs

### `nowifi telemetry`

Manage anonymous opt-in telemetry

### `nowifi telemetry disable`

Opt out of telemetry

### `nowifi telemetry enable`

Opt in to anonymous telemetry

### `nowifi telemetry status`

Show telemetry opt-in state

### `nowifi tools`

List optional external tools and their install status

- `-d, --download`: Auto-download missing tools that support it

### `nowifi tools check`

Check tool availability without installing anything

- `--json`: Write machine-readable JSON

### `nowifi tools install --all`

Install all supported tools while online

- `--all`: Install every supported third-party tool (required)
- `--dry-run`: Print the installation plan without changing the system
- `--offline-bundle`: Write prepared downloads and local resources to this tar.gz file
- `--password-file`: Copy password data from this local file; never downloads a corpus
- `--yes`: Install without an interactive confirmation

### `nowifi ui`

Launch the web dashboard

- `--port`: Dashboard listen port

### `nowifi update`

Update nowifi to the latest release

- `--yes`: Update without an interactive confirmation

### `nowifi watch`

Maintain persistent access -- auto-reconnect on session expiry

- `--auto-login`: Try the portal's automatic login after reconnecting
- `--interval`: Check interval in seconds
- `-y, --yes`: Confirm in advance that you are authorized

## Server options

| Flag | Config key | Purpose |
|---|---|---|
| `--tunnel-server` | `tunnel_server` | Chisel tunnel endpoint URL |
| `--dns-domain` | `dns_domain` | DNS tunnel domain |
| `--icmp-server` | `icmp_server` | ICMP tunnel server IP |
| `--cf-workers` | `cf_workers_url` | Authenticated Cloudflare Workers proxy URL |
| `--quic-server` | `quic_server` | QUIC/Hysteria2 server address |
| `--ntp-server` | `ntp_server` | NTP tunnel server IP |
| `--vpn-server` | `vpn_server` | VPN server (host:port) for VPN-on-port-53 technique |
| `--http3-server` | `http3_server` | HTTP/3 tunnel server URL or host:port |
| `--doq-server` | `doq_server` | DNS-over-QUIC resolver host:port (default: dns.adguard.com:853) |
| `--ws-server` | `ws_server` | WebSocket tunnel server URL (wss://...) |
| `--masque-server` | `masque_server` | MASQUE proxy URL (https://...) |
| `--wt-server` | `wt_server` | WebTransport tunnel server URL (https://...) |
| `--h2-proxy` | `h2_proxy` | HTTP/2 CONNECT proxy URL (https://...) |
| `--sse-server` | `sse_server` | SSE relay server URL (https://...) |
| `--grpc-server` | `grpc_server` | gRPC tunnel server URL (https://...) |
| `--connectip-server` | `connectip_server` | CONNECT-IP proxy URL (https://...) |
| `--ech-server` | `ech_server` | HTTPS URL of ECH-capable bypass proxy |
| `--ech-config-list` | `ech_config_list` | Base64 ECHConfigList from the server's HTTPS DNS RR |
| `--tunnel-token` | `tunnel_token` | Credential for your built-in tunnel server |
| `--tunnel-cert-pin` | `tunnel_cert_pin` | SHA-256 fingerprint of your tunnel server certificate |
| `--ssh-server` | `ssh_server` | SSH endpoint (ssh://[user@]host[:port]) for dynamic SOCKS forwarding |
| `--upstream-proxy` | `upstream_proxy` | Upstream HTTP, HTTPS, or SOCKS5 proxy URL |

## Portal techniques (39)

| # | Technique | Notes |
|---|---|---|
| 1 | IPv6 bypass | finding only |
| 2 | HTTPS/WS tunnel | needs server |
| 3 | CNA User-Agent spoof | - |
| 4 | JS-only bypass | - |
| 5 | HTTP CONNECT abuse | finding only |
| 6 | MAC clone (idle) | opt-in |
| 7 | MAC clone (any) | opt-in |
| 8 | DNS tunnel | needs server |
| 9 | ICMP tunnel | needs server |
| 10 | VPN on port 53 | needs server |
| 11 | Whitelist domain abuse | finding only, needs server |
| 12 | Session cookie replay | finding only, opt-in |
| 13 | Portal default credentials | finding only, opt-in |
| 14 | MAC rotate | - |
| 15 | DHCP rotate | - |
| 16 | QUIC tunnel | needs server |
| 17 | Cloudflare Workers proxy | finding only, needs server |
| 18 | NTP tunnel | needs server |
| 19 | DoH tunnel | finding only, needs server |
| 20 | CAPPORT session extend | finding only |
| 21 | DoQ tunnel | finding only, needs server |
| 22 | HTTP/3 tunnel (QUIC Alt-Svc) | needs server |
| 23 | DHCP Option 121 route bypass | - |
| 24 | ECH domain fronting | needs server |
| 25 | WireGuard-over-WebSocket | needs server |
| 26 | Secondary interface bypass | finding only |
| 27 | MASQUE tunnel (HTTP/3 Extended CONNECT) | needs server |
| 28 | WebTransport tunnel | needs server |
| 29 | HTTP/2 CONNECT tunnel | needs server |
| 30 | SSE streaming tunnel | needs server |
| 31 | gRPC bidi streaming tunnel | needs server |
| 32 | CONNECT-IP tunnel (RFC 9484) | needs server |
| 33 | Cloudflare WARP tunnel (zero-config) | - |
| 34 | Portal self-relay (whitelisted domain) | - |
| 35 | TURN relay (public WebRTC servers) | - |
| 36 | Automatic portal completion | - |
| 37 | Additive roaming session share | - |
| 38 | SSH dynamic forwarding | needs server |
| 39 | Upstream proxy chaining | needs server |
