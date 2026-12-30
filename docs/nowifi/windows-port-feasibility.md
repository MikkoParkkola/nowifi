# nowifi — Windows port feasibility (spike)

**Type:** SPIKE / analysis, no production code · **Date:** 2026-12-30
**Decision:** **GO for a defined phase-1 subset; crack suite and stealth excluded; tunnel
deferred by default.** Technically feasible for captive-portal bypass + core network control;
fund a BUILD epic gated on (a) a measurable Windows-demand signal and (b) resolving the
packaging + Session-0 architecture decisions below. No single technical blocker for the subset;
several whole-product areas do **not** port cleanly and are scoped out of phase 1.

Confidence markers: **V** = verified by reading this repo at `06f692e`; **I** = inferred from
general Windows platform knowledge, **not** verified against live Microsoft docs or a Windows
machine in this spike; **A** = estimate/assumption. This spike had no Windows machine; every
Windows claim is **I/A** and must be prototyped before the epic is sized (see §7).

---

## 1. Summary

nowifi is a **Go binary + a separate privileged helper binary** (291 `.go` files, Go 1.26.12)
that already ships **two platform backends — darwin and linux — behind shared interfaces** (V).
The network layer has **no CGO** and **no direct CoreWLAN / SystemConfiguration / IOKit
binding** (V): macOS integration is CLI shell-outs, raw `utun` syscalls, and a set of wrapped
external tools. So the ticket's premise ("audit every CoreWLAN/IOKit call site") is **moot** —
there are none — and the porting pattern (a third backend behind existing seams) is proven.

That is the good news. The review of a first draft surfaced that feasibility is **not uniform
across the product**:

- **Captive-portal bypass + core network control** (routes, ARP, DHCP, DNS, Wi-Fi join, local
  IP, system proxy) → portable with known Windows mechanisms. **This is phase 1.**
- **WPA crack suite (8 techniques)** → wraps `hcxdumptool` / `hashcat` / `wpa_supplicant` and
  needs **monitor mode** (raw 802.11 capture), which nowifi already notes needs a special
  adapter even on macOS (V). On Windows this requires Npcap + a monitor-mode-capable driver and
  is unavailable on most hardware. **Recommend KILL/defer for Windows.**
- **Stealth** = `pf` packet scrub (`random-id min-ttl max-mss`) + TTL sysctl (V). Windows
  Firewall rules cannot normalize packets this way. **No clean Windows path — deferred.**
- **Tunnel (`utun` → Wintun)** → mature code path, but Wintun ships a `.dll` with its own
  redistribution + AGPL-compatibility questions. **Tunnel-deferred is the default phase-1 scope**
  until packaging and licensing are verified.

**Estimate: ~35 story points** for a tunnel-free, crack-free, stealth-free phase-1 Windows build
(and higher with wide uncertainty — see §4). Multi-sprint; must be split per the 8-point rule.
There is **no cost to deferring funding** until a demand signal exists — the port is no cheaper
today than later.

---

## 2. Surface audit (AC SPIKE.1)

Platform code is isolated by Go build tags / filename suffixes: **24 `darwin`-tagged files, 15
`linux`-tagged, 0 `windows`** at `06f692e` (V). No `import "C"` / framework `LDFLAGS` in `*.go`
(V). The first draft audited only `platform` / `tunnel` / `privilege` / `ui`; the full
OS-touching surface is wider (review catch, verified):

### 2.1 OS-control surface (shell-outs + syscalls)

- `internal/platform/*_darwin.go` — Wi-Fi info/scan/join, MAC get/set, routes, ARP, DHCP renew,
  DNS flush/resolvers/search-domain, **SOCKS** system proxy (`networksetup
  -setsocksfirewallproxy`, V — *not* a web proxy), stealth (`pfctl scrub` + TTL sysctl, V).
- `internal/tunnel/tun_darwin.go` — `utun` device via `AF_SYSTEM`/`SYSPROTO_CONTROL` socket +
  `CTLIOCGINFO` ioctl, raw IP packet I/O, **plus a separate socket+ioctl `setMTU`** (V). Backed
  by the `TUNDevice` interface (`io.ReadWriteCloser` + `Name()` + `MTU()`).
- `internal/privilege/*_darwin.go` — elevation via AppleScript (`osascript … with administrator
  privileges`) + **copies a root helper binary** into place (V); SOCKS-proxy capture/restore;
  Unix-socket peer-credential auth (`peer_darwin.go`, `socket_security_unix.go`, V).

### 2.2 Technique + tool surface (first-draft omission)

`internal/` also holds `bypass`, `crack`, `discover`, `portal`, `portalcred`, `probe`,
`detect`, `clone`, `inflight`, `monitor`, `forensics` (V). The two that bear on feasibility:

- **`crack`** — wraps external tools (`hcxdumptool`, `hcxpcapngtool`, `hashcat`,
  `wpa_supplicant`) and needs **monitor mode** for handshake/PMKID capture; the code itself says
  monitor mode needs a compatible external USB adapter on macOS (V). Windows monitor-mode
  capture needs Npcap + a capable driver and is unavailable on most adapters (I). **Out of
  phase-1 scope.**
- **`bypass`** — HTTP/DNS/ARP captive-portal techniques; largely protocol-level and portable
  (an `session_arp_linux.go` already exists, V). In phase-1 scope, modulo per-technique audit.

The inventory above is **indicative, not a verified exhaustive call-site count** — counting bare
tool-name string literals misses wrapped runners (`fixedCommandRunner`, V) and constructed
command names. A per-call-site recount is part of epic scoping, not this spike.

---

## 3. Windows mapping (AC SPIKE.2) + gap class (AC SPIKE.3)

**(a)** direct · **(b)** workaround · **(c)** no clean native path / rework / out of scope.
Windows mappings are **I** (general knowledge, not verified this spike).

| # | nowifi operation (darwin impl, V) | Windows mapping (I) | Class |
|---|---|---|---|
| 1 | Routes add/delete (`route`) | `route add/delete` / `New-NetRoute` | (a) |
| 2 | ARP table | `arp -a` / `Get-NetNeighbor` | (a) |
| 3 | DHCP renew (`ipconfig set`) | `ipconfig /renew` | (a) |
| 3b | **DHCP classless static routes** (`GetDHCPClasslessRoutes`, V) | option 121 via `Get-NetIPConfiguration` / netsh; no turnkey parser | (b) |
| 4 | DNS flush (`dscacheutil`) | `ipconfig /flushdns` | (a) |
| 4b | DNS resolvers + **search-suffix** (`scutil`, `GetDNSSearchDomain`, V) | `Get-DnsClientServerAddress` + `Get-DnsClient`/suffix policy | (b) |
| 5 | Local IP / iface state | `Get-NetIPAddress` / `ipconfig` | (a) |
| 6 | Wi-Fi info/scan | `netsh wlan show …` / Native WiFi API / WMI; **scan may need location consent on Win11** (I) | (b) |
| 7 | **Wi-Fi join loop** (`networksetup` + keychain) | `netsh wlan connect` needs a **pre-created profile XML**; saved-cred read via `key=clear` (elevated) — merge with former "gap 11" | (b) |
| 8 | **SOCKS** system proxy (`-setsocksfirewallproxy`, V) | WinINET `ProxyServer socks=…` is **per-user (HKCU)**; a SYSTEM service cannot write the interactive user's hive (Session-0, §3.1) | (b) |
| 9 | MAC get/set (`ifconfig`) | registry `NetworkAddress` + adapter restart; **driver-dependent, some NICs refuse** | (b) |
| 10 | **Stealth** = `pf scrub random-id/min-ttl/max-mss` + TTL sysctl (V) | TTL via registry `DefaultTTL`; **scrub/random-id/max-mss have no Windows equivalent** | (c) |
| 11 | TUN (`utun` syscall + `setMTU`, V) | **Wintun** (`golang.zx2c4.com/wireguard/tun`, ships `wintun.dll`) | (c)¹ |
| 12 | Privileged install / elevation (AppleScript admin + root-copy helper, V) | UAC (`ShellExecute "runas"`) + **Windows Service**; but see Session-0 split (§3.1) | (c) |
| 13 | Local IPC peer auth (Unix peer creds, V) | named pipe + security descriptor + `GetNamedPipeClientProcessId`; **must preserve the existing caller-authorization rule** | (c) |
| 14 | **WPA crack** (monitor mode + external tools, V) | Npcap + monitor-mode driver; mostly unavailable | (c) — **out of scope** |

¹ Wintun code is low-risk (WireGuard's own data path, first-party Go bindings); the (c) rating
is for packaging/driver/licensing consequences, not coding effort.

### 3.1 Cross-cutting: Session-0 isolation (review catch, I — must prototype)

A Windows SYSTEM service runs in **Session 0**, isolated from the interactive desktop. It
**cannot** set per-user proxy (gap 8), per-user Wi-Fi profiles (gap 7), or talk to the user
session directly. The macOS model (one elevated helper doing everything) does not transfer. The
Windows design is a **privileged service + a per-user agent**, split across the Session-0
boundary, which jointly re-shapes gaps 7, 8, 12, 13. This is the single biggest architectural
unknown and must be prototyped before the epic is sized.

### 3.2 Distribution reality (corrects the first draft)

The "single binary, no runtime deps" decision (CLAUDE.md) is **already** not met on the
privileged path: the product ships a **separate root helper binary** (V) and a `darwin && cgo`
systray, and `crack` shells out to external tools (V). So `wintun.dll` should be judged against
the real model — **main binary + helper + optional native bits** — not a mythical pure
single-file binary. Options for Wintun remain: embed+extract the DLL (WireGuard's approach, I),
installer-placed DLL, or tunnel-deferred phase 1 (default).

---

## 4. Effort estimate (AC SPIKE.4)

**A** throughout. Scope = CLI + web dashboard; captive-portal bypass + core network control;
**no tunnel, no crack, no stealth, no native tray**. Prefer **structured Windows APIs (Native
WiFi / WMI / registry)** over `netsh` text parsing — `netsh` output is localized (review catch).
Ranges reflect the API-choice and Windows-hardware-testing uncertainty that dominates this class
of port.

| Work item | Class | Points |
|---|---|---|
| `platform` Windows backend: routes, ARP, DHCP(+classless), DNS(+suffix), local IP, Wi-Fi info (gaps 1–6) | (a)/(b) | 8–13 |
| Wi-Fi join via profile XML + saved-cred read (gap 7) | (b) | 3–5 |
| MAC get/set (gap 9, driver-dependent) | (b) | 2–3 |
| **Service + per-user agent split** + elevation + SCM lifecycle (gaps 8, 12, §3.1) | (c) | 8–13 |
| Local IPC peer auth over named pipe, preserving caller-authz (gap 13) | (c) | 3–5 |
| **Restore-on-cancel for every Windows state change** (routes/proxy/adapter), honoring the Ctrl+C invariant (CLAUDE.md, V) + tests | — | 3–5 |
| Build/packaging: `windows/amd64`+`arm64`, signing, installer | — | 3–5 |
| CI: Windows runner + **manual hardware matrix** (hosted runners have no Wi-Fi/TUN/UAC) | — | 3–5 |
| **Phase-1 subset total** | | **~33–54** (point est. 35) |
| Tunnel (Wintun) phase 2 | (c) | +5–8 |
| Stealth — no clean path | (c) | n/a (deferred) |
| Crack suite — monitor mode | (c) | n/a (out of scope) |
| Native systray parity | — | +8 |

The first draft's "~27" was wrong and is retired; the audited point estimate is **35** with a
**33–54 range**. Production for an enterprise-targeted tool additionally needs **code-signing
procurement, SmartScreen reputation, and managed-policy / EDR testing** — MAC spoofing, proxy
changes, and `key=clear` credential reads are exactly what endpoint protection flags
(BEFORE-PRODUCTION gate, review catch, I).

---

## 5. Decision (AC SPIKE.5)

**GO for the phase-1 subset** (captive-portal bypass + core network control, CLI + dashboard).
Feasible with no single technical blocker; the abstraction is proven and there is no CGO lock-in.

**KILL/defer for Windows:** the **crack suite** (monitor mode) and **stealth** (`pf` scrub) —
no clean Windows path. **Tunnel is phase 2**, gated on packaging + Wintun license verification.

**Before a BUILD epic is funded, resolve:**
1. **Demand gate** — fund on ≥1 concrete enterprise Windows request, or an owner decision to
   invest ahead of demand. Set a measurable threshold + review date (review catch).
2. **Architecture gate** — the Session-0 service/agent split (§3.1) is prototyped, not assumed.
3. **Packaging/licensing gate** — if tunnel is in phase 1, verify Wintun redistribution terms vs
   AGPL-3.0 and a managed-endpoint driver-acceptance check; otherwise tunnel-deferred is default.

**Why not unconditional GO:** scope spent ahead of any Windows user is speculative and no cheaper
now than later. **Why not KILL:** the core product ports with known mechanisms; only specific
subsystems don't.

---

## 6. Acceptance-criteria trace

- SPIKE.1 (audit macOS-specific surface) — §2. Finding: no CGO/framework binding; surface is
  CLI + `utun` syscall + wrapped external tools; full technique surface enumerated.
- SPIKE.2 (Windows equivalents) — §3 table.
- SPIKE.3 (classify a/b/c) — §3 table + §3.1/§3.2 cross-cutting.
- SPIKE.4 (effort) — §4, 35 pts (33–54 range), phase-1 subset.
- SPIKE.5 (GO/KILL + rationale, this doc) — §5.

## 7. Evidence + limits

Repo at `06f692e`. (V) claims verified by reading `internal/platform/*`, `internal/tunnel/*`,
`internal/privilege/*`, `internal/crack/crack.go`, `internal/ui/tray.go`, `internal/cli/menubar.go`,
`CLAUDE.md`. **All Windows-side claims are (I/A)** — no Windows machine was used. Two independent
reviews (gpt, muse) reshaped the scope, decision, and estimate from the first draft; their
decision-changing claims (stealth mechanism, crack monitor-mode, SOCKS proxy, Session-0, the
existing helper binary, the 27→35 error) were each re-verified in-repo before incorporation.

**Recommended next step before sizing the epic:** a short prototype spike on a real Windows VM
for the three riskiest inferred mappings — Wintun adapter creation, profile-XML Wi-Fi join, and
named-pipe peer auth across the Session-0 boundary — to convert the (I) mappings to evidence.
Native WiFi reference:
<https://docs.microsoft.com/en-us/windows/win32/nativewifi/about-native-wifi>.
