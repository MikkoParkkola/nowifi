# Security Regression Checklist

Use this checklist before merging changes that touch privileged network state,
tunnels, generated infrastructure scripts, or release automation.

## Required Gates

Run these locally for security-sensitive changes:

```bash
make ci
make test-netns   # Linux, needs sudo
go test -race -count=1 ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.11.4 run
go run honnef.co/go/tools/cmd/staticcheck@latest ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

For release changes, also verify the tag workflow publishes all four archives,
target-specific CycloneDX SBOMs, `checksums.sha256`, Sigstore keyless
signatures, and GitHub provenance attestations.

## Review Matrix

| Area | Regression to prevent | Expected control |
| --- | --- | --- |
| Privileged temp files | Root processes following attacker-controlled symlinks or clobbering fixed paths | Use unique temp files from `os.CreateTemp` or an exclusive `O_NOFOLLOW` flow; remove files after use |
| Cleanup and restore | UI exits before deferred restore finishes | Wait for the mutating pipeline to complete before reporting that state was restored |
| Restore journal | A crash leaves network changes behind | Journal each change before making it; keep the journal when a restore is incomplete |
| Built-in tunnel servers | `server listen` becomes an open proxy or reaches private networks | Require the per-user credential, block private and local targets by default, and pin self-signed certificates |
| Public proxy endpoints | Cloudflare Worker becomes an unauthenticated open proxy | Require `nowifi_token` client-side and `X-Nowifi-Token` server-side; redact tokens in logs/config output |
| Test isolation | Unit tests read real user config or deploy real Cloudflare state | Inject config/deploy/verify dependencies and keep tests on temp homes or mocks |
| MAC restore | Bypass mutates MAC without a captured restore target | Abort mutating bypass when guard setup cannot capture original restore state |
| TTL and hop limit | Stealth mode restores IPv4 TTL but leaves IPv6 hop limit changed | Store and restore both IPv4 TTL and IPv6 hop limit |
| Bootstrap downloads | Cloud-init executes unchecked remote binaries as root | Pin version and verify SHA-256 before install |
| Generated URLs and logs | Secrets leak through config display, logs, or result details | Redact `nowifi_token` and provider tokens in every user-visible path |
| Web dashboard | Other websites trigger dashboard actions | Serve only the loopback host, reject foreign origins, and require the page token for actions |
| GitHub Actions | CI warnings hide real failures or cache the wrong module | Use Node 24-capable actions and point Go caches at `go.sum` |
| Release artifacts | Users cannot verify binary origin or contents | Publish checksums, SBOMs, keyless signatures, and provenance attestations for every archive |

## Existing Regression Coverage

| Finding | Coverage |
| --- | --- |
| PF temp file safety | `TestDarwinPFRulesUseStdin` (macOS) |
| Session cleanup wait | `TestSessionInterruptDuringProbe`, `TestSessionInterruptDuringBypass`, `TestSessionReconnectRegistersAndRestoresTunnels`, `TestSessionInterruptDuringReconnect` |
| Restore journal | `TestRestoreUndoesEveryRecordedChange`, `TestJournalReplay`, `TestIncompleteRestoreKeepsJournal` |
| Tunnel server auth | `TestServersRequireCredential`, `TestHTTPModesRejectMissingCredential`, `TestPrivateTargetsBlockedByDefault` |
| Worker auth | `TestCloudflareWorkerJS_RequiresToken`, CF Worker URL validation tests, config redaction tests |
| CF test isolation | `TestTryCFWorkers_NoURL` uses injected dependencies; telemetry/config tests use temp homes |
| Missing MAC restore target | `TestStartGuardRefusesUnsafeSessions` |
| IPv6 hop limit restore | `TestRestoreStealthRestoresCapturedValues`, `TestLinuxStealthRemovesTheRulesItAdded`, `TestDarwinStealthRoundTrip` |
| Full session restore | `TestSessionInNetworkNamespace` (Linux) |
| Proxy restore | `TestLinuxProxyEnvRestored`, `TestLinuxDesktopProxyRestored`, `TestDarwinProxyRestored` |
| Dashboard origin checks | `TestDashboardRejectsForeignRequests` |
| VPS checksum verification | `TestCloudInitScript_ContainsChisel` asserts checksum verification before install |

## Operator Notes

- Cloudflare Workers URLs are bearer credentials because the `nowifi_token`
  query parameter is copied into `X-Nowifi-Token` requests. Treat the full URL
  as secret and rotate it with `nowifi server rotate-token` if exposed.
- VPS bootstrap currently pins chisel `v1.10.1` and verifies its SHA-256 before
  root installation. Update the version and checksum together.
- Manual release reruns use `.github/workflows/release.yml` with the `tag`
  input. The workflow checks out that tag, rebuilds all target archives, and
  uploads assets with `--clobber`.
- `--dry-run`, probe-only, and `diagnose` modes must remain read-only: no network mutation,
  audit-record writes, Worker deploys, or tunnel startup.
